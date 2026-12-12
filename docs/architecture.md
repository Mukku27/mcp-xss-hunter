# Architecture

`mcp-xss-hunter` is one process. An MCP client, or a later caller of the same `scan()` function,
hands it a URL and a parameter name. The process probes that input, classifies where a marker
lands, tries one payload for that context, and asks headless Chromium whether the payload ran.
It writes evidence locally and returns a bounded JSON result.

Nothing in the pipeline promotes a reflection into a finding. A stage can only hold, block, or,
at the last step, confirm.

## MCP surface

Three tools over stdio: `scan_xss`, `get_evidence`, `list_scope`. The `xss-hunter` command calls
the same `scan()` function and prints the same JSON; with no arguments it serves stdio, so an
existing client configuration does not change. Expected failures stay inside
the structured result (`is_error` stays false) so the agent can read `code` and `needs`.

`scan_xss` is annotated as not read-only, not idempotent, and not open-world.
`destructive_hint` is true because `method="POST"` sends a non-safe request that can change
state on the target. It writes a local evidence tree and sends requests only to allowlisted hosts.
`get_evidence` and `list_scope` are read-only and idempotent.

The `xss-hunter` command exits 0 for a completed, refused, held, or blocked scan. It exits 1
for invalid input, a broken allowlist, missing or tampered evidence, and an internal error.
Argparse usage errors exit 2. `serve` and `stdio` are parsed before the server starts, so
`xss-hunter serve --help` prints usage.

`xss-hunter://scope` returns the allowlist as JSON. `xss-hunter://findings/{finding_id}` returns
one integrity-checked record. A missing or malformed id is `ResourceNotFoundError` (JSON-RPC
`-32602`). A record whose hash does not match (`EVIDENCE_TAMPERED`) or that cannot be parsed
(`EVIDENCE_UNREADABLE`) is `ResourceError` (JSON-RPC `-32603`). The `review_parameter` prompt
tells the agent to read scope first and to treat only `confirmed` as a finding. It validates
`url` with `normalize_url`, `parameter` with `PARAMETER_RE`, and `method` as `GET` or `POST`,
and rejects invalid arguments with JSON-RPC `-32602`. Validated values are JSON inside
`<target_input>` delimiters and are framed as untrusted data.

## Pipeline

```
caller
  │  url + parameter
  ▼
S0/S1  normalize the URL, exact host:port allowlist
       refuse ──▶ OUT_OF_SCOPE + one JSONL line, zero requests
  ▼
probe  unique marker, GET query or one POST form field
       redirects followed by hand, every hop re-checked (S2)
       302/303 become GET; 307/308 keep the POST body
  ▼
locate every marker occurrence in the response body
  ▼
classify each occurrence: html_body | attribute | script | url
  ▼
select one reviewed payload per distinct (context, sub_context), stamp a nonce
  ▼
browser  baseline load, then payload load
         dialog / DOM / console must contain the nonce
         every request passes the S5 fence; the final URL is checked at S4
  ▼
replay   same payload, same nonce, new browser context
  ▼
evidence finding.json + proof.png + replay.png + replay.md + sha256
  ▼
result   confirmed[] | tested_held[] | could_not_proceed[]
```

| Module | Responsibility |
|---|---|
| `xss_hunter/server.py` | MCP tools, resources, the review prompt, typed results |
| `xss_hunter/scan.py` | Order of stages and the downgrade rules |
| `xss_hunter/scope.py` | URL normalization and the allowlist match |
| `xss_hunter/logging_jsonl.py` | Append-only `logs/scope.jsonl` |
| `xss_hunter/runctx.py` | Per-run counters and the 30-second budget |
| `xss_hunter/probe.py` | Marker request and manual redirects |
| `xss_hunter/classify.py` | HTML tokenizer plus attribute and JS scanners |
| `xss_hunter/payloads.py` | One reviewed payload per context family |
| `xss_hunter/verify.py` | Playwright session, CDP fence, signals, screenshots |
| `xss_hunter/evidence.py` | Evidence tree and the integrity check |
| `xss_hunter/result.py` | 4 KB response budget |
| `labapp/` | Local lab used by tests and the documented runs |

## Verification ladder

| Rung | Question | If the answer is no |
|---|---|---|
| R1 reflection | Is the marker in the response? | `tested_held: param_not_reflected` |
| R2 context | Can the occurrence be classified? | `tested_held: context_not_supported` |
| R3 execution | Did a browser signal contain the nonce? | `tested_held: payload_did_not_execute` |
| R4 replay | Did the same nonce fire in a fresh context? | `could_not_proceed: non_deterministic` |
| R5 evidence | Was the bundle written and hashed? | not published |

Only R5 appends to `confirmed`. `tested_held` and `could_not_proceed` are run status. They are
not findings, and they are not merged into the confirmed list.

A baseline load runs first with a benign marker. If that page already produces the nonce, the
attempt is not trusted. The nonce is unique per attempt and is not a string the lab page contains
on its own.

## Scope fence

Matching is exact on a normalized `host:port`. Missing ports become 80 or 443 before the match.
The comparison lowercases the host, strips a trailing dot, and converts IDN to punycode. Userinfo,
non-HTTP schemes, backslashes, control characters, and percent-encoded hosts are refused. Wildcards
are rejected when the config file loads. An empty allowlist refuses everything.

| Checkpoint | When | What it stops |
|---|---|---|
| S0 | URL normalization | userinfo, bad schemes, encoded hosts |
| S1 | before the probe | the target itself is out of scope |
| S2 | before each redirect hop | a 302 (or any hop) onto a disallowed host |
| S3 | before a browser navigation URL is built | a payload URL that left the allowlist |
| S4 | after navigation completes | a meta refresh or script redirect |
| S5 | every browser request, via CDP `Fetch` | subresources and browser-followed redirects |

S5 pauses the request before Chromium sends it. A refused request is failed with `BlockedByClient`
and recorded on the run. Playwright `context.route` was measured and did not see the document
request of a redirect hop, so it is not the fence. The measurement and the replacement are in
[`decision-log.md`](decision-log.md).

`httpx` is created with `follow_redirects=False`. `probe.py` reads `Location`, joins it, checks
scope, and stops at five hops. A missing `Location` fails closed. Each hop uses a new client, so
no cookie jar crosses hosts.

## Classification and payloads

`classify.py` uses the standard-library `HTMLParser` for text nodes, tag ranges, script data,
RCDATA, and comments. A small attribute scanner and a JavaScript string scanner classify each
marker offset. Occurrences are deduplicated by `(context, sub_context)`.

The classifier is a hypothesis. A wrong context can select a payload that does not execute. It
cannot create a finding, because the browser is the arbiter.

`payloads.py` keeps one reviewed payload per family: an image handler for HTML text, breakouts for
textarea, title, and style, quote-matched attribute breakouts, a `</script>` breakout for script
and JSON, and a `javascript:` URL that the verifier clicks. Each catalogue payload's only
effect is a local dialog containing the nonce. The verifier also accepts a console line or a
DOM node that carries the nonce, but the shipped payloads are dialog-only. None of them read
cookies, call another host, or write storage.

URL-context findings set `requires_interaction: true`. A `javascript:` URL does not run on load,
and the tool does not pretend that it does.

## Browser session

One Chromium process. One context for the baseline and the first observation. Replay opens a new
context with no shared storage and closes it afterwards. Service workers are blocked. The profile
is Playwright's temporary profile.

A signal is a dialog message, a console line, or a DOM element whose id or leaf text equals the
nonce. The page source containing the payload is not a signal. When the page returns HTTP 400
or higher and no nonce signal appears, the signal detail includes that status.

POST verification loads a local harness and submits one field with
`HTMLFormElement.prototype.submit.call(form)`, so an input named `submit` cannot replace the
form's submit method. Chromium's CDP `Fetch.requestPaused` reports the submitted `http` or
`https` request. `about:` and `data:` URLs are not paused by that event, and the fence does
not special-case them: every paused URL is checked at S5. The harness document is
`about:blank`, so the browser sends `Origin: null` and `Sec-Fetch-Site: cross-site`. A target
that rejects a null origin can return 403 to the browser while the probe, which sends no
`Origin` header, still sees a reflection. That run is held. The tool does not spoof `Origin`.

Screenshots are taken after the signal and then annotated with a banner. The banner labels the
file. The proof is the signal text stored in `finding.json`.

## Evidence

```
evidence/<target-slug>/<run-id>/
  run.json
  held.json
  blocked.json
  observations/<finding-id>/
  findings/<finding-id>/
    finding.json
    proof.png
    replay.png
    replay.md
```

`finding.json` includes a sha256 of its canonical JSON with the hash field removed. `get_evidence`
recomputes that hash and refuses the record if it does not match. A hand-edited finding cannot be
read back as confirmed evidence.

The agent-facing response does not inline screenshots or response bodies. Paths and hashes do.

## Result budget

`result.py` caps the arrays at 3 confirmed, 4 held, 2 blocked, and 2 refusals, then trims long
strings. If the JSON is still over 4096 bytes, whole entries are dropped from refusals, then
blocked, then held, then confirmed. `totals` keeps the real counts. `truncated` is set when the
arrays are not the whole run. The evidence files keep every held and blocked entry.

Expected failures (`invalid`, `refused`, `blocked`) are structured results with an `error` object.
They are not MCP protocol errors, so an agent can read `code`, `checkpoint`, and `needs` from the
same shape as a successful run. Unexpected exceptions are caught at the tool boundary and returned
as `INTERNAL_ERROR` with no finding.

## Run budget

`RunContext` records a monotonic start. The remaining time is checked between stages and folded
into the next HTTP or navigation timeout. The defaults are 30 seconds for the run, 10 seconds for
one request or navigation, and five redirect hops. An in-flight operation can finish its own
timeout, so a run can land slightly over 30 seconds. An expired budget is `TIMEOUT` with `needs`,
not an empty success.

## Lab

`labapp` is a threaded stdlib HTTP server bound to `127.0.0.1`. Canonical routes (`/body`,
`/attribute`, `/script`, `/url`, `/encoded`, `/multi`, `/redirect`, and the fence fixtures) make
each context deterministic. `labapp/site.py` adds an unlabeled storefront so a sink can sit inside
an ordinary page. The lab sends no outbound requests and must not be deployed.

## What this design leaves out

The following are omitted because each one changes the safety boundary, not because they are
uninteresting:

- crawling or asset discovery
- a dashboard or other UI
- stored XSS, which needs a second request and a second identity
- DOM-only sinks, which never place the marker in the HTTP body
- authenticated sessions and cookie jars
- WAF evasion and large payload catalogues
- an LLM that chooses payloads at runtime
- an external proof callback
- HTTP/SSE transport, which would add a listener

DOM-only behavior is a measured limit: local Juice Shop's search does not reflect the marker in
the HTTP body, and the tool reports `param_not_reflected`. See [`lab-trials.md`](lab-trials.md).
