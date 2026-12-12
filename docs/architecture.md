# Architecture

This is the walkthrough of one `scan_xss` call. The README has the short version. The decision log records why each boundary was chosen.

The package is one module per stage:

| Module | Stage |
|---|---|
| `xss_hunter/server.py` | MCP registration, input schemas, shutdown-safe tool boundary |
| `xss_hunter/scope.py` | URL normalization and the allowlist |
| `xss_hunter/logging_jsonl.py` | Append-only decision log |
| `xss_hunter/runctx.py` | Per-run counters and the 30-second budget |
| `xss_hunter/probe.py` | Marker request and manual redirects |
| `xss_hunter/classify.py` | Where each marker occurrence sits |
| `xss_hunter/payloads.py` | One reviewed payload per context family |
| `xss_hunter/verify.py` | Headless Chromium, signals, replay, screenshots |
| `xss_hunter/evidence.py` | The evidence tree and the finding hash |
| `xss_hunter/result.py` | The 4096-byte agent response |
| `xss_hunter/scan.py` | The order of the stages above |
| `xss_hunter/models.py` | The three result arrays and the error object |
| `xss_hunter/ids.py` | Run ids, nonces, and stable finding ids |

`labapp/` is a separate process. It is the local target, not part of the server.

## Pipeline

```
scan_xss(url, parameter)
        │
        ▼
 S0/S1  normalize, exact host:port ──refuse──▶ OUT_OF_SCOPE + JSONL
        │
        ▼
 probe  unique marker, redirects followed by hand, each hop re-checked (S2)
        │
        ▼
 locate every marker occurrence
        │
        ▼
 classify  html_body | attribute | script | url   (+ sub-context)
        │
        ▼
 select one reviewed payload per distinct (context, sub_context), nonce-stamped
        │
        ▼
 browser  baseline load → payload load → dialog / console / DOM must contain the nonce
          every request passes the S5 fence; the final URL is checked at S4
        │
        ▼
 replay   same payload, same nonce, a new browser context
        │
        ▼
 evidence finding.json + proof.png + replay.png + replay.md + sha256
        │
        ▼
 result   confirmed[] | tested_held[] | could_not_proceed[]
```

A failure at any rung below publishes nothing in `confirmed`.

| Rung | Question | On failure |
|---|---|---|
| R1 reflection | Is the marker in the response body? | `tested_held`: `param_not_reflected` |
| R2 context | Is there a reviewed payload for that syntax? | `tested_held`: `context_not_supported` |
| R3 execution | Did a browser signal contain the nonce? | `tested_held`: `payload_did_not_execute` |
| R4 replay | Did the same nonce fire again in a fresh context? | `could_not_proceed`: `non_deterministic` |
| R5 evidence | Was the bundle written and hashed? | `could_not_proceed`: `finding_write_failed` or `observation_screenshot_missing` |

`context_override` replaces the classifier's choice with one of `html_body`, `attribute`, `script`, or `url`. The browser gate is unchanged. An override that does not execute is held or blocked, the same as any other attempt.

## Scope

`normalize_url` rebuilds the URL from parsed parts and returns a `host:port` key. The rest of the program sends that rebuilt URL, not the caller's original string.

Normalization refuses, rather than guessing, when it sees:

- an empty URL, a URL longer than 2048 characters, or a URL `urlsplit` cannot parse
- a scheme other than `http` or `https`
- userinfo, or an `@` in the authority
- a backslash, whitespace, or a character below `0x20` or equal to `0x7F`
- a percent-encoded host
- a percent-decoded path, query, or fragment that contains a control character
- a missing host, an invalid port, or a port outside 1–65535

A missing port becomes 80 or 443. The host is lowercased, a trailing dot is removed, bracketed IPv6 literals are unwrapped, and an IDN label is encoded to punycode before the comparison. Allowlist entries must already be `host:port`. A `*` in an entry fails config load. An empty `hosts` list is valid and means every target is refused. It is not replaced with localhost.

`config_path_from_env` reads `XSS_HUNTER_SCOPE_CONFIG`, then `./config/scope.toml`, then the `config/scope.toml` next to the package. The server does not load a `.env` file.

## Probe

`httpx` is created with redirects disabled. `probe.py` puts a unique alphanumeric nonce in the named query parameter, sends `GET`, and reads `Location` itself. Each hop is normalized and checked at S2 before the next request. The chain stops at five redirects. A redirect with no `Location`, a sixth hop, a body over 2_000_000 bytes, a connection error, or a timeout becomes `could_not_proceed` with `REDIRECT_ERROR`, `TARGET_UNREACHABLE`, or `TIMEOUT`. The per-request timeout is 10 seconds, shortened to whatever remains of the run budget.

The marker is searched for as a literal string. Zero occurrences is `param_not_reflected`. That result lists the status code, the body size, and the redirect count. It does not say the parameter is safe.

## Classification

`classify.py` feeds the body to the standard-library `HTMLParser`, which records start-tag ranges, script contents, RCDATA (`textarea`, `title`), `style`, and comments. A small scanner reads attributes inside each start tag. A JavaScript scanner names the state at the marker: string, template, comment, JSON (`type` containing `json`), or raw script.

Each occurrence becomes one injection point. Points are then collapsed to one attempt per `(context, sub_context)`, first occurrence first.

| Context | Sub-context | How it is recognized |
|---|---|---|
| `html_body` | `html_text` | a text node |
| `html_body` | `html_textarea`, `html_title` | RCDATA |
| `html_body` | `html_style` | a `style` element |
| `html_body` | `html_comment` | an HTML comment; no payload is selected |
| `html_body` | `unclassified` | the parser raised; no payload is selected |
| `attribute` | `quoted_double`, `quoted_single`, `unquoted` | an ordinary attribute value |
| `attribute` | `event_handler` | an `on*` attribute with a name longer than `on` |
| `attribute` | `attribute_name`, `tag_syntax` | the marker is in the name or the tag syntax; no payload |
| `script` | `js_string_double`, `js_string_single`, `js_template`, `js_comment`, `js_raw`, `js_json` | inside a `script` element |
| `url` | the attribute name (`href`, `src`, `action`, …) | a URL-bearing attribute |

URL-bearing names are `href`, `src`, `action`, `formaction`, `data`, `poster`, `background`, `cite`, `longdesc`, `usemap`, `manifest`, `ping`, `srcset`, and `base`. A redirect is a scope event, not an injection context. The "URL" family in this tool means a URL-bearing attribute.

A parser exception does not raise out of `classify`. Every occurrence is marked `unclassified`, and the scan holds it as `context_not_supported`.

## Payloads

`payloads.py` keeps one reviewed template per family. The nonce is the only value substituted into the template, and it is alphanumeric so quoting does not change it.

| Family | Used for | What the browser must do |
|---|---|---|
| `html_text` | a text node | run an element that fires on load |
| `html_textarea`, `html_title`, `html_style` | raw text elements | close that element, then the same kind of element |
| `attribute_double`, `attribute_single`, `attribute_unquoted` | a quoted or unquoted value | close the value and the tag |
| `attribute_event` | an `on*` handler | leave the handler, then an element that fires on load |
| `script_breakout` | every script sub-context | close the `script` element; the HTML tokenizer ends the element at the first literal `</script>` |
| `url_javascript` | a quoted `href`, `action`, or `formaction` | a `javascript:` URL, activated by a click |
| `url_breakout` | any other URL attribute, including an unquoted `href` and `src` | close the attribute; a `javascript:` URL would not run there |

Comments, tag names, attribute names, and `unclassified` points have no template. They are held.

## Browser proof

`verify.py` launches one Chromium process. The observation context and each replay context are separate Playwright contexts with a temporary profile. Contexts are closed when the attempt ends.

The order inside one attempt:

1. **Baseline.** Load the page with the benign marker. If a signal already contains a candidate nonce, the run stops with `nonce_signal_without_payload`. A page that already knew the nonce cannot become a finding.
2. **Observation.** Load the payload URL. Watch dialogs and console messages (capped at 20 each, text capped at 200 characters). Then look for a DOM marker. The first signal whose text contains the nonce wins, in that order: dialog, console, DOM.
3. **Activation.** Only when the payload says `requires_interaction`. The verifier clicks the element that carries the nonce, or submits the form that carries it. The click timeout is 3 seconds. The finding keeps `requires_interaction: true`.
4. **Screenshot.** After a signal, a banner is drawn on the page and a viewport screenshot is taken. The banner labels the file. The dialog or DOM text in `finding.json` is the signal.
5. **Replay.** A new context, the same URL, the same payload, the same nonce. A second signal publishes. A missing second signal is `non_deterministic` and is not a finding.

Navigation waits for `load`, at most 10 seconds, and then 500 milliseconds for the signal to settle. Both limits shrink to the time left in the run budget.

### The request fence

Every browser context opens a CDP `Fetch` session that pauses requests before they are sent. An in-scope request is continued. An out-of-scope request is failed with `BlockedByClient` and recorded. Playwright `context.route` was measured and did not see a redirect hop, so it is not the fence. The measurement and the canary tests are decision D9 and `tests/test_verify.py`.

S4 checks `page.url` after navigation. A meta refresh or a scripted navigation that lands off-scope is refused there as well.

## Evidence

```
evidence/<host-slug>/<run-id>/
  run.json
  held.json                         # present when something was held
  blocked.json                      # present when something was blocked
  observations/<finding-id>/
    observe.json
    observe.png
  findings/<finding-id>/
    finding.json
    proof.png
    replay.png
    replay.md
```

The host slug is the normalized host with non-alphanumerics turned into underscores. `127.0.0.1:5117` becomes `127_0_0_1_5117`.

`finding_id` is `f-` plus the first 12 hex characters of SHA-256 over `host`, path, parameter, context, and payload family, joined by `0x1f`. The same sink produces the same id on a later run. The nonce and the run id change. The tool does not diff those runs.

`finding_sha256` is the SHA-256 of the canonical JSON with that field removed. `get_evidence` recomputes it and returns `INVALID_INPUT` when the bytes differ, when the id is unknown, or when the id does not match `f-` plus 12 hex characters. Lookup walks `evidence/**/findings/<id>/finding.json` and uses the newest file.

`replay.md` is the human sheet: target, parameter, context, payload, nonce, both signals, and the commands that re-derive them.

## The agent-facing response

`result.py` keeps `structuredContent` inside 4096 bytes.

| Cap | Value |
|---|---|
| confirmed entries | 3 |
| held entries | 4 |
| blocked entries | 2 |
| scope refusals | 2 |
| held payload strings kept | 3, each trimmed to 300 characters |
| signal detail, reproduce, evidence path | trimmed |

`totals` is computed from the full lists before any cap. If the JSON is still over 4096 bytes, whole entries are dropped from the end of `scope_refusals`, then `could_not_proceed`, then `tested_held`, then `confirmed`. `truncated` becomes true whenever a cap or a drop applied. The evidence tree keeps the entries the response dropped.

The tool's text content is one line, for example `scan_xss: 1 confirmed, 0 held, 0 blocked [run r-…]`. The same object is `structuredContent`. `is_error` stays false for an expected refusal, so the agent can read `error.code` from the normal result. Unexpected exceptions at the tool boundary become `INTERNAL_ERROR` and publish no finding.

## Budgets

| Limit | Value | Where |
|---|---|---|
| Run wall clock | 30 seconds, checked between stages | `runctx.py` |
| Probe timeout | 10 seconds, or the time remaining | `probe.py` |
| Redirect hops | 5 | `probe.py` |
| Response body | 2_000_000 bytes | `probe.py` |
| Navigation | 10 seconds | `verify.py` |
| Click | 3 seconds | `verify.py` |
| Attempts | one per distinct `(context, sub_context)` | `classify.py` |
| Browser contexts | one observation context, plus one fresh context per replay | `verify.py` |

A page with many distinct contexts is stopped by the 30-second budget. There is no unbounded payload loop.

## Lab process

`labapp` is a threaded standard-library HTTP server. `make_server` binds `127.0.0.1`. The port defaults to 5117 (`XSS_HUNTER_LAB_PORT`).

Two layers share the process:

- `labapp/site.py` renders a storefront (`/`, `/catalog`, `/products`, `/support`, `/share`, `/reviews`, `/search`, `/suggest`). The sinks are ordinary page elements. Nothing in the UI names them.
- `labapp/app.py` serves the deterministic acceptance routes (`/body`, `/attribute`, `/script`, `/url`, `/textarea`, `/json`, `/multi`, `/encoded`, `/redirect`, `/redirect-missing`, `/loop`, `/external`, `/meta`). They are not linked from the storefront.

Every lab response carries a banner that the app is deliberately vulnerable and local. The measured storefront, Juice Shop, and DVWA rows are in [`lab-trials.md`](lab-trials.md).

## Questions the design had to answer

| Question | Choice |
|---|---|
| What does "URL context" mean? | A URL-bearing attribute. Redirects are scope checks. |
| How wide is the allowlist? | Exact `host:port`. A path is not a boundary. |
| Are wildcard subdomains allowed? | No. Config load rejects `*`. |
| Is DNS rebinding mitigated? | No. It is disclosed in [`SECURITY.md`](../SECURITY.md). |
| Which browser? | Chromium, the build Playwright installs. |
| Are authenticated targets in scope? | No. The server has no cookie jar. |
