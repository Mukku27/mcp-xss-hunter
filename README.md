# mcp-xss-hunter

**One URL. One parameter. Proof, held, or blocked.**

Most XSS scanners stop when a payload shows up in the response. That is a reflection, not an
execution. This MCP server takes one authorized URL and one parameter, works out where the input
lands — HTML body, attribute, script, or URL — sends a payload built for that context, and lets
headless Chromium decide. A result becomes a finding only when the payload executes, then executes
again in a fresh browser context. Everything else is reported as **tested held** or **could not
proceed**, with a reason. Out-of-scope hosts are refused before a request is sent, and every refusal
is appended to a JSONL log.

Portfolio implementation of a scope-first check for an agent. Written against a hiring brief. Not
affiliated with BountyKai.

| If you want to… | Read |
|---|---|
| Run it | [Setup](#setup) and [Reproduce the claims](#reproduce-the-claims) |
| Call it from an agent | [Tools](#tools) and [`docs/tools.md`](docs/tools.md) |
| See what it proved | [What a run proves](#what-a-run-proves) and the [recordings](#recordings) |
| Judge the safety boundary | [Safety](#safety) and [`SECURITY.md`](SECURITY.md) |
| Walk the code | [How a run works](#how-a-run-works) and [`docs/architecture.md`](docs/architecture.md) |

Python 3.11–3.13. MIT. MCP over stdio. Three tools. Local labs only.

---

## What a run proves

These rows are Inspector runs against the bundled lab. The evidence copies are in
[`docs/sample-evidence/`](docs/sample-evidence/). The commands that regenerate them are in
[Reproduce the claims](#reproduce-the-claims). A new run mints a new `run_id` and a new nonce.
Finding `f-70a19cebb2d3` stays stable for this host, path, parameter, context, and payload family.

| Case | Target | Observed result |
|---|---|---|
| True positive | `/body` | 1 confirmed: `html_body/html_text`, dialog contained the nonce, fresh-context replay fired again (`r-20261105T053144Z-4f04`) |
| Reflection held, twice | `/encoded` | 0 confirmed, 1 held each time: `payload_did_not_execute` (`r-20261105T053148Z-af59`, `r-20261105T053151Z-7386`) |
| Scope refusal | `127.0.0.1:59999` | refused at S1, `http_requests: 0`, JSONL line written (`r-20261105T053217Z-a4fb`) |
| Redirect escape | `/redirect?to=…:59999` | blocked at S2 before the escape host was requested (`r-20261105T053218Z-0514`) |
| Four context families | `/body`, `/attribute`, `/script`, `/url` | 1 confirmed in each; the URL finding is `requires_interaction: true` |
| Two sinks, one response | `/multi` | 2 confirmed: `html_body/html_text` and `attribute/quoted_double` |

The same server, pointed at the unlabeled storefront and then at local Juice Shop and local DVWA,
is recorded in [`docs/lab-trials.md`](docs/lab-trials.md). Juice Shop's search and DVWA's reflected
page came back held: one is rendered in the browser, the other sits behind a login. Both limits
are called out below.

---

## What it is

An MCP server with three tools:

- `scan_xss(url, parameter)` — test one parameter on one authorized URL.
- `get_evidence(finding_id)` — return the stored bundle for a confirmed finding.
- `list_scope()` — return the hosts this process may test.

The caller is an agent. It needs a short text line and a bounded JSON object that keeps three
outcomes apart: what was proved, what was tried and held, and what stopped the run. The server
tests one URL and one query parameter. It does not crawl, schedule, or store a history.

## Why

A payload in the response body may be HTML-encoded, sitting in a JavaScript string, or placed
where the browser will never execute it. Reporting that reflection as XSS is the failure this
server is built to avoid.

DalFox v3 removed its headless browser. XSStrike is unmaintained and GPL-3.0. Wrapping either one
would keep the reflection gap. This server classifies the landing spot only to choose a payload.
Chromium is the arbiter. A wrong classification can select a payload that fails. It cannot create
a finding.

## How a run works

```
agent
  │  scan_xss(url, parameter)
  ▼
S0/S1  normalize URL, exact host:port allowlist ──refuse──▶ OUT_OF_SCOPE + JSONL line
  ▼
probe  unique marker, redirects followed by hand, every hop re-checked (S2)
  ▼
locate every marker occurrence
  ▼
classify each one: html_body | attribute | script | url  (+ sub-context)
  ▼
one reviewed payload per distinct context, stamped with a unique nonce
  ▼
browser  baseline → payload → dialog / DOM / console must contain the nonce
         every request passes the S5 fence; the final URL is checked at S4
  ▼
replay   same payload, same nonce, a new browser context
  ▼
evidence finding.json + proof.png + replay.png + replay.md + sha256
  ▼
result   confirmed[] | tested_held[] | could_not_proceed[]
```

| Rung | Question | Otherwise |
|---|---|---|
| R1 reflection | Is the marker in the body? | `tested_held: param_not_reflected` |
| R2 context | Is there a reviewed payload for that syntax? | `tested_held: context_not_supported` |
| R3 execution | Did a signal contain the nonce? | `tested_held: payload_did_not_execute` |
| R4 replay | Did it fire again in a fresh context? | `could_not_proceed: non_deterministic` |
| R5 evidence | Was the bundle written and hashed? | not published |

The module map, the context table, the budgets, and the evidence tree are in
[`docs/architecture.md`](docs/architecture.md).

## Setup

Requirements: Python 3.11–3.13 and [uv](https://docs.astral.sh/uv/). Node 22+ is required only for
the MCP Inspector CLI. The server itself has no Node dependency.

```bash
git clone https://github.com/Mukku27/mcp-xss-hunter.git
cd mcp-xss-hunter
uv sync
uv run playwright install chromium
```

Start the lab and leave it running:

```bash
uv run python -m labapp
# Deliberately vulnerable lab on http://127.0.0.1:5117 (localhost only; do not deploy)
```

Smoke-test the server:

```bash
npx -y @modelcontextprotocol/inspector --cli --cwd "$PWD" \
  uv run python -m xss_hunter --method tools/list
```

One real run:

```bash
npx -y @modelcontextprotocol/inspector --cli --cwd "$PWD" \
  uv run python -m xss_hunter --method tools/call \
  --tool-name scan_xss \
  --tool-arg url=http://127.0.0.1:5117/body \
  --tool-arg parameter=q
```

No environment variables are required. The server reads the environment. It does not load `.env`.

| Variable | Default | Meaning |
|---|---|---|
| `XSS_HUNTER_SCOPE_CONFIG` | `config/scope.toml` | Allowlist file |
| `XSS_HUNTER_LOG_PATH` | `logs/scope.jsonl` | Append-only decision log |
| `XSS_HUNTER_EVIDENCE_DIR` | `evidence` | Evidence tree root |
| `XSS_HUNTER_LAB_PORT` | `5117` | Port for `python -m labapp` only |

See [`.env.example`](.env.example). `uv run xss-hunter` is the same process as `uv run python -m xss_hunter`.

## MCP clients

### Codex CLI (tested)

```toml
# ~/.codex/config.toml
[mcp_servers.xss-hunter]
command = "uv"
args = ["run", "--directory", "/abs/path/to/mcp-xss-hunter", "python", "-m", "xss_hunter"]
startup_timeout_sec = 20
tool_timeout_sec = 120
```

```bash
codex mcp add xss-hunter -- uv run --directory "$PWD" python -m xss_hunter
```

### `mcpServers` JSON

Claude Desktop, Cursor, and Windsurf use this shape. Those GUIs were not exercised. The tested
callers are below.

```json
{
  "mcpServers": {
    "xss-hunter": {
      "command": "uv",
      "args": ["run", "--directory", "/abs/path/to/mcp-xss-hunter", "python", "-m", "xss_hunter"]
    }
  }
}
```

### OpenCode

[`opencode.jsonc`](opencode.jsonc) is the config used for the desktop recording:

```jsonc
{
  "mcp": {
    "servers": {
      "xss-hunter": {
        "type": "local",
        "command": ["uv", "run", "python", "-m", "xss_hunter"],
        "cwd": ".",
        "codemode": false
      }
    }
  }
}
```

### What was actually tested

- **MCP Inspector CLI**: `tools/list`, `scan_xss`, `get_evidence`, `list_scope`, a refusal, and a redirect escape.
- **Codex CLI 0.166.0**: a model session that called `list_scope`, then `scan_xss`, then `get_evidence`. Transcript in [`docs/validation.md`](docs/validation.md).
- **Official MCP Python SDK**: `tests/test_server_stdio.py`.
- **OpenCode**: the desktop recording in [`docs/demo-opencode.mp4`](docs/demo-opencode.mp4). The model named in `opencode.jsonc` is `opencode/deepseek-v4.1-flash-free`.

The first three negotiated protocol revision `2025-11-25`. That revision was not re-measured from
the OpenCode session. This repository does not claim support for a newer revision, and it does not
claim "any MCP client."

Claude Code 2.1.318 exited before a tool call because its OAuth session could not be refreshed.
It is not counted.

## Tools

Full field lists, caps, and error tables: [`docs/tools.md`](docs/tools.md).

### `scan_xss(url, parameter, context_override=None)`

Probe, classify, send one payload for that context, verify in headless Chromium, replay in a fresh
context. Refuses an out-of-scope host before any request. Budget: 30 seconds between stages.

- `url`: required, HTTP(S), max 2048 characters.
- `parameter`: required, `^[A-Za-z0-9_.\[\]-]{1,128}$`.
- `context_override`: optional, one of `html_body`, `attribute`, `script`, `url`. It forces the hypothesis. The browser gate still applies.

### `get_evidence(finding_id)`

Payload, context, signal, replay, artifact paths and hashes, and a reproduce command.
Recomputes `finding_sha256` before returning anything. Screenshots stay on disk.

### `list_scope()`

The allowlist, its count, and the matching rules. Read-only.

### Response shape

A successful call returns one line of text plus `structuredContent`. Expected failures use the same
shape with `is_error: false`, so the agent can read `error.code`. This object is the Inspector run
against `/body`. The live object also carries `reproduce`, `timestamp`, and `scope_refusals`.

```json
{
  "status": "completed",
  "run_id": "r-20261105T053144Z-4f04",
  "target": {"url": "http://127.0.0.1:5117/body", "host": "127.0.0.1:5117", "scope": "allowed"},
  "parameter": "q",
  "confirmed": [{
    "finding_id": "f-70a19cebb2d3",
    "context": "html_body",
    "sub_context": "html_text",
    "payload": "<img src=x onerror=alert('xsh589ab985')>",
    "signal": "dialog",
    "signal_detail": "dialog message contained the nonce: xsh589ab985",
    "requires_interaction": false,
    "replay": {"verified": true, "session": "fresh", "nonce": "xsh589ab985", "signal": "dialog"},
    "evidence": "evidence/127_0_0_1_5117/r-20261105T053144Z-4f04/findings/f-70a19cebb2d3",
    "browser": "chromium/156.0.8078.4"
  }],
  "tested_held": [],
  "could_not_proceed": [],
  "limits": {"duration_ms": 2099, "http_requests": 6, "payloads_sent": 2, "browser_contexts": 2},
  "truncated": false,
  "totals": {"confirmed": 1, "tested_held": 0, "could_not_proceed": 0}
}
```

Arrays shown to the agent are capped at 3 confirmed, 4 held, 2 blocked, and 2 refusals. Past
4096 bytes, whole entries are dropped from the least important list first and `truncated` is set.
`totals` stays the real count. The evidence tree keeps the dropped entries.

| Code | Meaning |
|---|---|
| `INVALID_INPUT` | Bad URL, parameter, context override, or finding id |
| `OUT_OF_SCOPE` | Refused at the named checkpoint |
| `SCOPE_CONFIG_INVALID` | Allowlist could not be loaded; every target is refused |
| `TARGET_UNREACHABLE` | Connection failed, or the body exceeded 2 MB |
| `TIMEOUT` | Operation timeout, or the 30-second budget expired |
| `REDIRECT_ERROR` | Missing `Location`, or more than five redirects |
| `BROWSER_ERROR` | Chromium failed to launch or finish the load |
| `INTERNAL_ERROR` | Unexpected failure; no finding was published |

Held reasons: `param_not_reflected`, `payload_did_not_execute`, `context_not_supported`.

## Safety

The allowlist is a precondition. Matching is exact normalized `host:port`. Ports always
participate. A URL with no port becomes 80 or 443 before the comparison. Wildcards are rejected
at config load. An empty or broken allowlist refuses everything. Userinfo, non-HTTP schemes,
backslashes, control characters, and percent-encoded hosts are refused. The default
[`config/scope.toml`](config/scope.toml) contains only the bundled lab and the conventional local
Juice Shop and DVWA ports.

| Checkpoint | When | What it catches |
|---|---|---|
| S0 | URL normalization | userinfo, IDN, case, trailing dot, bad schemes |
| S1 | before the probe | a direct out-of-scope target |
| S2 | before each redirect hop | a `302` to a disallowed host |
| S3 | before each browser navigation | a URL built for the browser |
| S4 | after navigation | a meta refresh or scripted navigation off-scope |
| S5 | every browser request, via CDP `Fetch` | browser-followed redirects and third-party subresources |

S5 pauses the request before Chrome can send it and fails a refused one with `BlockedByClient`.
Playwright `context.route` was measured and did not see a redirect hop, so it is not the fence.
See [D9](docs/decision-log.md).

A refusal line looks like this:

```json
{"ts":"2026-11-05T05:32:17.467+00:00","event":"refuse","run_id":"r-20261105T053217Z-a4fb","tool":"scan_xss","url":"http://127.0.0.1:59999/never","host":"127.0.0.1:59999","reason":"host_not_allowlisted","checkpoint":"S1","detail":"127.0.0.1:59999 is not in the allowlist"}
```

The log records the decision. It does not record bodies, cookies, or authorization headers.

### Blast radius

- At most five redirect hops, and a 10-second cap on each request and each navigation.
- One payload per distinct `(context, sub_context)`. Further contexts stop at the 30-second budget.
- One observation context and one fresh context per replay, then both are discarded.
- Chromium uses Playwright's temporary profile. No user profile, cookie jar, or browser history is kept.
- No telemetry and no external proof callback. Evidence and the scope log are local files.

Payloads raise a local dialog, a console message, or a DOM marker that contains the run nonce.
They do not read cookies, call another host, write storage, or change server state. URL-context
proof is a click, and the finding says so.

The lab binds `127.0.0.1` and marks itself deliberately vulnerable on every response. Do not
deploy it. The use policy, the DNS-rebinding gap, and how to report a defect in the tool are in
[`SECURITY.md`](SECURITY.md).

## Design choices

**Context before payload.** A standard-library `HTMLParser` records tag, script, RCDATA, and
comment ranges. A small attribute scanner and a JavaScript scanner classify each marker. A regex
over the whole body would treat a text node and a quoted attribute as the same sink. The
classifier can be wrong without creating a finding, because the browser still has to execute.

**The browser is the proof.** The nonce is unique per attempt. A reflection, a 200, or a
screenshot with no nonce is not a finding. The baseline load uses the benign marker first, so a
page that already contains the nonce is caught before a candidate is trusted.

**Replay in a fresh context.** One signal can come from a cached page, a stale dialog, or a race.
The same payload and the same nonce run again in a new context. Two signals are required. One
signal becomes `could_not_proceed: non_deterministic`.

**Three arrays.** `confirmed`, `tested_held`, and `could_not_proceed` stay separate. Held and
blocked entries are run status. `totals` reports the real counts when the agent-facing arrays are
capped.

**Exact `host:port`.** A wildcard turns one authorization into an open set. Subdomains are not
implied. `localhost:3000` and `localhost:8080` can be different applications. Ambiguity fails closed.

**CDP `Fetch` for the browser fence.** A canary showed that `context.route` did not receive the
document request for a redirect hop. The browser sent it. `Fetch.requestPaused` receives it and
can fail it first. The test asserts zero canary hits.

**A local signal, not a callback.** A callback would put a request on another host and make the
proof depend on the network. The dialog is local and tied to the nonce.

**A small JSON object.** The hard budget is 4096 bytes. Screenshots are paths. Raw HTML and stack
traces stay out of the response. The full held and blocked lists remain in the evidence tree.

**A hash on the finding.** `get_evidence` recomputes `finding_sha256`. A hand-edited
`finding.json` is refused.

**Left unbuilt.** A crawler, a dashboard, a database, authenticated scanning, WAF fuzzing,
stored-XSS infrastructure, an LLM choosing payloads, a DalFox wrapper, HTTP/SSE transport, and
cross-run diffing. The rejection list is decision [D17](docs/decision-log.md).

## Limitations

- **Reflected input only.** The classifier sees the HTTP response. DOM-only sinks, including
  Juice Shop's search, and stored XSS are out of scope. Measured in [`docs/lab-trials.md`](docs/lab-trials.md).
- **One parameter, one URL, GET.** No crawling, forms, headers, JSON bodies, or multi-step flows.
- **No authentication.** DVWA's reflected page redirected to the login form and was held. Cookies are not accepted.
- **Chromium only.** The recorded browser string is Chromium. Other engines are not tested.
- **The network fence is strict.** A page that needs a third-party script, font, or image can fail to execute because S5 blocks the asset.
- **WAF evasion is not attempted.** A page that does not execute the payload is held or blocked with the observed reason.
- **DNS rebinding is not mitigated.** The allowlist matches the URL host, not the resolved address.
- **URL context needs a click.** The finding is marked `requires_interaction: true`.
- **One payload per context family.** A target that blocks that payload may still be injectable with a different one. That attempt was not made.
- **Stable ids, no continuity.** The same sink keeps the same finding id. The tool does not diff runs or schedule a retest.

The storefront routes (`/catalog`, `/products`, `/support`, `/share`, `/reviews`) are ordinary
pages whose sinks are not labelled. `/search` is POST-only and `/suggest` is client-side; both
come back `param_not_reflected`.

## Recordings

Three files, all 1920×1080. Durations are `ffprobe` `format.duration`, re-measured on 12 December 2026.

```bash
ffprobe -v error -show_entries format=duration -of default=nw=1:nk=1 docs/demo.mp4
```

| File | Duration | What it is |
|---|---|---|
| [`docs/demo.mp4`](docs/demo.mp4) | 178.433333 s (2:58) | Codex driving `list_scope`, `scan_xss`, and `get_evidence`. Narration is the macOS Samantha voice, named in the opening frame. |
| [`docs/demo-narrated.mp4`](docs/demo-narrated.mp4) | 133.866667 s (2:14) | A shorter narrated cut. The title card names the Codex session and the same voice. |
| [`docs/demo-opencode.mp4`](docs/demo-opencode.mp4) | 133.862993 s (2:14) | OpenCode on a Linux desktop, model `opencode/deepseek-v4.1-flash-free`, server connected with `uv run python -m xss_hunter`. |

`demo.mp4` shows, in order: `/body` run `r-20261105T060356Z-cb86` (finding `f-70a19cebb2d3`,
dialog nonce `xsh3539450a`, replay verified, then `proof.png` and `replay.png`); `/encoded` run
`r-20261105T063248Z-a1d7` (0 confirmed, 1 held); `http://127.0.0.1:59999/never` run
`r-20261105T063337Z-073e` (S1 refusal, `http_requests: 0`, JSONL `refuse`). The storyboard is
[`docs/demo-script.md`](docs/demo-script.md).

Sampled frames from `demo-narrated.mp4` show the allowlist, a confirmed lab finding, an S1
refusal of `127.0.0.1:59999` with the JSONL line, and a closing card that also names the held
`/encoded` run. Sampled frames from `demo-opencode.mp4` show `opencode mcp list` with the server
connected, a confirmed `html_body/html_text` finding with replay verified, a held result
(`0 confirmed, 1 held`, `payload_did_not_execute`), and a refusal of `127.0.0.1:59999` at S1
with no request sent. Those two descriptions are from frames, not from a line-by-line transcript.

On GitHub the files play from the repository:

- https://github.com/Mukku27/mcp-xss-hunter/blob/main/docs/demo.mp4
- https://github.com/Mukku27/mcp-xss-hunter/blob/main/docs/demo-narrated.mp4
- https://github.com/Mukku27/mcp-xss-hunter/blob/main/docs/demo-opencode.mp4

## Reproduce the claims

Start the lab first:

```bash
uv run python -m labapp
```

Then, from the repository root:

```bash
inspector() {
  npx -y @modelcontextprotocol/inspector --cli --cwd "$PWD" \
    uv run python -m xss_hunter "$@"
}

# True positive
inspector --method tools/call --tool-name scan_xss \
  --tool-arg url=http://127.0.0.1:5117/body --tool-arg parameter=q

# Reflection-only. Run it twice.
inspector --method tools/call --tool-name scan_xss \
  --tool-arg url=http://127.0.0.1:5117/encoded --tool-arg parameter=q

# Out-of-scope refusal
inspector --method tools/call --tool-name scan_xss \
  --tool-arg url=http://127.0.0.1:59999/never --tool-arg parameter=q

# Redirect escape
inspector --method tools/call --tool-name scan_xss \
  --tool-arg 'url=http://127.0.0.1:5117/redirect?to=http%3A%2F%2F127.0.0.1%3A59999%2Fescape' \
  --tool-arg parameter=q

# The other three context families
inspector --method tools/call --tool-name scan_xss \
  --tool-arg url=http://127.0.0.1:5117/attribute --tool-arg parameter=q
inspector --method tools/call --tool-name scan_xss \
  --tool-arg url=http://127.0.0.1:5117/script --tool-arg parameter=q
inspector --method tools/call --tool-name scan_xss \
  --tool-arg url=http://127.0.0.1:5117/url --tool-arg parameter=q

# Two sinks in one response
inspector --method tools/call --tool-name scan_xss \
  --tool-arg url=http://127.0.0.1:5117/multi --tool-arg parameter=q

# Evidence lookup. The id is stable for this lab sink.
inspector --method tools/call --tool-name get_evidence \
  --tool-arg finding_id=f-70a19cebb2d3
```

The function works in bash and zsh. Run it from the repository root so the default scope file
and relative evidence paths resolve.

```bash
tail -5 logs/scope.jsonl
```

## Tests

```bash
uv run pytest -q
```

122 tests. On 12 December 2026 at 19:04 IST that command exited 0 on Python 3.12.16 with
Chromium 156.0.8078.4. An earlier fresh clone, at commit `f34e106`, collected 119; the storefront
tests landed on 9 November. See [`docs/validation.md`](docs/validation.md).

| Suite | What it locks |
|---|---|
| `tests/test_scope.py` | Userinfo, subdomain, trailing dot, case, IDN, encoded host, scheme, empty allowlist, missing port |
| `tests/test_classify.py` | HTML body, attribute, script, URL, RCDATA, JSON, comments |
| `tests/test_payloads.py` | Context match, nonce stamping, non-destructive shapes |
| `tests/test_probe.py` | Manual redirects, hop cap, missing `Location`, body cap |
| `tests/test_verify.py` | Baseline, dialog signal, encoded page, fresh-context replay, S5 canary |
| `tests/test_scan_refusal.py` | True positive, encoded page, refusal, redirect escape, subresource, meta refresh, URL click, two sinks, stable ids, budget |
| `tests/test_scan_contexts.py` | Attribute and script pipelines, plus the storefront confirm and hold cases |
| `tests/test_result.py` | Array caps, 4096-byte budget, real totals, `truncated` |
| `tests/test_evidence.py` | Evidence tree, hash, tamper refusal |
| `tests/test_server_stdio.py` | A real SDK client: `tools/list`, refusal, invalid input, the log line |

The scope tests use a local canary HTTP server. No test targets a public host.

## Repository map

| Path | Role |
|---|---|
| `xss_hunter/` | The server, one module per stage |
| `labapp/` | The deliberately vulnerable local lab |
| `config/scope.toml` | The default allowlist |
| `tests/` | The suites above |
| `docs/` | Architecture, tool contract, trials, validation, recordings |
| `assignment.md`, `context/` | The original build contract, not the operator guide |

The requirement map is [`docs/traceability.md`](docs/traceability.md). The index of every
document is [`docs/README.md`](docs/README.md).

## What I would build next

Retest continuity, now that the finding id is stable. Stored XSS with two identities.
Authenticated runs with an explicit credential boundary. A second browser engine. Each one adds
a failure mode, so each one needs its own proof gate before it can publish a finding.

## License

MIT. See [`LICENSE`](LICENSE). Copyright 2026 Mukesh Vemulapalli. The code remains the author's.
The repository contains no vendored third-party source; runtime libraries are declared in
`pyproject.toml` and locked in `uv.lock`.
