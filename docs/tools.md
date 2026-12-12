# MCP tools

The server speaks MCP over stdio. The measured protocol revision is `2025-11-25`, negotiated with the Inspector CLI, Codex CLI 0.166.0, and the official Python SDK client. A raw `initialize` that asked for `2026-07-28` received `2025-11-25`. Do not assume a newer revision until that handshake is repeated.

The process entry points are equivalent:

```bash
uv run python -m xss_hunter
uv run xss-hunter
```

Stdout is the protocol. Logs go to stderr and to `logs/scope.jsonl`.

Expected failures are structured results with `is_error: false`. An agent that only checks the protocol error flag will miss `OUT_OF_SCOPE`. Read `status` and, when present, `error.code`.

## `list_scope`

Read-only. Returns the allowlist for this process.

No arguments.

```json
{
  "hosts": [
    "127.0.0.1:3000",
    "127.0.0.1:5117",
    "127.0.0.1:8080",
    "localhost:3000",
    "localhost:5117",
    "localhost:8080"
  ],
  "count": 6,
  "ports_matter": true,
  "wildcards": false,
  "note": "exact normalized host:port; missing target ports normalize to 80/443; wildcards are not supported; empty means everything is refused"
}
```

Host order is sorted. If the config file cannot be read, `hosts` is empty, every later target is refused, and `error.code` is `SCOPE_CONFIG_INVALID`.

Text summary: `list_scope: 6 allowed host(s)`.

## `scan_xss`

Test one query parameter on one authorized URL.

| Argument | Required | Constraint |
|---|---|---|
| `url` | yes | string, max 2048 characters, `http` or `https` |
| `parameter` | yes | `^[A-Za-z0-9_.\[\]-]{1,128}$` |
| `context_override` | no | `html_body`, `attribute`, `script`, or `url` |

The run budget is 30 seconds, checked between stages and applied to the next network or browser timeout.

### Result

`status` is one of `completed`, `refused`, `blocked`, or `invalid`.

| Array | Meaning | Counts as a finding |
|---|---|---|
| `confirmed` | executed, replayed in a fresh context, and stored | yes |
| `tested_held` | tried, or not reflected, and did not execute | no |
| `could_not_proceed` | a stage stopped the run and named the missing input in `needs` | no |

`totals` is the real size of those arrays before the response cap. `truncated` is true when the response dropped or trimmed entries. `limits` reports `duration_ms`, `http_requests`, `payloads_sent`, and `browser_contexts`. `scope_refusals` lists the refusals recorded during the run.

A confirmed object carries `finding_id`, `url`, `injection_url`, `parameter`, `context`, `sub_context`, `payload`, `nonce`, `signal`, `signal_detail`, `requires_interaction`, `replay`, `evidence`, `reproduce`, `browser`, and `timestamp`. `replay.session` is `fresh`.

The response below is the Inspector run `r-20261105T053144Z-4f04` against the bundled lab. Fields that the live object also carries (`parameter`, `reproduce`, `timestamp`, `scope_refusals`) are omitted here for length. The reproduce command for this finding is `scan_xss` with the same URL and parameter.

```json
{
  "status": "completed",
  "run_id": "r-20261105T053144Z-4f04",
  "target": {"url": "http://127.0.0.1:5117/body", "host": "127.0.0.1:5117", "scope": "allowed"},
  "parameter": "q",
  "confirmed": [{
    "finding_id": "f-70a19cebb2d3",
    "url": "http://127.0.0.1:5117/body",
    "injection_url": "http://127.0.0.1:5117/body?q=%3Cimg+src%3Dx+onerror%3Dalert%28%27xsh589ab985%27%29%3E",
    "context": "html_body",
    "sub_context": "html_text",
    "payload": "<img src=x onerror=alert('xsh589ab985')>",
    "nonce": "xsh589ab985",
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

Text summary: `scan_xss: 1 confirmed, 0 held, 0 blocked [run r-20261105T053144Z-4f04]`.

### Held reasons

| Reason | When |
|---|---|
| `param_not_reflected` | the marker was absent from the response body |
| `context_not_supported` | the marker was found, and that syntax has no reviewed payload |
| `payload_did_not_execute` | a payload was sent, and no signal contained the nonce |

### Blocked reasons

| Reason | Stage |
|---|---|
| `run_budget_exhausted` | probe, verify, or replay |
| `non_deterministic` | replay fired no second signal |
| `observation_screenshot_missing` | evidence |
| `finding_write_failed` | evidence |
| `nonce_signal_without_payload` | baseline already contained the nonce |
| `probe_timeout`, `browser_navigation_timeout` | probe or browser |
| `connection_failed`, `browser_navigation_failed`, `response_too_large` | probe or browser |
| `redirect_without_location`, `redirect_limit` | probe |
| `redirect_refused_*`, `browser_request_refused`, `post_navigation_refused_*` | scope, surfaced as `OUT_OF_SCOPE` |

`needs` on a blocked entry names the missing input, for example `an allowlisted redirect target` or `a writable evidence directory`.

### Response budget

| Cap | Value |
|---|---|
| serialized JSON | 4096 bytes |
| `confirmed` | 3 |
| `tested_held` | 4 |
| `could_not_proceed` | 2 |
| `scope_refusals` | 2 |

When the byte cap still fails, entries are removed from the end of `scope_refusals`, then `could_not_proceed`, then `tested_held`, then `confirmed`. The evidence files keep the full lists.

## `get_evidence`

Return the stored bundle for one confirmed finding.

| Argument | Required | Constraint |
|---|---|---|
| `finding_id` | yes | `f-` plus 12 lowercase hex characters, max length 64 |

`status` is `ok` or `invalid`. An `ok` result includes the finding fields above plus `run_id`, `artifacts[]` (`path`, `sha256`, `bytes`), and `finding_sha256`. Screenshot bytes are not inlined.

The hash is checked before the result is returned. A missing id, a malformed id, or a `finding.json` whose bytes no longer match `finding_sha256` is `INVALID_INPUT`.

Text summary: `get_evidence: f-70a19cebb2d3 at evidence/…` or `get_evidence: not found`.

## Error codes

| Code | Tools | Meaning |
|---|---|---|
| `INVALID_INPUT` | all | the argument failed validation, or the finding bundle is missing or altered |
| `OUT_OF_SCOPE` | `scan_xss` | refused at the checkpoint in `error.checkpoint` |
| `SCOPE_CONFIG_INVALID` | `list_scope` | the allowlist file could not be loaded; the effective list is empty |
| `TARGET_UNREACHABLE` | `scan_xss` | connection failed, the body exceeded 2 MB, or the browser could not reach the host |
| `TIMEOUT` | `scan_xss` | a 10-second operation timed out, or the 30-second run budget expired |
| `REDIRECT_ERROR` | `scan_xss` | a redirect had no `Location`, or the chain exceeded five hops |
| `BROWSER_ERROR` | `scan_xss` | Chromium failed to launch, failed to navigate, or the baseline already showed the nonce |
| `INTERNAL_ERROR` | `scan_xss`, `get_evidence` | an unexpected exception; no finding was published |

A refusal before the probe sets `limits.http_requests` to `0`. A redirect that is stopped at S2 has requested only the allowlisted hop.

## Clients that were exercised

| Client | What was run |
|---|---|
| MCP Inspector CLI | `tools/list`, `scan_xss`, `get_evidence`, `list_scope`, a refusal, and a redirect escape. Commands are in [`validation.md`](validation.md). |
| Codex CLI 0.166.0 | one model session: `list_scope`, `scan_xss` on `/body`, `get_evidence` |
| Official Python SDK | `tests/test_server_stdio.py` |
| OpenCode | the desktop recording [`demo-opencode.mp4`](demo-opencode.mp4). The protocol revision above was not re-measured from that session. |

Claude Code 2.1.318 was installed and exited before a tool call because its OAuth session could not be refreshed. It is not a tested client.

Copy-paste client configuration is in the README.
