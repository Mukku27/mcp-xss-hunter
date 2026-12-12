# Security

This file is the use policy and the threat model for `mcp-xss-hunter`. The behavior it describes is implemented in `xss_hunter/scope.py`, `xss_hunter/probe.py`, `xss_hunter/verify.py`, and `xss_hunter/logging_jsonl.py`. Design history is in [`docs/decision-log.md`](docs/decision-log.md).

## Authorized use

Run the server only against a host you own or are explicitly authorized to test. The default allowlist in [`config/scope.toml`](config/scope.toml) names three local lab ports:

| Host | What it is for |
|---|---|
| `127.0.0.1:5117`, `localhost:5117` | The bundled lab, `python -m labapp` |
| `127.0.0.1:3000`, `localhost:3000` | A local OWASP Juice Shop, if you start one |
| `127.0.0.1:8080`, `localhost:8080` | A local DVWA, if you start one |

Adding a host to that file is an authorization decision. The server will send HTTP requests and drive a browser against every host that remains on the list. Do not add a public hostname, a third-party bug-bounty host, or any system you are not allowed to test.

The bundled lab in `labapp/` is deliberately vulnerable. It binds `127.0.0.1` only. Do not deploy it, do not publish its port, and do not put it behind a reverse proxy.

## Reporting a defect in this tool

Open a GitHub issue on [mukku27/mcp-xss-hunter](https://github.com/Mukku27/mcp-xss-hunter) for a defect in scope enforcement, the proof gate, evidence integrity, or the MCP contract.

Include:

- the tool call (`scan_xss`, `get_evidence`, or `list_scope`) and the arguments, with any secret redacted
- the `run_id`, `error.code`, and `error.checkpoint` from the structured result
- the matching line from `logs/scope.jsonl` if one was written
- the commit you ran

A report about an allowlist bypass should use a local canary, the same way `tests/test_scan_refusal.py` does. Do not demonstrate the bypass against a system you do not own, and do not attach evidence from a non-lab host. This repository has no bug-bounty program and no private disclosure address.

## What the server refuses

Scope is an exact normalized `host:port` allowlist. Ports always participate. A URL with no port is normalized to 80 or 443 before the comparison. Wildcards are rejected when the config loads. An empty or unreadable allowlist refuses every target.

These inputs are refused before a request exists:

- a host that is not on the list, including a subdomain of an allowed host
- userinfo (`https://allowed@other/`)
- a non-HTTP scheme
- a backslash, a space, or a control character in the URL
- a percent-encoded host
- an IDN name is compared only after conversion to punycode

The same check runs again at every later point a URL can change:

| Checkpoint | When | What it stops |
|---|---|---|
| S0 | URL normalization | malformed and ambiguous URLs |
| S1 | before the probe | a direct out-of-scope target |
| S2 | before each redirect hop | an allowlisted host that redirects elsewhere |
| S3 | before each browser navigation | a URL built for the browser |
| S4 | after navigation | a final URL that left the allowlist |
| S5 | every browser request, via CDP `Fetch` | a redirect or subresource the browser would otherwise send |

At S5 the request is failed with `BlockedByClient` before Chromium sends it. Each refusal is appended to `logs/scope.jsonl`. The log records `ts`, `event`, `run_id`, `tool`, `url`, `host`, `reason`, `checkpoint`, and `detail`. It does not record response bodies, cookies, or authorization headers. The file is created mode `0600` and opened with `O_APPEND`.

## What a finding is allowed to prove

A confirmed result requires two executions of the same payload and the same nonce: one in the observation context, and one in a new browser context. The accepted signals are a dialog, a console message, or a DOM marker, and the signal text must contain the nonce. The catalogue that produces those signals is local and non-destructive: it does not read cookies, call another host, write storage, or change server state. URL-context proof is marked `requires_interaction: true` because the verifier clicks the element.

Screenshots are files on disk. The tool response names their path. It does not inline the image or the response HTML.

`get_evidence` recomputes `finding_sha256` over the canonical finding record and refuses the bundle if the hash does not match. A hand-edited `finding.json` does not come back as evidence.

## Known gaps

These are properties of the current design. They are also listed in the README.

- **DNS rebinding is not checked.** The allowlist matches the host string in the URL. It does not pin the resolved address. Use a host you control, or pin DNS in the environment, when that distinction matters.
- **The operator is the authorization boundary.** A person who can edit `config/scope.toml` or set `XSS_HUNTER_SCOPE_CONFIG` can point the server at another host. The process will then test that host.
- **There is no authentication boundary.** The server sends no cookies and accepts no session. A login wall stops the run; it does not become a scanned session.
- **The browser fence blocks off-scope subresources.** A page that needs a third-party script, font, or image can fail to execute for that reason. That is the tradeoff that keeps a lab run from contacting the network.
- **One Chromium build.** Other engines are not part of the proof.
- **The run budget is checked between stages.** An operation already in flight may run up to its own 10-second cap, so a run can finish slightly after 30 seconds.

## Data the process writes

| Path | Contents | Default |
|---|---|---|
| `logs/scope.jsonl` | scope decisions and run events | `XSS_HUNTER_LOG_PATH` |
| `evidence/` | per-target run records, screenshots, replay notes | `XSS_HUNTER_EVIDENCE_DIR` |

Both trees are gitignored. There is no telemetry, no external callback, and no account. Chromium uses a temporary Playwright profile that is discarded with the context. The server does not read a user browser profile.

Stdout is the MCP protocol. Diagnostics go to stderr.

## Dependencies

Runtime dependencies are `mcp`, `httpx`, and `playwright`, pinned by `uv.lock`. Playwright downloads a Chromium build on `playwright install chromium`. `pytest` is the only development dependency. The HTML tokenizer, the TOML reader, the lab server, hashing, and JSON come from the Python standard library.

Review `uv.lock` when you upgrade any of the three runtime packages. A newer MCP SDK can negotiate a different protocol revision; the revision this repository measured is `2025-11-25`.
