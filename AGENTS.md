# AGENTS.md

Rules for anyone changing this repository, including coding agents.

## What this is

`mcp-xss-hunter` tests **one authorized URL and one parameter** for reflected cross-site scripting.
It publishes a finding only after headless Chromium executes a context-specific payload and then
executes that same payload again in a fresh browser context.

Read [`README.md`](README.md) for setup and [`docs/architecture.md`](docs/architecture.md) for the
pipeline. [`SECURITY.md`](SECURITY.md) is the use policy.

## Invariants

1. **Reflection is not a finding.** A payload in the response body is not XSS. Report a finding
   only after a headless browser proves execution. Do not add "potential", "suspected", or
   "reflected" items to `confirmed`.
2. **Context before payload.** Probe, locate every marker, classify the sink (HTML body, attribute,
   script, URL), then select one reviewed payload for that context. Do not spray a generic list.
3. **Proof or silence.** Every finding stores the payload, the execution signal, and an evidence
   bundle. If the claim cannot be re-derived from those artifacts, it is not confirmed.
4. **Replay before publish.** One signal is not enough. The same payload and nonce must fire again
   in a new browser context. A single signal is `could_not_proceed`, never a finding.
5. **Deny by default.** Exact normalized `host:port`. Re-check every redirect hop and every browser
   request. Refuse and append a JSONL line. No request may reach a host outside the allowlist.
   Ambiguity fails closed.
6. **Authorized labs only.** The default allowlist is localhost. Do not add a public host, send a
   proof callback to a third party, or ship a destructive payload.
7. **Bounded agent output.** stdio MCP, strict input schemas, structured JSON, typed error codes.
   No raw HTML dumps and no stack traces in tool results. The server must not crash a session
   because one scan failed.

## When you change behavior

- A new input location (query, form body, or anything later) uses the same scope checkpoints and
  the same proof gate. It does not get a weaker definition of "confirmed".
- Keep `confirmed`, `tested_held`, and `could_not_proceed` separate. Only the first list is findings.
- Name the missing input on a blocked result (`needs`), not a bare "error".
- Default `config/scope.toml` stays limited to local labs.
- Tests must still cover a true positive, an encoded reflection that returns zero findings, an
  out-of-scope refusal with zero requests, and a redirect that leaves the allowlist.
- Do not claim a client, a browser, or a protocol revision was tested unless a command in this
  repository actually exercised it.

## Layout

| Path | Role |
|---|---|
| `xss_hunter/` | Scan pipeline and MCP server |
| `labapp/` | Local vulnerable lab, bound to `127.0.0.1` |
| `tests/` | Unit and browser tests; no public hosts |
| `config/scope.toml` | Default allowlist |
| `docs/architecture.md` | Pipeline, scope fence, evidence |
| `docs/decision-log.md` | Why the current design was chosen |
