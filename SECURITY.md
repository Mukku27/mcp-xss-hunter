# Security policy

`mcp-xss-hunter` sends HTTP requests and browser navigations, and it can cause a page to run
JavaScript. That is the test. It is also the reason the allowlist exists.

## Authorized use

Use the tool only against systems you own or are explicitly authorized to test. The intended
targets are local labs: the bundled `labapp`, a local OWASP Juice Shop, or a local DVWA.

The default allowlist in `config/scope.toml` contains only loopback hosts and the conventional
local ports for those labs. An empty or unreadable allowlist refuses every target. Wildcards are
rejected when the file loads.

Do not point the allowlist at a host you are not allowed to test. Do not deploy `labapp`. It is
deliberately vulnerable and binds `127.0.0.1` only.

## What the tool refuses to do

- Send a request to a host that is not an exact normalized `host:port` match.
- Follow a redirect, browser navigation, or subresource onto a non-allowlisted host.
- Publish a finding because a marker was reflected, HTML-encoded, or visible in a screenshot
  without an execution signal.
- Use an external callback, a cookie-stealing payload, or a payload that writes server state.
  The catalogue triggers a local dialog containing a per-attempt nonce (the verifier also observes console and DOM signals, but ships dialog-only payloads).
- Crawl, authenticate, or fuzz a WAF. Those are outside this tool on purpose: each one widens
  what a single authorized parameter test is allowed to touch.

Refusals are appended to `logs/scope.jsonl` with a timestamp, run id, host, checkpoint, and reason.

## Reporting a problem in this repository

If you find a bug that lets a request leave the allowlist, publishes a finding without two
execution signals, lets a tampered evidence record through, or crashes the MCP server into an
unusable state, report it through
[GitHub Private Vulnerability Reporting](https://github.com/Mukku27/mcp-xss-hunter/security/advisories/new).
Include:

- the version (`xss_hunter.__version__`)
- the checkpoint or tool you called
- a redacted allowlist (hosts only) and the URL shape, not a live credential
- the relevant `logs/scope.jsonl` lines and, if a finding was involved, `finding.json` with
  screenshots omitted

Do not include secrets, session cookies, or evidence from a host you do not own. Public issues
are for bugs that do not weaken the allowlist, the proof gate, or evidence integrity.

This repository does not run a private disclosure program for third-party websites. A result from
this tool is not a vulnerability report until you have confirmed it on a target you are allowed
to test.
