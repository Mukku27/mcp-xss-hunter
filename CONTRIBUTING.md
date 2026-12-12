# Contributing

Changes have to preserve the proof gate and the allowlist. A patch that reports a reflection as a finding, or that sends a request before the scope check, is a defect even if the tests around it stay green.

## Setup

```bash
uv sync
uv run playwright install chromium
uv run pytest -q
```

Python 3.11, 3.12, or 3.13. The lab used by the tests is started inside the test process. You do not need `python -m labapp` running to execute the suite.

Runtime dependencies are `mcp`, `httpx`, and `playwright`. Do not add a fourth unless the proof gate needs it and the decision log says why the standard library was not enough.

## Invariants

- `confirmed` contains only a payload that executed, then executed again in a fresh browser context, with a stored bundle.
- `tested_held` and `could_not_proceed` are never counted as findings.
- Every URL is normalized and checked against the exact `host:port` allowlist before a request, on every redirect hop, and again from the browser.
- A refusal is appended to the JSONL log in the same decision.
- An empty or broken allowlist refuses every host.
- The default `config/scope.toml` stays limited to local lab ports.
- Tool results stay inside the 4096-byte budget. They do not contain raw HTML or a stack trace.
- The lab binds `127.0.0.1` and is not given a route that calls out to another host.

The features that are deliberately absent are listed in decision D17: a crawler, a dashboard, a database, authenticated scanning, a payload fuzzer, stored-XSS infrastructure, an external callback, and an LLM that picks payloads. A proposal for one of those belongs in a design note, not in a drive-by pull request.

## Tests that must keep failing closed

| Suite | Rule it locks |
|---|---|
| `tests/test_scope.py` | userinfo, subdomain, trailing dot, case, IDN, encoded host, scheme, empty allowlist |
| `tests/test_scan_refusal.py` | out-of-scope sends zero requests; `/encoded` confirms nothing; redirect escape stops at S2 |
| `tests/test_verify.py` | the S5 canary receives zero requests |
| `tests/test_classify.py` | the four context families, including a reflection that is only a comment |
| `tests/test_evidence.py` | a tampered `finding.json` is refused |

Add a test when you add a refusal reason, a context, or a payload family. Prefer a table of fixtures over a new framework.

## Local evidence

`evidence/` and `logs/` are gitignored. Do not commit a bundle from a host outside the local labs, and do not commit `logs/scope.jsonl`. Sample bundles that are meant to be reviewed live in `docs/sample-evidence/` and contain only the bundled lab.

## Notes in the code

Comments should say why a check exists: a measured bypass, a parser limit, a budget. A comment that restates the next line does not help the walkthrough.

When a change is a design choice rather than a fix, add a dated entry to [`docs/decision-log.md`](docs/decision-log.md) with the alternative you rejected and the test that shows the behavior.

## Commit and review

Use a short message that names the stage (`scope`, `verify`, `docs`) and the behavior that changed. Do not commit `.env`, tokens, or absolute machine paths.

This is a single-author portfolio repository. Review is the diff plus `uv run pytest -q`. There is no separate review bot to wait for.
