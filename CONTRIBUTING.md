# Contributing

## Setup

```bash
uv sync --all-groups
uv run playwright install chromium
uv run ruff check .
uv run pytest -q
```

Python 3.11–3.13. The server has no Node dependency. Node is only needed if you drive the server
with the MCP Inspector CLI.

Start the lab when you want a live target:

```bash
uv run python -m labapp
```

## What a change has to keep true

The rules in [`AGENTS.md`](AGENTS.md) are the review bar.

- A finding still requires two nonce-bearing browser signals and a hashed evidence bundle.
- Scope checks still happen before the probe, on every redirect, and on every browser request.
- Tool results stay bounded JSON. Screenshots stay on disk.
- New tests use the local lab or the in-process canary. They do not call a public host.
- `config/scope.toml` does not gain a non-local host.

## Tests

```bash
uv run pytest -q
uv run ruff check .
```

Browser tests launch headless Chromium. They are part of the default suite because the proof gate
is the product.

## Pull requests

Describe the behavior change, the safety checkpoint it touches, and the test that locks it.
A refactor that moves code without changing a checkpoint can say so in one line.

Do not commit `evidence/` from a run, `logs/scope.jsonl`, `.env`, or a virtualenv. Sample bundles
under `docs/sample-evidence/` are the only evidence files that belong in git, and they are from
the local lab.
