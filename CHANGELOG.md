# Changelog

Dates are the author dates of the commits, shown in India Standard Time (IST, UTC+5:30). The package version in `pyproject.toml` is `0.1.0`. There are no Git tags. Behavior below is what those commits put on `main`.

## 2026-12-12

Documentation pass for the public repository.

- Added `SECURITY.md` (use policy and threat model), `CONTRIBUTING.md`, and this changelog.
- Added `docs/architecture.md`, `docs/tools.md`, `docs/traceability.md`, and `docs/README.md`.
- Rewrote the README as the front door and pointed the long contract material at those files.
- Re-ran `uv run pytest -q`: 122 tests, exit 0, Python 3.12.16, Chromium 156.0.8078.4.

## 2026-11-29

Merged the OpenCode desktop recording, `docs/demo-opencode.mp4`.

## 2026-11-12

- Added `docs/demo-narrated.mp4` (13:26 IST).
- Added `docs/demo-opencode.mp4` (13:41 IST), an OpenCode session using the model in `opencode.jsonc`.

## 2026-11-09

- Added the unlabeled storefront in `labapp/site.py` beside the acceptance routes.
- Locked the storefront confirm and hold behavior in `tests/test_scan_contexts.py`.
- Recorded the Juice Shop and DVWA rows in `docs/lab-trials.md`.

## 2026-11-05

- Published `docs/demo.mp4`, the Codex session.
- Recorded the fresh-clone check and the two-client validation in `docs/validation.md`.
- Wrote the reviewer README and `docs/decision-log.md`.
- Enforced the 4096-byte response budget.
- Pinned the negotiated MCP revision `2025-11-25` in the stdio test.

## 2026-11-04

- Scope allowlist, JSONL refusal log, and the three-tool MCP server.
- Bundled lab and the manual-redirect probe.
- Context classifier and the payload catalogue.
- CDP request fence, evidence tree, fresh-context replay, and tri-state results.

## 2026-11-03

Initial commit: the build brief and the context pack.
