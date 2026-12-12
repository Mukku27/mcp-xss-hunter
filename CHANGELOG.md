# Changelog

All notable changes to this project are documented here.

## Unreleased

- `scan_xss` accepts `method=POST` for one form field. The allowlist, redirect rules, and
  two-signal proof gate are the same as GET. A 302 drops the body; a 307 keeps it.
  Browser submit uses `HTMLFormElement.prototype.submit` so an input named `submit` cannot
  clobber the method. A 4xx response with no nonce is named in the signal detail.
- `xss-hunter scan`, `scope`, and `evidence` commands. With no arguments the process still
  serves MCP over stdio. `serve` and `stdio` go through argparse. Invalid input, a broken
  allowlist, and missing or tampered evidence exit 1. A completed, refused, held, or blocked
  scan exits 0. Usage errors exit 2.
- MCP resources for the allowlist and a confirmed finding. Tampered or unreadable evidence is
  a resource error (`-32603`); a missing id is not found (`-32602`). `review_parameter`
  validates the URL, parameter, and method before rendering them as JSON inside
  `<target_input>`. `scan_xss` sets `destructive_hint` because POST can change state.
- Evidence lookup rejects glob finding ids. Hash mismatches are `EVIDENCE_TAMPERED`, missing
  bundles are `NOT_FOUND`, and parse failures are `EVIDENCE_UNREADABLE`. POST findings record
  the method in `run.json`, `observe.json`, and `replay.md`, and the observation id matches
  the finding id.
- GitHub Actions runs Ruff and the test suite on Python 3.11, 3.12, and 3.13 with Chromium.
  Actions are pinned to full commit SHAs, permissions are read-only, and superseded runs are
  cancelled.
- Session recordings are published as GitHub Release assets. The repository no longer stores
  the video files.
- Package metadata: classifiers, keywords, and project URLs.

## 0.1.0 — 2026-11-12

First published release.

- MCP server over stdio with `scan_xss`, `get_evidence`, and `list_scope`.
- Context classification for HTML body, attribute, script, and URL sinks, with one reviewed
  payload per context family.
- Headless Chromium proof: a nonce-bearing dialog, console, or DOM signal, then the same payload
  in a fresh browser context.
- Deny-by-default `host:port` allowlist, manual redirect checks, and a CDP request fence.
- Append-only JSONL decision log and a per-finding evidence tree with a sha256 over the record.
- Bundled localhost lab covering the four context families, an encoded negative, and redirect cases.
