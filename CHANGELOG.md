# Changelog

All notable changes to this project are documented here.

## Unreleased

- `scan_xss` accepts `method=POST` for one form field. The allowlist, redirect rules, and
  two-signal proof gate are the same as GET. A 302 drops the body; a 307 keeps it.
- `xss-hunter scan`, `scope`, and `evidence` commands. With no arguments the process still
  serves MCP over stdio.
- MCP resources for the allowlist and a confirmed finding, a `review_parameter` prompt, and
  tool annotations (read-only, idempotent, not open-world, not destructive).
- GitHub Actions runs Ruff and the test suite on Python 3.12 with Chromium.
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
