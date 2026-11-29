## Summary

What changed, and which stage of the scan it touches (scope, probe, classify, verify, evidence, MCP).

## Safety

- [ ] The allowlist still fails closed, or the new checkpoint has a test that counts requests to a canary.
- [ ] A confirmed finding still requires two nonce-bearing browser signals and a hashed evidence bundle.
- [ ] Tests and `config/scope.toml` still use local hosts only.

## Tests

```bash
uv run ruff check .
uv run pytest -q
```
