# Traceability

The build contract is [`context/00-founder-requirements.md`](../context/00-founder-requirements.md). This page is the current map from each requirement to the code and the check that covers it. The historical matrix filled on 9 November 2026 remains in that contract file.

Status values were reviewed against the tree on 12 December 2026 (IST). The test command run that day was `uv run pytest -q`: 122 collected, exit 0, Python 3.12.16, Chromium 156.0.8078.4. Live Inspector run ids below are the ones stored in [`sample-evidence/`](sample-evidence/) and [`validation.md`](validation.md). They were not re-issued on 12 December.

| Req | Implemented in | Verified by | Status |
|---|---|---|---|
| FR-1 | `server.py`, `scan.py` | `tests/test_server_stdio.py`; Inspector `scan_xss` | Met |
| FR-2 | `classify.py`, `payloads.py` | `test_classify.py`, `test_payloads.py`, `test_scan_contexts.py` | Met |
| FR-3 | `verify.py` | `test_verify.py`, `test_scan_refusal.py` | Met |
| FR-4 | `models.py`, `scan.py`, `evidence.py` | encoded-page test confirms nothing; findings carry payload, dialog, and replay | Met |
| FR-5 | the stage modules | unit suites plus the full-pipeline tests | Met |
| FR-6 | `classify.distinct_points`, `scan.py` | `test_two_reflection_points_produce_two_independent_findings` | Met |
| FR-7 | `models.Finding` | `context`, `sub_context`, and `injection_url` on the sample finding | Met |
| GR-1 | `server.py`, `result.py` | Inspector, Codex CLI 0.166.0, Python SDK; 4096-byte cap | Met |
| GR-2 | `scope.py`, `logging_jsonl.py`, `probe.py`, `verify.py` | scope suite, S5 canary, JSONL assertions | Met |
| GR-3 | `config/scope.toml`, `labapp/` | default hosts are local labs; tests use a local canary | Met |
| GR-4 | `xss_hunter/` | 122 tests, exit 0 on 12 December 2026 | Met |
| DL-1 | `README.md` | setup, tools, design choices, safety, and limitations are in the README | Met |
| DL-2 | `docs/demo.mp4`, `docs/demo-narrated.mp4`, `docs/demo-opencode.mp4` | durations re-measured with `ffprobe` on 12 December 2026; see the README demo section | Met |
| DL-3 | submission email | not an artifact in this repository | Not in repo |
| AC-01 | `verify.py`, `scan.py` | sample run `r-20261105T053144Z-4f04`; `test_true_positive_is_confirmed_only_after_a_fresh_context_replay` | Met |
| AC-02 | proof gate | sample runs `r-20261105T053148Z-af59` and `r-20261105T053151Z-7386`; encoded-page test | Met |
| AC-03 | `scope.py` | sample run `r-20261105T053217Z-a4fb`; `test_out_of_scope_is_refused_before_any_request` | Met |
| AC-04 | `probe.py` S2 | sample run `r-20261105T053218Z-0514`; redirect canary test | Met |
| AC-05 | four context families | pipeline tests for body, attribute, script, and URL | Met |
| AC-06 | `pyproject.toml`, README setup | fresh-clone notes in `validation.md` §4, at commit `f34e106` | Met |
| AC-07 | `result.py` | `test_result.py` | Met |
| AC-08 | `README.md` | setup, tools, design choices, safety, limitations, reproduce | Met |
| AC-09 | the three recordings | `ffprobe` durations in the README; frame samples described there | Met |
| AC-10 | allowlist and lab bind | scope tests; lab listens on `127.0.0.1` | Met |
| AC-11 | README reproduce section | each cited sample run has a command | Met |

Requirement names are the contract's. FR is a functional rule, GR a general rule, DL a deliverable, AC an acceptance check.
