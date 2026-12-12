# Documentation

Start at the [README](../README.md). Use this page to pick the next document.

| Document | Read it for |
|---|---|
| [README](../README.md) | What the server does, how to run it, what a measured run returned |
| [SECURITY.md](../SECURITY.md) | Authorized use, the allowlist, known gaps, how to report a defect in the tool |
| [architecture.md](architecture.md) | The pipeline, each module, contexts, evidence layout, budgets |
| [tools.md](tools.md) | MCP inputs, the result arrays, error codes, the 4096-byte cap |
| [decision-log.md](decision-log.md) | Why a design was chosen, and what was rejected |
| [validation.md](validation.md) | The Inspector and Codex sessions, and the fresh-clone check |
| [lab-trials.md](lab-trials.md) | Storefront, local Juice Shop, and local DVWA rows |
| [demo-script.md](demo-script.md) | The storyboard behind `demo.mp4` |
| [traceability.md](traceability.md) | Requirement to file to test |
| [sample-evidence/](sample-evidence/) | Copies of the canonical bundles |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | How to change the code without weakening the proof gate |
| [CHANGELOG.md](../CHANGELOG.md) | What landed, by date |

`assignment.md`, `context/`, and [`implementation-plan.md`](implementation-plan.md) are the original build contract and the plan written before the code. They explain the rules the implementation had to meet. They are not the operator guide. Where the plan and the code disagree, the code and the decision log win.

## Recordings

| File | Container duration | Picture |
|---|---|---|
| [demo.mp4](demo.mp4) | 178.433333 s | Codex session, narrated |
| [demo-narrated.mp4](demo-narrated.mp4) | 133.866667 s | Shorter narrated cut of a Codex session |
| [demo-opencode.mp4](demo-opencode.mp4) | 133.862993 s | OpenCode on a Linux desktop |

Durations are `ffprobe` `format.duration`, re-measured 12 December 2026. All three are 1920×1080. What each one shows is in the README.
