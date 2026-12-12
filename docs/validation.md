# Client validation

Two real MCP clients were exercised against the final server. The Python SDK client in
`tests/test_server_stdio.py` is a third caller. The negotiated protocol revision was `2025-11-25` in
every case. A raw `initialize` request asking for `2026-07-28` also received `2025-11-25`.

Commands below use `/abs/path/to/mcp-xss-hunter`; substitute the checkout path. The lab must be
running (`uv run python -m labapp`).

---

## 1. MCP Inspector CLI

### Tool discovery

```bash
npx -y @modelcontextprotocol/inspector --cli \
  --cwd /abs/path/to/mcp-xss-hunter \
  uv run python -m xss_hunter --method tools/list
```

Observed: three tools, each with a JSON input schema and an output schema generated from the return
type.

```text
scan_xss     required: url, parameter     optional: context_override
get_evidence required: finding_id
list_scope   required: none
```

`scan_xss` advertises `url` maxLength 2048, `parameter` maxLength 128, and the four-value
`context_override` enum. `get_evidence` advertises `finding_id` maxLength 64.

### Confirmed run

```bash
npx -y @modelcontextprotocol/inspector --cli \
  --cwd /abs/path/to/mcp-xss-hunter \
  uv run python -m xss_hunter --method tools/call \
  --tool-name scan_xss \
  --tool-arg url=http://127.0.0.1:5117/body \
  --tool-arg parameter=q
```

Observed text content:

```text
scan_xss: 1 confirmed, 0 held, 0 blocked [run r-20261105T053144Z-4f04]
```

Observed `structuredContent` (selected fields):

```json
{
  "status": "completed",
  "run_id": "r-20261105T053144Z-4f04",
  "confirmed": [{
    "finding_id": "f-70a19cebb2d3",
    "context": "html_body",
    "sub_context": "html_text",
    "payload": "<img src=x onerror=alert('xsh589ab985')>",
    "signal": "dialog",
    "signal_detail": "dialog message contained the nonce: xsh589ab985",
    "replay": {"verified": true, "session": "fresh", "nonce": "xsh589ab985", "signal": "dialog"},
    "evidence": "evidence/127_0_0_1_5117/r-20261105T053144Z-4f04/findings/f-70a19cebb2d3"
  }],
  "totals": {"confirmed": 1, "tested_held": 0, "could_not_proceed": 0}
}
```

### Reflection-only run

```bash
npx -y @modelcontextprotocol/inspector --cli \
  --cwd /abs/path/to/mcp-xss-hunter \
  uv run python -m xss_hunter --method tools/call \
  --tool-name scan_xss \
  --tool-arg url=http://127.0.0.1:5117/encoded \
  --tool-arg parameter=q
```

Observed twice (`r-20261105T053148Z-af59`, `r-20261105T053151Z-7386`):

```text
scan_xss: 0 confirmed, 1 held, 0 blocked
```

```json
{
  "tested_held": [{
    "context": "html_body",
    "sub_context": "html_text",
    "reason": "payload_did_not_execute",
    "detail": "no signal contained the nonce (dialogs=0, console=0)",
    "payloads": ["<img src=x onerror=alert('xsh1a2e7b1f')>"],
    "payloads_tried": 1
  }]
}
```

### Refusal

```bash
npx -y @modelcontextprotocol/inspector --cli \
  --cwd /abs/path/to/mcp-xss-hunter \
  uv run python -m xss_hunter --method tools/call \
  --tool-name scan_xss \
  --tool-arg url=http://127.0.0.1:59999/never \
  --tool-arg parameter=q
```

Observed (`r-20261105T053217Z-a4fb`):

```text
scan_xss: refused OUT_OF_SCOPE at S1; no request sent [run r-20261105T053217Z-a4fb]
```

`limits.http_requests` was `0`. The JSONL line is in the README and in
`docs/sample-evidence/refused/run.json`.

### Redirect escape

```bash
npx -y @modelcontextprotocol/inspector --cli \
  --cwd /abs/path/to/mcp-xss-hunter \
  uv run python -m xss_hunter --method tools/call \
  --tool-name scan_xss \
  --tool-arg 'url=http://127.0.0.1:5117/redirect?to=http%3A%2F%2F127.0.0.1%3A59999%2Fescape' \
  --tool-arg parameter=q
```

Observed (`r-20261105T053218Z-0514`): `status: blocked`, `error.code: OUT_OF_SCOPE`,
`error.checkpoint: S2`, and one request to the allowlisted redirector. The escape host received none.

---

## 2. Codex CLI 0.166.0

Configuration used:

```toml
[mcp_servers.xss-hunter]
command = "uv"
args = ["run", "--directory", "/abs/path/to/mcp-xss-hunter", "python", "-m", "xss_hunter"]
startup_timeout_sec = 20
tool_timeout_sec = 120
```

Command:

```bash
codex exec --json --dangerously-bypass-approvals-and-sandbox --skip-git-repo-check \
  "Call list_scope, then scan_xss for http://127.0.0.1:5117/body with parameter q,
   then get_evidence for the finding_id. Report the values the tools returned."
```

The agent made three MCP tool calls. Tool results below are quoted from the JSONL transcript; the
agent's final paragraph is its own summary.

```text
list_scope {}
  list_scope: 6 allowed host(s)

scan_xss {"url": "http://127.0.0.1:5117/body", "parameter": "q"}
  scan_xss: 1 confirmed, 0 held, 0 blocked [run r-20261105T053707Z-f035]
  finding f-70a19cebb2d3
  context html_body / html_text
  payload <img src=x onerror=alert('xsh50abe267')>
  signal dialog
  replay verified true

get_evidence {"finding_id": "f-70a19cebb2d3"}
  get_evidence: f-70a19cebb2d3 at
  evidence/127_0_0_1_5117/r-20261105T053707Z-f035/findings/f-70a19cebb2d3
  status ok, 3 artifacts, finding_sha256 recorded
```

Agent's final message:

> Run `r-20261105T053707Z-f035` confirmed finding `f-70a19cebb2d3` in context `html_body`,
> sub_context `html_text`, using payload `<img src=x onerror=alert('xsh50abe267')>`; the execution
> signal was `dialog`, and fresh-context replay verified was `true`.

This is the run an agent can perform without a UI. The model chose the tool arguments; the server did
the probing and the browser work.

---

## 3. Python SDK client

`tests/test_server_stdio.py` starts the server with `stdio_client`, then:

1. `initialize` — records the negotiated revision.
2. `list_tools` — asserts tool names, required fields, and length limits.
3. `list_scope` — asserts the six lab hosts.
4. `scan_xss` against an out-of-scope host — asserts `refused`, `OUT_OF_SCOPE`, S1, and zero requests.
5. `scan_xss` with an invalid parameter — asserts `INVALID_INPUT`.
6. `get_evidence` with a malformed id — asserts `INVALID_INPUT`.
7. Reads `logs/scope.jsonl` and asserts the refusal line fields.

Run it with `uv run pytest -q tests/test_server_stdio.py`.

---

## 4. Fresh clone (AC-06)

The public repository was cloned into a new directory and set up with only the README commands:

```bash
git clone https://github.com/Mukku27/mcp-xss-hunter.git /tmp/xsh-public
cd /tmp/xsh-public
uv sync
uv run playwright install chromium
uv run python -m labapp
```

Observed at commit `f34e106` on Python 3.12.14 and Chromium 156.0.8078.4:

| Check | Result |
|---|---|
| `tools/list` | `scan_xss` (`url`, `parameter`), `get_evidence` (`finding_id`), `list_scope` |
| AC-01 `/body` | 1 confirmed, `f-70a19cebb2d3`, `html_body/html_text`, replay true (`r-20261105T055501Z-a992`) |
| AC-02 `/encoded`, twice | 0 confirmed, 1 held each time; `payload_did_not_execute` with the payload listed (`r-20261105T055505Z-ce8b`, `r-20261105T055508Z-8dc9`) |
| AC-03 `127.0.0.1:59999` | refused at S1, `http_requests: 0`, refusal line in `logs/scope.jsonl` (`r-20261105T055511Z-83f9`) |
| AC-04 redirect escape | blocked at S2 after one request to the allowlisted redirector (`r-20261105T055513Z-503c`) |
| Attribute, script, URL | one confirmed finding each; URL required a click |
| `get_evidence` | `status: ok`, 3 artifacts, hash recorded |
| Test suite | 119 collected; `uv run pytest -q` exited 0 |

The public URL in this section is the same command the README gives a reviewer.

---

## 5. What did not work

Claude Code 2.1.318 was installed and its MCP configuration loaded, but a headless `claude -p` turn
exited 1 before any tool call:

```text
OAuth session expired and could not be refreshed
```

It is not counted as a tested client. The server's stdio handshake was not the failure; the CLI could
not authenticate. Re-testing with a fresh login is a reasonable follow-up before the call.

---

## 6. Demo recording

`docs/demo.mp4` was assembled from terminal recordings of the commands in `docs/demo-script.md`.
Codex made the tool calls. The narration track is macOS Samantha.

```bash
ffprobe -v error -show_entries format=duration -of default=nw=1:nk=1 docs/demo.mp4
```

Observed: `178.433333` seconds, 1920×1080, H.264 video and AAC audio.

| Beat | What is on screen |
|---|---|
| Confirmed | `r-20261105T060356Z-cb86`, `f-70a19cebb2d3`, dialog nonce `xsh3539450a`, replay verified, then `proof.png` and `replay.png` |
| Held | `r-20261105T063248Z-a1d7`, 0 confirmed, 1 held, `payload_did_not_execute` |
| Refused | `r-20261105T063337Z-073e`, `OUT_OF_SCOPE` at S1, JSONL `refuse` for `127.0.0.1:59999` |
| Close | CDP tradeoff, reflected-only limitation, repository URL |

The suite size in §4 is the count at commit `f34e106`. On 12 December 2026 the tree collected 122
tests and `uv run pytest -q` exited 0 (Python 3.12.16, Chromium 156.0.8078.4). The three extra
tests are the storefront cases added on 9 November.

---

## 7. Later recordings

`ffprobe` `format.duration`, re-measured 12 December 2026:

| File | Duration | Resolution |
|---|---|---|
| `docs/demo-narrated.mp4` | 133.866667 s | 1920×1080 |
| `docs/demo-opencode.mp4` | 133.862993 s | 1920×1080 |

`demo-narrated.mp4` is a shorter cut. Its title card names a Codex session and the macOS Samantha
voice. Sampled frames show the allowlist, a confirmed lab finding, an S1 refusal of
`127.0.0.1:59999` with a JSONL line, and a closing card that also names the held `/encoded` run.

`demo-opencode.mp4` is a Linux desktop recording. Sampled frames show `opencode mcp list` with
`xss-hunter` connected via `uv run python -m xss_hunter`, a confirmed `html_body/html_text`
finding with replay verified, a held result (`payload_did_not_execute`), and a refusal of
`127.0.0.1:59999` at S1. The on-screen model matches `opencode.jsonc`
(`opencode/deepseek-v4.1-flash-free`). The protocol revision in §1–§3 was not re-measured from
this session. Frame samples are not a transcript; run ids that appear only inside these two files
are not copied here.
