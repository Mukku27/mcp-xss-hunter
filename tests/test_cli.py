"""The operator CLI calls the same scan function the MCP tool does."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from xss_hunter.cli import main, wants_stdio_server
from xss_hunter.evidence import write_finding
from xss_hunter.logging_jsonl import JsonlLogger
from xss_hunter.models import Finding, ReplayProof
from xss_hunter.runctx import RunContext
from xss_hunter.scope import Scope

REPO = Path(__file__).resolve().parents[1]


def _env(monkeypatch, tmp_path, hosts: list[str]) -> None:
    scope = tmp_path / "scope.toml"
    rendered = ", ".join(f'"{host}"' for host in hosts)
    scope.write_text(f"[scope]\nhosts = [{rendered}]\n")
    monkeypatch.setenv("XSS_HUNTER_SCOPE_CONFIG", str(scope))
    monkeypatch.setenv("XSS_HUNTER_LOG_PATH", str(tmp_path / "scope.jsonl"))
    monkeypatch.setenv("XSS_HUNTER_EVIDENCE_DIR", str(tmp_path / "evidence"))


def test_no_arguments_means_the_stdio_server():
    assert wants_stdio_server([]) is True
    assert wants_stdio_server(["serve"]) is False
    assert wants_stdio_server(["stdio"]) is False
    assert wants_stdio_server(["serve", "--help"]) is False
    assert wants_stdio_server(["serve", "--bogus"]) is False
    assert wants_stdio_server(["scan", "--url", "http://127.0.0.1/x"]) is False


def test_scope_command_prints_the_allowlist(tmp_path, monkeypatch, capsys):
    _env(monkeypatch, tmp_path, ["127.0.0.1:5117"])

    code = main(["scope"])
    document = json.loads(capsys.readouterr().out)

    assert code == 0
    assert document["hosts"] == ["127.0.0.1:5117"]
    assert document["wildcards"] is False
    assert document["error"] is None


def test_scan_refuses_an_out_of_scope_host_before_any_request(canary, tmp_path, monkeypatch, capsys):
    base, hits = canary
    _env(monkeypatch, tmp_path, ["127.0.0.1:5117"])

    code = main(["scan", "--url", f"{base}/never", "--parameter", "q"])
    document = json.loads(capsys.readouterr().out)

    assert code == 0
    assert hits == []
    assert document["status"] == "refused"
    assert document["error"]["code"] == "OUT_OF_SCOPE"
    assert document["limits"]["http_requests"] == 0
    assert document["confirmed"] == []
    log = [
        json.loads(line)
        for line in (tmp_path / "scope.jsonl").read_text().splitlines()
    ]
    refusal = next(line for line in log if line["event"] == "refuse")
    assert refusal["reason"] == "host_not_allowlisted"
    assert refusal["checkpoint"] == "S1"


def test_missing_scan_arguments_exit_with_usage(capsys):
    code = main(["scan"])
    captured = capsys.readouterr()

    assert code == 2
    assert captured.out == ""
    assert "required" in captured.err.lower()


def test_scan_command_confirms_the_lab_body_parameter(lab, tmp_path, monkeypatch, capsys):
    base, host, _server = lab
    _env(monkeypatch, tmp_path, [host])

    code = main(["scan", "--url", f"{base}/body", "--parameter", "q"])
    document = json.loads(capsys.readouterr().out)

    assert code == 0
    assert document["status"] == "completed"
    assert document["totals"]["confirmed"] == 1
    finding = document["confirmed"][0]
    assert finding["signal"] == "dialog"
    assert finding["replay"]["verified"] is True

    capsys.readouterr()
    evidence_code = main(["evidence", finding["finding_id"]])
    evidence = json.loads(capsys.readouterr().out)
    assert evidence_code == 0
    assert evidence["status"] == "ok"
    assert evidence["finding"]["finding_id"] == finding["finding_id"]
    assert evidence["finding"]["finding_sha256"]


def test_serve_help_prints_usage_and_does_not_serve(capsys):
    code = main(["serve", "--help"])
    captured = capsys.readouterr()

    assert code == 0
    assert "usage: xss-hunter serve" in captured.out
    assert captured.err == ""


def test_serve_unknown_flag_is_a_usage_error(capsys):
    code = main(["serve", "--bogus"])
    captured = capsys.readouterr()

    assert code == 2
    assert captured.out == ""
    assert "unrecognized arguments" in captured.err


def test_version_prints_the_package_version(capsys):
    code = main(["--version"])
    captured = capsys.readouterr()

    assert code == 0
    assert captured.out.startswith("xss-hunter ")
    assert captured.err == ""


def _write_sample(tmp_path) -> str:
    evidence_dir = tmp_path / "evidence"
    run = RunContext(
        tool="scan_xss",
        parameter="q",
        scope=Scope(["127.0.0.1:5117"]),
        logger=JsonlLogger(tmp_path / "scope.jsonl"),
        evidence_dir=evidence_dir,
    )
    finding = Finding(
        finding_id="f-0123456789ab",
        url="http://127.0.0.1:5117/body",
        parameter="q",
        context="html_body",
        sub_context="html_text",
        payload="<img src=x onerror=alert('xshtest123')>",
        nonce="xshtest123",
        signal="dialog",
        signal_detail="dialog message contained the nonce: xshtest123",
        requires_interaction=False,
        replay=ReplayProof(
            verified=True, session="fresh", nonce="xshtest123", signal="dialog"
        ),
        evidence="",
        reproduce='scan_xss(url="http://127.0.0.1:5117/body", parameter="q")',
        browser="chromium/test",
        timestamp="2026-11-04T00:00:00.000+00:00",
    )
    write_finding(run, "127.0.0.1:5117", finding, b"png")
    return finding.finding_id


def test_evidence_rejects_a_glob_even_when_a_finding_exists(tmp_path, monkeypatch, capsys):
    _env(monkeypatch, tmp_path, ["127.0.0.1:5117"])
    _write_sample(tmp_path)

    code = main(["evidence", "*"])
    document = json.loads(capsys.readouterr().out)

    assert code == 1
    assert document["status"] == "invalid"
    assert document["error"]["code"] == "INVALID_INPUT"
    assert document["finding"] is None


def test_missing_evidence_exits_nonzero(tmp_path, monkeypatch, capsys):
    _env(monkeypatch, tmp_path, ["127.0.0.1:5117"])

    code = main(["evidence", "f-000000000000"])
    document = json.loads(capsys.readouterr().out)

    assert code == 1
    assert document["error"]["code"] == "NOT_FOUND"


def test_tampered_evidence_exits_nonzero(tmp_path, monkeypatch, capsys):
    _env(monkeypatch, tmp_path, ["127.0.0.1:5117"])
    finding_id = _write_sample(tmp_path)
    path = next((tmp_path / "evidence").rglob(f"findings/{finding_id}/finding.json"))
    data = json.loads(path.read_text())
    data["payload"] = "TAMPERED"
    path.write_text(json.dumps(data))

    code = main(["evidence", finding_id])
    document = json.loads(capsys.readouterr().out)

    assert code == 1
    assert document["error"]["code"] == "EVIDENCE_TAMPERED"


def test_broken_scope_config_exits_nonzero(tmp_path, monkeypatch, capsys):
    scope = tmp_path / "scope.toml"
    scope.write_text("this is not toml [\n")
    monkeypatch.setenv("XSS_HUNTER_SCOPE_CONFIG", str(scope))
    monkeypatch.setenv("XSS_HUNTER_LOG_PATH", str(tmp_path / "scope.jsonl"))
    monkeypatch.setenv("XSS_HUNTER_EVIDENCE_DIR", str(tmp_path / "evidence"))

    code = main(["scope"])
    document = json.loads(capsys.readouterr().out)

    assert code == 1
    assert document["error"]["code"] == "SCOPE_CONFIG_INVALID"
    assert document["hosts"] == []


def test_invalid_parameter_exits_nonzero(tmp_path, monkeypatch, capsys):
    _env(monkeypatch, tmp_path, ["127.0.0.1:5117"])

    code = main(["scan", "--url", "http://127.0.0.1:5117/body", "--parameter", "bad&param"])
    document = json.loads(capsys.readouterr().out)

    assert code == 1
    assert document["status"] == "invalid"
    assert document["error"]["code"] == "INVALID_INPUT"


def test_scan_command_confirms_a_post_form(lab, tmp_path, monkeypatch, capsys):
    base, host, _server = lab
    _env(monkeypatch, tmp_path, [host])

    code = main(
        ["scan", "--url", f"{base}/form", "--parameter", "q", "--method", "POST"]
    )
    document = json.loads(capsys.readouterr().out)

    assert code == 0
    assert document["status"] == "completed"
    assert document["method"] == "POST"
    assert document["totals"]["confirmed"] == 1
    assert document["confirmed"][0]["method"] == "POST"


def test_scope_module_entrypoint_prints_json(tmp_path):
    scope = tmp_path / "scope.toml"
    scope.write_text('[scope]\nhosts = ["127.0.0.1:5117"]\n')
    env = os.environ.copy()
    env["XSS_HUNTER_SCOPE_CONFIG"] = str(scope)
    env["XSS_HUNTER_LOG_PATH"] = str(tmp_path / "scope.jsonl")
    env["XSS_HUNTER_EVIDENCE_DIR"] = str(tmp_path / "evidence")

    completed = subprocess.run(
        [sys.executable, "-m", "xss_hunter", "scope"],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 0
    document = json.loads(completed.stdout)
    assert document["hosts"] == ["127.0.0.1:5117"]
    assert document["error"] is None
