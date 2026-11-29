"""The operator CLI calls the same scan function the MCP tool does."""

from __future__ import annotations

import json

from xss_hunter.cli import main, wants_stdio_server


def _env(monkeypatch, tmp_path, hosts: list[str]) -> None:
    scope = tmp_path / "scope.toml"
    rendered = ", ".join(f'"{host}"' for host in hosts)
    scope.write_text(f"[scope]\nhosts = [{rendered}]\n")
    monkeypatch.setenv("XSS_HUNTER_SCOPE_CONFIG", str(scope))
    monkeypatch.setenv("XSS_HUNTER_LOG_PATH", str(tmp_path / "scope.jsonl"))
    monkeypatch.setenv("XSS_HUNTER_EVIDENCE_DIR", str(tmp_path / "evidence"))


def test_no_arguments_means_the_stdio_server():
    assert wants_stdio_server([]) is True
    assert wants_stdio_server(["serve"]) is True
    assert wants_stdio_server(["stdio"]) is True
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
