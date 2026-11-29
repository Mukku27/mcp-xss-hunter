"""POST sends one form field and still requires two browser signals."""

from __future__ import annotations

from xss_hunter.logging_jsonl import JsonlLogger
from xss_hunter.probe import probe
from xss_hunter.runctx import RunContext
from xss_hunter.scan import scan
from xss_hunter.scope import Scope


def _scan(url, host, tmp_path, method="POST", parameter="q"):
    return scan(
        url=url,
        parameter=parameter,
        context_override=None,
        scope=Scope([host]),
        logger=JsonlLogger(tmp_path / "scope.jsonl"),
        evidence_dir=tmp_path / "evidence",
        method=method,
    )


def test_post_marker_stays_out_of_the_url_and_a_302_drops_the_body(lab, tmp_path):
    base, host, _server = lab
    run = RunContext(
        tool="scan_xss",
        parameter="q",
        scope=Scope([host]),
        logger=JsonlLogger(tmp_path / "scope.jsonl"),
        evidence_dir=tmp_path / "evidence",
    )
    marker = "xshpostmark"

    redirected = probe(f"{base}/post-redirect", "q", marker, run, method="POST")
    assert redirected.ok
    assert redirected.reflected is False
    assert marker not in redirected.url
    assert redirected.redirects[0].status == 302

    kept = probe(f"{base}/post-keep?q=already", "q", marker, run, method="POST")
    assert kept.ok
    assert kept.reflected is True
    assert marker not in kept.url
    assert "q=" not in kept.url
    assert kept.redirects[0].status == 307


def test_post_to_an_out_of_scope_host_sends_nothing(canary, tmp_path):
    base, hits = canary
    result = _scan(f"{base}/form", "127.0.0.1:1", tmp_path)

    assert hits == []
    assert result.status == "refused"
    assert result.method == "POST"
    assert result.limits.http_requests == 0


def test_get_on_the_form_route_does_not_see_the_post_sink(lab, tmp_path):
    base, host, _server = lab
    result = _scan(f"{base}/form", host, tmp_path, method="GET")

    assert result.status == "completed"
    assert result.confirmed == []
    assert result.tested_held[0].reason == "param_not_reflected"


def test_post_form_is_confirmed_only_after_replay(lab, tmp_path):
    base, host, _server = lab
    result = _scan(f"{base}/form", host, tmp_path)

    assert result.status == "completed"
    assert result.method == "POST"
    assert len(result.confirmed) == 1
    finding = result.confirmed[0]
    assert finding.method == "POST"
    assert finding.context == "html_body"
    assert finding.signal == "dialog"
    assert finding.replay.verified is True
    assert finding.injection_url == f"{base}/form"
    assert "onerror" not in finding.injection_url
    assert 'method="POST"' in finding.reproduce


def test_encoded_post_reflection_is_not_a_finding(lab, tmp_path):
    base, host, _server = lab
    result = _scan(f"{base}/form-encoded", host, tmp_path)

    assert result.confirmed == []
    assert result.totals.confirmed == 0
    assert result.tested_held[0].reason == "payload_did_not_execute"
    assert result.tested_held[0].payloads
