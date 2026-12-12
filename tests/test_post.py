"""POST sends one form field and still requires two browser signals."""

from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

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


def test_post_parameter_named_submit_still_confirms(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - stdlib naming
            value = _field(self, "submit")
            _html(self, f"<!doctype html><html><body><div>{value}</div></body></html>")

        def log_message(self, *args):
            return

    with _http(Handler) as (base, host):
        result = _scan(f"{base}/echo", host, tmp_path, parameter="submit")

    assert result.status == "completed"
    assert result.totals.confirmed == 1
    assert result.confirmed[0].parameter == "submit"
    assert result.confirmed[0].method == "POST"
    assert result.confirmed[0].signal == "dialog"


def test_post_redirects_to_a_canary_stop_at_s2(canary, tmp_path):
    canary_base, hits = canary
    for status_code in (302, 307):
        hits.clear()

        class Handler(BaseHTTPRequestHandler):
            code = status_code
            location = canary_base + "/escape"

            def do_POST(self):  # noqa: N802 - stdlib naming
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                self.send_response(type(self).code)
                self.send_header("Location", type(self).location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                return

        with _http(Handler) as (base, host):
            result = _scan(f"{base}/go", host, tmp_path)

        assert result.status == "blocked", status_code
        assert result.error is not None
        assert result.error.code == "OUT_OF_SCOPE"
        assert result.error.checkpoint == "S2"
        assert result.confirmed == []
        assert hits == [], status_code
        assert result.limits.http_requests == 1


def test_post_page_with_an_off_scope_image_is_blocked_at_s5(canary, tmp_path):
    canary_base, hits = canary

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - stdlib naming
            value = _field(self, "q")
            _html(
                self,
                "<!doctype html><html><body>"
                f"<div>{value}</div>"
                f'<img src="{canary_base}/pixel" alt="">'
                "</body></html>",
            )

        def log_message(self, *args):
            return

    with _http(Handler) as (base, host):
        result = _scan(f"{base}/page", host, tmp_path)

    assert result.status == "blocked"
    assert result.error is not None
    assert result.error.checkpoint == "S5"
    assert result.error.code == "OUT_OF_SCOPE"
    assert result.confirmed == []
    assert hits == []


def test_post_keep_redirect_confirms_and_records_one_finding_id(lab, tmp_path):
    base, host, _server = lab
    result = _scan(f"{base}/post-keep", host, tmp_path)

    assert result.status == "completed"
    assert len(result.confirmed) == 1
    finding = result.confirmed[0]
    assert finding.method == "POST"
    evidence = tmp_path / "evidence"
    observations = list(evidence.rglob(f"observations/{finding.finding_id}/observe.json"))
    assert len(observations) == 1
    observed = json.loads(observations[0].read_text())
    assert observed["finding_id"] == finding.finding_id
    assert observed["method"] == "POST"
    runs = list(evidence.rglob("run.json"))
    assert runs
    assert json.loads(runs[0].read_text())["method"] == "POST"
    replay = (observations[0].parents[2] / "findings" / finding.finding_id / "replay.md").read_text()
    assert "--method POST" in replay
    assert "application/x-www-form-urlencoded" in replay
    assert "Open the returned URL" not in replay


@pytest.mark.parametrize(
    ("route", "context", "markup"),
    [
        ("attribute", "attribute", '<input id="search" value="{value}">'),
        (
            "script",
            "script",
            '<script>var q = "{value}";</script>',
        ),
        ("url", "url", '<a id="go" href="{value}">open</a>'),
    ],
)
def test_post_non_body_contexts_confirm(tmp_path, route, context, markup):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - stdlib naming
            if urlsplit(self.path).path != f"/{route}":
                _html(self, "<p>not found</p>", status=404)
                return
            value = _field(self, "q")
            _html(
                self,
                "<!doctype html><html><body>"
                + markup.replace("{value}", value)
                + "</body></html>",
            )

        def log_message(self, *args):
            return

    with _http(Handler) as (base, host):
        result = _scan(f"{base}/{route}", host, tmp_path)

    assert result.status == "completed"
    assert len(result.confirmed) == 1
    assert result.confirmed[0].context == context
    assert result.confirmed[0].method == "POST"
    assert result.confirmed[0].replay.verified is True


def test_put_is_invalid_input(tmp_path):
    result = _scan(
        "http://127.0.0.1:5117/form",
        "127.0.0.1:5117",
        tmp_path,
        method="PUT",
    )

    assert result.status == "invalid"
    assert result.error is not None
    assert result.error.code == "INVALID_INPUT"
    assert result.limits.http_requests == 0


def test_browser_null_origin_post_403_is_held_not_confirmed(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - stdlib naming
            origin = self.headers.get("Origin")
            value = _field(self, "q")
            if origin == "null":
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            _html(self, f"<!doctype html><html><body><div>{value}</div></body></html>")

        def log_message(self, *args):
            return

    with _http(Handler) as (base, host):
        result = _scan(f"{base}/guarded", host, tmp_path)

    assert result.confirmed == []
    assert result.totals.confirmed == 0
    assert result.tested_held
    assert "HTTP 403" in result.tested_held[0].detail


def _field(handler: BaseHTTPRequestHandler, name: str) -> str:
    length = int(handler.headers.get("Content-Length") or 0)
    raw = handler.rfile.read(length).decode("utf-8", "replace") if length else ""
    return (parse_qs(raw, keep_blank_values=True).get(name) or [""])[0]


def _html(handler: BaseHTTPRequestHandler, markup: str, status: int = 200) -> None:
    body = markup.encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


@contextmanager
def _http(handler: type[BaseHTTPRequestHandler]):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host = f"127.0.0.1:{server.server_port}"
    try:
        yield f"http://{host}", host
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
