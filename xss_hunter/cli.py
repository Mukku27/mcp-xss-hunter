"""Operator commands over the same scan engine the MCP server uses.

``python -m xss_hunter`` with no arguments still serves MCP on stdio, because
that is the command clients are configured to launch. Subcommands print one
JSON document on stdout and leave diagnostics on stderr.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .models import ErrorInfo, EvidenceResponse, Limits, ScanResponse, Target, Totals
from .server import Hunter, load_runtime, scope_response

_CONTEXTS = ("html_body", "attribute", "script", "url")


def wants_stdio_server(argv: list[str]) -> bool:
    """True only for a bare launch, which is what MCP clients are configured to run.

    ``serve`` and ``stdio`` go through argparse so ``--help`` and unknown flags
    are usage errors instead of a process that waits on stdin.
    """
    return not argv


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xss-hunter",
        description=(
            "Test one authorized URL parameter for XSS, or serve the MCP server. "
            "A finding is published only after a browser executes the payload twice."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="test one URL parameter and print the tri-state result")
    scan_cmd.add_argument("--url", required=True, help="authorized http(s) URL")
    scan_cmd.add_argument("--parameter", required=True, help="one parameter name")
    scan_cmd.add_argument(
        "--method",
        choices=["GET", "POST"],
        default="GET",
        type=str.upper,
        help="GET puts the parameter in the query string; POST sends one form field",
    )
    scan_cmd.add_argument(
        "--context",
        choices=_CONTEXTS,
        default=None,
        help="force the context hypothesis; the browser proof gate still applies",
    )

    sub.add_parser("scope", help="print the allowlist")

    evidence = sub.add_parser("evidence", help="print one stored finding")
    evidence.add_argument("finding_id", help="id returned by scan")

    sub.add_parser("serve", aliases=["stdio"], help="serve MCP over stdio")
    return parser


def _emit(document: object) -> None:
    if hasattr(document, "model_dump"):
        payload = document.model_dump(mode="json")
    else:
        payload = document
    json.dump(payload, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


def _internal_scan(parameter: str, method: str) -> ScanResponse:
    return ScanResponse(
        status="blocked",
        run_id="unknown",
        target=Target(url="", host="", scope="unknown"),
        parameter=parameter if isinstance(parameter, str) else "",
        method=method if method in {"GET", "POST"} else "GET",
        limits=Limits(duration_ms=0, http_requests=0, payloads_sent=0, browser_contexts=0),
        totals=Totals(confirmed=0, tested_held=0, could_not_proceed=1),
        error=ErrorInfo(
            code="INTERNAL_ERROR",
            message="the scan stopped unexpectedly; no finding was published",
            needs="the server log for the failing stage",
        ),
    )


def _exit_for_scan(result: ScanResponse) -> int:
    if result.status == "invalid":
        return 1
    if result.error is not None and result.error.code == "INTERNAL_ERROR":
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if wants_stdio_server(args):
        from .server import main as serve

        serve()
        return 0

    try:
        parsed = _parser().parse_args(args)
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else 2

    if parsed.command in {"serve", "stdio"}:
        from .server import main as serve

        serve()
        return 0

    runtime = load_runtime()
    hunter = Hunter(
        scope=runtime.scope,
        logger=runtime.logger,
        evidence_dir=runtime.evidence_dir,
        config_error=runtime.config_error,
    )
    if parsed.command == "scope":
        document = scope_response(runtime.scope, runtime.config_error)
        _emit(document)
        return 1 if document.error is not None else 0
    if parsed.command == "evidence":
        try:
            result = hunter.evidence(parsed.finding_id)
        except Exception as exc:  # noqa: BLE001 - the CLI must not dump a traceback
            runtime.logger.log(
                event="error",
                run_id="unknown",
                tool="evidence",
                reason="internal_error",
                detail=type(exc).__name__,
            )
            result = EvidenceResponse(
                status="invalid",
                error=ErrorInfo(code="INTERNAL_ERROR", message="evidence lookup failed"),
            )
        _emit(result)
        return 0 if result.status == "ok" else 1
    if parsed.command == "scan":
        try:
            result = hunter.scan(parsed.url, parsed.parameter, parsed.context, parsed.method)
        except Exception as exc:  # noqa: BLE001 - the CLI must not dump a traceback
            runtime.logger.log(
                event="error",
                run_id="unknown",
                tool="scan",
                url=parsed.url if isinstance(parsed.url, str) else "",
                reason="internal_error",
                detail=type(exc).__name__,
            )
            result = _internal_scan(parsed.parameter, parsed.method)
        _emit(result)
        return _exit_for_scan(result)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
