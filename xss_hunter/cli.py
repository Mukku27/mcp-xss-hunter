"""Operator commands over the same scan engine the MCP server uses.

``python -m xss_hunter`` with no arguments still serves MCP on stdio, because
that is the command clients are configured to launch. Subcommands print one
JSON document on stdout and leave diagnostics on stderr.
"""

from __future__ import annotations

import argparse
import json
import sys

from .evidence import load_evidence
from .scan import scan
from .server import load_runtime, scope_response

_CONTEXTS = ("html_body", "attribute", "script", "url")


def wants_stdio_server(argv: list[str]) -> bool:
    """True when the process should speak MCP instead of printing JSON."""
    return not argv or argv[0] in {"serve", "stdio"}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xss-hunter",
        description=(
            "Test one authorized URL parameter for XSS, or serve the MCP server. "
            "A finding is published only after a browser executes the payload twice."
        ),
    )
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

    sub.add_parser("serve", help="serve MCP over stdio")
    return parser


def _emit(document: object) -> None:
    if hasattr(document, "model_dump"):
        payload = document.model_dump(mode="json")
    else:
        payload = document
    json.dump(payload, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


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

    runtime = load_runtime()
    if parsed.command == "scope":
        _emit(scope_response(runtime.scope, runtime.config_error))
        return 0
    if parsed.command == "evidence":
        _emit(load_evidence(runtime.evidence_dir, parsed.finding_id))
        return 0
    if parsed.command == "scan":
        result = scan(
            url=parsed.url,
            parameter=parsed.parameter,
            context_override=parsed.context,
            method=parsed.method,
            scope=runtime.scope,
            logger=runtime.logger,
            evidence_dir=runtime.evidence_dir,
        )
        _emit(result)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
