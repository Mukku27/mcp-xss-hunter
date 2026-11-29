"""MCP server: three tools over stdio, bounded structured results, no crashes.

The functions are synchronous. The MCP SDK runs sync tools on a worker thread,
which keeps the synchronous Playwright API off the protocol's event loop.
"""

from __future__ import annotations

import logging
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ResourceNotFoundError
from mcp.types import CallToolResult, TextContent, ToolAnnotations
from pydantic import BaseModel, Field

from . import __version__
from .evidence import load_evidence
from .ids import is_finding_id
from .logging_jsonl import JsonlLogger
from .models import (
    ErrorInfo,
    EvidenceResponse,
    ScanResponse,
    ScopeResponse,
    Totals,
)
from .scan import scan
from .scope import Scope, ScopeConfigError, config_path_from_env, load_scope_config

SCAN_DESCRIPTION = """\
Test one parameter on one authorized URL for XSS, with browser-verified execution.

Call this when you have a single URL and a single query parameter and want to know
whether a payload actually executes. It probes a unique marker, classifies where the
marker lands (HTML body, attribute, script, URL), sends a payload built for that
context, loads the real page in headless Chromium, and publishes a finding only if
the payload executes and then executes again in a fresh browser context.

method is GET (query string) or POST (one application/x-www-form-urlencoded field).
The same proof gate applies to both. JSON bodies and headers are not tested.

Returns confirmed findings only, plus tested_held (tried and did not execute) and
could_not_proceed (blocked). Refuses hosts outside the allowlist before sending a
request and records the refusal in logs/scope.jsonl. The run budget is 30 seconds,
checked between stages and applied to the next network or browser operation.
"""

EVIDENCE_DESCRIPTION = """\
Return the evidence bundle for a confirmed finding.

Call this after scan_xss returns a finding_id. Returns the payload, context,
execution signal, fresh-context replay result, artifact paths with sha256 hashes,
and a reproduce command. Returns INVALID_INPUT for an unknown or malformed id.
It never inlines screenshots or raw response bodies.
"""

SCOPE_DESCRIPTION = """\
Return the hosts this server is allowed to test.

Call this before scan_xss if you are unsure whether a target is in scope. Read-only
and idempotent. Matching is exact host:port; ports always participate. An empty
list means every target is refused. The same document is available as the
xss-hunter://scope resource.
"""

SCOPE_RESOURCE_DESCRIPTION = """\
Exact host:port allowlist this process will test.

Read this before scan_xss. Ports always participate. Wildcards are not
supported. An empty list means every target is refused. This resource does
not contact any target.
"""

FINDING_RESOURCE_DESCRIPTION = """\
Integrity-checked record for one confirmed finding.

The id comes from scan_xss. The body is the stored finding: payload, context,
signal, replay, and artifact hashes. Screenshots stay on disk and are not
inlined. An unknown id is a not-found error.
"""

REVIEW_PROMPT_DESCRIPTION = """\
Test one allowlisted URL parameter and report only browser-proven XSS.

Reflections that do not execute are not findings. Out-of-scope hosts are not
scanned.
"""


def _one_line(value: str, limit: int) -> str:
    """Drop control characters so a prompt argument cannot break the instructions."""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in value)
    return " ".join(cleaned.split())[:limit]


_READ_ONLY = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_SCAN_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=False,
)


SCOPE_NOTE = (
    "exact normalized host:port; missing target ports normalize to 80/443; "
    "wildcards are not supported; empty means everything is refused"
)


def scope_response(scope: Scope, config_error: str | None) -> ScopeResponse:
    """The allowlist document shared by the tool, the resource, and the CLI."""
    return ScopeResponse(
        hosts=list(scope.hosts),
        count=len(scope.hosts),
        note=SCOPE_NOTE,
        error=(
            ErrorInfo(code="SCOPE_CONFIG_INVALID", message=config_error)
            if config_error
            else None
        ),
    )


def _tool_result(model: BaseModel, summary: str) -> CallToolResult:
    """One-line text plus structured JSON; no duplicated full JSON in text."""
    return CallToolResult(
        content=[TextContent(type="text", text=summary)],
        structured_content=model.model_dump(mode="json"),
        is_error=False,
    )


def _summary_scan(result: ScanResponse) -> str:
    if result.status == "invalid":
        message = result.error.message if result.error else "invalid input"
        return f"scan_xss: invalid input ({message}) [run {result.run_id}]"
    if result.status == "refused":
        checkpoint = result.error.checkpoint if result.error else "?"
        return (
            f"scan_xss: refused OUT_OF_SCOPE at {checkpoint}; no request sent "
            f"[run {result.run_id}]"
        )
    totals = result.totals
    return (
        f"scan_xss: {totals.confirmed} confirmed, {totals.tested_held} held, "
        f"{totals.could_not_proceed} blocked [run {result.run_id}]"
    )


class Hunter:
    def __init__(
        self,
        *,
        scope: Scope,
        logger: JsonlLogger,
        evidence_dir: Path,
        config_error: str | None = None,
    ):
        self.scope = scope
        self.logger = logger
        self.evidence_dir = evidence_dir
        self.config_error = config_error

    def scan(
        self,
        url: str,
        parameter: str,
        context_override: str | None,
        method: str = "GET",
    ) -> ScanResponse:
        return scan(
            url=url,
            parameter=parameter,
            context_override=context_override,
            scope=self.scope,
            logger=self.logger,
            evidence_dir=self.evidence_dir,
            method=method,
        )

    def evidence(self, finding_id: str) -> EvidenceResponse:
        if not is_finding_id(finding_id):
            return EvidenceResponse(
                status="invalid",
                error=ErrorInfo(
                    code="INVALID_INPUT",
                    message="finding_id must match f-[0-9a-f]{12}",
                    needs="a finding_id returned by scan_xss",
                ),
            )
        return load_evidence(self.evidence_dir, finding_id)


def build_server(
    *,
    scope: Scope,
    logger: JsonlLogger,
    evidence_dir: Path,
    config_error: str | None = None,
) -> MCPServer:
    hunter = Hunter(
        scope=scope,
        logger=logger,
        evidence_dir=evidence_dir,
        config_error=config_error,
    )
    server = MCPServer(
        name="xss-hunter",
        version=__version__,
        instructions=(
            "Context-aware XSS testing for one authorized URL and one parameter. "
            "Findings are published only after a headless browser executes the payload "
            "and it executes again in a fresh context. Scope is an exact host:port "
            "allowlist; out-of-scope targets are refused before any request is sent. "
            "Call list_scope first if unsure."
        ),
    )

    @server.tool(
        name="scan_xss",
        title="Scan one parameter",
        description=SCAN_DESCRIPTION,
        annotations=_SCAN_ANNOTATIONS,
    )
    def scan_xss(
        url: Annotated[str, Field(max_length=2048)],
        parameter: Annotated[str, Field(max_length=128)],
        context_override: Literal["html_body", "attribute", "script", "url"] | None = None,
        method: Literal["GET", "POST"] = "GET",
    ) -> ScanResponse:
        try:
            result = hunter.scan(url, parameter, context_override, method)
        except Exception as exc:  # noqa: BLE001 - the server must not crash
            logger.log(
                event="error",
                run_id="unknown",
                tool="scan_xss",
                url=url if isinstance(url, str) else "",
                reason="internal_error",
                detail=type(exc).__name__,
            )
            result = ScanResponse(
                status="blocked",
                run_id="unknown",
                target={"url": "", "host": "", "scope": "unknown"},  # type: ignore[arg-type]
                parameter=parameter if isinstance(parameter, str) else "",
                limits={"duration_ms": 0, "http_requests": 0, "payloads_sent": 0, "browser_contexts": 0},  # type: ignore[arg-type]
                totals=Totals(confirmed=0, tested_held=0, could_not_proceed=1),
                error=ErrorInfo(
                    code="INTERNAL_ERROR",
                    message="the scan stopped unexpectedly; no finding was published",
                    needs="the server log for the failing stage",
                ),
            )
        return _tool_result(result, _summary_scan(result))  # type: ignore[return-value]

    @server.tool(
        name="get_evidence",
        title="Read a finding",
        description=EVIDENCE_DESCRIPTION,
        annotations=_READ_ONLY,
    )
    def get_evidence(finding_id: Annotated[str, Field(max_length=64)]) -> EvidenceResponse:
        try:
            result = hunter.evidence(finding_id)
        except Exception as exc:  # noqa: BLE001
            logger.log(
                event="error",
                run_id="unknown",
                tool="get_evidence",
                reason="internal_error",
                detail=type(exc).__name__,
            )
            result = EvidenceResponse(
                status="invalid",
                error=ErrorInfo(code="INTERNAL_ERROR", message="evidence lookup failed"),
            )
        summary = (
            f"get_evidence: {result.finding.finding_id} at {result.finding.evidence}"
            if result.finding
            else "get_evidence: not found"
        )
        return _tool_result(result, summary)  # type: ignore[return-value]

    @server.tool(
        name="list_scope",
        title="List allowed hosts",
        description=SCOPE_DESCRIPTION,
        annotations=_READ_ONLY,
    )
    def list_scope() -> ScopeResponse:
        result = scope_response(scope, config_error)
        summary = f"list_scope: {result.count} allowed host(s)"
        return _tool_result(result, summary)  # type: ignore[return-value]

    @server.resource(
        "xss-hunter://scope",
        name="scope",
        title="Allowlist",
        description=SCOPE_RESOURCE_DESCRIPTION,
        mime_type="application/json",
    )
    def scope_resource() -> str:
        return scope_response(scope, config_error).model_dump_json()

    @server.resource(
        "xss-hunter://findings/{finding_id}",
        name="finding",
        title="Finding evidence",
        description=FINDING_RESOURCE_DESCRIPTION,
        mime_type="application/json",
    )
    def finding_resource(finding_id: str) -> str:
        result = hunter.evidence(finding_id)
        if result.finding is None:
            message = result.error.message if result.error else "finding not found"
            raise ResourceNotFoundError(message)
        return result.finding.model_dump_json()

    @server.prompt(
        name="review_parameter",
        title="Review one parameter",
        description=REVIEW_PROMPT_DESCRIPTION,
    )
    def review_parameter(url: str, parameter: str) -> str:
        safe_url = _one_line(url, 2048)
        safe_parameter = _one_line(parameter, 128)
        return (
            "Test this parameter with the xss-hunter tools.\n"
            f"URL: {safe_url}\n"
            f"Parameter: {safe_parameter}\n"
            "\n"
            "1. Read the xss-hunter://scope resource, or call list_scope. "
            "If the host is not an exact allowlisted host:port, stop. Do not call scan_xss.\n"
            "2. Call scan_xss with this URL and parameter.\n"
            "3. Treat only entries in confirmed as findings. "
            "tested_held means the payload did not execute. "
            "could_not_proceed means a stage was blocked; quote its needs field.\n"
            "4. For each confirmed finding_id, call get_evidence and cite the payload, "
            "signal, and replay result. Do not paste raw HTML or screenshot bytes.\n"
            "5. Do not describe a reflected string as XSS."
        )

    return server


def default_paths() -> tuple[Path, Path]:
    log_path = Path(os.environ.get("XSS_HUNTER_LOG_PATH", "logs/scope.jsonl")).expanduser()
    evidence_dir = Path(os.environ.get("XSS_HUNTER_EVIDENCE_DIR", "evidence")).expanduser()
    return log_path, evidence_dir


@dataclass(frozen=True)
class Runtime:
    scope: Scope
    logger: JsonlLogger
    evidence_dir: Path
    config_error: str | None


def load_runtime() -> Runtime:
    """Load the allowlist. A broken file becomes an empty allowlist, not an open one."""
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    log_path, evidence_dir = default_paths()
    logger = JsonlLogger(log_path)
    config_error: str | None = None
    try:
        scope = Scope(load_scope_config(config_path_from_env()))
    except ScopeConfigError as exc:
        config_error = str(exc)
        scope = Scope([])
        logger.log(
            event="error",
            run_id="startup",
            tool="server",
            reason="scope_config_invalid",
            detail=config_error,
        )
    return Runtime(
        scope=scope,
        logger=logger,
        evidence_dir=evidence_dir,
        config_error=config_error,
    )


def main() -> None:
    # stdout belongs to the MCP protocol. Diagnostics go to stderr.
    runtime = load_runtime()
    server = build_server(
        scope=runtime.scope,
        logger=runtime.logger,
        evidence_dir=runtime.evidence_dir,
        config_error=runtime.config_error,
    )
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
