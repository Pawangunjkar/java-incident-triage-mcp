"""
Java Incident Triage MCP Server — Main Entry Point.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)

Offline MCP server for triaging Java failures from stack traces, logs,
thread dumps, GC logs, hs_err crash files, source code/git history, and JARs.
"""

from __future__ import annotations

import hmac
import importlib.metadata
import ipaddress
import os
import shutil
import sys
from pathlib import Path

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from java_incident_triage_mcp import __version__
from java_incident_triage_mcp.classify_tools import register_classify_tools
from java_incident_triage_mcp.classpath_tools import register_classpath_tools
from java_incident_triage_mcp.code_tools import register_code_tools
from java_incident_triage_mcp.context import TriageContext
from java_incident_triage_mcp.incident_tools import register_incident_tools
from java_incident_triage_mcp.parse_tools import register_parse_tools
from java_incident_triage_mcp.prompts import register_prompts
from java_incident_triage_mcp.safety import _guarded, run_tool

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

mcp = FastMCP(
    "java-triage",
    instructions=(
        "Java Incident Triage MCP — from a Java failure to its cause, offline. "
        "Start with triage_incident: pass a stack trace, log text or a file path, plus repo_path "
        "(and deployed_ref if known) to map frames to code. Use the focused tools to dig further: "
        "triage_scan_log, triage_thread_dump, triage_gc_log, triage_hs_err, triage_classify, "
        "triage_map_source, triage_suspect_commits, triage_which_jar, triage_member_check. "
        "Everything is read-only. File paths must be inside TRIAGE_ALLOWED_ROOTS. "
        "When the output lists 'Live evidence' calls, they belong to appserver-mcp."
    ),
)

ctx = TriageContext.from_env()
register_parse_tools(mcp, ctx)
register_classify_tools(mcp, ctx)
register_code_tools(mcp, ctx)
register_classpath_tools(mcp, ctx)
register_incident_tools(mcp, ctx)
register_prompts(mcp, ctx)


def _probe_binary(name: str, version_args: list[str]) -> str:
    exe = shutil.which(name)
    if not exe and name == "mvn":
        exe = shutil.which("mvn.cmd")
    if not exe:
        return f"not found on PATH"
    if name in ("git", "mvn", "javap"):
        code, out, err = run_tool([name, *version_args], cwd=Path.cwd(), timeout=10)
        first_line = (out or err or "").strip().splitlines()[0] if (out or err).strip() else f"exit {code}"
        return f"{exe} ({first_line})"
    return exe


@mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
@_guarded
async def triage_check_environment() -> str:
    """Check local server versions, TRIAGE_ALLOWED_ROOTS, build-tool flags, and optional CLI helpers (git, mvn, java, javap).

    Args:
        None.
    """
    def _work() -> str:
        try:
            mcp_ver = importlib.metadata.version("mcp")
        except importlib.metadata.PackageNotFoundError:
            mcp_ver = "unknown"

        roots = ", ".join(str(r) for r in ctx.settings.allowed_roots)
        git_info = _probe_binary("git", ["--version"])
        mvn_info = _probe_binary("mvn", ["--version"])
        javap_info = _probe_binary("javap", ["-version"])
        java_exe = shutil.which("java") or "not found on PATH"

        lines = [
            f"🧭 java-incident-triage-mcp v{__version__}",
            f"  • Python: {sys.version.split()[0]} ({sys.executable})",
            f"  • MCP SDK: {mcp_ver}",
            f"  • TRIAGE_ALLOWED_ROOTS: {roots}",
            f"  • TRIAGE_MAX_FILE_MB: {ctx.settings.max_file_mb}",
            f"  • TRIAGE_ALLOW_BUILD_TOOLS: {str(ctx.settings.allow_build_tools).lower()} "
            f"(TRIAGE_MAVEN_OFFLINE={str(ctx.settings.maven_offline).lower()})",
            f"  • TRIAGE_SHOW_EMAILS: {str(ctx.settings.show_emails).lower()}",
            f"  • TRIAGE_REPORT_DIR: {ctx.settings.report_dir}",
            f"  • TRIAGE_CACHE_DIR: {ctx.settings.cache_dir}",
            "  • Optional helpers:",
            f"    - git:   {git_info}",
            f"    - mvn:   {mvn_info}",
            f"    - java:  {java_exe}",
            f"    - javap: {javap_info}",
            "",
            "Next",
            "  1. triage_incident(evidence=<stack trace, log text or file>, repo_path=<git repo folder>) — triage a failure",
        ]
        return "\n".join(lines)

    return await anyio.to_thread.run_sync(_work)


# ============================================================
# HTTP Health Route & Entry Point
# ============================================================

@mcp.custom_route("/health", methods=["GET"])
async def health_check(_request):
    from starlette.responses import JSONResponse

    return JSONResponse({"status": "healthy", "server": "java-incident-triage-mcp", "version": __version__})


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if h in ("127.0.0.1", "localhost", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _build_bearer_app(asgi_app, expected_token: str):
    """Wrap an ASGI app with Bearer token verification (bypassing /health)."""
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.responses import JSONResponse

    class _BearerMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            if request.url.path == "/health":
                return await call_next(request)
            auth = request.headers.get("authorization", "")
            prefix = "Bearer "
            if not auth.startswith(prefix):
                return JSONResponse({"error": "Unauthorized: missing Bearer token"}, status_code=401)
            supplied = auth[len(prefix) :].strip()
            if not hmac.compare_digest(supplied, expected_token):
                return JSONResponse({"error": "Forbidden: invalid Bearer token"}, status_code=403)
            return await call_next(request)

    asgi_app.add_middleware(_BearerMiddleware)
    return asgi_app


def main() -> None:
    """Console entry point for PyPI / uvx installs and HTTP mode."""
    transport = os.environ.get("MCP_TRANSPORT", "").strip().lower()
    if not transport:
        if "--http" in sys.argv:
            transport = "streamable-http"
        elif os.environ.get("K_SERVICE"):
            transport = "streamable-http"
        else:
            transport = "stdio"

    if transport in ("http", "streamable-http", "sse"):
        port = int(os.environ.get("PORT", str(ctx.settings.port)))
        host = os.environ.get("HOST", ctx.settings.host).strip() or "127.0.0.1"
        token = os.environ.get("TRIAGE_HTTP_TOKEN", ctx.settings.http_token).strip()
        if not _is_loopback_host(host) and not token:
            print(
                f"❌ Refusing to bind HTTP server on non-loopback host {host!r} without TRIAGE_HTTP_TOKEN. "
                "Set TRIAGE_HTTP_TOKEN to a strong secret, or bind HOST=127.0.0.1.",
                file=sys.stderr,
            )
            sys.exit(1)

        mcp.settings.host = host
        mcp.settings.port = port
        mcp.settings.stateless_http = True
        mcp.settings.json_response = True
        from mcp.server.transport_security import TransportSecuritySettings

        # On localhost, only accept localhost host names, so a web page cannot reach this server
        # by pointing its own domain at 127.0.0.1. Elsewhere the bearer token does the protecting.
        names = [f"{name}:*" for name in ("127.0.0.1", "localhost", "[::1]")]
        loopback = _is_loopback_host(host)
        mcp.settings.transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=loopback,
            allowed_hosts=names if loopback else [],
            allowed_origins=[f"http://{name}" for name in names] if loopback else [],
        )

        if not loopback:
            import uvicorn

            app = _build_bearer_app(mcp.streamable_http_app(), token)
            uvicorn.run(app, host=host, port=port, log_level="warning")
        else:
            resolved = "sse" if transport == "sse" else "streamable-http"
            mcp.run(transport=resolved)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
