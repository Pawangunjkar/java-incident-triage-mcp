"""
Live MCP stdio smoke test for java-incident-triage-mcp.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


def _text_of(res) -> str:
    return "\n".join(c.text for c in res.content if getattr(c, "type", None) == "text")


async def run_smoke(phase: str = "full") -> None:
    root = Path(__file__).resolve().parents[1]
    cache_dir = tempfile.mkdtemp(prefix="triage-smoke-cache-")
    report_dir = tempfile.mkdtemp(prefix="triage-smoke-reports-")
    env = os.environ.copy()
    env.update(
        {
            "PYTHONIOENCODING": "utf-8",
            "TRIAGE_ALLOWED_ROOTS": str(root),
            "TRIAGE_CACHE_DIR": cache_dir,
            "TRIAGE_REPORT_DIR": report_dir,
        }
    )

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "java_incident_triage_mcp"],
        env=env,
    )

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            tools_res = await session.list_tools()
            tool_names = [t.name for t in tools_res.tools]
            assert "triage_check_environment" in tool_names, f"Missing triage_check_environment in {tool_names}"

            env_res = await session.call_tool("triage_check_environment", {})
            env_txt = _text_of(env_res)
            assert "java-incident-triage-mcp" in env_txt, env_txt

            if phase == "phase1":
                assert len(tool_names) == 1, f"Phase 1 expected 1 tool, got {len(tool_names)}: {tool_names}"
                print(f"SMOKE OK (phase1, {len(tool_names)} tool)")
                return

            assert len(tool_names) == 21, f"Expected 21 tools, got {len(tool_names)}: {tool_names}"

            prompts_res = await session.list_prompts()
            prompt_names = {p.name for p in prompts_res.prompts}
            assert len(prompt_names) == 6, f"Expected 6 prompts, got {prompt_names}"

            stack_fix = root / "tests" / "fixtures" / "stacks" / "npe_helpful.txt"
            if stack_fix.exists():
                st_res = await session.call_tool("triage_parse_stack", {"stack_trace": str(stack_fix)})
                assert "NullPointerException" in _text_of(st_res)

            log_fix = root / "tests" / "fixtures" / "logs" / "spring_boot.log"
            if log_fix.exists():
                cl_res = await session.call_tool("triage_classify", {"evidence": str(log_fix)})
                assert _text_of(cl_res).strip()

            cat_res = await session.read_resource("triage://catalog")
            cat_txt = "\n".join(getattr(c, "text", "") for c in cat_res.contents)
            assert "LINK-001" in cat_txt, "Missing LINK-001 in triage://catalog"

            print(f"SMOKE OK ({len(tool_names)} tools, {len(prompt_names)} prompts, catalog OK)")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "full"
    asyncio.run(run_smoke(mode))
