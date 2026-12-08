"""
Phase 4 tests (items 8-9): source mapping (inner, lambda, CGLIB, Kotlin facade, deployed_ref diff),
git blame (email hiding), suspect commit scoring, and non-git fallback.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from java_incident_triage_mcp import server  # noqa: E402
from java_incident_triage_mcp.context import Settings  # noqa: E402
from tests.helpers import make_git_repo  # noqa: E402

SAMPLE_TRACE = (
    "java.lang.NoSuchMethodError: 'com.fasterxml.jackson.databind.JsonNode com.fasterxml.jackson.databind.ObjectMapper.readTree(java.lang.String)'\n"
    "\tat com.acme.orders.OrderParser$Helper.help(OrderParser.java:8)\n"
    "\tat com.acme.orders.OrderParser.lambda$parse$0(OrderParser.java:11)\n"
    "\tat com.acme.orders.OrderParser.parse(OrderParser.java:12)\n"
    "\tat com.acme.orders.OrderController$$EnhancerBySpringCGLIB$$1a2b.create(<generated>)\n"
    "\tat com.acme.orders.OrderController.create(OrderController.java:4)\n"
    "\tat com.acme.orders.OrderUtilsKt.normalizeId(OrderUtils.kt:4)\n"
)


def _setup_ctx(tmp_path: Path, show_emails: bool = False):
    orig = server.ctx.settings
    server.ctx.settings = Settings(
        allowed_roots=(tmp_path.resolve(),),
        cache_dir=(tmp_path / "cache").resolve(),
        report_dir=(tmp_path / "reports").resolve(),
        show_emails=show_emails,
    )
    server.ctx.source_indexes.clear()
    return orig


def test_source_map_inner_lambda_cglib_kotlin_and_deployed_ref_diff(tmp_path: Path):
    repo = make_git_repo(tmp_path)
    orig = _setup_ctx(tmp_path)
    try:
        fn_map = server.mcp._tool_manager.get_tool("triage_map_source").fn
        out = asyncio.run(
            fn_map(
                stack_trace=SAMPLE_TRACE,
                repo_path=str(repo),
                deployed_ref="v1.0.0",
                context_lines=2,
                max_frames=8,
            )
        )
        assert "OrderParser.java:12 @ v1.0.0" in out
        assert "OrderUtils.kt:4 @ v1.0.0" in out
        # At v1.0.0 line 12 was `return mapper.readTree(body);`, whereas HEAD shifted it to line 15 -> diff warning!
        assert "Working-tree line 12 differs from deployed ref v1.0.0" in out
        assert "→    12 |         return mapper.readTree(body);" in out

        # Invalid ref lists recent tags
        bad_out = asyncio.run(fn_map(stack_trace=SAMPLE_TRACE, repo_path=str(repo), deployed_ref="no-such-tag"))
        assert "❌" in bad_out
        assert "v1.0.0" in bad_out

        # Non-git copy still maps files, and blame/suspect answer Not a git repository
        nongit = tmp_path / "plain_src"
        shutil.copytree(repo / "src", nongit / "src")
        out_ng = asyncio.run(fn_map(stack_trace=SAMPLE_TRACE, repo_path=str(nongit)))
        assert "OrderParser.java:12" in out_ng
        fn_blame = server.mcp._tool_manager.get_tool("triage_blame").fn
        assert "Not a git repository" in asyncio.run(
            fn_blame(repo_path=str(nongit), file="src/main/java/com/acme/orders/OrderParser.java", line=12)
        )
    finally:
        server.ctx.settings = orig


def test_blame_suspect_scoring_and_email_redaction(tmp_path: Path):
    repo = make_git_repo(tmp_path)
    orig = _setup_ctx(tmp_path, show_emails=False)
    try:
        fn_blame = server.mcp._tool_manager.get_tool("triage_blame").fn
        out_blame = asyncio.run(
            fn_blame(
                repo_path=str(repo),
                file="src/main/java/com/acme/orders/OrderParser.java",
                line=15,
                around=1,
            )
        )
        assert "B. Engineer" in out_blame
        assert "b.eng@example.com" not in out_blame

        fn_susp = server.mcp._tool_manager.get_tool("triage_suspect_commits").fn
        out_susp = asyncio.run(
            fn_susp(
                repo_path=str(repo),
                stack_trace=SAMPLE_TRACE.replace("OrderParser.java:12", "OrderParser.java:15"),
                since_days=14,
            )
        )
        assert "ranked by evidence, not proven" in out_susp
        assert "Upgrade Jackson" in out_susp
        assert "b.eng@example.com" not in out_susp
        assert "whitespace-only diff (-0.2)" in out_susp

        # Commit changing root-cause line + pom.xml must appear before whitespace commit
        pos_upg = out_susp.find("Upgrade Jackson")
        pos_ws = out_susp.find("Format OrderParser whitespace")
        assert 0 <= pos_upg < pos_ws

        # Email visibility opt-in
        server.ctx.settings = Settings(
            allowed_roots=(tmp_path.resolve(),),
            cache_dir=(tmp_path / "cache").resolve(),
            report_dir=(tmp_path / "reports").resolve(),
            show_emails=True,
        )
        out_blame_em = asyncio.run(
            fn_blame(repo_path=str(repo), file="src/main/java/com/acme/orders/OrderParser.java", line=15, around=0)
        )
        assert "b.eng@example.com" in out_blame_em
    finally:
        server.ctx.settings = orig
