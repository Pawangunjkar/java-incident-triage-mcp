"""
Phase 6 tests (items 13-16): end-to-end NoSuchMethodError triage_incident + WAR + git repo,
triage_report saving, full 21-tool & 6-prompt registration, docstrings with Args:, annotations,
and redaction across every tool output.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import inspect
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from java_incident_triage_mcp import server  # noqa: E402
from java_incident_triage_mcp.context import Settings  # noqa: E402
from tests.helpers import compile_jar, make_git_repo  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"

EXPECTED_TOOLS = {
    # Environment (1)
    "triage_check_environment",
    # Category 1: Parse & Group (6)
    "triage_parse_stack",
    "triage_scan_log",
    "triage_compare_logs",
    "triage_thread_dump",
    "triage_gc_log",
    "triage_hs_err",
    # Category 2: Classify & Explain (3)
    "triage_classify",
    "triage_explain",
    "triage_catalog",
    # Category 3: Code & History (3)
    "triage_map_source",
    "triage_blame",
    "triage_suspect_commits",
    # Category 4: Classpath & Dependencies (5)
    "triage_which_jar",
    "triage_duplicate_classes",
    "triage_member_check",
    "triage_class_version",
    "triage_dependency_path",
    # Category 5: Incident & Report (3)
    "triage_incident",
    "triage_report",
    "triage_redact",
}

EXPECTED_PROMPTS = {
    "triage_from_stack_trace",
    "triage_linkage_error",
    "triage_out_of_memory",
    "triage_pool_exhaustion",
    "triage_startup_failure",
    "triage_regression_after_deploy",
}


# ============================================================
# Test 16: Server registration (21 tools, 6 prompts, triage://catalog)
# ============================================================

def test_server_registration_exact_21_tools_6_prompts_and_resource():
    tools = {t.name: t for t in server.mcp._tool_manager.list_tools()}
    assert len(tools) == 21
    assert set(tools.keys()) == EXPECTED_TOOLS

    for name, tool in tools.items():
        assert tool.annotations is not None, f"Missing ToolAnnotations on {name}"
        if name != "triage_report":
            assert tool.annotations.readOnlyHint is True, f"{name} should be readOnlyHint=True"
        assert tool.annotations.destructiveHint is False, f"{name} must not be destructive"
        sig = inspect.signature(tool.fn)
        if sig.parameters:
            doc = tool.description or inspect.getdoc(tool.fn) or ""
            assert "Args:" in doc, f"Tool {name} lacks 'Args:' in docstring"

    prompts = {p.name for p in server.mcp._prompt_manager.list_prompts()}
    assert prompts == EXPECTED_PROMPTS

    resources = server.mcp._resource_manager.list_resources()
    uris = {str(r.uri) for r in resources}
    assert "triage://catalog" in uris


# ============================================================
# Test 15: End-to-end triage_incident on NoSuchMethodError + WAR + git repo
# ============================================================

@pytest.mark.skipif(not shutil.which("javac"), reason="javac not installed")
def test_end_to_end_triage_incident_nsme_with_repo_and_war_and_report(tmp_path: Path):
    repo = make_git_repo(tmp_path)
    arts = compile_jar(tmp_path, release="17")

    orig_settings = server.ctx.settings
    orig_last = server.ctx.last_incident
    report_dir = tmp_path / "reports"
    server.ctx.settings = Settings(
        allowed_roots=(tmp_path.resolve(), FIXTURES.resolve()),
        cache_dir=(tmp_path / "cache").resolve(),
        report_dir=report_dir.resolve(),
        app_packages=("com.acme",),
    )
    server.ctx.source_indexes.clear()

    trace = (
        "java.lang.NoSuchMethodError: 'com.fasterxml.jackson.databind.JsonNode com.fasterxml.jackson.databind.ObjectMapper.readTree(java.lang.String)'\n"
        "\tat com.acme.orders.OrderParser.parse(OrderParser.java:15)\n"
        "\tat com.acme.orders.OrderController.create(OrderController.java:4)\n"
    )

    try:
        fn_inc = server.mcp._tool_manager.get_tool("triage_incident").fn
        out = asyncio.run(
            fn_inc(
                evidence=trace,
                repo_path=str(repo),
                search_path=str(arts["war"]),
            )
        )

        # Verify section 10.7 headings in exact order
        headings = [
            "Verdict",
            "Evidence",
            "Root-cause frame",
            "Suspect commits",
            "Confirm / refute",
            "Next",
            "Live evidence (appserver-mcp)",
        ]
        positions = [out.find(h) for h in headings]
        assert all(p >= 0 for p in positions), f"Missing section(s) in:\n{out}"
        assert positions == sorted(positions), f"Headings out of order: {list(zip(headings, positions))}"

        assert "LINK-001" in out
        assert "jackson-databind-2.9.10.jar" in out
        assert "jackson-databind-2.15.2.jar" in out
        assert "OrderParser.java:15" in out
        assert "B. Engineer" in out
        assert "appserver_list_deployments" in out

        # triage_report(save=True) writes redacted markdown post-mortem
        fn_rep = server.mcp._tool_manager.get_tool("triage_report").fn
        rep_out = asyncio.run(
            fn_rep(
                title="Orders NoSuchMethodError Post-Mortem",
                impact="Checkout failures on orders-service",
                save=True,
            )
        )
        assert "Saved Markdown post-mortem" in rep_out
        saved_files = list(report_dir.glob("*-orders-nosuchmethoderror-post-mortem.md"))
        assert len(saved_files) == 1
        md_content = saved_files[0].read_text(encoding="utf-8")
        assert "## Root Cause & Evidence" in md_content
        assert "## Fix" in md_content
        assert "Proposed remediation steps" in md_content
    finally:
        server.ctx.settings = orig_settings
        server.ctx.last_incident = orig_last


# ============================================================
# Test 13 (MCP boundary) + Test 14: Redaction through tool outputs
# ============================================================

def test_tool_outputs_mask_all_secrets_and_preserve_safe_terms(tmp_path: Path):
    orig = server.ctx.settings
    server.ctx.settings = Settings(
        allowed_roots=(tmp_path.resolve(), FIXTURES.resolve()),
        cache_dir=(tmp_path / "cache").resolve(),
        report_dir=(tmp_path / "reports").resolve(),
    )
    try:
        fn_redact = server.mcp._tool_manager.get_tool("triage_redact").fn
        secret_sample = (
            "at com.acme.PasswordEncoder.encode(PasswordEncoder.java:42)\n"
            "company=Acme shipping=ground\n"
            "jdbc:postgresql://db.host:5432/orders?user=admin&password=Secret99!\n"
            "Authorization: Bearer tok_super_secret\n"
            "card=4111-1111-1111-1111 aws=AKIAIOSFODNN7EXAMPLE\n"
        )
        red_out = fn_redact(text=secret_sample)
        assert "PasswordEncoder.java:42" in red_out
        assert "company=Acme" in red_out
        assert "shipping=ground" in red_out
        for leaked in ("Secret99!", "tok_super_secret", "4111-1111-1111-1111", "AKIAIOSFODNN7EXAMPLE"):
            assert leaked not in red_out

        # triage_classify on log fixture masks all secrets too
        fn_cls = server.mcp._tool_manager.get_tool("triage_classify").fn
        cls_out = asyncio.run(fn_cls(evidence=str(FIXTURES / "logs" / "spring_boot.log")))
        for leaked in ("DbSecret99!", "secretJwtTokenValue123456", "key_live_987654", "4111-1111-1111-1111"):
            assert leaked not in cls_out

        # Disallowed file path rejected at tool level
        fn_scan = server.mcp._tool_manager.get_tool("triage_scan_log").fn
        outside = Path(tmp_path.parent) / "nonexistent_outside.log"
        res_out = asyncio.run(fn_scan(evidence=str(outside)))
        assert "❌" in res_out
        assert "TRIAGE_ALLOWED_ROOTS" in res_out
    finally:
        server.ctx.settings = orig
