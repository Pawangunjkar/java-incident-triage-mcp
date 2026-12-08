"""
Phase 2 tests (items 3-7): stack traces, multi-format logs, thread dumps, GC logs,
hs_err crash files, evidence auto-detection, and Category 1 tools.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from java_incident_triage_mcp import server  # noqa: E402
from java_incident_triage_mcp.context import Settings, TriageContext  # noqa: E402
from java_incident_triage_mcp.evidence import detect_evidence_type  # noqa: E402
from java_incident_triage_mcp.gclog import analyze_gc_log  # noqa: E402
from java_incident_triage_mcp.hserr import analyze_hs_err  # noqa: E402
from java_incident_triage_mcp.logs import (  # noqa: E402
    compare_windows,
    detect_bursts,
    extract_exception_groups,
    filter_log_window,
    parse_log_lines,
    parse_log_timestamp,
)
from java_incident_triage_mcp.stacktrace import parse_multiple_traces, parse_stack_trace  # noqa: E402
from java_incident_triage_mcp.threaddump import analyze_thread_dumps  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _with_fixtures_allowed(tmp_path: Path):
    orig = server.ctx.settings
    server.ctx.settings = Settings(
        allowed_roots=(FIXTURES.resolve(), tmp_path.resolve()),
        cache_dir=(tmp_path / "cache").resolve(),
        report_dir=(tmp_path / "reports").resolve(),
    )
    return orig


# ============================================================
# Test 3: Stack trace reconstruction, generated frames, cycle, helpful NPE
# ============================================================

def test_stacktrace_elided_reconstruction_generated_skip_and_helpful_npe():
    raw = (FIXTURES / "stacks" / "npe_helpful.txt").read_text(encoding="utf-8")
    a = parse_stack_trace(raw)

    assert a.thrown.exc_class == "org.springframework.web.util.NestedServletException"
    assert a.root.exc_class == "java.lang.NullPointerException"
    assert [l.kind for l in a.chain] == ["thrown", "caused_by", "caused_by", "suppressed"]

    # ... 4 more reconstructed from enclosing link into root NPE
    assert a.chain[2].omitted == 4
    assert len(a.chain[2].frames) > a.chain[2].raw_frame_count

    rcf = a.root_cause_frame()
    assert rcf is not None
    assert rcf.location == "com.acme.service.PricingService:42"
    assert a.helpful_npe is not None
    assert a.helpful_npe.null_expression == "customer"
    assert not a.helpful_npe.missing_debug_info

    # CGLIB proxy and Native Method skipped
    locs = [c.location for c in a.candidates(10)]
    assert not any("CGLIB" in loc or "Native" in loc for loc in locs)
    # Suppressed frame ranked after non-suppressed frames
    assert locs[-1] == "com.acme.io.AuditWriter:19"

    # Multi-trace + <local4> missing debug info
    raw_local = (FIXTURES / "stacks" / "npe_local_missing_debug.txt").read_text(encoding="utf-8")
    a_local = parse_stack_trace(raw_local)
    assert a_local.helpful_npe is not None
    assert a_local.helpful_npe.null_expression == "<local4>"
    assert a_local.helpful_npe.missing_debug_info is True

    combined = raw + "\n\n" + raw_local
    multi = parse_multiple_traces(combined)
    assert len(multi) == 2


def test_stackoverflow_recursion_cycle_length_3():
    raw = (FIXTURES / "stacks" / "stackoverflow_cycle.txt").read_text(encoding="utf-8")
    a = parse_stack_trace(raw)
    assert a.cycle is not None
    assert a.cycle.cycle_length == 3
    assert a.cycle.repeats == 6
    assert len(a.cycle.app_frames) == 3


# ============================================================
# Test 4: Log formats, timestamps, grouping, bursts, compare, relative since
# ============================================================

def test_all_log_formats_parse_timestamps():
    for fname in (
        "spring_boot.log",
        "catalina.out",
        "ecs_json.log",
        "weblogic.log",
        "websphere_systemout.log",
        "liberty_messages.log",
        "log4j2.log",
    ):
        raw = (FIXTURES / "logs" / fname).read_text(encoding="utf-8")
        lines = parse_log_lines(raw)
        assert any(l.ts is not None for l in lines), f"No timestamp parsed in {fname}"

    # Tomcat access log must be ignored
    access_line = '127.0.0.1 - - [08/Dec/2026:10:07:30 +0530] "GET /api/orders/500 HTTP/1.1" 500 245'
    assert parse_log_timestamp(access_line) is None


def test_log_grouping_bursts_relative_since_and_compare():
    raw = (FIXTURES / "logs" / "spring_boot.log").read_text(encoding="utf-8")
    lines = parse_log_lines(raw)
    all_window, w_start, w_end = filter_log_window(lines)
    groups = extract_exception_groups(all_window, app_packages=("com.acme",))

    by_cls = {g.root_class: g for g in groups}
    assert "java.lang.NullPointerException" in by_cls
    # 2 baseline + 10 burst orders differing only in numeric id merge into 1 group of count 12
    assert by_cls["java.lang.NullPointerException"].count == 12
    assert "java.lang.NoSuchMethodError" in by_cls
    assert "java.sql.SQLTransientConnectionException" in by_cls

    bursts = detect_bursts(groups, w_start, w_end)
    assert len(bursts) == 1
    assert bursts[0].count == 10
    assert bursts[0].root_class == "java.lang.NullPointerException"

    # Relative since='2m' measured from newest timestamp 10:15:45 excludes 10:10:01 NoSuchMethodError
    recent, _, _ = filter_log_window(lines, since="2m")
    recent_groups = extract_exception_groups(recent, app_packages=("com.acme",))
    assert "java.lang.NoSuchMethodError" not in {g.root_class for g in recent_groups}
    assert "java.lang.NullPointerException" in {g.root_class for g in recent_groups}

    # Compare before/after around 10:09:30 -> NoSuchMethodError and SQLTransientConnectionException are new
    pre = [l for l in all_window if l.ts is not None and l.ts.minute < 10]
    post = [l for l in all_window if l.ts is not None and l.ts.minute >= 10]
    cmp = compare_windows(pre, post, app_packages=("com.acme",))
    new_cls = {g.root_class for g in cmp.new_groups}
    assert "java.lang.NoSuchMethodError" in new_cls
    assert "java.sql.SQLTransientConnectionException" in new_cls
    # NPE grew from 2 to 10 (5x >= 3x)
    assert any(ag.root_class == "java.lang.NullPointerException" and factor >= 3.0 for ag, _, factor in cmp.grew_groups)


# ============================================================
# Test 5: Thread dumps (deadlock, 40 waiters, stuck across 3 dumps, OpenJ9, JSON virtual)
# ============================================================

def test_thread_dumps_all_variants():
    dl_raw = (FIXTURES / "threaddumps" / "hotspot_deadlock.txt").read_text(encoding="utf-8")
    dl = analyze_thread_dumps(dl_raw)
    assert len(dl.deadlocks) == 1

    c40_raw = (FIXTURES / "threaddumps" / "hotspot_contention_40.txt").read_text(encoding="utf-8")
    c40 = analyze_thread_dumps(c40_raw)
    assert c40.contention
    assert c40.contention[0]["waiters_count"] == 40
    assert c40.contention[0]["owner"] == "cache-refresher-1"

    stuck_raw = (FIXTURES / "threaddumps" / "hotspot_stuck_3dumps.txt").read_text(encoding="utf-8")
    stuck = analyze_thread_dumps(stuck_raw)
    assert stuck.dump_count == 3
    stuck_names = {s.name for s in stuck.stuck_threads}
    assert stuck_names == {"http-nio-8080-exec-1", "http-nio-8080-exec-2"}  # exec-3 is idle in LinkedBlockingQueue.take

    j9_raw = (FIXTURES / "threaddumps" / "openj9_javacore.txt").read_text(encoding="utf-8")
    j9 = analyze_thread_dumps(j9_raw)
    assert j9.vendor == "openj9"
    assert len(j9.deadlocks) == 1

    v_raw = (FIXTURES / "threaddumps" / "jdk21_virtual.json").read_text(encoding="utf-8")
    v = analyze_thread_dumps(v_raw)
    assert v.vendor == "json-jdk21"
    assert v.virtual_thread_count == 3
    assert v.pinned_virtual_count == 1
    assert any(cnt == 2 for _, cnt in v.virtual_top_frames)


# ============================================================
# Test 6: GC logs (percentiles, full GC thrash, slope within 10%, <5 points guard)
# ============================================================

def test_gc_log_formats_percentiles_thrash_and_leak_slope():
    g1_8 = analyze_gc_log((FIXTURES / "gc" / "jdk8_g1.log").read_text(encoding="utf-8"))
    assert g1_8.format_detected == "jdk8"
    assert g1_8.to_space_exhausted_count == 1
    assert g1_8.humongous_count == 1
    # Fewer than 5 post-GC points -> never calls a leak
    assert g1_8.heap_slope_mb_per_hour is None
    assert "leak" not in g1_8.verdict.lower()

    short_rising = analyze_gc_log(
        "[1.0s][info][gc] GC(1) Pause Young (Normal) 500M->100M(2048M) 10ms\n"
        "[2.0s][info][gc] GC(2) Pause Young (Normal) 600M->200M(2048M) 10ms\n"
        "[3.0s][info][gc] GC(3) Pause Young (Normal) 700M->300M(2048M) 10ms\n"
        "[4.0s][info][gc] GC(4) Pause Young (Normal) 800M->400M(2048M) 10ms\n"
    )
    assert short_rising.heap_slope_mb_per_hour is None
    assert "fewer than 5" in short_rising.verdict.lower()

    thrash = analyze_gc_log((FIXTURES / "gc" / "jdk8_parallel_thrash.log").read_text(encoding="utf-8"))
    assert thrash.full_gc_count == 3
    assert thrash.back_to_back_full_gcs >= 1
    assert "thrashing" in thrash.verdict.lower()

    leak = analyze_gc_log((FIXTURES / "gc" / "jdk17_g1_leak.log").read_text(encoding="utf-8"))
    assert leak.format_detected == "unified"
    assert leak.heap_slope_mb_per_hour is not None
    # Post-GC rises 100 MB every 3600s -> slope must be within 10% of +100.0 MB/h
    assert abs(leak.heap_slope_mb_per_hour - 100.0) <= 10.0
    assert "Likely leak" in leak.verdict
    assert leak.stats_by_type[0].p50_ms == 45.0

    zgc = analyze_gc_log((FIXTURES / "gc" / "jdk21_zgc_stalls.log").read_text(encoding="utf-8"))
    assert zgc.collector == "ZGC"
    assert zgc.allocation_stall_count == 2

    shen = analyze_gc_log((FIXTURES / "gc" / "shenandoah_degenerated.log").read_text(encoding="utf-8"))
    assert shen.degenerated_pause_count == 1
    assert shen.full_gc_count == 1


# ============================================================
# Test 7: hs_err crash files + auto-detection + Category 1 tools
# ============================================================

def test_hs_err_and_evidence_autodetection_and_parse_tools(tmp_path: Path):
    oom = analyze_hs_err((FIXTURES / "hserr" / "hs_err_native_oom.log").read_text(encoding="utf-8"))
    assert oom.rule_id == "CRASH-001"
    assert oom.native_oom_alloc == "mmap"

    lib = analyze_hs_err((FIXTURES / "hserr" / "hs_err_native_lib.log").read_text(encoding="utf-8"))
    assert lib.rule_id == "CRASH-002"
    assert lib.frame_type == "C"
    assert "libnative.so" in lib.frame_library

    jit = analyze_hs_err((FIXTURES / "hserr" / "hs_err_jit.log").read_text(encoding="utf-8"))
    assert jit.rule_id == "CRASH-004"
    assert jit.frame_type == "J"
    assert "CompileCommand=exclude,com.acme.hot.PricingEngine::compute" in "\n".join(jit.next_steps)

    # Auto-detection order (section 12)
    assert detect_evidence_type((FIXTURES / "hserr" / "hs_err_native_lib.log").read_text(encoding="utf-8")) == "hs_err"
    assert detect_evidence_type((FIXTURES / "threaddumps" / "hotspot_deadlock.txt").read_text(encoding="utf-8")) == "thread_dump"
    assert detect_evidence_type((FIXTURES / "threaddumps" / "jdk21_virtual.json").read_text(encoding="utf-8")) == "thread_dump"
    assert detect_evidence_type((FIXTURES / "gc" / "jdk17_g1_leak.log").read_text(encoding="utf-8")) == "gc_log"
    assert detect_evidence_type((FIXTURES / "logs" / "spring_boot.log").read_text(encoding="utf-8")) == "log"
    assert detect_evidence_type((FIXTURES / "stacks" / "npe_helpful.txt").read_text(encoding="utf-8")) == "stack_trace"

    # Category 1 MCP tools run cleanly with provenance + Next + secret redaction
    orig = _with_fixtures_allowed(tmp_path)
    try:
        fn_parse = server.mcp._tool_manager.get_tool("triage_parse_stack").fn
        out1 = asyncio.run(fn_parse(stack_trace=str(FIXTURES / "stacks" / "npe_helpful.txt")))
        assert "PricingService.java:42" in out1
        assert "Next" in out1

        fn_scan = server.mcp._tool_manager.get_tool("triage_scan_log").fn
        out2 = asyncio.run(fn_scan(evidence=str(FIXTURES / "logs" / "spring_boot.log.gz")))
        assert "NullPointerException" in out2
        assert "Bursts" in out2
        assert "DbSecret99!" not in out2
        assert "secretJwtTokenValue123456" not in out2
        assert "4111-1111-1111-1111" not in out2

        fn_cmp = server.mcp._tool_manager.get_tool("triage_compare_logs").fn
        out3 = asyncio.run(fn_cmp(before=str(FIXTURES / "logs" / "spring_boot.log"), split_at="2026-12-08T10:09:30+05:30"))
        assert "NoSuchMethodError" in out3

        fn_td = server.mcp._tool_manager.get_tool("triage_thread_dump").fn
        out4 = asyncio.run(fn_td(evidence=str(FIXTURES / "threaddumps" / "hotspot_contention_40.txt")))
        assert "40 thread(s) waiting" in out4

        fn_gc = server.mcp._tool_manager.get_tool("triage_gc_log").fn
        out5 = asyncio.run(fn_gc(evidence=str(FIXTURES / "gc" / "jdk17_g1_leak.log")))
        assert "Likely leak" in out5

        fn_hs = server.mcp._tool_manager.get_tool("triage_hs_err").fn
        out6 = asyncio.run(fn_hs(evidence=str(FIXTURES / "hserr" / "hs_err_native_oom.log")))
        assert "TopSecret123" not in out6
        assert "CRASH-001" in out6
    finally:
        server.ctx.settings = orig
