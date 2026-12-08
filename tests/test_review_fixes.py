"""
Regression tests from evidence produced by a real JVM (JDK 25), not hand-written fixtures.

- jdk25_g1_untagged_warmup.log: `-Xlog:gc:file=...:time,uptime` (no `[info][gc]` tags), 14 young GCs in 6.8 s.
- jdk25_real_deadlock_2dumps.txt: two `jstack` dumps of a two-lock deadlock with six request threads blocked.
- eiie_then_could_not_init.log: ExceptionInInitializerError, then NoClassDefFoundError "Could not initialize class".

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from java_incident_triage_mcp import server  # noqa: E402
from java_incident_triage_mcp.context import Settings  # noqa: E402
from java_incident_triage_mcp.evidence import detect_evidence_type  # noqa: E402
from java_incident_triage_mcp.gclog import analyze_gc_log, is_unified_gc_line  # noqa: E402
from java_incident_triage_mcp.hints import call, clip, plural  # noqa: E402
from java_incident_triage_mcp.threaddump import analyze_thread_dumps  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
GC_UNTAGGED = FIXTURES / "gc" / "jdk25_g1_untagged_warmup.log"
DUMPS = FIXTURES / "threaddumps" / "jdk25_real_deadlock_2dumps.txt"
EIIE_LOG = FIXTURES / "logs" / "eiie_then_could_not_init.log"

# A Next line must never hand the agent a value it could pass through unchanged.
PLACEHOLDER = re.compile(r"=\.\.\.|='\.\.\.'|evidence='evidence'")


@pytest.fixture
def tools(tmp_path: Path):
    orig = server.ctx.settings
    server.ctx.settings = Settings(
        allowed_roots=(tmp_path.resolve(), FIXTURES.resolve()),
        cache_dir=(tmp_path / "cache").resolve(),
        report_dir=(tmp_path / "reports").resolve(),
    )
    server.ctx.source_indexes.clear()

    def run(name: str, **args) -> str:
        return asyncio.run(server.mcp._tool_manager.get_tool(name).fn(**args))

    try:
        yield run
    finally:
        server.ctx.settings = orig


# ---------------------------------------------------------------- GC logs
@pytest.mark.parametrize(
    "line",
    [
        "[2026-12-08T22:29:40.084+0530][0.127s] GC(0) Pause Young (Normal) (G1 Evacuation Pause) 48M->3M(508M) 1.876ms",
        "[0.127s] GC(0) Pause Young (Normal) (G1 Evacuation Pause) 48M->3M(508M) 1.876ms",
        "[0.127s][info][gc] GC(0) Pause Young (Normal) (G1 Evacuation Pause) 48M->3M(508M) 1.876ms",
        "[2026-12-08T22:29:39.966+0530][0.010s] Using G1",
    ],
)
def test_unified_gc_lines_parse_with_any_decorators(line: str):
    assert is_unified_gc_line(line)


def test_untagged_unified_gc_log_is_detected_and_parsed():
    raw = GC_UNTAGGED.read_text(encoding="utf-8")
    assert detect_evidence_type(raw) == "gc_log"
    a = analyze_gc_log(raw)
    assert a.collector == "G1"
    assert len(a.events) == 14


def test_short_gc_window_is_not_called_a_leak():
    a = analyze_gc_log(GC_UNTAGGED.read_text(encoding="utf-8"))
    assert a.leak_suspected is False
    assert "Likely leak" not in a.verdict
    assert "too short" in a.verdict
    assert "MB/h" not in a.format()  # no per-hour rate extrapolated from seconds


def test_long_rising_gc_log_is_still_a_leak():
    a = analyze_gc_log((FIXTURES / "gc" / "jdk17_g1_leak.log").read_text(encoding="utf-8"))
    assert a.leak_suspected is True
    assert "Likely leak" in a.verdict


# ---------------------------------------------------------------- thread dumps
def test_deadlock_reported_once_across_dumps():
    a = analyze_thread_dumps(DUMPS.read_text(encoding="utf-8"))
    assert len(a.deadlocks) == 1
    assert sorted(e["name"] for e in a.deadlocks[0].threads) == ["order-worker-1", "order-worker-2"]


def test_jvm_housekeeping_and_deadlocked_threads_are_not_listed_as_stuck():
    a = analyze_thread_dumps(DUMPS.read_text(encoding="utf-8"))
    stuck = {st.name for st in a.stuck_threads}
    assert "Reference Handler" not in stuck
    assert not stuck & {"order-worker-1", "order-worker-2"}  # already explained by the deadlock
    assert {f"http-nio-8080-exec-{i}" for i in range(6)} <= stuck


# ---------------------------------------------------------------- LINK-002
def test_link002_names_what_the_static_initializer_threw(tools):
    out = tools("triage_classify", evidence=str(EIIE_LOG))
    assert "LINK-002" in out
    assert "caused by java.lang.IllegalStateException: missing property pricing.url" in out
    assert "PricingConfig.<clinit>(PricingConfig.java:12)" in out
    # the matcher found the cause, so it must not ask the agent to go and search for it
    assert "Confirm: Search earlier" not in out
    assert "triage_which_jar" not in out  # jar checks do not help a static-initializer failure


def test_link002_without_the_first_failure_says_where_to_look(tools):
    later = EIIE_LOG.read_text(encoding="utf-8").split("10:00:05 ERROR [http-1] Failed\n", 1)[1]
    out = tools("triage_classify", evidence=later)
    assert "LINK-002" in out
    assert "search the log from the last restart" in out


# ---------------------------------------------------------------- Next lines
@pytest.mark.parametrize(
    "tool,args",
    [
        ("triage_parse_stack", {"stack_trace": str(FIXTURES / "stacks" / "nsme_jackson.txt")}),
        ("triage_parse_stack", {"stack_trace": (FIXTURES / "stacks" / "npe_helpful.txt").read_text(encoding="utf-8")}),
        ("triage_scan_log", {"evidence": str(FIXTURES / "logs" / "spring_boot.log")}),
        ("triage_classify", {"evidence": str(FIXTURES / "stacks" / "nsme_jackson.txt")}),
        ("triage_classify", {"evidence": "java.lang.IllegalStateException: order 42 already shipped\n\tat com.acme.A.b(A.java:1)\n"}),
        ("triage_thread_dump", {"evidence": str(DUMPS)}),
        ("triage_gc_log", {"evidence": str(GC_UNTAGGED)}),
        ("triage_hs_err", {"evidence": str(FIXTURES / "hserr" / "hs_err_native_oom.log")}),
        ("triage_incident", {"evidence": str(EIIE_LOG)}),
    ],
)
def test_next_lines_have_no_placeholder_values(tools, tool, args):
    out = tools(tool, **args)
    assert "Next" in out
    assert not PLACEHOLDER.search(out), out


def test_next_lines_repeat_the_evidence_path_when_one_was_given(tools):
    out = tools("triage_classify", evidence=str(FIXTURES / "stacks" / "nsme_jackson.txt"))
    assert "nsme_jackson.txt" in out.split("\nNext", 1)[1]


# ---------------------------------------------------------------- helpers
def test_call_hint_formatting():
    assert call("triage_which_jar", class_name="a.B", search_path=None) == (
        "triage_which_jar(class_name='a.B', search_path=<WAR, EAR, jar or lib folder>)"
    )
    # an optional argument the tool cannot know is left out rather than shown as required
    assert "deployed_ref" not in call("triage_blame", repo_path="r", file="f", line=3, deployed_ref=None)
    assert "deployed_ref='v1'" in call("triage_blame", repo_path="r", file="f", line=3, deployed_ref="v1")


def test_plural_and_clip():
    assert plural(1, "trace") == "1 trace"
    assert plural(2, "trace") == "2 traces"
    assert plural(0, "source file") == "0 source files"
    assert clip("short", 10) == "short"
    assert clip("a" * 40, 10) == "a" * 9 + "…"
