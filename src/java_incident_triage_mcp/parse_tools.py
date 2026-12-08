"""
CATEGORY 1 MCP tools: Parse & Group (stack traces, logs, log comparisons, thread dumps,
GC logs, and hs_err crash files).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Optional

import anyio
from mcp.types import ToolAnnotations

from java_incident_triage_mcp.hints import call, evidence_ref, plural
from java_incident_triage_mcp.evidence import load_evidence
from java_incident_triage_mcp.gclog import analyze_gc_log
from java_incident_triage_mcp.hserr import analyze_hs_err
from java_incident_triage_mcp.logs import (
    compare_windows,
    detect_bursts,
    extract_exception_groups,
    filter_log_window,
    parse_log_lines,
    parse_time_bound,
)
from java_incident_triage_mcp.safety import _clamp, _guarded
from java_incident_triage_mcp.stacktrace import StackAnalysis, parse_multiple_traces
from java_incident_triage_mcp.threaddump import analyze_thread_dumps

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from java_incident_triage_mcp.context import TriageContext

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def _merge_packages(ctx: "TriageContext", app_packages: str) -> tuple[str, ...]:
    if app_packages.strip():
        return tuple(p.strip().rstrip(".") for p in app_packages.split(",") if p.strip())
    return ctx.settings.app_packages


def _optional_catalog_match(analysis: Optional[StackAnalysis], raw_text: str) -> list[tuple[str, str, str]]:
    """Best-effort catalogue lookup once catalog module is installed (Phase 3+)."""
    try:
        from java_incident_triage_mcp.catalog import Signals, match_rules
    except ImportError:
        return []
    sig = Signals.from_stack(analysis=analysis, raw_text=raw_text)
    matches = match_rules(sig)
    return [(m.rule.id, m.rule.title, m.confidence) for m in matches[:3]]


def _resolve_rule_for_log(analysis: StackAnalysis, raw_text: str) -> tuple[str, str]:
    hits = _optional_catalog_match(analysis, raw_text)
    if hits:
        return hits[0][0], hits[0][1]
    return "", ""


def _fmt_ts(ts: Optional[datetime]) -> str:
    if ts is None:
        return "-"
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def register_parse_tools(mcp: "FastMCP", ctx: "TriageContext") -> None:
    """Register Category 1 (Parse & Group) tools."""

    # ============================================================
    # CATEGORY 1: Parse & Group (6 tools)
    # ============================================================

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_parse_stack(stack_trace: str, app_packages: str = "") -> str:
        """Parse one or more Java stack traces, reconstruct elided frames, detect cycles/helpful NPEs, and rank app frames.

        Accepts pasted text or a file path inside TRIAGE_ALLOWED_ROOTS (.log/.txt/.out/.gz).
        Does not need a repository or JDK.

        Args:
            stack_trace: Pasted stack trace text or path to a file inside TRIAGE_ALLOWED_ROOTS.
            app_packages: Optional comma-separated package prefixes treated as first-party code (overrides TRIAGE_APP_PACKAGES).
        """
        def _work() -> str:
            ev = load_evidence(stack_trace, ctx)
            pkgs = _merge_packages(ctx, app_packages)
            analyses = parse_multiple_traces(ev.text, app_packages=pkgs)
            if not analyses:
                return (
                    f"{ev.note}\n\n"
                    "⚠️ No Java exception or stack frames found in the supplied text.\n\n"
                    "Next\n"
                    f"  1. If this is an application log: {call('triage_scan_log', evidence=evidence_ref(ev.source))}\n"
                    "  2. If it is a thread dump or GC log, call triage_thread_dump or triage_gc_log."
                )

            # Group identical traces by (thrown, root, top app frame)
            grouped: dict[tuple[str, str, str], list[StackAnalysis]] = {}
            for a in analyses:
                root_cls = a.root.exc_class if a.root else ""
                thrown_cls = a.thrown.exc_class if a.thrown else ""
                rcf = a.root_cause_frame()
                key = (thrown_cls, root_cls, rcf.location if rcf else "")
                grouped.setdefault(key, []).append(a)

            shown = list(grouped.values())[:10]
            lines = [
                ev.note,
                f"🧭 Parsed {plural(len(analyses), 'trace')} ({len(grouped)} distinct)"
                + (" — showing first 10 distinct" if len(grouped) > 10 else ""),
            ]

            for idx, group in enumerate(shown, start=1):
                a = group[0]
                root = a.root
                rcf = a.root_cause_frame()
                lines.append(f"\n[{idx}] Trace group (count={len(group)})")
                lines.append(a.format_chain())
                if root:
                    lines.append(f"  Root cause: {root.exc_class}" + (f": {root.message}" if root.message else ""))
                if rcf:
                    lines.append(f"  Root-cause frame: {rcf.fq_method}({rcf.file_name}:{rcf.line}) [{rcf.kind}]")
                else:
                    lines.append("  Root-cause frame: (no application frame with line number)")

                if a.helpful_npe:
                    npe = a.helpful_npe
                    msg = f"  Helpful NPE null expression: '{npe.null_expression}'"
                    if npe.missing_debug_info:
                        msg += " ⚠️ (<localN> placeholder: class compiled without `-g` debug info)"
                    lines.append(msg)

                if a.cycle:
                    cyc = a.cycle
                    lines.append(f"  Recursion cycle: length {cyc.cycle_length} repeating {cyc.repeats}+ times:")
                    for fr in cyc.frames[:10]:
                        lines.append(f"    • {fr.fq_method}({fr.file_name}:{fr.line}) [{fr.kind}]")

                cands = a.candidates(5)
                if cands:
                    lines.append("  Top 5 candidate frames:")
                    for c_idx, cand in enumerate(cands, start=1):
                        lines.append(
                            f"    {c_idx}. {cand.frame.fq_method}({cand.frame.file_name}:{cand.frame.line}) "
                            f"[{cand.link_kind}: {cand.exc_class}]"
                        )

                matches = _optional_catalog_match(a, ev.text)
                if matches:
                    lines.append("  Matching catalogue rules (top 3):")
                    for rid, rtitle, conf in matches:
                        lines.append(f"    • {rid}  {rtitle} ({conf})")

            ref = evidence_ref(ev.source)
            lines.extend([
                "",
                "Next",
                "  1. " + call("triage_classify", evidence=ref) + " — rule diagnosis with confirm/refute steps",
                "  2. " + call("triage_map_source", stack_trace=ref, repo_path=None) + " — the root-cause lines in git",
                "  3. " + call("triage_incident", evidence=ref, repo_path=None) + " — code, blame and suspect commits in one call",
            ])
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_scan_log(
        evidence: str,
        since: str = "",
        until: str = "",
        app_packages: str = "",
        max_groups: int = 15,
        offset: int = 0,
    ) -> str:
        """Scan an application log, group exceptions by fingerprint, and detect traffic bursts.

        Supports Logback/Spring Boot, Log4j2, JUL (`catalina.out`), WebLogic, WebSphere/Liberty,
        and JSON lines (ignores access logs). Relative `since`/`until` (`30m`, `2h`, `1d`) are measured
        from the newest timestamp in the file. Reads inline text or a file (including `.gz`) inside
        TRIAGE_ALLOWED_ROOTS up to TRIAGE_MAX_FILE_MB.

        Args:
            evidence: Log text or file path inside TRIAGE_ALLOWED_ROOTS.
            since: Optional start bound (ISO timestamp or relative like '30m', '2h', '1d').
            until: Optional end bound (ISO timestamp or relative like '10m').
            app_packages: Optional comma-separated package prefixes for app-frame detection.
            max_groups: Maximum distinct exception groups to list (default 15, range 1-100).
            offset: Group pagination offset (default 0).
        """
        def _work() -> str:
            ev = load_evidence(evidence, ctx)
            pkgs = _merge_packages(ctx, app_packages)
            cap = _clamp(max_groups, 1, 100, 15)
            off = _clamp(offset, 0, 10_000, 0)

            parsed_lines = parse_log_lines(ev.text)
            windowed, w_start, w_end = filter_log_window(parsed_lines, since=since, until=until)
            groups = extract_exception_groups(
                windowed,
                app_packages=pkgs,
                rule_resolver=_resolve_rule_for_log,
            )
            bursts = detect_bursts(groups, w_start, w_end)

            lines = [ev.note]
            if w_start and w_end:
                lines.append(
                    f"🧭 Log window: {_fmt_ts(w_start)} -> {_fmt_ts(w_end)} | "
                    f"{len(windowed):,} lines | {len(groups)} distinct exception group(s)"
                )
            else:
                lines.append(f"🧭 Log scan: {len(windowed):,} lines | {len(groups)} distinct exception group(s)")

            if not groups:
                lines.append("\nℹ️ No multi-line Java exceptions or stack traces found in this window.")
                lines.extend([
                    "",
                    "Next",
                    "  1. Widen `since`/`until` or pass raw text to triage_classify.",
                ])
                return "\n".join(lines)

            slice_groups = groups[off : off + cap]
            lines.append(
                f"\nGroups (showing {off + 1}-{off + len(slice_groups)} of {len(groups)}; "
                f"use max_groups=/offset= to page):"
            )
            lines.append(
                f"  {'#':<3} {'count':>6} {'first':<19} {'last':<19} {'pk/m':>5} {'thr':>4} {'rule':<10} fingerprint"
            )
            for idx, g in enumerate(slice_groups, start=off + 1):
                lines.append(
                    f"  {idx:<3} {g.count:>6} {_fmt_ts(g.first_seen):<19} {_fmt_ts(g.last_seen):<19} "
                    f"{g.peak_per_minute:>5} {g.distinct_threads:>4} {(g.rule_id or '-'):<10} "
                    f"{g.root_class} @ {g.first_app_frame or '?'} ({g.normalized_message[:60]})"
                )

            lines.append("\nTop 3 representative traces:")
            for idx, g in enumerate(slice_groups[:3], start=off + 1):
                lines.append(
                    f"\n--- Group #{idx}: {g.root_class} (count={g.count}, threads={g.distinct_threads}, "
                    f"peak/min={g.peak_per_minute}) ---"
                )
                lines.extend("  " + ln for ln in g.sample_lines[:15])

            if bursts:
                lines.append("\n⚠️ Bursts (>=5x median/min and >=10 events):")
                for b in bursts[:10]:
                    lines.append(
                        f"  • {b.minute.strftime('%Y-%m-%d %H:%M')}: {b.count} events of {b.root_class} (median {b.median:.1f}/min)"
                    )

            ref = evidence_ref(ev.source)
            lines.extend([
                "",
                "Next",
                "  1. " + call("triage_classify", evidence=ref) + " — full diagnosis of the top failure",
                "  2. " + call("triage_compare_logs", before=ref, split_at=None) + " — if failures started after a release",
                "  3. " + call("triage_incident", evidence=ref, repo_path=None) + " — map the top trace to git commits",
            ])
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_compare_logs(
        before: str,
        after: str = "",
        split_at: str = "",
        app_packages: str = "",
    ) -> str:
        """Compare exception groups before and after a deployment or incident trigger.

        Pass two log inputs (`before` and `after`), or one log file in `before` together with a
        `split_at` ISO timestamp to split a single log around deploy time.

        Args:
            before: Baseline log text/file path (or full log when `split_at` is set).
            after: Post-change log text/file path (leave empty when using `split_at`).
            split_at: ISO timestamp (e.g. '2026-12-08T10:10:00') to split `before` into pre/post windows.
            app_packages: Optional comma-separated package prefixes.
        """
        def _work() -> str:
            if not after.strip() and not split_at.strip():
                return "❌ Provide either `after` (second log/path) or `split_at` (ISO timestamp) to compare windows."

            ev_before = load_evidence(before, ctx)
            pkgs = _merge_packages(ctx, app_packages)
            lines_before = parse_log_lines(ev_before.text)

            if split_at.strip() and not after.strip():
                dated = [l.ts for l in lines_before if l.ts is not None]
                tz = dated[0].tzinfo if dated and dated[0].tzinfo else timezone.utc
                anchor = max(dated) if dated else None
                cutoff = parse_time_bound(split_at, anchor, default_tz=tz)
                if cutoff is None:
                    return f"❌ Could not parse `split_at` timestamp: {split_at!r}. Expected ISO format like '2026-12-08T10:15:00'."
                pre = [l for l in lines_before if not l.is_access_log and l.ts is not None and l.ts < cutoff]
                post = [l for l in lines_before if not l.is_access_log and l.ts is not None and l.ts >= cutoff]
                hdr = f"🧭 Compare before vs after {cutoff.isoformat()} (pre: {len(pre):,} lines, post: {len(post):,} lines)"
            else:
                ev_after = load_evidence(after, ctx)
                pre = [l for l in lines_before if not l.is_access_log]
                post = [l for l in parse_log_lines(ev_after.text) if not l.is_access_log]
                hdr = f"🧭 Compare before ({len(pre):,} lines) vs after ({len(post):,} lines)"

            cmp = compare_windows(pre, post, app_packages=pkgs, rule_resolver=_resolve_rule_for_log)
            lines = [ev_before.note, hdr]

            lines.append(f"\n🆕 New exceptions in `after` ({len(cmp.new_groups)}):")
            if cmp.new_groups:
                for g in cmp.new_groups[:15]:
                    lines.append(f"  • count={g.count} | {g.root_class} @ {g.first_app_frame or '?'} | {g.normalized_message}")
            else:
                lines.append("  (none)")

            lines.append(f"\n📈 Grew >=3x ({len(cmp.grew_groups)}):")
            if cmp.grew_groups:
                for ag, b_cnt, factor in cmp.grew_groups[:15]:
                    lines.append(
                        f"  • {b_cnt} -> {ag.count} ({factor:.1f}x) | {ag.root_class} @ {ag.first_app_frame or '?'}"
                    )
            else:
                lines.append("  (none)")

            lines.append(f"\n✅ Disappeared since `before` ({len(cmp.gone_groups)}):")
            if cmp.gone_groups:
                for g in cmp.gone_groups[:10]:
                    lines.append(f"  • was {g.count} | {g.root_class} @ {g.first_app_frame or '?'}")
            else:
                lines.append("  (none)")

            lines.extend([
                "",
                "Next",
                "  1. " + call("triage_incident", evidence=None, repo_path=None, deployed_ref=None)
                + " — on a new or grown failure's trace",
                "  2. " + call("triage_suspect_commits", repo_path=None, stack_trace=None) + " — commits between the deploys",
            ])
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_thread_dump(evidence: str, top_stacks: int = 10) -> str:
        """Analyze one or more HotSpot, OpenJ9 javacore, or JDK 21+ JSON thread dumps.

        Detects Java-level and monitor deadlocks, blocked lock contention (owner + waiters),
        pool saturation, identical-stack clusters, virtual thread counts/pinning, and threads
        stuck with the same stack across consecutive dumps.

        Args:
            evidence: Thread dump text or file path inside TRIAGE_ALLOWED_ROOTS (.txt/.log/.out/.gz/.json).
            top_stacks: Max identical-stack clusters to show (default 10, range 1-30).
        """
        def _work() -> str:
            ev = load_evidence(evidence, ctx)
            cap = _clamp(top_stacks, 1, 30, 10)
            analysis = analyze_thread_dumps(ev.text, top_stacks=cap, app_packages=ctx.settings.app_packages)
            body = analysis.format(top_stacks=cap)
            lines = [
                ev.note,
                body,
                "",
                "Next",
                "  1. " + call("triage_map_source", stack_trace=None, repo_path=None)
                + " — paste a lock owner's or stuck thread's stack",
                "  2. Live follow-up (appserver-mcp): call jvm_hot_threads or appserver_datasources if pool threads are blocked on DB/HTTP.",
            ]
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_gc_log(evidence: str) -> str:
        """Analyze a JDK 8 (-XX:+PrintGCDetails) or JDK 9+ unified (-Xlog:gc*) GC log.

        Reports p50/p95/p99/max pause stats, GC CPU overhead %, full GCs and causes,
        back-to-back full GC thrashing, G1 To-space exhaustion, ZGC allocation stalls,
        Shenandoah degenerated pauses, Metaspace trend, and post-GC heap slope (>=5 points).

        Args:
            evidence: GC log text or file path inside TRIAGE_ALLOWED_ROOTS.
        """
        def _work() -> str:
            ev = load_evidence(evidence, ctx)
            analysis = analyze_gc_log(ev.text)
            lines = [
                ev.note,
                analysis.format(),
                "",
                "Next",
                "  1. Live follow-up (appserver-mcp): call jvm_heap_summary and jvm_class_histogram to see live dominators.",
                "  2. Live follow-up (appserver-mcp): call jvm_flags to verify -Xmx, MetaspaceSize, and collector flags.",
            ]
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_hs_err(evidence: str) -> str:
        """Parse and classify a HotSpot fatal crash log (`hs_err_pid*.log`).

        Identifies native memory allocation failures (mmap/malloc), crashing native libraries (`C`),
        VM internal crashes (`V`), or JIT-compiled method crashes (`J` with CompileCommand exclude hint).

        Args:
            evidence: `hs_err_pid*.log` contents or file path inside TRIAGE_ALLOWED_ROOTS.
        """
        def _work() -> str:
            ev = load_evidence(evidence, ctx)
            analysis = analyze_hs_err(ev.text)
            lines = [
                ev.note,
                analysis.format(),
                "",
                "Next",
                "  1. " + call("triage_classify", evidence=evidence_ref(ev.source)) + " — the rule with confirm/refute checks",
                "  2. Live follow-up (appserver-mcp): call jvm_native_memory and jvm_flags to inspect host/container headroom.",
            ]
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)
