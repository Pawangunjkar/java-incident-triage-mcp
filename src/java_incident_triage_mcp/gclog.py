"""
GC log parser for JDK 8 (-XX:+PrintGCDetails -XX:+PrintGCDateStamps) and JDK 9+ unified
logging (-Xlog:gc*) across G1, Parallel, CMS, ZGC (generational and non-gen), and Shenandoah.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

_SIZE_UNIT = {
    "B": 1.0 / (1024 * 1024),
    "K": 1.0 / 1024,
    "M": 1.0,
    "G": 1024.0,
}

# Unified logging line prefix: [2026-12-08T10:00:01.123+0000][0.452s][info][gc...]
_UNIFIED_LINE_RE = re.compile(r"^(?:\[[^\]]+\])+\s*(.*)$")
_UNIFIED_UPTIME_RE = re.compile(r"\[(\d+(?:\.\d+)?)s\]")
_UNIFIED_DATE_RE = re.compile(r"\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]")
_UNIFIED_GC_ID_RE = re.compile(r"^GC\((\d+)\)\s+(.*)$")
# A unified-logging line without the [gc] tag: -Xlog:gc:file=gc.log:time / :uptime / :time,uptime
# write only the chosen decorators, so recognise the GC body after them instead.
_UNTAGGED_UNIFIED_RE = re.compile(
    r"^(?:\[[^\]]+\])+\s*(?:GC\(\d+\)\s|Using (?:G1|Parallel|Serial|The Z Garbage Collector|Shenandoah))"
)


def is_unified_gc_line(line: str) -> bool:
    """True for a JDK 9+ unified GC log line, with or without the [gc...] tag decoration."""
    return "[gc" in line or bool(_UNTAGGED_UNIFIED_RE.match(line))


def looks_like_unified_gc(raw: str, max_lines: int = 400) -> bool:
    """True when the text holds unified GC log lines (checks the first max_lines lines)."""
    return any(is_unified_gc_line(ln) for ln in (raw or "").splitlines()[:max_lines])

# Heap transition: 512M->128M(2048M) or 512M(25%)->128M(6%) or 524288K->128000K(2010112K)
_HEAP_TRANS_RE = re.compile(
    r"(\d+(?:\.\d+)?)([BKMG])(?:\([^)]*%\))?->(\d+(?:\.\d+)?)([BKMG])(?:\([^)]*%\))?(?:\((\d+(?:\.\d+)?)([BKMG])\))?"
)
_PAUSE_MS_RE = re.compile(r"(\d+(?:\.\d+)?)ms\s*$")
_PAUSE_SECS_RE = re.compile(r"(\d+(?:\.\d+)?)\s*secs\]")
_JDK8_TIME_RE = re.compile(r"^(?:(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{4}|Z)?):\s+)?(\d+(?:\.\d+)?):\s+\[(Full GC|GC[^:\]]*)\s*(.*)$")
_METASPACE_RE = re.compile(r"Metaspace:\s*(\d+(?:\.\d+)?)([BKMG])(?:\([^)]*\))?->(\d+(?:\.\d+)?)([BKMG])")


def _to_mb(val: str, unit: str) -> float:
    return float(val) * _SIZE_UNIT[unit.upper()]


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo)


@dataclass
class GCEvent:
    time_sec: float
    gc_type: str  # "young" | "mixed" | "full" | "concurrent" | "allocation_stall" | "degenerated"
    cause: str = ""
    before_mb: Optional[float] = None
    after_mb: Optional[float] = None
    total_mb: Optional[float] = None
    pause_ms: float = 0.0
    collector: str = ""
    gc_id: str = ""


@dataclass
class GCStatsByType:
    gc_type: str
    count: int
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    total_ms: float


@dataclass
class GCAnalysis:
    format_detected: str  # "jdk8" | "unified" | "unknown"
    collector: str
    events: list[GCEvent]
    stats_by_type: list[GCStatsByType]
    wall_seconds: float
    total_gc_ms: float
    gc_overhead_pct: float
    full_gc_count: int
    full_gc_causes: dict[str, int]
    back_to_back_full_gcs: int
    to_space_exhausted_count: int
    humongous_count: int
    allocation_stall_count: int
    degenerated_pause_count: int
    metaspace_start_mb: Optional[float]
    metaspace_end_mb: Optional[float]
    trend_points: int
    heap_slope_mb_per_hour: Optional[float]
    verdict: str
    leak_suspected: bool = False
    trend_span_s: float = 0.0

    def format(self) -> str:
        if not self.events:
            return "❌ No recognizable GC log events found."

        lines = [
            f"♻️ GC Log Analysis ({self.format_detected}, collector: {self.collector or 'auto'})",
            f"  • Events: {len(self.events)} over {_fmt_span(self.wall_seconds)}",
            f"  • Total GC pause time: {self.total_gc_ms:.1f} ms ({self.gc_overhead_pct:.2f}% of wall time)",
        ]

        if self.stats_by_type:
            lines.append("\nPause stats by phase (ms):")
            lines.append(f"  {'type':<18} {'count':>6} {'p50':>9} {'p95':>9} {'p99':>9} {'max':>9}")
            for st in self.stats_by_type:
                lines.append(
                    f"  {st.gc_type:<18} {st.count:>6} {st.p50_ms:>9.1f} {st.p95_ms:>9.1f} {st.p99_ms:>9.1f} {st.max_ms:>9.1f}"
                )

        if self.full_gc_count:
            causes = ", ".join(f"{k} ({v})" for k, v in sorted(self.full_gc_causes.items(), key=lambda kv: -kv[1]))
            lines.append(f"\n🔴 Full GCs: {self.full_gc_count} — causes: {causes}")
        if self.back_to_back_full_gcs:
            lines.append(
                f"⚠️ Back-to-back Full GCs (<10s apart, <10% reclaimed): {self.back_to_back_full_gcs} pair(s) (GC thrashing)"
            )
        if self.to_space_exhausted_count:
            lines.append(f"⚠️ G1 To-space exhausted / Evacuation Failure: {self.to_space_exhausted_count} event(s)")
        if self.humongous_count:
            lines.append(f"ℹ️ Humongous allocations triggered GC: {self.humongous_count} time(s)")
        if self.allocation_stall_count:
            lines.append(f"🔴 ZGC Allocation Stalls: {self.allocation_stall_count} event(s)")
        if self.degenerated_pause_count:
            lines.append(f"⚠️ Shenandoah Degenerated pauses: {self.degenerated_pause_count} event(s)")
        if self.metaspace_start_mb is not None and self.metaspace_end_mb is not None:
            delta = self.metaspace_end_mb - self.metaspace_start_mb
            lines.append(
                f"ℹ️ Metaspace occupancy: {self.metaspace_start_mb:.1f} MB -> {self.metaspace_end_mb:.1f} MB ({delta:+.1f} MB)"
            )
        if self.heap_slope_mb_per_hour is not None and self.trend_span_s >= MIN_LEAK_WINDOW_S:
            lines.append(
                f"ℹ️ Post-GC heap trend ({self.trend_points} points over {_fmt_span(self.trend_span_s)}): "
                f"{self.heap_slope_mb_per_hour:+.1f} MB/h"
            )
        elif self.heap_slope_mb_per_hour is not None:
            lines.append(
                f"ℹ️ Post-GC heap trend ({self.trend_points} points over {_fmt_span(self.trend_span_s)}): "
                "too short a window for a per-hour rate"
            )
        elif self.trend_points > 0:
            lines.append(f"ℹ️ Post-GC heap trend: insufficient data ({self.trend_points} points < 5 minimum)")

        lines.append(f"\nVerdict:\n  {self.verdict}")
        return "\n".join(lines)


MIN_LEAK_WINDOW_S = 1800


def _fmt_span(seconds: float) -> str:
    if seconds < 120:
        return f"{seconds:.1f} s"
    if seconds < 7200:
        return f"{seconds / 60:.0f} min"
    return f"{seconds / 3600:.1f} h"


def _linear_slope(xs: list[float], ys: list[float]) -> Optional[float]:
    n = len(xs)
    if n < 5:
        return None
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    den = sum((x - mx) ** 2 for x in xs)
    if den <= 1e-9:
        return None
    return num / den


def _extract_cause(text: str) -> str:
    parens = re.findall(r"\(([^()]+)\)", text)
    for p in parens:
        if p in ("young", "mixed", "Normal", "Concurrent Start", "Prepare Mixed", "Warmup"):
            continue
        if p.endswith("%") or p in ("B", "K", "M", "G"):
            continue
        if re.match(r"^\d+(?:\.\d+)?[BKMG]$", p):
            continue
        return p
    return ""


def _parse_unified_gc(raw: str) -> tuple[list[GCEvent], dict[str, int], Optional[float], Optional[float], str]:
    events: list[GCEvent] = []
    flags = {"to_space": 0, "humongous": 0, "stall": 0, "degenerated": 0}
    meta_start: Optional[float] = None
    meta_end: Optional[float] = None
    collector = ""

    t0_dt: Optional[datetime] = None
    last_time = 0.0
    zgc_pending: dict[str, GCEvent] = {}

    for line in raw.splitlines():
        if not is_unified_gc_line(line):
            continue
        um = _UNIFIED_UPTIME_RE.search(line)
        t_sec: Optional[float] = float(um.group(1)) if um else None
        if t_sec is None:
            dm = _UNIFIED_DATE_RE.search(line)
            if dm:
                try:
                    dt = datetime.fromisoformat(dm.group(1).replace("Z", "+00:00"))
                    if t0_dt is None:
                        t0_dt = dt
                    t_sec = (dt - t0_dt).total_seconds()
                except ValueError:
                    t_sec = last_time
        if t_sec is None:
            t_sec = last_time
        last_time = t_sec

        body = line.rsplit("]", 1)[-1].strip()
        if "Using G1" in body:
            collector = "G1"
        elif "Using The Z Garbage Collector" in body or "ZGC" in body or "Garbage Collection (" in body or "Major Collection" in body or "Minor Collection" in body:
            collector = collector or "ZGC"
        elif "Using Shenandoah" in body or "Pause Init Mark" in body or "Pause Degenerated" in body:
            collector = collector or "Shenandoah"
        elif "Using Parallel" in body:
            collector = "Parallel"

        if "to-space exhausted" in body.lower() or "evacuation failure" in body.lower():
            flags["to_space"] += 1
        if "humongous allocation" in body.lower():
            flags["humongous"] += 1
        if mm := _METASPACE_RE.search(body):
            after_m = _to_mb(mm.group(3), mm.group(4))
            if meta_start is None:
                meta_start = _to_mb(mm.group(1), mm.group(2))
            meta_end = after_m

        if "Allocation Stall" in body:
            flags["stall"] += 1
            pm = _PAUSE_MS_RE.search(body)
            pause = float(pm.group(1)) if pm else 0.0
            events.append(GCEvent(time_sec=t_sec, gc_type="allocation_stall", cause="Allocation Stall", pause_ms=pause, collector="ZGC"))
            continue

        gid = ""
        gm = _UNIFIED_GC_ID_RE.match(body)
        if gm:
            gid = gm.group(1)
            body = gm.group(2).strip()

        hm = _HEAP_TRANS_RE.search(body)
        pm = _PAUSE_MS_RE.search(body)
        pause = float(pm.group(1)) if pm else 0.0
        cause = _extract_cause(body)

        if body.startswith("Pause Full") or "Pause Full" in body:
            gtype = "full"
        elif "Degenerated GC" in body:
            flags["degenerated"] += 1
            gtype = "degenerated"
        elif "(Mixed)" in body:
            gtype = "mixed"
        elif body.startswith(("Pause Young", "Minor Collection")):
            gtype = "young"
        elif body.startswith(("Major Collection", "Garbage Collection")):
            gtype = "concurrent"
        elif body.startswith("Pause ") and pm:
            gtype = "concurrent"
        else:
            # ZGC multi-line phase pauses inside same GC(id)
            if gid and gid in zgc_pending and hm and not pm:
                zgc_pending[gid].before_mb = _to_mb(hm.group(1), hm.group(2))
                zgc_pending[gid].after_mb = _to_mb(hm.group(3), hm.group(4))
            continue

        if hm or pm:
            before_mb = _to_mb(hm.group(1), hm.group(2)) if hm else None
            after_mb = _to_mb(hm.group(3), hm.group(4)) if hm else None
            total_mb = _to_mb(hm.group(5), hm.group(6)) if (hm and hm.group(5)) else None
            ev = GCEvent(
                time_sec=t_sec,
                gc_type=gtype,
                cause=cause,
                before_mb=before_mb,
                after_mb=after_mb,
                total_mb=total_mb,
                pause_ms=pause,
                collector=collector,
                gc_id=gid,
            )
            events.append(ev)
            if gid and gtype == "concurrent":
                zgc_pending[gid] = ev

    return events, flags, meta_start, meta_end, collector


def _parse_jdk8_gc(raw: str) -> tuple[list[GCEvent], dict[str, int], Optional[float], Optional[float], str]:
    events: list[GCEvent] = []
    flags = {"to_space": 0, "humongous": 0, "stall": 0, "degenerated": 0}
    meta_start: Optional[float] = None
    meta_end: Optional[float] = None
    collector = ""

    cur_ev: Optional[GCEvent] = None
    for line in raw.splitlines():
        low_line = line.lower()
        if "to-space exhausted" in low_line or "evacuation failure" in low_line:
            flags["to_space"] += 1
        if "humongous allocation" in low_line:
            flags["humongous"] += 1
        if mm := _METASPACE_RE.search(line):
            if meta_start is None:
                meta_start = _to_mb(mm.group(1), mm.group(2))
            meta_end = _to_mb(mm.group(3), mm.group(4))

        if "G1 Evacuation Pause" in line or "[Eden:" in line:
            collector = "G1"
        elif "[PSYoungGen:" in line or "[ParOldGen:" in line:
            collector = collector or "Parallel"
        elif "[ParNew:" in line or "[CMS:" in line:
            collector = collector or "CMS"

        km = _JDK8_TIME_RE.match(line.strip())
        if km:
            t_sec = float(km.group(2))
            head = km.group(3)
            rest = km.group(4)
            is_full = "Full GC" in head
            is_mixed = "(mixed)" in line
            gtype = "full" if is_full else ("mixed" if is_mixed else "young")
            cause = _extract_cause(line)

            # Find overall heap transition (last Heap->Heap(Total) before secs)
            all_hm = list(_HEAP_TRANS_RE.finditer(rest))
            before_mb = after_mb = total_mb = None
            if all_hm:
                last_h = all_hm[-1]
                # Skip Metaspace if matched at end
                for cand in reversed(all_hm):
                    prefix_chunk = rest[max(0, cand.start() - 15) : cand.start()]
                    if "Metaspace:" not in prefix_chunk:
                        last_h = cand
                        break
                before_mb = _to_mb(last_h.group(1), last_h.group(2))
                after_mb = _to_mb(last_h.group(3), last_h.group(4))
                total_mb = _to_mb(last_h.group(5), last_h.group(6)) if last_h.group(5) else None

            sm = _PAUSE_SECS_RE.search(line)
            pause_ms = float(sm.group(1)) * 1000.0 if sm else 0.0
            cur_ev = GCEvent(
                time_sec=t_sec,
                gc_type=gtype,
                cause=cause,
                before_mb=before_mb,
                after_mb=after_mb,
                total_mb=total_mb,
                pause_ms=pause_ms,
                collector=collector,
            )
            events.append(cur_ev)
        elif cur_ev is not None and "[Eden:" in line:
            all_hm = list(_HEAP_TRANS_RE.finditer(line))
            if all_hm:
                last_h = all_hm[-1]
                cur_ev.before_mb = _to_mb(last_h.group(1), last_h.group(2))
                cur_ev.after_mb = _to_mb(last_h.group(3), last_h.group(4))
                if last_h.group(5):
                    cur_ev.total_mb = _to_mb(last_h.group(5), last_h.group(6))

    return events, flags, meta_start, meta_end, collector


def analyze_gc_log(raw: str) -> GCAnalysis:
    """Parse JDK 8 or unified JDK 9+ GC logs and summarize pauses, thrashing, and leak trend."""
    if looks_like_unified_gc(raw):
        fmt = "unified"
        events, flags, meta_s, meta_e, collector = _parse_unified_gc(raw)
    elif "[GC (" in (raw or "") or "[Full GC (" in (raw or "") or "secs]" in (raw or ""):
        fmt = "jdk8"
        events, flags, meta_s, meta_e, collector = _parse_jdk8_gc(raw)
    else:
        fmt = "unknown"
        events, flags, meta_s, meta_e, collector = [], {"to_space": 0, "humongous": 0, "stall": 0, "degenerated": 0}, None, None, ""

    if not events:
        return GCAnalysis(
            format_detected=fmt,
            collector=collector,
            events=[],
            stats_by_type=[],
            wall_seconds=0.0,
            total_gc_ms=0.0,
            gc_overhead_pct=0.0,
            full_gc_count=0,
            full_gc_causes={},
            back_to_back_full_gcs=0,
            to_space_exhausted_count=flags["to_space"],
            humongous_count=flags["humongous"],
            allocation_stall_count=flags["stall"],
            degenerated_pause_count=flags["degenerated"],
            metaspace_start_mb=meta_s,
            metaspace_end_mb=meta_e,
            trend_points=0,
            heap_slope_mb_per_hour=None,
            verdict="No recognizable GC events found.",
        )

    times = [e.time_sec for e in events]
    wall_seconds = max(0.001, max(times) - min(times)) if len(times) > 1 else max(0.001, events[0].pause_ms / 1000.0)

    by_type: dict[str, list[float]] = {}
    full_events: list[GCEvent] = []
    full_causes: dict[str, int] = {}
    for ev in events:
        if ev.pause_ms > 0 or ev.gc_type in ("allocation_stall", "degenerated", "full"):
            by_type.setdefault(ev.gc_type, []).append(ev.pause_ms)
        if ev.gc_type == "full":
            full_events.append(ev)
            c = ev.cause or "unspecified"
            full_causes[c] = full_causes.get(c, 0) + 1

    stats_by_type: list[GCStatsByType] = []
    for gtype, pauses in sorted(by_type.items()):
        sp = sorted(pauses)
        stats_by_type.append(
            GCStatsByType(
                gc_type=gtype,
                count=len(sp),
                p50_ms=_percentile(sp, 50),
                p95_ms=_percentile(sp, 95),
                p99_ms=_percentile(sp, 99),
                max_ms=sp[-1],
                total_ms=sum(sp),
            )
        )

    total_gc_ms = sum(e.pause_ms for e in events)
    gc_overhead_pct = min(100.0, (total_gc_ms / (wall_seconds * 1000.0)) * 100.0) if wall_seconds > 0 else 0.0

    # Back-to-back full GCs: >=2 full GCs within 10s, each reclaiming <10% of heap
    b2b_pairs = 0
    for i in range(1, len(full_events)):
        prev, cur = full_events[i - 1], full_events[i]
        if (cur.time_sec - prev.time_sec) <= 10.0:
            reclaimed_ok = False
            for ev in (prev, cur):
                if ev.before_mb is not None and ev.after_mb is not None:
                    denom = ev.total_mb or ev.before_mb or 1.0
                    reclaimed_frac = (ev.before_mb - ev.after_mb) / denom
                    if reclaimed_frac >= 0.10:
                        reclaimed_ok = True
            if not reclaimed_ok:
                b2b_pairs += 1

    # Heap-after-GC trend: prefer full/mixed if >=5, else all collection events with after_mb
    full_or_mixed_pts = [e for e in events if e.gc_type in ("full", "mixed") and e.after_mb is not None]
    if len(full_or_mixed_pts) >= 5:
        pts = full_or_mixed_pts
    else:
        pts = [e for e in events if e.after_mb is not None]

    xs = [e.time_sec for e in pts]
    ys = [float(e.after_mb) for e in pts if e.after_mb is not None]
    slope_per_sec = _linear_slope(xs, ys)
    slope_per_hour = (slope_per_sec * 3600.0) if slope_per_sec is not None else None
    trend_span_s = (max(xs) - min(xs)) if len(xs) >= 2 else 0.0
    young_only = pts is not full_or_mixed_pts
    rising = len(pts) >= 5 and slope_per_hour is not None and slope_per_hour >= 5.0
    # Warm-up (caches, class loading, connection pools) also raises post-GC heap, so a short
    # window cannot tell a leak from start-up. Only call a leak over MIN_LEAK_WINDOW_S.
    leak_suspected = rising and trend_span_s >= MIN_LEAK_WINDOW_S

    # Verdict
    dur_h = wall_seconds / 3600.0
    if flags["stall"] > 0:
        verdict = (
            f"♻️ ZGC allocation stalls ({flags['stall']} stall(s)): application threads blocked waiting for collector "
            "to reclaim memory; increase `-Xmx` or concurrent GC threads (`-XX:ConcGCThreads`)."
        )
    elif flags["degenerated"] > 0:
        verdict = (
            f"♻️ Shenandoah degenerated pauses ({flags['degenerated']} event(s)): allocation outpaced concurrent marking; "
            "increase `-Xmx` or tune `-XX:ShenandoahGCHeuristics`."
        )
    elif b2b_pairs > 0:
        verdict = (
            f"♻️ GC thrashing / imminent OutOfMemoryError: {b2b_pairs} back-to-back full GC pair(s) (<10s apart, <10% freed)"
            + (f"; post-GC heap rises {slope_per_hour:+.1f} MB/h." if slope_per_hour is not None else ".")
        )
    elif leak_suspected:
        verdict = (
            f"♻️ Likely leak: post-GC heap rises {slope_per_hour:.1f} MB/h over {_fmt_span(trend_span_s)} "
            f"({len(pts)} points) with {len(full_events)} full GC(s)."
            + (" Based on young-GC occupancy only: confirm with a class histogram or heap dump." if young_only else "")
        )
    elif flags["to_space"] > 0:
        verdict = (
            f"♻️ G1 evacuation failures / To-space exhausted ({flags['to_space']} time(s)): "
            "increase heap (`-Xmx`) or `-XX:G1ReservePercent`."
        )
    elif rising:
        rise_mb = (ys[-1] - ys[0]) if ys else 0.0
        verdict = (
            f"ℹ️ Post-GC heap rose {rise_mb:+.0f} MB over {_fmt_span(trend_span_s)} ({len(pts)} points). That window is "
            f"too short to tell a leak from warm-up; a leak needs at least {MIN_LEAK_WINDOW_S // 60} min of GC log "
            "(hours is better)."
        )
    elif len(pts) < 5:
        verdict = (
            f"ℹ️ Observed {len(events)} GC event(s) ({gc_overhead_pct:.1f}% GC time); "
            f"fewer than 5 post-GC occupancy points ({len(pts)}), so no heap leak trend can be called."
        )
    else:
        slope_str = f"{slope_per_hour:+.1f} MB/h" if slope_per_hour is not None else "flat"
        verdict = (
            f"✅ No severe GC thrashing detected ({gc_overhead_pct:.2f}% GC time, post-GC trend {slope_str} over {dur_h:.2f} h)."
        )

    return GCAnalysis(
        format_detected=fmt,
        collector=collector,
        events=events,
        stats_by_type=stats_by_type,
        wall_seconds=wall_seconds,
        total_gc_ms=total_gc_ms,
        gc_overhead_pct=gc_overhead_pct,
        full_gc_count=len(full_events),
        full_gc_causes=full_causes,
        back_to_back_full_gcs=b2b_pairs,
        to_space_exhausted_count=flags["to_space"],
        humongous_count=flags["humongous"],
        allocation_stall_count=flags["stall"],
        degenerated_pause_count=flags["degenerated"],
        metaspace_start_mb=meta_s,
        metaspace_end_mb=meta_e,
        trend_points=len(pts),
        heap_slope_mb_per_hour=slope_per_hour,
        verdict=verdict,
        leak_suspected=leak_suspected,
        trend_span_s=trend_span_s,
    )
