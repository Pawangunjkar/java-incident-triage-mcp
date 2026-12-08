"""
Multi-format Java log parser, time windowing, exception fingerprinting, burst detection,
and before/after deploy window comparison.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
Ported from appserver-mcp.
"""

from __future__ import annotations

import json
import re
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from java_incident_triage_mcp.redact import redact_text
from java_incident_triage_mcp.stacktrace import StackAnalysis, parse_stack_trace

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# 1. Tomcat JULI: 07-Dec-2026 10:15:30.123
_TS_TOMCAT_RE = re.compile(
    r"^(\d{2})-([A-Za-z]{3})-(\d{4})\s+(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,3}))?"
)

# 2. WebLogic .log / .out: ####<Dec 7, 2026 10:15:30,123 AM IST> or <Dec 7, 2026, 10:15:30,123 AM IST>
_TS_WEBLOGIC_RE = re.compile(
    r"^(?:####)?<([A-Za-z]{3})\s+(\d{1,2}),\s+(\d{4}),?\s+(\d{1,2}):(\d{2}):(\d{2})(?:[.,](\d{1,3}))?(?:\s+(AM|PM))?(?:\s+[A-Za-z0-9_+-]+)?>"
)

# 3/4. WebSphere SystemOut / Liberty messages.log: [12/7/26 10:15:30:123 IST] or [12/7/26, 10:15:30:123 IST]
_TS_WAS_RE = re.compile(
    r"^\[(\d{1,2})/(\d{1,2})/(\d{2,4}),?\s+(\d{1,2}):(\d{2}):(\d{2})[:.](\d{1,3})(?:\s+[A-Za-z0-9_+-]+)?\]"
)

# 5/6. ISO & space-separated (Spring Boot, Logback, Log4j2, JBoss):
# 2026-12-07T10:15:30.123+05:30 or 2026-12-07 10:15:30,123
_TS_ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,6}))?(Z|[+-]\d{2}:?\d{2})?"
)

# 7. Log4j2 time-only default pattern: 10:15:30.123 [main] ERROR ...
_TS_TIMEONLY_RE = re.compile(r"^(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,3}))?\s+\[")

# Tomcat access-log pattern (ignored)
_ACCESS_LOG_RE = re.compile(
    r'^\S+\s+\S+\s+\S+\s+\[\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4}\]\s+"[A-Z]+\s+'
)

# Exception header and stack elements
_EXC_HEADER_RE = re.compile(
    r"(?:^|[:\s\]>])([A-Za-z_][A-Za-z0-9_$.]*(?:Exception|Error|Throwable)(?:\$[A-Za-z0-9_]+)?)(?::\s*(.*))?$"
)
_STACK_FRAME_RE = re.compile(
    r"^\s*at\s+(?:[A-Za-z0-9_.$-]+(?:@[A-Za-z0-9._+-]+)?\/\/?)?([A-Za-z0-9_$.<>]+)\(([^)]*)\)"
)
_CAUSED_BY_RE = re.compile(r"^\s*Caused by:\s*([A-Za-z_][A-Za-z0-9_$.]*)(?::\s*(.*))?$")
_SUPPRESSED_RE = re.compile(r"^\s*Suppressed:\s*([A-Za-z_][A-Za-z0-9_$.]*)")
_MORE_RE = re.compile(r"^\s*\.\.\.\s+\d+\s+more\s*$")

_THREAD_BRACKET_RE = re.compile(r"\[([A-Za-z0-9_.$/: -]{2,80})\]")

_DEFAULT_FRAMEWORK_PREFIXES = (
    "java.", "javax.", "jakarta.", "jdk.", "sun.", "com.sun.",
    "org.apache.", "org.springframework.", "org.hibernate.",
    "weblogic.", "com.ibm.", "org.jboss.", "io.undertow.", "org.eclipse.",
)

_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b|\b[0-9a-fA-F]{8,}\b")
_QUOTED_RE = re.compile(r"'[^']*'|\"[^\"]*\"")
_DIGITS_RE = re.compile(r"\b\d+\b")

_REL_DURATION_RE = re.compile(r"^(\d+)([smhd])$", re.IGNORECASE)


def parse_tz_offset(raw: str) -> timezone:
    """Parse `+0530` or `-04:00` into a datetime.timezone, defaulting to UTC."""
    m = re.search(r"([+-])(\d{2}):?(\d{2})", raw or "")
    if not m:
        return timezone.utc
    sign = 1 if m.group(1) == "+" else -1
    return timezone(sign * timedelta(hours=int(m.group(2)), minutes=int(m.group(3))))


def parse_log_timestamp(
    line: str,
    default_tz: timezone = timezone.utc,
    fallback_date: Optional[datetime] = None,
) -> Optional[datetime]:
    """Parse a timestamp from supported Java application-server / logging formats."""
    if not line or _ACCESS_LOG_RE.match(line):
        return None

    m = _TS_ISO_RE.match(line)
    if m:
        yr, mo, dy, hr, mn, sc = (int(m.group(i)) for i in range(1, 7))
        frac = m.group(7) or "0"
        us = int(frac.ljust(6, "0")[:6])
        tz_raw = m.group(8)
        if tz_raw == "Z":
            tz = timezone.utc
        elif tz_raw:
            tz = parse_tz_offset(tz_raw)
        else:
            tz = default_tz
        try:
            return datetime(yr, mo, dy, hr, mn, sc, us, tzinfo=tz)
        except ValueError:
            return None

    m = _TS_TOMCAT_RE.match(line)
    if m:
        dy = int(m.group(1))
        mo = _MONTHS.get(m.group(2).title(), 0)
        yr = int(m.group(3))
        hr, mn, sc = int(m.group(4)), int(m.group(5)), int(m.group(6))
        ms = int((m.group(7) or "0").ljust(3, "0")[:3])
        if mo:
            try:
                return datetime(yr, mo, dy, hr, mn, sc, ms * 1000, tzinfo=default_tz)
            except ValueError:
                return None

    m = _TS_WEBLOGIC_RE.match(line)
    if m:
        mo = _MONTHS.get(m.group(1).title(), 0)
        dy, yr = int(m.group(2)), int(m.group(3))
        hr, mn, sc = int(m.group(4)), int(m.group(5)), int(m.group(6))
        ms = int((m.group(7) or "0").ljust(3, "0")[:3])
        ampm = (m.group(8) or "").upper()
        if ampm == "PM" and hr < 12:
            hr += 12
        elif ampm == "AM" and hr == 12:
            hr = 0
        if mo:
            try:
                return datetime(yr, mo, dy, hr, mn, sc, ms * 1000, tzinfo=default_tz)
            except ValueError:
                return None

    m = _TS_WAS_RE.match(line)
    if m:
        mo, dy, yr_raw = int(m.group(1)), int(m.group(2)), int(m.group(3))
        yr = 2000 + yr_raw if yr_raw < 100 else yr_raw
        hr, mn, sc = int(m.group(4)), int(m.group(5)), int(m.group(6))
        ms = int((m.group(7) or "0").ljust(3, "0")[:3])
        try:
            return datetime(yr, mo, dy, hr, mn, sc, ms * 1000, tzinfo=default_tz)
        except ValueError:
            return None

    m = _TS_TIMEONLY_RE.match(line)
    if m:
        base = fallback_date or datetime(2026, 1, 1, tzinfo=default_tz)
        hr, mn, sc = int(m.group(1)), int(m.group(2)), int(m.group(3))
        ms = int((m.group(4) or "0").ljust(3, "0")[:3])
        try:
            return datetime(base.year, base.month, base.day, hr, mn, sc, ms * 1000, tzinfo=base.tzinfo or default_tz)
        except ValueError:
            return None

    return None


@dataclass
class TimestampedLine:
    line_no: int
    text: str
    ts: Optional[datetime]
    thread: str = ""
    is_access_log: bool = False


def _extract_thread_name(line: str) -> str:
    m = _THREAD_BRACKET_RE.search(line)
    if m:
        candidate = m.group(1).strip()
        # Avoid capturing WebSphere timestamp brackets
        if not re.match(r"^\d{1,2}/\d{1,2}/\d{2,4}", candidate):
            return candidate
    return ""


def parse_log_lines(raw: str, default_tz: timezone = timezone.utc) -> list[TimestampedLine]:
    """Parse log lines across all supported text and JSON-lines formats with timestamp inheritance."""
    out: list[TimestampedLine] = []
    last_ts: Optional[datetime] = None
    last_date: Optional[datetime] = None
    last_thread: str = ""
    line_no = 0

    for raw_line in raw.splitlines():
        line_no += 1
        stripped = raw_line.strip()

        if _ACCESS_LOG_RE.match(stripped):
            out.append(TimestampedLine(line_no=line_no, text=raw_line, ts=last_ts, is_access_log=True))
            continue

        # JSON line (Logstash / ECS)
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                obj = json.loads(stripped)
            except ValueError:
                obj = None
            if isinstance(obj, dict) and any(k in obj for k in ("@timestamp", "timestamp", "time", "message")):
                ts_val = str(obj.get("@timestamp") or obj.get("timestamp") or obj.get("time") or "")
                ts = parse_log_timestamp(ts_val, default_tz=default_tz, fallback_date=last_date)
                if ts is not None:
                    last_ts = ts
                    last_date = ts
                lvl = str(obj.get("level") or obj.get("log.level") or (obj.get("log", {}).get("level") if isinstance(obj.get("log"), dict) else "") or "INFO")
                thr = str(
                    obj.get("thread")
                    or obj.get("thread_name")
                    or (obj.get("process", {}).get("thread", {}).get("name") if isinstance(obj.get("process"), dict) else "")
                    or ""
                )
                msg = str(obj.get("message") or "")
                stack = str(
                    obj.get("stack_trace")
                    or obj.get("error.stack_trace")
                    or (obj.get("error", {}).get("stack_trace") if isinstance(obj.get("error"), dict) else "")
                    or obj.get("exception")
                    or ""
                )
                head_txt = f"{ts_val} {lvl} [{thr or 'json'}] {msg}".strip()
                last_thread = thr
                out.append(TimestampedLine(line_no=line_no, text=head_txt, ts=last_ts, thread=thr))
                if stack:
                    for sline in stack.splitlines():
                        out.append(TimestampedLine(line_no=line_no, text=sline, ts=last_ts, thread=thr))
                continue

        ts = parse_log_timestamp(raw_line, default_tz=default_tz, fallback_date=last_date)
        if ts is not None:
            last_ts = ts
            if not _TS_TIMEONLY_RE.match(raw_line):
                last_date = ts
            thr = _extract_thread_name(raw_line)
            last_thread = thr
        else:
            thr = last_thread
        out.append(TimestampedLine(line_no=line_no, text=raw_line, ts=last_ts, thread=thr))

    return out


def parse_time_bound(spec: str, anchor: Optional[datetime], default_tz: timezone = timezone.utc) -> Optional[datetime]:
    """Parse ISO timestamp or relative duration ('30m', '2h', '1d') relative to `anchor`."""
    cleaned = (spec or "").strip()
    if not cleaned:
        return None
    rm = _REL_DURATION_RE.match(cleaned)
    if rm:
        val = int(rm.group(1))
        unit = rm.group(2).lower()
        delta = {
            "s": timedelta(seconds=val),
            "m": timedelta(minutes=val),
            "h": timedelta(hours=val),
            "d": timedelta(days=val),
        }[unit]
        base = anchor or datetime.now(tz=default_tz)
        return base - delta

    ts = parse_log_timestamp(cleaned, default_tz=default_tz)
    if ts is not None:
        return ts
    try:
        dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=default_tz)
        return dt
    except ValueError:
        return None


def filter_log_window(
    lines: list[TimestampedLine],
    since: str = "",
    until: str = "",
) -> tuple[list[TimestampedLine], Optional[datetime], Optional[datetime]]:
    """Filter parsed lines by `since` and `until` measured against the newest log timestamp."""
    dated = [item.ts for item in lines if item.ts is not None and not item.is_access_log]
    newest = max(dated) if dated else None
    default_tz = newest.tzinfo if newest and newest.tzinfo else timezone.utc

    since_dt = parse_time_bound(since, newest, default_tz=default_tz) if since.strip() else None
    until_dt = parse_time_bound(until, newest, default_tz=default_tz) if until.strip() else None

    if since_dt is None and until_dt is None:
        return [l for l in lines if not l.is_access_log], min(dated) if dated else None, newest

    filtered: list[TimestampedLine] = []
    for item in lines:
        if item.is_access_log or item.ts is None:
            continue
        if since_dt is not None and item.ts < since_dt:
            continue
        if until_dt is not None and item.ts > until_dt:
            continue
        filtered.append(item)

    f_dates = [item.ts for item in filtered if item.ts is not None]
    return filtered, (min(f_dates) if f_dates else None), (max(f_dates) if f_dates else None)


def normalize_exception_message(msg: str) -> str:
    """Normalize UUIDs, emails, IPs, hex IDs, quoted literals, and digits in an exception message."""
    out = _UUID_RE.sub("<uuid>", msg or "")
    out = _EMAIL_RE.sub("<email>", out)
    out = _IP_RE.sub("<ip>", out)
    out = _HEX_RE.sub("<hex>", out)
    out = _QUOTED_RE.sub("<str>", out)
    out = _DIGITS_RE.sub("<num>", out)
    out = " ".join(out.split())
    return out[:140]


def pick_first_app_frame(frames: list[str], app_packages: tuple[str, ...] = ()) -> str:
    if app_packages:
        for fr in frames:
            if any(fr.startswith(pkg) for pkg in app_packages):
                return fr
    for fr in frames:
        if not any(fr.startswith(pref) for pref in _DEFAULT_FRAMEWORK_PREFIXES):
            return fr
    return frames[0] if frames else ""


@dataclass
class BurstEvent:
    fingerprint: str
    root_class: str
    minute: datetime
    count: int
    median: float


@dataclass
class ExceptionGroup:
    fingerprint: str
    top_class: str
    root_class: str
    normalized_message: str
    first_app_frame: str
    count: int = 0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    peak_per_minute: int = 0
    distinct_threads: int = 0
    threads: set[str] = field(default_factory=set)
    minute_counts: dict[datetime, int] = field(default_factory=dict)
    sample_lines: list[str] = field(default_factory=list)
    sample_analysis: Optional[StackAnalysis] = None
    rule_id: str = ""
    rule_title: str = ""


def _minute_bucket(ts: Optional[datetime]) -> Optional[datetime]:
    if ts is None:
        return None
    return ts.replace(second=0, microsecond=0)


def extract_exception_groups(
    lines: list[TimestampedLine],
    app_packages: tuple[str, ...] = (),
    rule_resolver: Optional[Callable[[StackAnalysis, str], tuple[str, str]]] = None,
) -> list[ExceptionGroup]:
    """Extract exception traces/blocks from timestamped log lines and group by fingerprint."""
    active_lines = [l for l in lines if not l.is_access_log]
    blocks: list[tuple[Optional[datetime], str, list[str], str, str, str]] = []
    i = 0
    n = len(active_lines)

    while i < n:
        cur = active_lines[i]
        m = _EXC_HEADER_RE.search(cur.text)
        if not m:
            i += 1
            continue
        top_cls = m.group(1)
        top_msg = (m.group(2) or "").strip()

        block_lines = [cur.text]
        frames: list[str] = []
        root_cls = top_cls
        root_msg = top_msg
        thr = cur.thread or _extract_thread_name(cur.text)

        j = i + 1
        while j < n:
            nxt = active_lines[j].text
            fm = _STACK_FRAME_RE.match(nxt)
            if fm:
                frames.append(fm.group(1))
                block_lines.append(nxt)
                j += 1
                continue
            cm = _CAUSED_BY_RE.match(nxt)
            if cm:
                root_cls = cm.group(1)
                root_msg = (cm.group(2) or "").strip()
                block_lines.append(nxt)
                j += 1
                continue
            if _SUPPRESSED_RE.match(nxt) or _MORE_RE.match(nxt):
                block_lines.append(nxt)
                j += 1
                continue
            if len(block_lines) == 1:
                inner = _EXC_HEADER_RE.match(nxt.strip())
                if inner:
                    root_cls = inner.group(1)
                    root_msg = (inner.group(2) or "").strip()
                    block_lines.append(nxt)
                    j += 1
                    continue
            break

        if frames or root_cls != top_cls or top_cls.endswith("Error") or (
            any(k in top_msg for k in ("ORA-", "HikariPool", "J2CA", "SQLException"))
        ):
            blocks.append((cur.ts, thr, block_lines, top_cls, root_cls, root_msg or top_msg))
            i = j
        else:
            i += 1

    groups: dict[str, ExceptionGroup] = {}
    for ts, thr, blines, top_cls, root_cls, raw_msg in blocks:
        all_frames = [fm.group(1) for line in blines if (fm := _STACK_FRAME_RE.match(line))]
        app_frame = pick_first_app_frame(all_frames, app_packages)
        norm_msg = normalize_exception_message(raw_msg)
        fp = f"{root_cls}|{top_cls}|{norm_msg}|{app_frame}"
        grp = groups.get(fp)
        if grp is None:
            analysis = parse_stack_trace("\n".join(blines), app_packages=app_packages)
            rid, rtitle = ("", "")
            if rule_resolver is not None:
                rid, rtitle = rule_resolver(analysis, "\n".join(blines))
            grp = ExceptionGroup(
                fingerprint=fp,
                top_class=top_cls,
                root_class=root_cls,
                normalized_message=norm_msg,
                first_app_frame=app_frame,
                sample_lines=[redact_text(x) for x in blines[:30]],
                sample_analysis=analysis,
                rule_id=rid,
                rule_title=rtitle,
            )
            groups[fp] = grp

        grp.count += 1
        if thr:
            grp.threads.add(thr)
            grp.distinct_threads = len(grp.threads)
        if ts is not None:
            if grp.first_seen is None or ts < grp.first_seen:
                grp.first_seen = ts
            if grp.last_seen is None or ts > grp.last_seen:
                grp.last_seen = ts
            mb = _minute_bucket(ts)
            if mb is not None:
                grp.minute_counts[mb] = grp.minute_counts.get(mb, 0) + 1
                if grp.minute_counts[mb] > grp.peak_per_minute:
                    grp.peak_per_minute = grp.minute_counts[mb]

    ordered = sorted(groups.values(), key=lambda g: (-g.count, g.root_class))
    return ordered


def detect_bursts(
    groups: list[ExceptionGroup],
    window_start: Optional[datetime],
    window_end: Optional[datetime],
) -> list[BurstEvent]:
    """Return minutes where a group's count >= 5x median per-minute count and >= 10 events."""
    total_minutes = 1
    if window_start is not None and window_end is not None and window_end >= window_start:
        s_min = _minute_bucket(window_start)
        e_min = _minute_bucket(window_end)
        if s_min and e_min:
            total_minutes = max(1, int((e_min - s_min).total_seconds() // 60) + 1)

    bursts: list[BurstEvent] = []
    for g in groups:
        if not g.minute_counts or g.peak_per_minute < 10:
            continue
        series = list(g.minute_counts.values())
        if total_minutes > len(series):
            series.extend([0] * (total_minutes - len(series)))
        med = float(statistics.median(series)) if series else 0.0
        threshold = max(10.0, 5.0 * med)
        for minute, cnt in sorted(g.minute_counts.items()):
            if cnt >= threshold and cnt >= 10:
                bursts.append(
                    BurstEvent(
                        fingerprint=g.fingerprint,
                        root_class=g.root_class,
                        minute=minute,
                        count=cnt,
                        median=med,
                    )
                )
    bursts.sort(key=lambda b: (-b.count, b.minute))
    return bursts


@dataclass
class ComparisonResult:
    new_groups: list[ExceptionGroup]
    grew_groups: list[tuple[ExceptionGroup, int, float]]  # (after_grp, before_cnt, factor)
    gone_groups: list[ExceptionGroup]


def compare_windows(
    before_lines: list[TimestampedLine],
    after_lines: list[TimestampedLine],
    app_packages: tuple[str, ...] = (),
    rule_resolver: Optional[Callable[[StackAnalysis, str], tuple[str, str]]] = None,
) -> ComparisonResult:
    """Compare exception groups between `before` and `after` windows (new, >=3x grew, gone)."""
    b_groups = extract_exception_groups(before_lines, app_packages=app_packages, rule_resolver=rule_resolver)
    a_groups = extract_exception_groups(after_lines, app_packages=app_packages, rule_resolver=rule_resolver)

    b_map = {g.fingerprint: g for g in b_groups}
    a_map = {g.fingerprint: g for g in a_groups}

    new_groups = [g for fp, g in a_map.items() if fp not in b_map]
    gone_groups = [g for fp, g in b_map.items() if fp not in a_map]
    grew_groups: list[tuple[ExceptionGroup, int, float]] = []
    for fp, ag in a_map.items():
        if fp in b_map:
            bc = b_map[fp].count
            if bc > 0 and ag.count >= 3 * bc:
                grew_groups.append((ag, bc, ag.count / bc))

    new_groups.sort(key=lambda g: -g.count)
    gone_groups.sort(key=lambda g: -g.count)
    grew_groups.sort(key=lambda t: -t[2])
    return ComparisonResult(new_groups=new_groups, grew_groups=grew_groups, gone_groups=gone_groups)
