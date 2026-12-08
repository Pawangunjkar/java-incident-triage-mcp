"""
HotSpot, OpenJ9 javacore, and JDK 21+ JSON thread dump parsers and multi-dump stuck-thread analyzer.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
Ported from appserver-mcp.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from java_incident_triage_mcp.redact import redact_text


@dataclass
class ParsedThread:
    name: str
    tid: str = ""
    nid: str = ""
    nid_int: Optional[int] = None
    daemon: bool = False
    virtual: bool = False
    pinned: bool = False
    carrier: str = ""
    prio: str = ""
    state: str = "UNKNOWN"
    frames: list[str] = field(default_factory=list)
    locked_monitors: list[tuple[str, str]] = field(default_factory=list)
    waiting_to_lock: Optional[tuple[str, str]] = None
    waiting_on: Optional[tuple[str, str]] = None
    parking_to_wait: Optional[tuple[str, str]] = None
    ownable_syncs: list[tuple[str, str]] = field(default_factory=list)
    weblogic_tag: str = ""


@dataclass
class DeadlockCycle:
    threads: list[dict[str, object]]


@dataclass
class StuckThreadInfo:
    name: str
    state: str
    dumps_seen: int
    duration_label: str
    top_app_frame: str
    top_frame: str
    frames: list[str]


@dataclass
class ThreadDumpAnalysis:
    vendor: str  # "hotspot" | "openj9" | "json-jdk21"
    dump_count: int
    timestamps: list[str]
    total_threads: int
    daemon_count: int
    virtual_thread_count: int
    pinned_virtual_count: int
    state_counts: dict[str, int]
    deadlocks: list[DeadlockCycle]
    contention: list[dict[str, object]]
    parking_groups: list[dict[str, object]]
    pool_saturation: list[dict[str, object]]
    identical_stacks: list[dict[str, object]]
    stuck_threads: list[StuckThreadInfo]
    virtual_top_frames: list[tuple[str, int]]
    weblogic_stuck: list[str]
    threads: list[ParsedThread]
    verdict: str

    def format(self, top_stacks: int = 10) -> str:
        lines = [
            f"🧵 Thread Dump Analysis ({self.vendor}, {self.dump_count} dump(s))",
            f"  • Total threads (latest dump): {self.total_threads} (daemon: {self.daemon_count}"
            + (f", virtual: {self.virtual_thread_count}" if self.virtual_thread_count else "")
            + (f", pinned carriers: {self.pinned_virtual_count}" if self.pinned_virtual_count else "")
            + ")",
            "  • States: " + ", ".join(f"{k}={v}" for k, v in sorted(self.state_counts.items())),
        ]
        if self.timestamps:
            lines.append("  • Timestamps: " + " -> ".join(self.timestamps))

        if self.weblogic_stuck:
            lines.append(f"\n⚠️ WebLogic [STUCK]/[HOGGING] Threads ({len(self.weblogic_stuck)}):")
            for name in self.weblogic_stuck[:20]:
                lines.append(f"  • {name}")

        if self.deadlocks:
            lines.append(f"\n🔴 DEADLOCKS DETECTED ({len(self.deadlocks)}):")
            for idx, dl in enumerate(self.deadlocks, start=1):
                chain = " -> ".join(
                    f"{t['name']} (holds {t.get('holds') or '?'}, waits {t.get('waits') or '?'})"
                    for t in dl.threads
                )
                lines.append(f"  Cycle #{idx}: {chain}")
                for t in dl.threads:
                    lines.append(f"    [{t['name']}]")
                    for fr in (t.get("frames") or [])[:5]:
                        lines.append(f"      at {fr}")

        if self.contention:
            lines.append("\n🔒 Lock Contention (BLOCKED threads):")
            for grp in self.contention[:10]:
                owner = grp.get("owner") or "(unknown owner)"
                owner_state = grp.get("owner_state") or "?"
                lines.append(
                    f"  • {grp['waiters_count']} thread(s) waiting on <{grp['addr']}> ({grp['cls']}) — held by: {owner} [{owner_state}]"
                )
                for fr in (grp.get("owner_frames") or [])[:8]:
                    lines.append(f"      at {fr}")

        if self.stuck_threads:
            lines.append(f"\n⏳ Stuck Threads Across {self.dump_count} Dumps ({len(self.stuck_threads)}):")
            for st in self.stuck_threads[:15]:
                app = f" | app: {st.top_app_frame}" if st.top_app_frame else ""
                lines.append(
                    f"  • {st.name} [{st.state}] in {st.dumps_seen} consecutive dumps ({st.duration_label}) @ {st.top_frame}{app}"
                )

        if self.virtual_top_frames:
            lines.append("\n🪶 Virtual Threads by Top Frame:")
            for fr, cnt in self.virtual_top_frames[:10]:
                lines.append(f"  • {cnt} virtual thread(s) @ {fr}")

        if self.parking_groups:
            lines.append("\n⏸️ Shared Synchronizer Waiting (>3 threads parking):")
            for pg in self.parking_groups[:10]:
                lines.append(f"  • {pg['count']} thread(s) parking on <{pg['addr']}> ({pg['cls']})")

        if self.pool_saturation:
            lines.append("\n🏊 Thread Pool Saturation:")
            for p in self.pool_saturation:
                pct = float(p["busy_pct"])
                flag = " ⚠️" if pct >= 90 else ""
                lines.append(
                    f"  • {p['pool']}: total={p['total']}, busy={p['busy']}, idle={p['idle']} ({pct:.0f}% busy){flag}"
                )

        if self.identical_stacks:
            lines.append(f"\n📚 Identical Stack Groups (top {top_stacks}, >=3 threads):")
            for idx, grp in enumerate(self.identical_stacks[:top_stacks], start=1):
                samples = ", ".join(grp["samples"][:4])
                lines.append(f"  [{idx}] {grp['count']} threads (e.g. {samples}):")
                for fr in grp["frames"]:
                    lines.append(f"      at {fr}")

        lines.append(f"\n💡 Verdict: {self.verdict}")
        return redact_text("\n".join(lines))


_HS_HEADER_RE = re.compile(
    r'^"(.+?)"\s+(?:#(\d+)\s+)?(?:(\[[^\]]+\]\s+)*)(daemon\s+)?(?:virtual\s+)?(?:prio=(\d+)\s+)?'
    r'(?:os_prio=\S+\s+)?(?:cpu=\S+\s+)?(?:elapsed=\S+\s+)?(?:tid=(0x[0-9a-fA-F]+)\s+)?'
    r'(?:nid=(0x[0-9a-fA-F]+|\d+)\s+)?(.*)$'
)
_HS_STATE_RE = re.compile(r"^\s*java\.lang\.Thread\.State:\s*([A-Z_]+)")
_HS_AT_RE = re.compile(r"^\s*at\s+(.+?)\s*$")
_HS_LOCKED_RE = re.compile(r"^\s*-\s+locked\s+<(0x[0-9a-fA-F]+)>\s+\(a\s+([^)]+)\)")
_HS_WAIT_LOCK_RE = re.compile(r"^\s*-\s+waiting to lock\s+<(0x[0-9a-fA-F]+)>\s+\(a\s+([^)]+)\)")
_HS_WAIT_ON_RE = re.compile(r"^\s*-\s+waiting on\s+<(0x[0-9a-fA-F]+)>\s+\(a\s+([^)]+)\)")
_HS_PARK_RE = re.compile(r"^\s*-\s+parking to wait for\s+<(0x[0-9a-fA-F]+)>\s+\(a\s+([^)]+)\)")
_HS_OWNABLE_RE = re.compile(r"^\s*-\s+<(0x[0-9a-fA-F]+)>\s+\(a\s+([^)]+)\)")
_TS_LINE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")

_J9_THREAD_RE = re.compile(
    r'^3XMTHREADINFO\s+"(.+?)"\s+J9VMThread:(0x[0-9a-fA-F]+).*?\bstate:([A-Z]+),\s*prio=(\d+)'
)
_J9_NATIVE_RE = re.compile(r"^3XMTHREADINFO1\s+.*?\bnative thread ID:(0x[0-9a-fA-F]+|\d+)")
_J9_BLOCK_RE = re.compile(r"^3XMTHREADBLOCK\s+(?:Blocked on|Waiting on):\s*(.+?)(?:\s+owned by\s+\"(.+?)\".*)?$")
_J9_STACK_RE = re.compile(r"^4XESTACKTRACE\s+at\s+(.+?)\s*$")
_J9_STATE_MAP = {
    "R": "RUNNABLE",
    "CW": "TIMED_WAITING",
    "W": "WAITING",
    "B": "BLOCKED",
    "P": "WAITING",
    "S": "WAITING",
}

_POOL_IDLE_MARKERS = (
    "ThreadPoolExecutor.getTask",
    "TaskQueue.take",
    "TaskQueue.poll",
    "LinkedBlockingQueue.take",
    "LinkedBlockingQueue.poll",
    "ArrayBlockingQueue.take",
    "ArrayBlockingQueue.poll",
    "SynchronousQueue.transfer",
    "ExecuteThread.waitForRequest",
    "ForkJoinPool.awaitWork",
    "ForkJoinPool.scan",
    "BoundedBuffer.waitAndTake",
    "SelectorImpl.select",
    "SelectorImpl.doSelect",
    "EPoll.wait",
    "KQueue.poll",
    "PollSelectorImpl",
)
_ACCEPTOR_MARKERS = (
    "ServerSocket.accept",
    "ServerSocketChannelImpl.accept",
    "Acceptor.run",
    "NioEndpoint",
    "PlainSocketImpl.socketAccept",
)
_SCHEDULER_MARKERS = (
    "TimerThread.mainLoop",
    "ScheduledThreadPoolExecutor",
    "TaskScheduler",
    "QuartzSchedulerThread",
)
_FRAMEWORK_APP_EXCLUDES = (
    "java.", "javax.", "jakarta.", "jdk.", "sun.", "com.sun.",
    "org.apache.", "org.springframework.", "weblogic.", "com.ibm.", "org.jboss.", "io.undertow.",
)


def _parse_nid(nid_str: str) -> Optional[int]:
    if not nid_str:
        return None
    try:
        return int(nid_str, 16) if nid_str.startswith("0x") else int(nid_str)
    except ValueError:
        return None


def _strip_pool_prefix(name: str) -> Optional[str]:
    m_wl = re.search(r"for queue:\s*'([^']+)'", name)
    if m_wl:
        return m_wl.group(1)
    m_ws = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*\d+$", name)
    if m_ws:
        return m_ws.group(1)
    m_num = re.match(r"^(.+?)[-_ ]+\d+$", name)
    if m_num:
        return m_num.group(1).strip()
    return None


def _is_idle_pool_thread(t: ParsedThread) -> bool:
    if t.state == "RUNNABLE":
        if any("EPoll.wait" in f or "SelectorImpl.doSelect" in f or "PlainSocketImpl.socketAccept" in f for f in t.frames[:4]):
            return True
        return False
    if any(marker in f for f in t.frames for marker in _POOL_IDLE_MARKERS):
        return True
    has_app = any(not f.startswith(_FRAMEWORK_APP_EXCLUDES) for f in t.frames)
    return not has_app


# JVM housekeeping threads look the same in every dump by design; they are never "stuck".
_JVM_INTERNAL_THREAD_PREFIXES = (
    "Reference Handler", "Finalizer", "Signal Dispatcher", "Attach Listener", "Common-Cleaner",
    "Notification Thread", "Service Thread", "Monitor Deflation Thread", "Sweeper thread",
    "C1 CompilerThread", "C2 CompilerThread", "DestroyJavaVM", "process reaper", "JFR ",
    "GC Thread", "G1 ", "VM Thread", "VM Periodic Task Thread", "ZDirector", "ZDriver", "ZStat",
    "Shenandoah", "Cleaner-", "RMI TCP Accept", "RMI Scheduler",
)
_JVM_INTERNAL_IDLE_FRAMES = (
    "Reference.waitForReferencePendingList",
    "Reference.processPendingReferences",
    "Finalizer$FinalizerThread.run",
    "CleanerImpl.run",
)


def _is_idle_top_frame(t: ParsedThread) -> bool:
    """Section 8.3 idle-frame exclusion for stuck-thread detection."""
    if not t.frames:
        return True
    if t.name.startswith(_JVM_INTERNAL_THREAD_PREFIXES):
        return True
    if any(m in f for f in t.frames[:4] for m in _JVM_INTERNAL_IDLE_FRAMES):
        return True
    top = t.frames[0]
    joined = "\n".join(t.frames[:8])
    if "Object.wait" in top or "java.lang.Object.wait" in top:
        return True
    if ("Unsafe.park" in top or "LockSupport.park" in top) and any(
        m in joined for m in ("getTask", ".take(", ".poll(", "awaitWork", "ForkJoinPool.scan")
    ):
        return True
    if ("SocketInputStream.socketRead0" in top or "Socket.connect" in top) and any(
        m in joined for m in _ACCEPTOR_MARKERS
    ):
        return True
    if re.search(r"sun\.nio\.ch\.[A-Za-z0-9_]*Poll", top) or "SelectorImpl." in top:
        return True
    if "Thread.sleep" in top and any(m in joined for m in _SCHEDULER_MARKERS):
        return True
    return False


def _first_app_frame(frames: list[str], app_packages: tuple[str, ...] = ()) -> str:
    if app_packages:
        for fr in frames:
            if any(fr.startswith(p) for p in app_packages):
                return fr
    for fr in frames:
        if not fr.startswith(_FRAMEWORK_APP_EXCLUDES):
            return fr
    return ""


def _parse_hotspot_deadlocks(raw: str, thread_map: dict[str, ParsedThread]) -> list[DeadlockCycle]:
    cycles: list[DeadlockCycle] = []
    sections = re.split(r"Found one Java-level deadlock:\s*=+", raw)
    for sec in sections[1:]:
        end = re.split(r"\nFound \d+ deadlock|\nJNI global", sec, maxsplit=1)[0]
        # The footer names each thread twice: in the summary, then again under
        # "Java stack information for the threads listed above". Read the summary only.
        end = end.split("Java stack information for the threads listed above", 1)[0]
        entries: list[dict[str, object]] = []
        cur: Optional[dict[str, object]] = None
        for line in end.splitlines():
            m_thr = re.match(r'^"(.+?)":\s*$', line.strip())
            if m_thr:
                name = m_thr.group(1)
                t = thread_map.get(name)
                cur = {"name": name, "waits": "", "holds": "", "frames": t.frames[:5] if t else []}
                entries.append(cur)
                continue
            if cur is not None:
                mw = re.search(r"waiting to lock monitor\s+(0x[0-9a-fA-F]+).*?\(object\s+(0x[0-9a-fA-F]+)", line)
                if mw:
                    cur["waits"] = mw.group(2)
                elif "waiting to lock" in line:
                    m2 = re.search(r"<(0x[0-9a-fA-F]+)>", line)
                    if m2:
                        cur["waits"] = m2.group(1)
        if entries:
            for idx, e in enumerate(entries):
                if not e["holds"] and len(entries) > 1:
                    nxt = entries[(idx + 1) % len(entries)]
                    e["holds"] = nxt.get("waits", "")
            cycles.append(DeadlockCycle(threads=entries))
    return cycles


def _compute_lock_deadlocks(threads: list[ParsedThread]) -> list[DeadlockCycle]:
    """Detect monitor wait cycles directly from locked_monitors + waiting_to_lock when JVM footer is absent."""
    owners: dict[str, ParsedThread] = {}
    for t in threads:
        for addr, _ in t.locked_monitors:
            owners[addr] = t
        for addr, _ in t.ownable_syncs:
            owners.setdefault(addr, t)

    waiting: dict[str, tuple[ParsedThread, str]] = {}
    for t in threads:
        if t.waiting_to_lock:
            waiting[t.name] = (t, t.waiting_to_lock[0])

    seen_cycles: set[tuple[str, ...]] = set()
    cycles: list[DeadlockCycle] = []
    for start_name in waiting:
        path: list[str] = []
        pos_map: dict[str, int] = {}
        cur_name = start_name
        while cur_name in waiting and cur_name not in pos_map:
            pos_map[cur_name] = len(path)
            path.append(cur_name)
            _, lock_addr = waiting[cur_name]
            owner = owners.get(lock_addr)
            if not owner:
                cur_name = ""
                break
            cur_name = owner.name
        if cur_name in pos_map:
            cyc_names = path[pos_map[cur_name] :]
            if len(cyc_names) >= 2:
                canon = tuple(sorted(cyc_names))
                if canon not in seen_cycles:
                    seen_cycles.add(canon)
                    entries = []
                    for nm in cyc_names:
                        thr, wait_addr = waiting[nm]
                        holds_addr = thr.locked_monitors[0][0] if thr.locked_monitors else ""
                        entries.append({"name": nm, "waits": wait_addr, "holds": holds_addr, "frames": thr.frames[:5]})
                    cycles.append(DeadlockCycle(threads=entries))
    return cycles


def _parse_single_hotspot(raw: str) -> tuple[str, list[ParsedThread], list[DeadlockCycle], int]:
    threads: list[ParsedThread] = []
    cur: Optional[ParsedThread] = None
    in_ownable = False
    virtual_count = 0
    ts = ""

    lines = raw.splitlines()
    for idx, line in enumerate(lines):
        if not ts and _TS_LINE_RE.match(line.strip()):
            ts = line.strip()[:23]
        if line.startswith("Found one Java-level deadlock"):
            cur = None
            in_ownable = False
            break

        if line.startswith('"') and "virtual" in line.lower() and "tid=" in line:
            virtual_count += 1

        mh = _HS_HEADER_RE.match(line)
        if mh:
            name = mh.group(1)
            tid = mh.group(6) or ""
            nid = mh.group(7) or ""
            tail = mh.group(8) or ""
            wl_tag = ""
            if "[STUCK]" in line:
                wl_tag = "STUCK"
            elif "[HOGGING]" in line:
                wl_tag = "HOGGING"
            state = "RUNNABLE" if "runnable" in tail.lower() else "UNKNOWN"
            cur = ParsedThread(
                name=name,
                tid=tid,
                nid=nid,
                nid_int=_parse_nid(nid),
                daemon=bool(mh.group(4)),
                virtual=(" virtual " in line.lower()),
                prio=mh.group(5) or "",
                state=state,
                weblogic_tag=wl_tag,
            )
            threads.append(cur)
            in_ownable = False
            continue

        if cur is None:
            continue

        ms = _HS_STATE_RE.match(line)
        if ms:
            cur.state = ms.group(1)
            continue
        if "Locked ownable synchronizers:" in line:
            in_ownable = True
            continue
        if in_ownable:
            mo = _HS_OWNABLE_RE.match(line)
            if mo:
                cur.ownable_syncs.append((mo.group(1), mo.group(2)))
            elif line.strip() == "":
                in_ownable = False
            continue
        if ma := _HS_AT_RE.match(line):
            cur.frames.append(ma.group(1))
        elif ml := _HS_LOCKED_RE.match(line):
            cur.locked_monitors.append((ml.group(1), ml.group(2)))
        elif mwl := _HS_WAIT_LOCK_RE.match(line):
            cur.waiting_to_lock = (mwl.group(1), mwl.group(2))
        elif mwo := _HS_WAIT_ON_RE.match(line):
            cur.waiting_on = (mwo.group(1), mwo.group(2))
        elif mp := _HS_PARK_RE.match(line):
            cur.parking_to_wait = (mp.group(1), mp.group(2))

    thread_map = {t.name: t for t in threads}
    deadlocks = _parse_hotspot_deadlocks(raw, thread_map)
    if not deadlocks:
        deadlocks = _compute_lock_deadlocks(threads)
    return ts, threads, deadlocks, virtual_count


def _parse_single_openj9(raw: str) -> tuple[str, list[ParsedThread], list[DeadlockCycle], int]:
    threads: list[ParsedThread] = []
    cur: Optional[ParsedThread] = None
    deadlocks: list[DeadlockCycle] = []
    ts = ""

    in_deadlock = False
    dl_entries: list[dict[str, object]] = []
    cur_dl: Optional[dict[str, object]] = None
    expect_owner = False

    for line in raw.splitlines():
        if not ts and line.startswith("1TIDATETIME"):
            ts = line.split(":", 1)[1].strip() if ":" in line else ""
        if line.startswith("1LKDEADLOCK"):
            in_deadlock = True
            dl_entries = []
            cur_dl = None
            expect_owner = False
            continue
        if in_deadlock:
            if (line.strip() == "NULL" and dl_entries) or (
                line and line[0].isdigit() and not line.startswith(("1LK", "2LK", "3LK", "4LK"))
            ):
                if dl_entries:
                    deadlocks.append(DeadlockCycle(threads=dl_entries))
                in_deadlock = False
                cur_dl = None
                expect_owner = False
                if not line.startswith("3XM"):
                    continue
            else:
                m_thr = re.search(r'^2LKDEADLOCKTHR\s+Thread\s+"(.+?)"', line)
                if m_thr:
                    if expect_owner:
                        expect_owner = False
                    else:
                        cur_dl = {"name": m_thr.group(1), "waits": "", "holds": "", "frames": []}
                        dl_entries.append(cur_dl)
                    continue
                if "3LKDEADLOCKOWN" in line:
                    expect_owner = True
                    continue
                m_obj = re.search(r"^4LKDEADLOCKOBJ\s+(.+)$", line)
                if m_obj and cur_dl is not None:
                    cur_dl["waits"] = m_obj.group(1).strip()
                    continue
                continue

        if mt := _J9_THREAD_RE.match(line):
            st = _J9_STATE_MAP.get(mt.group(3), mt.group(3))
            cur = ParsedThread(
                name=mt.group(1),
                tid=mt.group(2),
                prio=mt.group(4),
                state=st,
                daemon=("daemon" in line.lower()),
            )
            threads.append(cur)
            continue
        if cur is None:
            continue
        if mn := _J9_NATIVE_RE.match(line):
            cur.nid = mn.group(1)
            cur.nid_int = _parse_nid(cur.nid)
        elif mb := _J9_BLOCK_RE.match(line):
            mon_desc = mb.group(1).strip()
            addr_m = re.search(r"(0x[0-9a-fA-F]+)", mon_desc)
            addr = addr_m.group(1) if addr_m else mon_desc
            if "Blocked on" in line:
                cur.waiting_to_lock = (addr, mon_desc)
            else:
                cur.waiting_on = (addr, mon_desc)
        elif ms := _J9_STACK_RE.match(line):
            cur.frames.append(ms.group(1))

    return ts, threads, deadlocks, 0


def _parse_jdk21_json(raw: str) -> tuple[str, list[ParsedThread], list[DeadlockCycle], int]:
    """Parse JDK 21+ `jcmd Thread.dump_to_file -format=json` thread dump."""
    data = json.loads(raw)
    td = data.get("threadDump", data) if isinstance(data, dict) else {}
    ts = str(td.get("time") or "")
    containers = td.get("threadContainers") or []

    threads: list[ParsedThread] = []
    virtual_count = 0

    def _visit_container(c: dict) -> None:
        nonlocal virtual_count
        cname = str(c.get("name") or "")
        for t in c.get("threads") or []:
            is_virt = bool(t.get("virtual")) or "virtual" in cname.lower()
            if is_virt:
                virtual_count += 1
            stack = [str(s) for s in (t.get("stack") or [])]
            carrier = str(t.get("carrier") or "")
            pinned = bool(t.get("pinned")) or (
                is_virt and bool(carrier) and any("synchronized" in s.lower() or "park" in s.lower() for s in stack[:3])
                and bool(t.get("monitorsOwned"))
            )
            state = str(t.get("state") or ("WAITING" if stack else "RUNNABLE"))
            monitors = [(str(m.get("object") or ""), str(m.get("class") or "Object")) for m in (t.get("monitorsOwned") or []) if isinstance(m, dict)]
            threads.append(
                ParsedThread(
                    name=str(t.get("name") or f"thread-{t.get('tid', '?')}"),
                    tid=str(t.get("tid") or ""),
                    daemon=bool(t.get("daemon")),
                    virtual=is_virt,
                    pinned=pinned,
                    carrier=carrier,
                    state=state,
                    frames=stack,
                    locked_monitors=monitors,
                )
            )
        for child in c.get("children") or []:
            if isinstance(child, dict):
                _visit_container(child)

    for cont in containers:
        if isinstance(cont, dict):
            _visit_container(cont)

    return ts, threads, [], virtual_count


def _format_duration_between(ts_list: list[str]) -> str:
    parsed: list[datetime] = []
    for raw in ts_list:
        clean = raw.strip()
        if not clean:
            continue
        try:
            parsed.append(datetime.fromisoformat(clean.replace("Z", "+00:00")))
        except ValueError:
            pass
    if len(parsed) >= 2:
        secs = abs((parsed[-1] - parsed[0]).total_seconds())
        return f"{secs:.0f}s ({ts_list[0]} -> {ts_list[-1]})"
    return f"{len(ts_list)} dumps"


def _find_stuck_across_dumps(
    dump_threads: list[list[ParsedThread]],
    timestamps: list[str],
    app_packages: tuple[str, ...] = (),
) -> list[StuckThreadInfo]:
    if len(dump_threads) < 2:
        return []

    by_dump: list[dict[str, ParsedThread]] = [{t.name: t for t in d} for d in dump_threads]
    first_map = by_dump[0]
    stuck: list[StuckThreadInfo] = []

    for name, first_t in first_map.items():
        if _is_idle_top_frame(first_t):
            continue
        sig0 = (first_t.state, tuple(first_t.frames[:8]))
        if not sig0[1]:
            continue
        run_len = 1
        for dmap in by_dump[1:]:
            nxt = dmap.get(name)
            if nxt is None:
                break
            if (nxt.state, tuple(nxt.frames[:8])) == sig0:
                run_len += 1
            else:
                break
        if run_len >= 2:
            dur = _format_duration_between(timestamps[:run_len]) if timestamps else f"{run_len} dumps"
            stuck.append(
                StuckThreadInfo(
                    name=name,
                    state=first_t.state,
                    dumps_seen=run_len,
                    duration_label=dur,
                    top_app_frame=_first_app_frame(first_t.frames, app_packages),
                    top_frame=first_t.frames[0] if first_t.frames else "",
                    frames=first_t.frames[:10],
                )
            )
    stuck.sort(key=lambda s: (-s.dumps_seen, s.name))
    return stuck


def analyze_thread_dumps(
    raw: str,
    top_stacks: int = 10,
    app_packages: tuple[str, ...] = (),
) -> ThreadDumpAnalysis:
    """Parse and analyze one or more HotSpot, OpenJ9, or JDK 21+ JSON thread dumps."""
    stripped = (raw or "").lstrip()

    # Check JDK 21+ JSON format
    if stripped.startswith("{") and '"threadDump"' in stripped:
        vendor = "json-jdk21"
        ts, threads, deadlocks, vcount = _parse_jdk21_json(stripped)
        dumps = [(ts, threads, deadlocks, vcount)]
    elif "0SECTION       TITLE" in raw or "3XMTHREADINFO" in raw:
        vendor = "openj9"
        chunks = re.split(r"(?=^0SECTION\s+TITLE)", raw, flags=re.MULTILINE)
        dumps = [_parse_single_openj9(c) for c in chunks if "3XMTHREADINFO" in c]
    else:
        vendor = "hotspot"
        # Preserve timestamp line immediately preceding "Full thread dump"
        parts = re.split(r"(?=(?:^\d{4}-\d{2}-\d{2}[T ][^\n]*\n)?^Full thread dump )", raw, flags=re.MULTILINE)
        dumps = [_parse_single_hotspot(c) for c in parts if '"' in c and ("java.lang.Thread.State" in c or "tid=" in c)]
        if not dumps:
            dumps = [_parse_single_hotspot(raw)]

    timestamps = [d[0] for d in dumps if d[0]]
    all_thread_lists = [d[1] for d in dumps if d[1]]
    latest_threads = all_thread_lists[-1] if all_thread_lists else []
    deadlocks = dumps[-1][2] if dumps else []
    virtual_count = sum(d[3] for d in dumps[-1:])

    state_counts: dict[str, int] = {}
    daemon_count = 0
    pinned_count = 0
    weblogic_stuck: list[str] = []
    lock_owners: dict[str, ParsedThread] = {}
    virt_frame_counts: dict[str, int] = {}

    for t in latest_threads:
        state_counts[t.state] = state_counts.get(t.state, 0) + 1
        if t.daemon:
            daemon_count += 1
        if t.pinned:
            pinned_count += 1
        if t.virtual:
            topf = t.frames[0] if t.frames else "(no stack)"
            virt_frame_counts[topf] = virt_frame_counts.get(topf, 0) + 1
        if t.weblogic_tag:
            weblogic_stuck.append(f"[{t.weblogic_tag}] {t.name}")
        for addr, _ in t.locked_monitors:
            lock_owners[addr] = t
        for addr, _ in t.ownable_syncs:
            lock_owners.setdefault(addr, t)

    waiters_by_addr: dict[str, tuple[str, list[ParsedThread]]] = {}
    for t in latest_threads:
        if t.waiting_to_lock:
            addr, cls = t.waiting_to_lock
            if addr not in waiters_by_addr:
                waiters_by_addr[addr] = (cls, [])
            waiters_by_addr[addr][1].append(t)

    contention: list[dict[str, object]] = []
    for addr, (cls, waiters) in sorted(waiters_by_addr.items(), key=lambda kv: -len(kv[1][1])):
        owner_t = lock_owners.get(addr)
        contention.append(
            {
                "addr": addr,
                "cls": cls,
                "waiters_count": len(waiters),
                "owner": owner_t.name if owner_t else "",
                "owner_state": owner_t.state if owner_t else "",
                "owner_frames": owner_t.frames[:8] if owner_t else [],
            }
        )

    park_by_addr: dict[str, tuple[str, int]] = {}
    for t in latest_threads:
        if t.parking_to_wait:
            addr, cls = t.parking_to_wait
            prev_cls, prev_n = park_by_addr.get(addr, (cls, 0))
            park_by_addr[addr] = (prev_cls, prev_n + 1)
    parking_groups = [
        {"addr": addr, "cls": cls, "count": cnt}
        for addr, (cls, cnt) in sorted(park_by_addr.items(), key=lambda kv: -kv[1][1])
        if cnt > 3
    ]

    pools: dict[str, list[ParsedThread]] = {}
    for t in latest_threads:
        prefix = _strip_pool_prefix(t.name)
        if prefix:
            pools.setdefault(prefix, []).append(t)
    pool_saturation: list[dict[str, object]] = []
    for pool_name, members in sorted(pools.items(), key=lambda kv: -len(kv[1])):
        if len(members) < 2:
            continue
        idle = sum(1 for m in members if _is_idle_pool_thread(m))
        busy = len(members) - idle
        pct = (busy / len(members)) * 100.0 if members else 0.0
        pool_saturation.append({"pool": pool_name, "total": len(members), "busy": busy, "idle": idle, "busy_pct": pct})

    stack_map: dict[tuple[str, ...], list[str]] = {}
    for t in latest_threads:
        if not t.frames:
            continue
        key = tuple(t.frames[:10])
        stack_map.setdefault(key, []).append(t.name)
    identical_stacks = [
        {"count": len(names), "samples": names[:5], "frames": list(key)}
        for key, names in sorted(stack_map.items(), key=lambda kv: -len(kv[1]))
        if len(names) >= 3
    ][: max(1, top_stacks)]

    stuck_threads = _find_stuck_across_dumps(all_thread_lists, timestamps, app_packages=app_packages)
    in_deadlock = {e.get("name") for c in deadlocks for e in c.threads}
    stuck_threads = [st for st in stuck_threads if st.name not in in_deadlock]
    virt_top = sorted(virt_frame_counts.items(), key=lambda kv: (-kv[1], kv[0]))

    verdict_parts: list[str] = []
    if deadlocks:
        verdict_parts.append(f"Deadlock detected ({len(deadlocks)} cycle(s)).")
    if contention and int(contention[0]["waiters_count"]) >= 3:
        tc = contention[0]
        verdict_parts.append(
            f"{tc['waiters_count']} threads are BLOCKED waiting on <{tc['addr']}> ({tc['cls']}) held by '{tc['owner'] or 'unknown'}'."
        )
    if stuck_threads:
        verdict_parts.append(f"{len(stuck_threads)} thread(s) stuck with identical stacks across {len(all_thread_lists)} dumps.")
    saturated = [p for p in pool_saturation if float(p["busy_pct"]) >= 90.0]
    if saturated:
        names = ", ".join(str(p["pool"]) for p in saturated)
        verdict_parts.append(f"Thread pool saturation (>=90% busy) in {names}.")
    if weblogic_stuck:
        verdict_parts.append(f"{len(weblogic_stuck)} WebLogic [STUCK]/[HOGGING] thread(s) present.")
    if pinned_count:
        verdict_parts.append(f"{pinned_count} virtual thread(s) pinned to carrier threads.")
    if not verdict_parts:
        runnable = state_counts.get("RUNNABLE", 0)
        verdict_parts.append(
            f"No deadlocks or severe pool saturation detected ({runnable} RUNNABLE of {len(latest_threads)} threads)."
        )

    return ThreadDumpAnalysis(
        vendor=vendor,
        dump_count=len(dumps),
        timestamps=timestamps,
        total_threads=len(latest_threads),
        daemon_count=daemon_count,
        virtual_thread_count=virtual_count,
        pinned_virtual_count=pinned_count,
        state_counts=state_counts,
        deadlocks=deadlocks,
        contention=contention,
        parking_groups=parking_groups,
        pool_saturation=pool_saturation,
        identical_stacks=identical_stacks,
        stuck_threads=stuck_threads,
        virtual_top_frames=virt_top,
        weblogic_stuck=weblogic_stuck,
        threads=latest_threads,
        verdict=" ".join(verdict_parts),
    )
