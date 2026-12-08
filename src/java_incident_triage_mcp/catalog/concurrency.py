"""
Concurrency, deadlock, contention, executor saturation, recursion, and stuck-thread rules.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from typing import Optional

from java_incident_triage_mcp.catalog import (
    Match,
    Rule,
    Signals,
    find_exception_match,
    quote_evidence,
)

_WL_STUCK_RE = re.compile(r"\[STUCK\] ExecuteThread[^\n]*", re.IGNORECASE)
_WAS_HUNG_RE = re.compile(r"WSVR0605W:[^\n]*may be hung", re.IGNORECASE)


def _match_deadlock(sig: Signals) -> Optional[Match]:
    if sig.thread_dump and sig.thread_dump.deadlocks:
        cyc = sig.thread_dump.deadlocks[0]
        names = ", ".join(str(t.get("name")) for t in cyc.threads)
        return Match(
            confidence="high",
            evidence=quote_evidence(f"Deadlock cycle among: {names}"),
            extracted={"cycles": len(sig.thread_dump.deadlocks)},
            depth=0,
        )
    return None


def _match_lock_contention(sig: Signals) -> Optional[Match]:
    if sig.thread_dump and sig.thread_dump.contention:
        top = sig.thread_dump.contention[0]
        if int(top["waiters_count"]) >= 5:
            return Match(
                confidence="high",
                evidence=quote_evidence(
                    f"{top['waiters_count']} threads BLOCKED waiting on <{top['addr']}> ({top['cls']}) held by {top['owner'] or 'unknown'}"
                ),
                extracted={"waiters": top["waiters_count"], "owner": top["owner"]},
                depth=1,
            )
    return None


def _match_stuck_across_dumps(sig: Signals) -> Optional[Match]:
    if sig.thread_dump and sig.thread_dump.stuck_threads:
        st = sig.thread_dump.stuck_threads[0]
        return Match(
            confidence="high",
            evidence=quote_evidence(
                f"{len(sig.thread_dump.stuck_threads)} stuck thread(s), e.g. {st.name} across {st.dumps_seen} dumps @ {st.top_app_frame or st.top_frame}"
            ),
            extracted={"stuck_count": len(sig.thread_dump.stuck_threads)},
            depth=1,
        )
    return None


def _match_rejected_exec(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("RejectedExecutionException",))
    if not hit:
        return None
    depth, link, _ = hit
    shut = "shut down" in (link.message or "").lower() or "terminated" in (link.message or "").lower()
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
        extracted={"executor_shutdown": shut},
        depth=depth,
    )


def _match_cme(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("ConcurrentModificationException",))
    if not hit:
        return None
    depth, link, _ = hit
    owner_fr = next(
        (fr.fq_method + f"({fr.file_name}:{fr.line})" for fr in link.frames if fr.kind == "app"),
        link.frames[0].fq_method if link.frames else "",
    )
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}", f"at {owner_fr}" if owner_fr else ""),
        extracted={"owner_frame": owner_fr},
        depth=depth,
    )


def _match_stackoverflow(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("StackOverflowError",))
    if not hit:
        return None
    depth, link, _ = hit
    cyc = sig.analyses[0].cycle if sig.analyses else None
    ev = [f"{link.exc_class}: {link.message}".strip()]
    is_ser_cycle = False
    if cyc:
        ev.append(f"Repeating cycle (length {cyc.cycle_length}, x{cyc.repeats}): " + " -> ".join(f.fq_method for f in cyc.frames[:5]))
        joined = " ".join(f.fq_method for f in cyc.frames)
        is_ser_cycle = any(k in joined for k in ("jackson", "toString", "hashCode"))
    return Match(
        confidence="high",
        evidence=quote_evidence(*ev),
        extracted={"cycle_len": cyc.cycle_length if cyc else 0, "entity_or_json_cycle": is_ser_cycle},
        depth=depth,
    )


def _match_server_hung(sig: Signals) -> Optional[Match]:
    m1 = _WL_STUCK_RE.search(sig.raw_text)
    m2 = _WAS_HUNG_RE.search(sig.raw_text)
    if not (m1 or m2):
        return None
    txt = m1.group(0) if m1 else m2.group(0)
    return Match(confidence="high", evidence=quote_evidence(txt), depth=1)


RULES: tuple[Rule, ...] = (
    Rule(
        id="CONC-001",
        title="Java thread deadlock detected",
        category="concurrency",
        match=_match_deadlock,
        explanation=(
            "Two or more threads hold locks in opposite orders and wait permanently for each other. "
            "No timeout can rescue a monitor deadlock; only restarting the JVM restores the affected threads."
        ),
        confirm=("Inspect the lock cycle and stack frames from `triage_thread_dump`.",),
        refute=("No cycle reported in thread dump locks.",),
        next_steps=("Run triage_map_source on the two locking call sites to impose a consistent global lock order.",),
        tools=("triage_thread_dump", "triage_map_source"),
        live=("jvm_thread_dump",),
        signature_hint="Deadlock cycle in HotSpot or OpenJ9 thread dump",
        aliases=("deadlock", "CONC-001"),
    ),
    Rule(
        id="CONC-002",
        title="Severe lock contention (>=5 threads blocked on one monitor)",
        category="concurrency",
        match=_match_lock_contention,
        explanation=(
            "At least five worker threads are BLOCKED waiting to acquire the same monitor held by a single thread, "
            "which is often performing slow I/O or holding a coarse-grained lock."
        ),
        confirm=("Inspect what the lock holder is doing in `triage_thread_dump`.",),
        refute=("Normal short-lived synchronized call with <5 waiters.",),
        next_steps=(
            "Map the lock holder's stack with triage_map_source to avoid holding the lock across network/DB I/O.",
        ),
        tools=("triage_thread_dump", "triage_map_source"),
        live=("jvm_thread_dump", "jvm_hot_threads"),
        signature_hint=">= 5 threads BLOCKED on the same monitor in a thread dump",
        aliases=("lock contention", "BLOCKED", "CONC-002"),
    ),
    Rule(
        id="CONC-003",
        title="Stuck threads repeating across consecutive thread dumps",
        category="concurrency",
        match=_match_stuck_across_dumps,
        explanation=(
            "One or more active threads retained the exact same state and top 8 stack frames across multiple consecutive dumps "
            "(excluding idle pool/acceptor waits), indicating a hung downstream call, lock wait, or infinite loop."
        ),
        confirm=("Compare timestamps across the dumps in `triage_thread_dump`.",),
        refute=("Only one dump was provided or top frames are idle pool `getTask()`/`Object.wait()`.",),
        next_steps=("Check CPU usage (`jvm_hot_threads`) or socket timeouts on the stuck frame.",),
        tools=("triage_thread_dump", "triage_map_source"),
        live=("jvm_thread_dump", "jvm_hot_threads"),
        signature_hint="Same thread, state, and top 8 frames across >=2 consecutive dumps",
        aliases=("stuck threads", "CONC-003"),
    ),
    Rule(
        id="CONC-004",
        title="Executor pool saturation or shutdown (RejectedExecutionException)",
        category="concurrency",
        match=_match_rejected_exec,
        explanation=(
            "A thread pool rejected submitted work either because its queue and max threads are full or because the executor "
            "has already started shutting down."
        ),
        confirm=("Inspect the exception message for 'shut down'/'Terminated' vs queue capacity.",),
        refute=("Caller intentionally handles backpressure rejections.",),
        next_steps=("Inspect pool sizing (`corePoolSize`, `maxPoolSize`, `queueCapacity`) and lifecycle shutdown ordering.",),
        tools=("triage_map_source", "triage_thread_dump"),
        live=("jvm_thread_dump",),
        signature_hint="RejectedExecutionException (pool full vs shut down)",
        aliases=("RejectedExecutionException", "CONC-004"),
    ),
    Rule(
        id="CONC-005",
        title="Concurrent collection mutation (ConcurrentModificationException)",
        category="concurrency",
        match=_match_cme,
        explanation=(
            "A non-thread-safe collection (`ArrayList`, `HashMap`, etc.) was modified while being iterated over, "
            "either in the same thread without `Iterator.remove()` or concurrently across threads without synchronization."
        ),
        confirm=("Inspect the collection and loop at the owning application frame.",),
        refute=("Intentional fail-fast test.",),
        next_steps=("Use `Iterator.remove()`, iterate a defensive copy, or use a concurrent collection.",),
        tools=("triage_map_source",),
        live=("jdwp_plan_from_stacktrace",),
        signature_hint="ConcurrentModificationException",
        aliases=("ConcurrentModificationException", "CONC-005"),
    ),
    Rule(
        id="CONC-006",
        title="StackOverflowError recursion cycle",
        category="concurrency",
        match=_match_stackoverflow,
        explanation=(
            "Unbounded recursion exhausted the thread stack. In Spring/JPA apps this frequently comes from bidirectional entity "
            "`toString()`, `hashCode()`, `equals()`, or Jackson serialization cycles."
        ),
        confirm=("Check the detected repeating frame cycle in `triage_parse_stack`.",),
        refute=("Legitimate deep recursion solved by larger `-Xss`.",),
        next_steps=("Break the cycle (`@JsonIgnore`/`@ToString.Exclude` or add a base-case termination check).",),
        tools=("triage_parse_stack", "triage_map_source"),
        live=(),
        signature_hint="StackOverflowError with repeating stack cycle",
        aliases=("StackOverflowError", "recursion", "CONC-006"),
    ),
    Rule(
        id="CONC-007",
        title="App-server hung-thread alert (WebLogic [STUCK] / WebSphere WSVR0605W)",
        category="concurrency",
        match=_match_server_hung,
        explanation=(
            "The application server's own thread monitor flagged a worker thread as active longer than its configured stuck-thread threshold "
            "(`[STUCK] ExecuteThread` on WebLogic or `WSVR0605W` on WebSphere)."
        ),
        confirm=("Inspect the stack attached to the `[STUCK]` or `WSVR0605W` log entry.",),
        refute=("Long batch upload intentionally exceeding stuck threshold.",),
        next_steps=("Inspect downstream DB/HTTP timeouts at the hung thread's application frame.",),
        tools=("triage_thread_dump", "triage_scan_log", "triage_map_source"),
        live=("jvm_thread_dump", "appserver_health_signals"),
        signature_hint="[STUCK] ExecuteThread / WSVR0605W ... may be hung",
        aliases=("WSVR0605W", "[STUCK]", "ExecuteThread", "CONC-007"),
    ),
)
