"""
Memory, OutOfMemoryError, container OOMKill, classloader-leak, and GC rules.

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

_CONTAINER_OOM_RE = re.compile(r"\b(OOMKilled|Killed process\s+\d+.*java|exit code\s*137)\b", re.IGNORECASE)
_REDEPLOY_LEAK_RE = re.compile(
    r"(appears to have started a thread named \[[^\]]+\] but has failed to stop it|"
    r"created a ThreadLocal with key of type)",
    re.IGNORECASE,
)


def _match_oom_msg(pattern: re.Pattern[str]) -> callable:
    def _fn(sig: Signals) -> Optional[Match]:
        hit = find_exception_match(sig, ("OutOfMemoryError",), pattern)
        if hit:
            depth, link, _ = hit
            extra = {}
            if sig.thread_dump:
                extra["thread_count"] = sig.thread_dump.total_threads
            return Match(
                confidence="high",
                evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
                extracted=extra,
                depth=depth,
            )
        if sig.hs_err and sig.hs_err.native_oom_alloc and pattern.search(sig.raw_text):
            return Match(
                confidence="high",
                evidence=quote_evidence(f"Native OOM: {sig.hs_err.native_oom_alloc} {sig.hs_err.native_oom_bytes} bytes"),
                depth=0,
            )
        return None

    return _fn


def _match_native_thread_oom(sig: Signals) -> Optional[Match]:
    pat = re.compile(r"unable to create (?:new )?native thread", re.IGNORECASE)
    hit = find_exception_match(sig, ("OutOfMemoryError",), pat)
    if not hit:
        return None
    depth, link, _ = hit
    extra = {}
    if sig.thread_dump:
        extra["thread_count"] = sig.thread_dump.total_threads
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
        extracted=extra,
        depth=depth,
    )


def _match_container_oom(sig: Signals) -> Optional[Match]:
    if "OutOfMemoryError" in sig.raw_text:
        return None
    m = _CONTAINER_OOM_RE.search(sig.raw_text)
    if not m:
        return None
    line = next((ln.strip() for ln in sig.raw_text.splitlines() if m.group(1).lower() in ln.lower()), m.group(0))
    return Match(confidence="high", evidence=quote_evidence(line), depth=1)


def _match_classloader_leak(sig: Signals) -> Optional[Match]:
    m = _REDEPLOY_LEAK_RE.search(sig.raw_text)
    if not m:
        return None
    line = next((ln.strip() for ln in sig.raw_text.splitlines() if m.group(1) in ln), m.group(0))
    has_meta = "metaspace" in sig.raw_text.lower() or "permgen" in sig.raw_text.lower()
    return Match(
        confidence="high" if has_meta else "medium",
        evidence=quote_evidence(line),
        extracted={"metaspace_present": has_meta},
        depth=2,
    )


def _match_gc_leak_or_thrash(sig: Signals) -> Optional[Match]:
    if not sig.gc_analysis:
        return None
    gc = sig.gc_analysis
    if gc.back_to_back_full_gcs > 0 or (gc.heap_slope_mb_per_hour is not None and gc.heap_slope_mb_per_hour >= 5.0):
        return Match(
            confidence="high",
            evidence=quote_evidence(gc.verdict),
            extracted={
                "slope_mb_per_hour": gc.heap_slope_mb_per_hour,
                "full_gcs": gc.full_gc_count,
                "b2b_full": gc.back_to_back_full_gcs,
            },
            depth=0,
        )
    return None


def _match_gc_stalls_or_evac(sig: Signals) -> Optional[Match]:
    if not sig.gc_analysis:
        return None
    gc = sig.gc_analysis
    if gc.allocation_stall_count > 0 or gc.degenerated_pause_count > 0 or gc.to_space_exhausted_count > 0:
        return Match(
            confidence="high",
            evidence=quote_evidence(gc.verdict),
            extracted={
                "stalls": gc.allocation_stall_count,
                "degenerated": gc.degenerated_pause_count,
                "to_space": gc.to_space_exhausted_count,
            },
            depth=0,
        )
    return None


RULES: tuple[Rule, ...] = (
    Rule(
        id="MEM-001",
        title="OutOfMemoryError: Java heap space",
        category="memory",
        match=_match_oom_msg(re.compile(r"Java heap space", re.IGNORECASE)),
        explanation=(
            "The Java heap could not satisfy an allocation even after GC. Either `-Xmx` is undersized for normal workload "
            "or a memory leak retains objects across GC cycles."
        ),
        confirm=("Check GC logs with triage_gc_log for rising post-GC heap occupancy or back-to-back full GCs.",),
        refute=("A one-off oversized request spike caused a transient allocation burst.",),
        next_steps=(
            "Inspect the top allocation stack frames in triage_map_source.",
            "Analyze GC logs (if available) with triage_gc_log.",
        ),
        tools=("triage_map_source", "triage_gc_log"),
        live=("jvm_heap_summary", "jvm_class_histogram"),
        signature_hint="OutOfMemoryError: Java heap space",
        aliases=("Java heap space", "MEM-001"),
    ),
    Rule(
        id="MEM-002",
        title="OutOfMemoryError: GC overhead limit exceeded",
        category="memory",
        match=_match_oom_msg(re.compile(r"GC overhead limit exceeded", re.IGNORECASE)),
        explanation=(
            "The JVM spent over 98% of time doing garbage collection while recovering under 2% of heap space across repeated full GCs."
        ),
        confirm=("Check GC logs for back-to-back full GCs freeing <10% heap.",),
        refute=("Paused host VM / hypervisor steal time only without full GC loops.",),
        next_steps=("Check live heap and top classes in appserver-mcp, and analyze GC logs.",),
        tools=("triage_gc_log", "triage_map_source"),
        live=("jvm_heap_summary", "jvm_gc_stats", "jvm_class_histogram"),
        signature_hint="OutOfMemoryError: GC overhead limit exceeded",
        aliases=("GC overhead limit exceeded", "MEM-002"),
    ),
    Rule(
        id="MEM-003",
        title="OutOfMemoryError: Metaspace",
        category="memory",
        match=_match_oom_msg(re.compile(r"\bMetaspace\b", re.IGNORECASE)),
        explanation=(
            "Class metadata space (Metaspace) reached `-XX:MaxMetaspaceSize` or OS memory limits. "
            "Typically caused by hot-redeploy classloader leaks, unbounded dynamic proxies (CGLIB/Groovy/Nashorn), or an undersized MaxMetaspaceSize."
        ),
        confirm=("Check Tomcat/appserver logs for thread/ThreadLocal redeploy leak warnings and Metaspace growth.",),
        refute=("`-XX:MaxMetaspaceSize` is explicitly set too low for initial startup.",),
        next_steps=(
            "Inspect the class-loading stack frame via triage_map_source.",
            "Check live class histogram and native memory tracking via appserver-mcp.",
        ),
        tools=("triage_map_source",),
        live=("jvm_class_histogram", "jvm_native_memory", "jvm_flags"),
        signature_hint="OutOfMemoryError: Metaspace",
        aliases=("Metaspace", "MEM-003"),
    ),
    Rule(
        id="MEM-004",
        title="OutOfMemoryError: Compressed class space",
        category="memory",
        match=_match_oom_msg(re.compile(r"Compressed class space", re.IGNORECASE)),
        explanation=(
            "The compressed class pointer space (`-XX:CompressedClassSpaceSize`, default 1 GB) filled up due to very large numbers of loaded classes or leaked class loaders."
        ),
        confirm=("Inspect JVM flags for `CompressedClassSpaceSize` and check loaded class count.",),
        refute=("General native malloc failure outside class metadata.",),
        next_steps=("Check dynamic proxy / classloader leak patterns in code.",),
        tools=("triage_map_source",),
        live=("jvm_flags", "jvm_native_memory", "jvm_class_histogram"),
        signature_hint="OutOfMemoryError: Compressed class space",
        aliases=("Compressed class space", "MEM-004"),
    ),
    Rule(
        id="MEM-005",
        title="OutOfMemoryError: Direct buffer memory",
        category="memory",
        match=_match_oom_msg(re.compile(r"Direct buffer memory", re.IGNORECASE)),
        explanation=(
            "Off-heap NIO direct ByteBuffers (frequently used by Netty, gRPC, or file/HTTP channels) exceeded `-XX:MaxDirectMemorySize`."
        ),
        confirm=("Inspect Netty/NIO buffer allocation code and `-XX:MaxDirectMemorySize` flag.",),
        refute=("Heap exhaustion only.",),
        next_steps=(
            "Check for un-released `ByteBuf` instances (`ReferenceCountUtil.release`) in the stack trace.",
            "Review `-XX:MaxDirectMemorySize` and Netty allocator flags.",
        ),
        tools=("triage_map_source",),
        live=("jvm_native_memory", "jvm_flags"),
        signature_hint="OutOfMemoryError: Direct buffer memory / Cannot reserve ... bytes of direct buffer memory",
        aliases=("Direct buffer memory", "MEM-005"),
    ),
    Rule(
        id="MEM-006",
        title="OutOfMemoryError: unable to create native thread",
        category="memory",
        match=_match_native_thread_oom,
        explanation=(
            "The OS refused a new thread creation due to process/user thread limits (`ulimit -u`, cgroup `pids.max`), "
            "native memory pressure (`-Xss` x thread count), or an unbounded thread-pool leak."
        ),
        confirm=("Pair with `triage_thread_dump` to check total thread count and pool naming.",),
        refute=("Java heap OOM.",),
        next_steps=("Analyze a thread dump to find which thread pool is spawning unbounded threads.",),
        tools=("triage_thread_dump", "triage_map_source"),
        live=("jvm_thread_dump", "jvm_native_memory"),
        signature_hint="OutOfMemoryError: unable to create native thread",
        aliases=("unable to create native thread", "unable to create new native thread", "MEM-006"),
    ),
    Rule(
        id="MEM-007",
        title="OutOfMemoryError: Requested array size exceeds VM limit",
        category="memory",
        match=_match_oom_msg(re.compile(r"Requested array size exceeds VM limit", re.IGNORECASE)),
        explanation=(
            "Code tried to allocate an array larger than the JVM maximum (`~Integer.MAX_VALUE - 2`), "
            "commonly from corrupted length fields or huge deserialized payloads."
        ),
        confirm=("Inspect the array allocation site at the root-cause frame.",),
        refute=("Normal heap size exhaustion.",),
        next_steps=("Check input size validation at the allocation line via triage_map_source.",),
        tools=("triage_map_source",),
        live=("jdwp_plan_from_stacktrace",),
        signature_hint="OutOfMemoryError: Requested array size exceeds VM limit",
        aliases=("Requested array size exceeds VM limit", "MEM-007"),
    ),
    Rule(
        id="MEM-008",
        title="OutOfMemoryError: Map failed",
        category="memory",
        match=_match_oom_msg(re.compile(r"\bMap failed\b", re.IGNORECASE)),
        explanation=(
            "Memory-mapping (`mmap`) failed at the OS level, often because `vm.max_map_count` was exhausted or virtual address space is full."
        ),
        confirm=("Check OS `vm.max_map_count` and open mapped segments (`MappedByteBuffer` / Lucene / RocksDB).",),
        refute=("Standard Java heap exhaustion.",),
        next_steps=("Check `MappedByteBuffer` callers and OS `vm.max_map_count` limits.",),
        tools=("triage_map_source",),
        live=("jvm_native_memory", "jvm_flags"),
        signature_hint="OutOfMemoryError: Map failed",
        aliases=("Map failed", "MEM-008"),
    ),
    Rule(
        id="MEM-009",
        title="OS / Container OOM Kill (exit code 137 / OOMKilled)",
        category="memory",
        match=_match_container_oom,
        explanation=(
            "The Linux kernel or container runtime killed the JVM (`SIGKILL` / exit 137) before Java could throw an `OutOfMemoryError`, "
            "because total RSS (heap + Metaspace + direct buffers + thread stacks + native libs) exceeded the cgroup or host limit."
        ),
        confirm=("Check container memory limit vs `-Xmx` + non-heap footprint and `dmesg` / orchestrator events.",),
        refute=("Manual `kill -9` by an operator.",),
        next_steps=("Inspect container RAM headroom and `-Xmx` / `-XX:MaxRAMPercentage`.",),
        tools=("triage_hs_err", "triage_gc_log"),
        live=("jvm_native_memory", "jvm_flags", "appserver_jvm_options"),
        signature_hint="OOMKilled / Killed process ... java / exit code 137 without Java OOM",
        aliases=("OOMKilled", "137", "Killed process", "MEM-009"),
    ),
    Rule(
        id="MEM-010",
        title="Webapp classloader leak on redeploy (threads / ThreadLocal not cleaned up)",
        category="memory",
        match=_match_classloader_leak,
        explanation=(
            "A servlet container warned that threads or `ThreadLocal` keys started by the application outlived undeploy, "
            "pinning the entire `WebappClassLoader` in Metaspace and eventually causing `OutOfMemoryError: Metaspace`."
        ),
        confirm=("Verify multiple redeploys occurred without restarting the container and Metaspace climbed.",),
        refute=("Shutdown already tore down the JVM immediately afterward.",),
        next_steps=("Close custom thread pools (`ServletContextListener.contextDestroyed`) and remove `ThreadLocal` values in a `finally` block.",),
        tools=("triage_scan_log",),
        live=("jvm_class_histogram", "appserver_list_deployments"),
        signature_hint="appears to have started a thread named [...] but has failed to stop it / ThreadLocal leak",
        aliases=("classloader leak", "failed to stop it", "ThreadLocal", "MEM-010"),
    ),
    Rule(
        id="GC-001",
        title="GC heap leak trend or back-to-back full GC thrashing",
        category="gc",
        match=_match_gc_leak_or_thrash,
        explanation=(
            "GC logs show either rising post-GC live heap across >=5 collections or back-to-back full GCs (<10s apart) "
            "reclaiming less than 10% of the heap, which directly precedes heap OOM."
        ),
        confirm=("Check the GC slope and full-GC counts in `triage_gc_log`.",),
        refute=("Temporary cache warm-up with flattening plateau.",),
        next_steps=("Analyze live class dominators using `appserver-mcp` `jvm_class_histogram`.",),
        tools=("triage_gc_log",),
        live=("jvm_heap_summary", "jvm_class_histogram", "jvm_gc_stats"),
        signature_hint="Post-GC heap rising trend / back-to-back Full GCs freeing <10%",
        aliases=("GC thrashing", "heap leak", "GC-001"),
    ),
    Rule(
        id="GC-002",
        title="Collector stall / evacuation failure (ZGC Allocation Stall / G1 To-space exhausted / Shenandoah Degenerated)",
        category="gc",
        match=_match_gc_stalls_or_evac,
        explanation=(
            "Application allocation rate outpaced the concurrent collector's ability to reclaim space, causing ZGC allocation stalls, "
            "G1 evacuation failures (`To-space exhausted`), or Shenandoah degenerated STW pauses."
        ),
        confirm=("Run `triage_gc_log` to see stall counts and pause percentiles.",),
        refute=("Only infrequent normal young pauses.",),
        next_steps=("Increase heap headroom (`-Xmx`), tune `-XX:G1ReservePercent`, or reduce large/humongous allocations.",),
        tools=("triage_gc_log",),
        live=("jvm_flags", "jvm_heap_summary"),
        signature_hint="Allocation Stall / To-space exhausted / Pause Degenerated GC",
        aliases=("Allocation Stall", "To-space exhausted", "Degenerated GC", "GC-002"),
    ),
)
