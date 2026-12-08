"""
Runtime application exceptions (NPE, Resilience4j circuit breaker, HTTP client errors)
and HotSpot hs_err crash classification rules.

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
from java_incident_triage_mcp.redact import redact_text

_URL_HOST_RE = re.compile(r"https?://([A-Za-z0-9._-]+(?::\d+)?)")
_STATUS_CODE_RE = re.compile(r"\b([45]\d{2})\b")


def _match_helpful_npe(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("NullPointerException",))
    if not hit:
        return None
    depth, link, _ = hit
    npe = sig.analyses[0].helpful_npe if sig.analyses else None
    if not npe:
        return None
    extra = {
        "null_expression": npe.null_expression,
        "missing_debug_info": npe.missing_debug_info,
    }
    ev = [f"{link.exc_class}: {link.message}"]
    if npe.missing_debug_info:
        ev.append(f"Compiled without -g debug info ({npe.null_expression})")
    return Match(confidence="high", evidence=quote_evidence(*ev), extracted=extra, depth=depth)


def _match_plain_npe(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("NullPointerException",))
    if not hit:
        return None
    depth, link, _ = hit
    npe = sig.analyses[0].helpful_npe if sig.analyses else None
    if npe:
        return None
    return Match(
        confidence="medium",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}".strip(": ")),
        depth=depth,
    )


def _match_circuit_open(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("CallNotPermittedException",))
    if not hit:
        return None
    depth, link, _ = hit
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
        depth=depth,
    )


def _match_http_client_err(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(
        sig,
        ("HttpClientErrorException", "HttpServerErrorException", "FeignException", "RestClientResponseException", "WebClientResponseException"),
    )
    if not hit:
        return None
    depth, link, _ = hit
    msg = redact_text(link.message or "")
    hm = _URL_HOST_RE.search(msg)
    sm = _STATUS_CODE_RE.search(msg)
    extra = {
        "host": hm.group(1) if hm else "",
        "status": int(sm.group(1)) if sm else 0,
    }
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{link.exc_class}: {msg}"),
        extracted=extra,
        depth=depth,
    )


def _match_hserr_rule(target_id: str) -> callable:
    def _fn(sig: Signals) -> Optional[Match]:
        if sig.hs_err and sig.hs_err.is_hs_err and sig.hs_err.rule_id == target_id:
            ev = [sig.hs_err.title]
            if sig.hs_err.frame_library:
                ev.append(f"[{sig.hs_err.frame_type}] {sig.hs_err.frame_library} {sig.hs_err.frame_detail}".strip())
            elif sig.hs_err.native_oom_alloc:
                ev.append(f"{sig.hs_err.native_oom_alloc} failed {sig.hs_err.native_oom_bytes} bytes")
            return Match(confidence="high", evidence=quote_evidence(*ev), depth=0)
        return None

    return _fn


RULES: tuple[Rule, ...] = (
    Rule(
        id="RUN-001",
        title="Helpful NullPointerException (JEP 358 null expression identified)",
        category="runtime",
        match=_match_helpful_npe,
        explanation=(
            "A dereference failed because a specific expression evaluated to `null`. "
            "If the message shows `<localN>`, the class was compiled without `-g` local-variable debug info."
        ),
        confirm=("Inspect the exact null expression and line in `triage_map_source`.",),
        refute=("Outer wrapper hid a different cause.",),
        next_steps=("Check why that variable/field was null at the root-cause line via triage_map_source or jdwp_plan_from_stacktrace.",),
        tools=("triage_map_source", "triage_blame", "triage_suspect_commits"),
        live=("jdwp_plan_from_stacktrace",),
        signature_hint='NullPointerException: Cannot invoke/read/assign ... because "<expr>" is null',
        aliases=("NullPointerException", "JEP 358", "RUN-001"),
    ),
    Rule(
        id="RUN-002",
        title="NullPointerException at application frame",
        category="runtime",
        match=_match_plain_npe,
        explanation="A `null` reference was dereferenced at the root-cause application frame (JDK <14 or `-XX:-ShowCodeDetailsInExceptionMessages`).",
        confirm=("Inspect the variables used on the failing line in `triage_map_source`.",),
        refute=("Null propagated from an unvalidated upstream payload or missing DB row.",),
        next_steps=("Map the root-cause frame with triage_map_source and inspect recent changes with triage_suspect_commits.",),
        tools=("triage_map_source", "triage_blame"),
        live=("jdwp_plan_from_stacktrace",),
        signature_hint="NullPointerException without JEP 358 detail",
        aliases=("NPE", "RUN-002"),
    ),
    Rule(
        id="RUN-003",
        title="Resilience4j CircuitBreaker OPEN (CallNotPermittedException)",
        category="runtime",
        match=_match_circuit_open,
        explanation=(
            "The Resilience4j circuit breaker is OPEN and rejecting calls immediately without calling the downstream service. "
            "The true cause is the earlier failures/timeouts that tripped the circuit."
        ),
        confirm=("Scan earlier log entries before the circuit opened (`triage_scan_log`).",),
        refute=("Downstream endpoint already recovered and circuit just transitioned half-open.",),
        next_steps=("Scan the previous 10–30 minutes in the log with triage_scan_log to find the failures that opened the breaker.",),
        tools=("triage_scan_log", "triage_map_source"),
        live=("appserver_search_log",),
        signature_hint="CallNotPermittedException",
        aliases=("CallNotPermittedException", "Resilience4j", "RUN-003"),
    ),
    Rule(
        id="RUN-004",
        title="Downstream HTTP 4xx/5xx failure (RestTemplate / WebClient / Feign)",
        category="runtime",
        match=_match_http_client_err,
        explanation="A downstream HTTP API returned an error response status (`4xx`/`5xx`) to Spring RestTemplate, WebClient, or Feign.",
        confirm=("Check the downstream HTTP status code and host in the redacted evidence.",),
        refute=("Local validation error.",),
        next_steps=("Inspect downstream service logs for the failing host and validate outgoing request payload/auth.",),
        tools=("triage_map_source",),
        live=("appserver_read_config",),
        signature_hint="HttpClientErrorException / HttpServerErrorException / FeignException",
        aliases=("HttpClientErrorException", "HttpServerErrorException", "FeignException", "RUN-004"),
    ),
    # hs_err Crash rules (section 8.5 / 9.2)
    Rule(
        id="CRASH-001",
        title="JVM crash: native memory allocation (mmap/malloc) failed",
        category="crash",
        match=_match_hserr_rule("CRASH-001"),
        explanation="The JVM aborted because the OS refused native `mmap`/`malloc` memory allocation (container cgroup limit, `vm.max_map_count`, or native leak).",
        confirm=("Inspect container memory limits and `-Xmx` + non-heap allocations in `triage_hs_err`.",),
        refute=("Crash inside JNI C library.",),
        next_steps=("Compare container memory limits against `-Xmx`, Metaspace, and thread count.",),
        tools=("triage_hs_err",),
        live=("jvm_native_memory", "jvm_flags"),
        signature_hint="hs_err: Native memory allocation (mmap|malloc) failed",
        aliases=("mmap failed", "malloc failed", "CRASH-001"),
    ),
    Rule(
        id="CRASH-002",
        title="JVM crash inside native C library (Problematic frame [C])",
        category="crash",
        match=_match_hserr_rule("CRASH-002"),
        explanation="A fatal signal (`SIGSEGV`/`SIGBUS`) happened inside native JNI/agent code (frame type `C`).",
        confirm=("Check the native library name and Java caller frames in `triage_hs_err`.",),
        refute=("Compiled Java method crash (`[J]`).",),
        next_steps=("Inspect the native library version, glibc compatibility, and JNI caller code.",),
        tools=("triage_hs_err", "triage_map_source"),
        live=("jvm_flags",),
        signature_hint="hs_err: Problematic frame C [lib...so]",
        aliases=("libnative", "CRASH-002"),
    ),
    Rule(
        id="CRASH-003",
        title="JVM crash inside VM internals (Problematic frame [V]/[v])",
        category="crash",
        match=_match_hserr_rule("CRASH-003"),
        explanation="The fatal signal occurred inside `libjvm.so` or a VM-generated stub (VM/GC bug or native heap corruption).",
        confirm=("Inspect JRE build and `siginfo` in `triage_hs_err`.",),
        refute=("Pure JIT compiled Java method (`[J]`).",),
        next_steps=("Upgrade to a newer JDK patch update and check any native agents.",),
        tools=("triage_hs_err",),
        live=("jvm_flags",),
        signature_hint="hs_err: Problematic frame V [libjvm.so] / v",
        aliases=("libjvm.so", "CRASH-003"),
    ),
    Rule(
        id="CRASH-004",
        title="JVM crash in JIT-compiled method (Problematic frame [J])",
        category="crash",
        match=_match_hserr_rule("CRASH-004"),
        explanation="The crash occurred inside C1/C2 JIT-compiled code (frame type `J`). Exclude compilation of the method temporarily while updating the JDK.",
        confirm=("Inspect the compiled method signature in `triage_hs_err`.",),
        refute=("External native JNI crash (`[C]`).",),
        next_steps=("Test `-XX:CompileCommand=exclude,<class>::<method>` workaround and upgrade the JDK update release.",),
        tools=("triage_hs_err", "triage_map_source"),
        live=("appserver_jvm_options", "jvm_flags"),
        signature_hint="hs_err: Problematic frame J <compiled method>",
        aliases=("CompileCommand", "CRASH-004"),
    ),
)
