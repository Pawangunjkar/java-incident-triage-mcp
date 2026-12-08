"""
Spring Framework and Spring Boot startup/DI/transaction rules.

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

_FAIL_START_RE = re.compile(
    r"APPLICATION FAILED TO START.*?Description:\s*(.+?)\n\s*Action:\s*(.+?)(?:\n\n|\Z)",
    re.DOTALL,
)
_NO_SUCH_BEAN_RE = re.compile(r"No qualifying bean of type '([^']+)' available", re.IGNORECASE)
_INJECTION_POINT_RE = re.compile(r"Unsatisfied dependency expressed through (?:field|constructor parameter|method)\s+'?([^':\n]+)'?", re.IGNORECASE)
_NO_UNIQUE_RE = re.compile(r"expected single matching bean but found \d+:\s*([^\n]+)", re.IGNORECASE)
_DS_URL_RE = re.compile(r"Failed to configure a DataSource:\s*'url' attribute is not specified", re.IGNORECASE)
_PORT_IN_USE_RE = re.compile(r"Web server failed to start\.\s*Port\s+(\d+)\s+was already in use\.", re.IGNORECASE)


def _match_app_failed_to_start(sig: Signals) -> Optional[Match]:
    if "APPLICATION FAILED TO START" not in sig.raw_text:
        return None
    m = _FAIL_START_RE.search(sig.raw_text)
    if m:
        desc = " ".join(m.group(1).split())
        action = " ".join(m.group(2).split())
        return Match(
            confidence="high",
            evidence=quote_evidence(f"Description: {desc}", f"Action: {action}"),
            extracted={"description": desc, "action": action},
            depth=2,
        )
    return Match(
        confidence="medium",
        evidence=quote_evidence("APPLICATION FAILED TO START"),
        depth=2,
    )


def _match_circular_beans(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("BeanCurrentlyInCreationException",))
    if hit:
        return Match(confidence="high", evidence=quote_evidence(f"{hit[1].exc_class}: {hit[1].message}"), depth=hit[0])
    pat = re.compile(r"The dependencies of some of the beans in the application context form a cycle", re.IGNORECASE)
    if pat.search(sig.raw_text):
        line = next((ln.strip() for ln in sig.raw_text.splitlines() if pat.search(ln)), "")
        return Match(confidence="high", evidence=quote_evidence(line), depth=0)
    return None


def _match_no_such_bean(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("NoSuchBeanDefinitionException",))
    if not hit:
        return None
    depth, link, _ = hit
    tm = _NO_SUCH_BEAN_RE.search(link.message or sig.raw_text)
    ip = _INJECTION_POINT_RE.search(sig.raw_text)
    extra = {
        "missing_type": tm.group(1) if tm else "",
        "injection_point": ip.group(1) if ip else "",
    }
    ev = [f"{link.exc_class}: {link.message}"]
    if ip:
        ev.append(ip.group(0))
    return Match(confidence="high", evidence=quote_evidence(*ev), extracted=extra, depth=depth)


def _match_no_unique_bean(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("NoUniqueBeanDefinitionException",))
    if not hit:
        return None
    depth, link, _ = hit
    cm = _NO_UNIQUE_RE.search(link.message or sig.raw_text)
    extra = {"candidates": cm.group(1).strip() if cm else ""}
    return Match(confidence="high", evidence=quote_evidence(f"{link.exc_class}: {link.message}"), extracted=extra, depth=depth)


def _match_bean_override(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("BeanDefinitionOverrideException",))
    if not hit:
        return None
    return Match(confidence="high", evidence=quote_evidence(f"{hit[1].exc_class}: {hit[1].message}"), depth=hit[0])


def _match_ds_no_url(sig: Signals) -> Optional[Match]:
    m = _DS_URL_RE.search(sig.raw_text)
    if not m:
        return None
    return Match(confidence="high", evidence=quote_evidence(m.group(0)), depth=0)


def _match_web_port_used(sig: Signals) -> Optional[Match]:
    m = _PORT_IN_USE_RE.search(sig.raw_text)
    if not m:
        return None
    return Match(
        confidence="high",
        evidence=quote_evidence(m.group(0)),
        extracted={"port": int(m.group(1))},
        depth=0,
    )


def _match_unexpected_rollback(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(
        sig,
        ("UnexpectedRollbackException",),
        re.compile(r"marked as rollback-only", re.IGNORECASE),
    )
    if not hit:
        return None
    return Match(confidence="high", evidence=quote_evidence(f"{hit[1].exc_class}: {hit[1].message}"), depth=hit[0])


RULES: tuple[Rule, ...] = (
    Rule(
        id="SPR-001",
        title="Spring Boot FailureAnalyzer startup failure",
        category="spring",
        match=_match_app_failed_to_start,
        explanation="Spring Boot halted startup with a structured FailureAnalyzer `Description` and `Action` block.",
        confirm=("Read the quoted Description and Action lines above along with the underlying cause.",),
        refute=("Transient startup log truncation before Action line.",),
        next_steps=("Apply the FailureAnalyzer Action or inspect the underlying cause rule if paired.",),
        tools=("triage_parse_stack", "triage_map_source"),
        live=("appserver_read_config",),
        signature_hint="APPLICATION FAILED TO START (Description / Action)",
        aliases=("APPLICATION FAILED TO START", "SPR-001"),
    ),
    Rule(
        id="SPR-002",
        title="Spring circular bean dependency",
        category="spring",
        match=_match_circular_beans,
        explanation=(
            "Two or more Spring beans depend on each other in a cycle. Since Spring Boot 2.6, circular references are "
            "disallowed by default."
        ),
        confirm=("Inspect the bean cycle list in the startup failure.",),
        refute=("No cycle present in bean graph.",),
        next_steps=("Refactor shared logic into a third bean or break the constructor cycle (avoid relying on `allow-circular-references=true`).",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="BeanCurrentlyInCreationException / dependencies ... form a cycle",
        aliases=("BeanCurrentlyInCreationException", "circular", "SPR-002"),
    ),
    Rule(
        id="SPR-003",
        title="Missing Spring bean dependency (NoSuchBeanDefinitionException)",
        category="spring",
        match=_match_no_such_bean,
        explanation=(
            "Spring could not find any bean matching the required type at an injection point — usually due to missing `@Service`/`@Component`/`@Bean`, "
            "component-scan basePackage mismatch, or an unmet `@ConditionalOn...` condition."
        ),
        confirm=("Verify package scanning roots and annotations on the missing bean implementation.",),
        refute=("Multiple candidate beans exist (`NoUniqueBeanDefinitionException`).",),
        next_steps=("Inspect the injection point class with triage_map_source and ensure the target implementation is registered.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="UnsatisfiedDependencyException -> NoSuchBeanDefinitionException",
        aliases=("NoSuchBeanDefinitionException", "UnsatisfiedDependencyException", "SPR-003"),
    ),
    Rule(
        id="SPR-004",
        title="Ambiguous Spring bean injection (NoUniqueBeanDefinitionException)",
        category="spring",
        match=_match_no_unique_bean,
        explanation="More than one Spring bean matched the requested type where a single bean was required.",
        confirm=("Check the candidate bean names listed in the exception message.",),
        refute=("Injection was intentionally expecting a `List<T>`.",),
        next_steps=("Mark one candidate `@Primary` or disambiguate the injection point with `@Qualifier`.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="NoUniqueBeanDefinitionException: expected single matching bean but found N",
        aliases=("NoUniqueBeanDefinitionException", "SPR-004"),
    ),
    Rule(
        id="SPR-005",
        title="Conflicting Spring bean definition name (BeanDefinitionOverrideException)",
        category="spring",
        match=_match_bean_override,
        explanation="Two configurations registered beans with the same name while bean definition overriding is disabled by default in Spring Boot.",
        confirm=("Inspect both configuration classes defining the duplicate bean name.",),
        refute=("Unique bean names assigned.",),
        next_steps=("Rename one bean or remove duplicate `@Bean`/`@Component` scanning.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="BeanDefinitionOverrideException",
        aliases=("BeanDefinitionOverrideException", "SPR-005"),
    ),
    Rule(
        id="SPR-006",
        title="Missing DataSource URL configuration",
        category="spring",
        match=_match_ds_no_url,
        explanation="Spring Boot auto-configured `DataSourceAutoConfiguration` because a JDBC dependency is on the classpath, but no `spring.datasource.url` (or embedded DB driver) was configured.",
        confirm=("Check active Spring profile (`SPRING_PROFILES_ACTIVE`) and `application*.yml`/`properties`.",),
        refute=("App intentionally does not use a SQL DB (exclude `DataSourceAutoConfiguration`).",),
        next_steps=("Set `spring.datasource.url` for the active profile or exclude `DataSourceAutoConfiguration`.",),
        tools=("triage_scan_log",),
        live=("appserver_read_config", "jvm_system_properties"),
        signature_hint="Failed to configure a DataSource: 'url' attribute is not specified",
        aliases=("DataSource", "SPR-006"),
    ),
    Rule(
        id="SPR-007",
        title="Spring Boot web server port already in use",
        category="spring",
        match=_match_web_port_used,
        explanation="The embedded web server could not bind its configured HTTP port because another process already holds it.",
        confirm=("Check processes bound to the port on the target host.",),
        refute=("Wrong permission for privileged port.",),
        next_steps=("Stop the lingering process or set `server.port`.",),
        tools=("triage_scan_log",),
        live=("appserver_read_config",),
        signature_hint="Web server failed to start. Port N was already in use.",
        aliases=("Port", "already in use", "SPR-007"),
    ),
    Rule(
        id="SPR-008",
        title="Spring UnexpectedRollbackException (inner transaction marked rollback-only)",
        category="spring",
        match=_match_unexpected_rollback,
        explanation=(
            "An outer `@Transactional` method caught a `RuntimeException` thrown by an inner `REQUIRED` `@Transactional` method, "
            "but Spring had already marked the shared physical transaction `rollback-only`, failing at outer commit time."
        ),
        confirm=("Look for the earlier caught runtime exception from the inner transactional call inside the outer transaction.",),
        refute=("Standalone DB deadlock with no outer catch.",),
        next_steps=(
            "Let the exception propagate, use `REQUIRES_NEW` if inner failure should isolate cleanly, or mark `noRollbackFor` where safe.",
            "Also check: `@Transactional` self-invocation via `this` bypasses proxies (cannot be proven from a trace alone).",
        ),
        tools=("triage_map_source", "triage_scan_log"),
        live=("jdwp_plan_from_stacktrace",),
        signature_hint="UnexpectedRollbackException: Transaction silently rolled back because it has been marked as rollback-only",
        aliases=("UnexpectedRollbackException", "rollback-only", "SPR-008"),
    ),
)
