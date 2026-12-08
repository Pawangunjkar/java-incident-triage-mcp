"""
Application-server startup, deployment, and configuration placeholder rules.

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

_TOMCAT_START_RE = re.compile(
    r"(?:One or more listeners failed to start|Context \[[^\]]*\] startup failed due to previous errors)",
    re.IGNORECASE,
)
_WEBLOGIC_DEPLOY_RE = re.compile(r"\b(BEA-149231|BEA-149205)\b")
_PLACEHOLDER_RE = re.compile(r"Could not resolve placeholder\s+'([^']+)'", re.IGNORECASE)


def _match_tomcat_startup(sig: Signals) -> Optional[Match]:
    m = _TOMCAT_START_RE.search(sig.raw_text)
    if not m:
        return None
    line = next((ln.strip() for ln in sig.raw_text.splitlines() if _TOMCAT_START_RE.search(ln)), m.group(0))
    return Match(confidence="medium", evidence=quote_evidence(line), depth=1)


def _match_weblogic_deploy(sig: Signals) -> Optional[Match]:
    m = _WEBLOGIC_DEPLOY_RE.search(sig.raw_text)
    if not m:
        return None
    line = next((ln.strip() for ln in sig.raw_text.splitlines() if m.group(1) in ln), m.group(0))
    return Match(
        confidence="high",
        evidence=quote_evidence(line),
        extracted={"bea_code": m.group(1)},
        depth=1,
    )


def _match_missing_placeholder(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("IllegalArgumentException", "PlaceholderResolutionException", "BeanDefinitionStoreException"), _PLACEHOLDER_RE)
    if hit and hit[2]:
        key = hit[2].group(1)
        return Match(
            confidence="high",
            evidence=quote_evidence(f"{hit[1].exc_class}: {hit[1].message}"),
            extracted={"placeholder": key},
            depth=hit[0],
        )
    m = _PLACEHOLDER_RE.search(sig.raw_text)
    if not m:
        return None
    line = next((ln.strip() for ln in sig.raw_text.splitlines() if _PLACEHOLDER_RE.search(ln)), m.group(0))
    return Match(
        confidence="high",
        evidence=quote_evidence(line),
        extracted={"placeholder": m.group(1)},
        depth=1,
    )


RULES: tuple[Rule, ...] = (
    Rule(
        id="BOOT-001",
        title="Tomcat context/listener failed to start",
        category="startup",
        match=_match_tomcat_startup,
        explanation=(
            "Apache Tomcat aborted context deployment because a `ServletContextListener` or framework bootstrap failed earlier. "
            "Look in `localhost.*.log` or right above this line in `catalina.out` for the underlying exception."
        ),
        confirm=("Scan `catalina.out` / `localhost.*.log` immediately prior to the listener failure.",),
        refute=("Graceful shutdown.",),
        next_steps=("Run triage_scan_log on the full startup log to see the exception thrown by the failing listener.",),
        tools=("triage_scan_log",),
        live=("appserver_tail_log", "appserver_list_deployments"),
        signature_hint="One or more listeners failed to start / Context [...] startup failed due to previous errors",
        aliases=("One or more listeners failed to start", "BOOT-001"),
    ),
    Rule(
        id="BOOT-002",
        title="WebLogic deployment activation failed (BEA-149231 / BEA-149205)",
        category="startup",
        match=_match_weblogic_deploy,
        explanation="Oracle WebLogic could not activate or prepare the EAR/WAR deployment; inspect the nested module or datasource exception.",
        confirm=("Inspect the nested exception beneath the `BEA-149231`/`BEA-149205` message.",),
        refute=("App already deployed cleanly.",),
        next_steps=("Check datasource JNDI bindings, deployment descriptors, and nested causes.",),
        tools=("triage_parse_stack", "triage_scan_log"),
        live=("appserver_list_deployments", "appserver_datasources"),
        signature_hint="BEA-149231 / BEA-149205",
        aliases=("BEA-149231", "BEA-149205", "BOOT-002"),
    ),
    Rule(
        id="BOOT-003",
        title="Missing configuration property placeholder",
        category="startup",
        match=_match_missing_placeholder,
        explanation="Spring could not resolve a `${...}` configuration placeholder at startup from env vars, JVM `-D` properties, or `application*.yml`.",
        confirm=("Check the missing property key name in the exception message.",),
        refute=("Property provided in a disabled profile or external ConfigMap.",),
        next_steps=("Set the missing environment variable, `-D` property, or key in `application.properties`/`yml`.",),
        tools=("triage_map_source",),
        live=("jvm_system_properties", "appserver_read_config"),
        signature_hint="Could not resolve placeholder '...'",
        aliases=("Could not resolve placeholder", "BOOT-003"),
    ),
)
