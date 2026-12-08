"""
Jackson JSON serialization/deserialization, NumberFormatException, and DateTimeParseException rules.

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


def _match_jackson(suffixes: tuple[str, ...], pat: Optional[re.Pattern[str]] = None) -> callable:
    def _fn(sig: Signals) -> Optional[Match]:
        hit = find_exception_match(sig, suffixes, pat)
        if not hit:
            return None
        depth, link, m = hit
        extra = {"detail": m.group(1) if (m and m.lastindex) else ""}
        return Match(confidence="high", evidence=quote_evidence(f"{link.exc_class}: {link.message}"), extracted=extra, depth=depth)

    return _fn


RULES: tuple[Rule, ...] = (
    Rule(
        id="SER-001",
        title="Jackson missing constructor / @JsonCreator (InvalidDefinitionException)",
        category="serialization",
        match=_match_jackson(
            ("InvalidDefinitionException",),
            re.compile(r"Cannot construct instance of `([^`]+)`|no Creators, like default constructor, exist", re.IGNORECASE),
        ),
        explanation=(
            "Jackson tried to deserialize a type that has neither a no-arg constructor nor a `@JsonCreator` factory constructor."
        ),
        confirm=("Inspect the target DTO class in `triage_map_source`.",),
        refute=("Jackson ParameterNamesModule is registered with `-parameters`.",),
        next_steps=("Add a no-arg constructor or annotate the constructor with `@JsonCreator` / `@JsonProperty`.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="InvalidDefinitionException: Cannot construct instance of ... (no Creators)",
        aliases=("InvalidDefinitionException", "no Creators", "SER-001"),
    ),
    Rule(
        id="SER-002",
        title="Jackson Java 8 date/time type missing JavaTimeModule",
        category="serialization",
        match=_match_jackson(
            ("InvalidDefinitionException", "JsonMappingException"),
            re.compile(r"Java 8 date/time type\s+`?([^`\s]+)`?\s+not supported by default", re.IGNORECASE),
        ),
        explanation=(
            "An `ObjectMapper` without `JavaTimeModule` (`jackson-datatype-jsr310`) tried to serialize or deserialize `LocalDate`/`Instant`/`LocalDateTime`."
        ),
        confirm=("Check whether a custom `new ObjectMapper()` was instantiated without registering `JavaTimeModule`.",),
        refute=("Spring Boot auto-configured `ObjectMapper` is being injected everywhere.",),
        next_steps=("Register `JavaTimeModule` (`mapper.registerModule(new JavaTimeModule())` or inject Spring's `ObjectMapper`).",),
        tools=("triage_map_source", "triage_dependency_path"),
        live=(),
        signature_hint="InvalidDefinitionException: Java 8 date/time type ... not supported by default",
        aliases=("JavaTimeModule", "jackson-datatype-jsr310", "SER-002"),
    ),
    Rule(
        id="SER-003",
        title="Jackson unknown JSON field (UnrecognizedPropertyException)",
        category="serialization",
        match=_match_jackson(("UnrecognizedPropertyException",)),
        explanation=(
            "Incoming JSON contained a field not mapped on the target DTO while `FAIL_ON_UNKNOWN_PROPERTIES` is enabled."
        ),
        confirm=("Check the unrecognized field name in the message vs the DTO class.",),
        refute=("Field typo in caller payload.",),
        next_steps=("Add the missing field, annotate `@JsonIgnoreProperties(ignoreUnknown = true)`, or fix the sender schema.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="UnrecognizedPropertyException",
        aliases=("UnrecognizedPropertyException", "SER-003"),
    ),
    Rule(
        id="SER-004",
        title="Jackson JSON shape mismatch (MismatchedInputException)",
        category="serialization",
        match=_match_jackson(("MismatchedInputException",)),
        explanation=(
            "The JSON token shape did not match the Java target type (for example receiving an object `{...}` where an array `[...]` or scalar was expected)."
        ),
        confirm=("Compare payload JSON shape against the DTO field types at the deserialization call site.",),
        refute=("Only one field value string failed scalar parsing (`InvalidFormatException`).",),
        next_steps=("Inspect the caller payload contract and DTO field types.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="MismatchedInputException",
        aliases=("MismatchedInputException", "SER-004"),
    ),
    Rule(
        id="SER-005",
        title="Jackson scalar value format error (InvalidFormatException)",
        category="serialization",
        match=_match_jackson(("InvalidFormatException",)),
        explanation="Jackson could not parse a JSON value (for example `'N/A'` or invalid date/enum text) into the target Java field type.",
        confirm=("Check the unparseable value and target Java type quoted in the message.",),
        refute=("Upstream API contract change.",),
        next_steps=("Validate/sanitize upstream payload values or add custom deserialization handling.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="InvalidFormatException: Cannot deserialize value of type ...",
        aliases=("InvalidFormatException", "SER-005"),
    ),
    Rule(
        id="SER-006",
        title="Jackson infinite recursion in bidirectional object graph",
        category="serialization",
        match=_match_jackson(
            ("JsonMappingException",),
            re.compile(r"Infinite recursion\s*\(StackOverflowError\)", re.IGNORECASE),
        ),
        explanation="Two entities hold bidirectional references serialized recursively without `@JsonIgnore` / `@JsonManagedReference` / DTO projection.",
        confirm=("Inspect the Jackson `reference chain:` printed in the exception message.",),
        refute=("Non-Jackson algorithm recursion.",),
        next_steps=("Project entities to flat DTOs or break the cycle with `@JsonIgnore` / `@JsonBackReference`.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="JsonMappingException: Infinite recursion (StackOverflowError)",
        aliases=("Infinite recursion", "JsonMappingException", "SER-006"),
    ),
    Rule(
        id="SER-007",
        title="Invalid numeric string (NumberFormatException)",
        category="serialization",
        match=_match_jackson(("NumberFormatException",), re.compile(r'For input string:\s*"([^"]*)"', re.IGNORECASE)),
        explanation="Code tried to parse a non-numeric, blank, or whitespace-padded string as an integer/decimal number.",
        confirm=("Inspect the quoted input string and parsing call at the root-cause frame.",),
        refute=("Upstream payload contract mismatch.",),
        next_steps=("Validate or trim the input before `Integer.parseInt`/`BigDecimal` conversion at the root-cause line.",),
        tools=("triage_map_source",),
        live=("jdwp_plan_from_stacktrace",),
        signature_hint='NumberFormatException: For input string: "..."',
        aliases=("NumberFormatException", "SER-007"),
    ),
    Rule(
        id="SER-008",
        title="Date/time string failed to parse (DateTimeParseException)",
        category="serialization",
        match=_match_jackson(("DateTimeParseException",), re.compile(r"Text\s+'([^']*)'\s+could not be parsed", re.IGNORECASE)),
        explanation="`java.time` formatter rejected an incoming date/time string that did not match the expected `DateTimeFormatter` pattern.",
        confirm=("Compare the quoted input text and index against the formatter at the root-cause line.",),
        refute=("Time-zone mismatch only.",),
        next_steps=("Inspect the formatter pattern at the root-cause line via triage_map_source.",),
        tools=("triage_map_source",),
        live=("jdwp_plan_from_stacktrace",),
        signature_hint="DateTimeParseException: Text '...' could not be parsed at index N",
        aliases=("DateTimeParseException", "SER-008"),
    ),
)
