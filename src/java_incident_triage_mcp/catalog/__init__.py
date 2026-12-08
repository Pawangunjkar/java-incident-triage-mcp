"""
Java incident classification catalogue: Rule schema, Signals extraction, matching engine,
alias lookup (`triage_explain`), and Markdown resource rendering (`triage://catalog`).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from java_incident_triage_mcp.evidence import detect_evidence_type
from java_incident_triage_mcp.gclog import GCAnalysis, analyze_gc_log
from java_incident_triage_mcp.hserr import HsErrAnalysis, analyze_hs_err
from java_incident_triage_mcp.logs import ExceptionGroup, extract_exception_groups, parse_log_lines
from java_incident_triage_mcp.redact import redact_text
from java_incident_triage_mcp.stacktrace import ExceptionLink, StackAnalysis, parse_multiple_traces, parse_stack_trace
from java_incident_triage_mcp.threaddump import ThreadDumpAnalysis, analyze_thread_dumps

VALID_CATEGORIES = (
    "linkage",
    "memory",
    "concurrency",
    "database",
    "network",
    "spring",
    "serialization",
    "messaging",
    "runtime",
    "startup",
    "crash",
    "gc",
)

WRAPPER_EXCEPTIONS = frozenset({
    "javax.servlet.ServletException",
    "jakarta.servlet.ServletException",
    "org.springframework.web.util.NestedServletException",
    "java.lang.reflect.UndeclaredThrowableException",
    "java.util.concurrent.ExecutionException",
    "java.util.concurrent.CompletionException",
    "java.lang.reflect.InvocationTargetException",
    "org.springframework.core.NestedRuntimeException",
    "weblogic.application.ModuleException",
})

_CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass(frozen=True)
class Match:
    confidence: str  # "high" | "medium" | "low"
    evidence: tuple[str, ...]
    extracted: dict[str, Any] = field(default_factory=dict)
    depth: int = 0  # 0 = deepest/root-cause link; larger = outer link or text match


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    match: Callable[["Signals"], Optional[Match]]
    explanation: str
    confirm: tuple[str, ...]
    refute: tuple[str, ...]
    next_steps: tuple[str, ...]
    tools: tuple[str, ...]
    live: tuple[str, ...]
    signature_hint: str = ""
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class MatchedRule:
    rule: Rule
    match: Match

    @property
    def confidence(self) -> str:
        return self.match.confidence


@dataclass
class Signals:
    raw_text: str
    evidence_type: str = "stack_trace"
    app_packages: tuple[str, ...] = ()
    analyses: list[StackAnalysis] = field(default_factory=list)
    chain: list[ExceptionLink] = field(default_factory=list)
    log_groups: list[ExceptionGroup] = field(default_factory=list)
    thread_dump: Optional[ThreadDumpAnalysis] = None
    gc_analysis: Optional[GCAnalysis] = None
    hs_err: Optional[HsErrAnalysis] = None

    @classmethod
    def from_stack(
        cls,
        analysis: Optional[StackAnalysis],
        raw_text: str = "",
        app_packages: tuple[str, ...] = (),
    ) -> "Signals":
        chain = list(analysis.chain) if analysis else []
        analyses = [analysis] if analysis and analysis.chain else []
        return cls(
            raw_text=raw_text or (analysis.search_text() if analysis else ""),
            evidence_type="stack_trace",
            app_packages=app_packages or (analysis.app_packages if analysis else ()),
            analyses=analyses,
            chain=chain,
        )

    @classmethod
    def from_evidence(
        cls,
        raw_text: str,
        app_packages: tuple[str, ...] = (),
        evidence_type: str = "",
    ) -> "Signals":
        etype = evidence_type or detect_evidence_type(raw_text)
        sig = cls(raw_text=raw_text, evidence_type=etype, app_packages=app_packages)
        if etype == "hs_err":
            sig.hs_err = analyze_hs_err(raw_text)
        elif etype == "thread_dump":
            sig.thread_dump = analyze_thread_dumps(raw_text, app_packages=app_packages)
        elif etype == "gc_log":
            sig.gc_analysis = analyze_gc_log(raw_text)
        elif etype == "log":
            lines = parse_log_lines(raw_text)
            groups = extract_exception_groups(lines, app_packages=app_packages)
            sig.log_groups = groups
            for grp in groups:
                if grp.sample_analysis and grp.sample_analysis.chain:
                    sig.analyses.append(grp.sample_analysis)
            if sig.analyses:
                sig.chain = list(sig.analyses[0].chain)
        else:
            parsed = parse_multiple_traces(raw_text, app_packages=app_packages)
            sig.analyses = parsed
            if parsed:
                sig.chain = list(parsed[0].chain)
            else:
                one = parse_stack_trace(raw_text, app_packages=app_packages)
                if one.chain:
                    sig.analyses = [one]
                    sig.chain = list(one.chain)
        return sig

    def iter_links_root_first(self) -> list[tuple[int, ExceptionLink]]:
        """Yield `(depth_from_root, ExceptionLink)` for all parsed traces, skipping wrappers when possible."""
        out: list[tuple[int, ExceptionLink]] = []
        seen_links: set[int] = set()
        chains = [a.chain for a in self.analyses if a.chain] or ([self.chain] if self.chain else [])
        for chain in chains:
            non_supp = [l for l in chain if l.kind != "suppressed"]
            supp = [l for l in chain if l.kind == "suppressed"]
            ordered = list(reversed(non_supp)) + supp
            for depth, link in enumerate(ordered):
                if id(link) in seen_links:
                    continue
                seen_links.add(id(link))
                out.append((depth, link))
        return out

    def all_frames_text(self) -> str:
        chunks = [self.raw_text]
        for a in self.analyses:
            chunks.append(a.search_text())
        return "\n".join(c for c in chunks if c)


def find_exception_match(
    sig: Signals,
    class_suffixes: tuple[str, ...],
    msg_regex: Optional[re.Pattern[str]] = None,
) -> Optional[tuple[int, ExceptionLink, Optional[re.Match[str]]]]:
    """Search parsed exception chains root-first for matching class suffixes and optional message regex."""
    for depth, link in sig.iter_links_root_first():
        cls_name = link.exc_class
        short = cls_name.rsplit(".", 1)[-1]
        if any(
            cls_name.endswith(s) or short == s or short.startswith(s + "$")
            for s in class_suffixes
        ):
            if msg_regex is None:
                return depth, link, None
            m = msg_regex.search(link.message or "") or msg_regex.search(sig.raw_text)
            if m:
                return depth, link, m
    return None


def quote_evidence(*items: str, limit: int = 3) -> tuple[str, ...]:
    out: list[str] = []
    for item in items:
        cleaned = redact_text((item or "").strip())
        if cleaned and cleaned not in out:
            out.append(cleaned[:300])
        if len(out) >= limit:
            break
    return tuple(out)


def _load_all_rules() -> tuple[Rule, ...]:
    from java_incident_triage_mcp.catalog import (
        concurrency,
        database,
        linkage,
        memory,
        messaging,
        network,
        runtime,
        serialization,
        spring,
        startup,
    )

    rules: list[Rule] = []
    for mod in (
        linkage,
        memory,
        concurrency,
        database,
        network,
        spring,
        serialization,
        messaging,
        runtime,
        startup,
    ):
        rules.extend(mod.RULES)
    return tuple(rules)


ALL_RULES: Optional[tuple[Rule, ...]] = None


def get_rules() -> tuple[Rule, ...]:
    global ALL_RULES
    if ALL_RULES is None:
        ALL_RULES = _load_all_rules()
    return ALL_RULES


def match_rules(sig: Signals) -> list[MatchedRule]:
    """Evaluate every catalogue rule and return matches sorted by (confidence, root_depth)."""
    hits: list[MatchedRule] = []
    for rule in get_rules():
        m = rule.match(sig)
        if m is not None:
            hits.append(MatchedRule(rule=rule, match=m))
    hits.sort(
        key=lambda mr: (
            mr.match.depth >= 40,  # demote low-priority client-abort/broken-pipe when anything real matches
            _CONFIDENCE_ORDER.get(mr.match.confidence, 9),
            mr.match.depth,
            mr.rule.id,
        )
    )
    return hits


def render_catalog_markdown(category_filter: str = "") -> str:
    """Generate Markdown representation of the catalogue for `triage://catalog` and `triage_catalog`."""
    cat_f = category_filter.strip().lower()
    rules = [r for r in get_rules() if not cat_f or r.category == cat_f]
    if not rules:
        return f"No rules in category {category_filter!r}. Valid categories: {', '.join(VALID_CATEGORIES)}."

    grouped: dict[str, list[Rule]] = {}
    for r in rules:
        grouped.setdefault(r.category, []).append(r)

    lines = ["# Java Incident Triage Catalogue", ""]
    for cat in VALID_CATEGORIES:
        cat_rules = grouped.get(cat)
        if not cat_rules:
            continue
        lines.append(f"## {cat.title()} ({len(cat_rules)} rules)")
        lines.append("")
        for r in cat_rules:
            lines.append(f"### {r.id} — {r.title}")
            if r.signature_hint:
                lines.append(f"- **Matches:** {r.signature_hint}")
            lines.append(f"- **Explanation:** {r.explanation}")
            if r.live:
                lines.append(f"- **Live evidence (`appserver-mcp`):** {', '.join(r.live)}")
            lines.append("")
    return "\n".join(lines)


def lookup_rule_or_term(query: str) -> tuple[list[Rule], list[str]]:
    """Find rules matching a rule id, exception name, OOM kind, SQL error code, or return closest 5 suggestions."""
    q = (query or "").strip()
    ql = q.lower()
    rules = get_rules()
    if not q:
        return [], []

    exact: list[Rule] = []
    partial: list[Rule] = []
    searchable_terms: dict[str, str] = {}

    for r in rules:
        searchable_terms[r.id] = r.id
        searchable_terms[r.title] = r.id
        for al in r.aliases:
            searchable_terms[al] = r.id
        if ql == r.id.lower() or any(ql == al.lower() for al in r.aliases):
            exact.append(r)
        elif (
            ql in r.title.lower()
            or ql in r.signature_hint.lower()
            or any(ql in al.lower() for al in r.aliases)
        ):
            partial.append(r)

    if exact:
        return exact, []
    if partial:
        return partial[:5], []

    candidates = list(searchable_terms.keys())
    close = difflib.get_close_matches(q, candidates, n=8, cutoff=0.35)
    # Deduplicate while preserving order
    seen: set[str] = set()
    suggestions: list[str] = []
    for c in close:
        key = f"{c} ({searchable_terms[c]})" if c != searchable_terms[c] else c
        if key not in seen:
            seen.add(key)
            suggestions.append(key)
        if len(suggestions) >= 5:
            break
    if not suggestions:
        suggestions = [f"{r.id} ({r.aliases[0] if r.aliases else r.title})" for r in rules[:5]]
    return [], suggestions[:5]
