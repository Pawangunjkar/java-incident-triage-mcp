"""
CATEGORY 2 MCP tools (`triage_classify`, `triage_explain`, `triage_catalog`) and
the `triage://catalog` Markdown resource.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import anyio
from mcp.types import ToolAnnotations

from java_incident_triage_mcp.hints import call, evidence_ref, plural, rule_next_calls
from java_incident_triage_mcp.catalog import (
    VALID_CATEGORIES,
    Signals,
    get_rules,
    lookup_rule_or_term,
    match_rules,
    render_catalog_markdown,
)
from java_incident_triage_mcp.evidence import detect_evidence_type, load_evidence
from java_incident_triage_mcp.safety import _guarded

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from java_incident_triage_mcp.context import TriageContext

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def _merge_packages(ctx: "TriageContext", app_packages: str) -> tuple[str, ...]:
    if app_packages.strip():
        return tuple(p.strip().rstrip(".") for p in app_packages.split(",") if p.strip())
    return ctx.settings.app_packages


def register_classify_tools(mcp: "FastMCP", ctx: "TriageContext") -> None:
    """Register Category 2 tools and the `triage://catalog` resource."""

    # ============================================================
    # CATEGORY 2: Classify & Explain (3 tools + 1 resource)
    # ============================================================

    @mcp.resource("triage://catalog", mime_type="text/markdown")
    def catalog_resource() -> str:
        """Full Java incident triage knowledge catalogue generated directly from rules."""
        return render_catalog_markdown()

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_classify(evidence: str, app_packages: str = "") -> str:
        """Auto-detect evidence type, run all Java triage catalogue rules, and return up to 3 ranked verdicts.

        Accepts pasted stack traces, logs, thread dumps, GC logs, or `hs_err_pid` files (text or
        path inside TRIAGE_ALLOWED_ROOTS). Never guesses: reports `No known pattern` if no rule matches.

        Args:
            evidence: Failure evidence text or file path inside TRIAGE_ALLOWED_ROOTS.
            app_packages: Optional comma-separated package prefixes treated as application code.
        """
        def _work() -> str:
            ev = load_evidence(evidence, ctx)
            pkgs = _merge_packages(ctx, app_packages)
            etype = detect_evidence_type(ev.text)
            sig = Signals.from_evidence(ev.text, app_packages=pkgs, evidence_type=etype)
            hits = match_rules(sig)

            lines = [f"{ev.note} | Detected type: {etype}"]

            if not hits:
                rcf = sig.analyses[0].root_cause_frame() if sig.analyses else None
                rcf_str = f"{rcf.fq_method}({rcf.file_name}:{rcf.line})" if rcf else "(none found)"
                lines.append(f"\nℹ️ No known pattern. Root-cause frame: {rcf_str}")
                if sig.analyses:
                    cands = sig.analyses[0].candidates(3)
                    if cands:
                        lines.append("Top 3 application frames:")
                        for idx, c in enumerate(cands, start=1):
                            lines.append(f"  {idx}. {c.frame.fq_method}({c.frame.file_name}:{c.frame.line})")
                ref = evidence_ref(ev.source)
                lines.extend([
                    "",
                    "Next",
                    "  1. " + call("triage_map_source", stack_trace=ref, repo_path=None) + " — the root-cause lines",
                    "  2. " + call("triage_suspect_commits", repo_path=None, stack_trace=ref) + " — recent changes to those files",
                ])
                return "\n".join(lines)

            top_hits = hits[:3]
            lines.append(f"🧭 Classification ({len(top_hits)} of {plural(len(hits), 'matching rule')}):")
            for idx, mr in enumerate(top_hits, start=1):
                r, m = mr.rule, mr.match
                lines.append(f"\n[{idx}] {r.id} — {r.title} ({mr.confidence})")
                lines.append(f"  Explanation: {r.explanation}")
                if m.evidence:
                    lines.append("  Evidence:")
                    for e in m.evidence:
                        lines.append(f"    • {e}")
                if m.extracted:
                    ext_str = ", ".join(f"{k}={v}" for k, v in m.extracted.items() if v not in ("", None, False))
                    if ext_str:
                        lines.append(f"  Extracted: {ext_str}")
                found_cause = bool((m.extracted or {}).get("init_cause"))
                if found_cause:
                    lines.append("  ✔ Found above: the ExceptionInInitializerError and its cause.")
                for c in r.confirm:
                    if found_cause and "ExceptionInInitializerError" in c:
                        continue
                    lines.append(f"  ✔ Confirm: {c}")
                for rf in r.refute:
                    lines.append(f"  ✘ Refute: {rf}")
                lines.append("  Next steps:")
                for st in r.next_steps:
                    lines.append(f"    - {st}")
                if r.live:
                    lines.append("  Live evidence (appserver-mcp):")
                    for lv in r.live:
                        if lv == "jdwp_plan_from_stacktrace":
                            lines.append(f"    • {call(lv, stack_trace=evidence_ref(ev.source))}")
                        else:
                            lines.append(f"    • {call(lv, target=None)}")

            lines.append("\nNext")
            top = top_hits[0]
            for n, hint in enumerate(rule_next_calls(top.rule.id, top.match.extracted or {}, evidence_ref(ev.source)), start=1):
                lines.append(f"  {n}. {hint}")
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    def triage_explain(name: str) -> str:
        """Show a quick reference card for a Java exception, OOM type, DB/MQ error code, or catalogue rule ID.

        Args:
            name: Rule id ('LINK-001'), exception ('NoSuchMethodError'), OOM kind ('Metaspace'), or error code ('ORA-01000', '40P01', '1213').
        """
        rules, suggestions = lookup_rule_or_term(name)
        if not rules:
            lines = [
                f"⚠️ Unknown exception, code, or rule id: {name!r}",
                "",
                "Closest 5 matches in catalogue:",
            ]
            for s in suggestions:
                lines.append(f"  • {s}")
            lines.extend([
                "",
                "Next",
                "  1. Call triage_catalog() to browse all rules by category.",
            ])
            return "\n".join(lines)

        lines = [f"🧭 Catalogue Reference ({len(rules)} match(es) for {name!r}):"]
        for r in rules:
            lines.extend([
                f"\n{r.id} — {r.title} [{r.category}]",
                f"  Matches: {r.signature_hint}",
                f"  Explanation: {r.explanation}",
            ])
            for c in r.confirm:
                lines.append(f"  ✔ Confirm: {c}")
            for rf in r.refute:
                lines.append(f"  ✘ Refute: {rf}")
            if r.tools:
                lines.append(f"  Tools: {', '.join(r.tools)}")
            if r.live:
                lines.append(f"  Live evidence (appserver-mcp): {', '.join(r.live)}")

        lines.extend([
            "",
            "Next",
            "  1. " + call("triage_classify", evidence=None) + " — match real failure text against the catalogue",
        ])
        return "\n".join(lines)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    def triage_catalog(category: str = "") -> str:
        """List all Java incident classification rules (id, title, category), optionally filtered by category.

        Args:
            category: Optional category filter (linkage, memory, concurrency, database, network, spring, serialization, messaging, runtime, startup, crash, gc).
        """
        cat_f = category.strip().lower()
        all_r = get_rules()
        if cat_f and cat_f not in VALID_CATEGORIES:
            return (
                f"❌ Unknown category {category!r}. Valid categories: {', '.join(VALID_CATEGORIES)}.\n\n"
                "Next\n"
                "  1. Call triage_catalog(category='database') or triage_catalog() with empty category."
            )

        filtered = [r for r in all_r if not cat_f or r.category == cat_f]
        lines = [
            f"🧭 Triage Catalogue ({plural(len(filtered), 'rule')}" + (f" in '{cat_f}'" if cat_f else " total") + "):",
            f"  {'id':<10} {'category':<15} title",
        ]
        for r in filtered:
            lines.append(f"  {r.id:<10} {r.category:<15} {r.title}")

        lines.extend([
            "",
            "Next",
            "  1. Call triage_explain(name='LINK-001') for details on any rule.",
            "  2. " + call("triage_classify", evidence=None) + " — diagnose an incident",
        ])
        return "\n".join(lines)
