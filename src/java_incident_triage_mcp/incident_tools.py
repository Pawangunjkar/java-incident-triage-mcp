"""
CATEGORY 5 MCP tools: One-shot Incident Triage (`triage_incident`), Post-Mortem Report
(`triage_report`), and Text Redactor (`triage_redact`).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

import anyio
from mcp.types import ToolAnnotations

from java_incident_triage_mcp.hints import call, clip, evidence_ref, plural
from java_incident_triage_mcp.catalog import Signals, match_rules
from java_incident_triage_mcp.classpath import check_member_across_path, find_class_in_search_path
from java_incident_triage_mcp.evidence import detect_evidence_type, load_evidence
from java_incident_triage_mcp.git_tools import (
    detect_git_root,
    git_blame_range,
    git_show_file,
    resolve_deployed_ref,
    score_suspect_commits,
)
from java_incident_triage_mcp.logs import extract_exception_groups, parse_log_lines
from java_incident_triage_mcp.redact import redact_text
from java_incident_triage_mcp.safety import _guarded, resolve_allowed
from java_incident_triage_mcp.source_map import build_source_index, format_code_snippet, resolve_frame_files
from java_incident_triage_mcp.stacktrace import StackAnalysis, parse_multiple_traces, parse_stack_trace

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from java_incident_triage_mcp.context import TriageContext

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

_REPORT_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)

_INCIDENT_BUDGET_SEC = 60.0


def _merge_packages(ctx: "TriageContext", app_packages: str) -> tuple[str, ...]:
    if app_packages.strip():
        return tuple(p.strip().rstrip(".") for p in app_packages.split(",") if p.strip())
    return ctx.settings.app_packages


def _slugify(text: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]+", "-", (text or "incident").strip().lower()).strip("-")
    return (cleaned[:48] or "incident")



def _artifact_of(coordinates: str) -> str | None:
    """groupId:artifactId from 'g:a:v (pom.properties)', else None."""
    parts = (coordinates or "").split(" ")[0].split(":")
    return f"{parts[0]}:{parts[1]}" if len(parts) >= 2 and parts[0] and parts[1] else None

def register_incident_tools(mcp: "FastMCP", ctx: "TriageContext") -> None:
    """Register Category 5 (Incident & Report) tools."""

    # ============================================================
    # CATEGORY 5: Incident & Report (3 tools)
    # ============================================================

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_incident(
        evidence: str,
        repo_path: str = "",
        deployed_ref: str = "",
        search_path: str = "",
        app_packages: str = "",
    ) -> str:
        """Run one-shot offline Java incident triage across parsers, catalogue, source code, git blame/suspects, and JARs.

        Steps: auto-detect & parse evidence -> classify root cause -> check JAR copies/members (when
        `search_path` is provided and a LINK rule matched) -> map top 3 app frames, blame root-cause
        line, and rank top 5 suspect commits (when `repo_path` is provided). Enforces a 60s time budget
        and saves structured results for `triage_report`.

        Args:
            evidence: Stack trace, log, thread dump, GC log, or `hs_err` text or file path inside TRIAGE_ALLOWED_ROOTS.
            repo_path: Optional repository directory inside TRIAGE_ALLOWED_ROOTS for source mapping, blame, and suspects.
            deployed_ref: Optional git tag/branch/SHA representing deployed code (defaults to HEAD when `repo_path` given).
            search_path: Optional JAR/WAR/EAR or lib directory inside TRIAGE_ALLOWED_ROOTS for linkage verification.
            app_packages: Optional comma-separated first-party package prefixes.
        """
        def _work() -> str:
            t0 = time.monotonic()
            deadline = t0 + _INCIDENT_BUDGET_SEC
            budget_notes: list[str] = []

            ev = load_evidence(evidence, ctx)
            pkgs = _merge_packages(ctx, app_packages)
            etype = detect_evidence_type(ev.text)
            sig = Signals.from_evidence(ev.text, app_packages=pkgs, evidence_type=etype)
            hits = match_rules(sig)
            top_match = hits[0] if hits else None

            # Count traces / groups for header
            primary_analysis: Optional[StackAnalysis] = sig.analyses[0] if sig.analyses else None
            total_traces = len(sig.analyses)
            distinct_traces = 1
            log_groups = sig.log_groups
            if etype == "log" and log_groups:
                total_traces = sum(g.count for g in log_groups)
                distinct_traces = len(log_groups)
                if primary_analysis is None:
                    primary_analysis = log_groups[0].sample_analysis
            elif etype == "stack_trace":
                multi = parse_multiple_traces(ev.text, app_packages=pkgs)
                if multi:
                    total_traces = len(multi)
                    fps = {
                        (
                            a.thrown.exc_class if a.thrown else "",
                            a.root.exc_class if a.root else "",
                            a.root_cause_frame().location if a.root_cause_frame() else "",
                        )
                        for a in multi
                    }
                    distinct_traces = len(fps)
                    primary_analysis = multi[0]

            subject = etype
            if primary_analysis and primary_analysis.root:
                subject = primary_analysis.root.exc_class
            elif top_match:
                subject = top_match.rule.title

            # Collect evidence bullets
            ev_bullets: list[str] = []
            if top_match:
                for e_line in top_match.match.evidence:
                    ev_bullets.append(e_line)
            if sig.thread_dump and sig.thread_dump.verdict:
                ev_bullets.append(sig.thread_dump.verdict)
            if sig.gc_analysis and sig.gc_analysis.events:
                ev_bullets.append(sig.gc_analysis.verdict)
            if sig.hs_err and sig.hs_err.is_hs_err:
                ev_bullets.append(sig.hs_err.title)

            # Linkage JAR & member check (if LINK rule + search_path)
            jar_findings: list[str] = []
            extracted_cls = top_match.match.extracted.get("class_name", "") if top_match else ""
            extracted_member = top_match.match.extracted.get("raw_member_text", "") if top_match else ""
            link_matched = bool(top_match and top_match.rule.category == "linkage")

            member_checked = False
            missing_artifact: str | None = None
            if search_path.strip() and link_matched and extracted_cls:
                if time.monotonic() >= deadline:
                    budget_notes.append("⚠️ Time budget (60s) reached before classpath inspection.")
                else:
                    s_target = resolve_allowed(search_path, ctx.settings.allowed_roots)
                    occs, warns = find_class_in_search_path(extracted_cls, s_target, ctx)
                    if occs:
                        short_cls = extracted_cls.rsplit(".", 1)[-1]
                        containers = ", ".join(o.container for o in occs[:6])
                        ev_bullets.append(f"{len(occs)} copies of {short_cls}: {containers}")
                        jar_findings.extend(f"{o.container} ({o.coordinates}, {o.java_release})" for o in occs)
                    if extracted_member and occs:
                        mres, _ = check_member_across_path(extracted_cls, extracted_member, s_target, ctx)
                        if mres:
                            present_in = [r["coordinates"] or r["container"] for r in mres if r["status"] == "exact"]
                            missing_in = [r["coordinates"] or r["container"] for r in mres if r["status"] != "exact"]
                            parts = []
                            if present_in:
                                parts.append("member present in " + ", ".join(present_in))
                            if missing_in:
                                parts.append("missing in " + ", ".join(missing_in))
                            if parts:
                                ev_bullets.append("; ".join(parts))
                            member_checked = True
                            missing_artifact = _artifact_of(missing_in[0]) if missing_in else None

            # Code & git history (if repo_path)
            code_section_lines: list[str] = []
            blame_summary_line = ""
            suspect_rows: list[str] = []
            suspect_header_date = ""
            extra_app_frames: list[str] = []

            if repo_path.strip() and primary_analysis:
                if time.monotonic() >= deadline:
                    budget_notes.append("⚠️ Time budget (60s) reached before repository mapping.")
                else:
                    index = build_source_index(repo_path, ctx)
                    git_root = detect_git_root(index.repo_root, ctx)
                    ref_sha = ""
                    ref_label = deployed_ref.strip()
                    if ref_label and git_root is not None:
                        ref_sha, ref_err = resolve_deployed_ref(git_root, ref_label, ctx)
                        if ref_err:
                            budget_notes.append(ref_err)
                            ref_sha = ""
                    elif git_root is not None:
                        ref_sha, _ = resolve_deployed_ref(git_root, "HEAD", ctx)

                    cands = primary_analysis.candidates(3)
                    rcf = primary_analysis.root_cause_frame()
                    if rcf is None and cands:
                        rcf = cands[0].frame

                    if rcf:
                        code_section_lines.append(f"  {rcf.fq_method}({rcf.file_name}:{rcf.line})")
                        matched_files = resolve_frame_files(rcf, index)
                        if not matched_files:
                            code_section_lines.append("  ⚠️ File not found in repository.")
                        else:
                            fpath = matched_files[0]
                            rel_posix = fpath.relative_to(git_root or index.repo_root).as_posix()
                            loc_suffix = f" @ {ref_label}" if (ref_label and ref_sha) else ""
                            code_section_lines.append(f"  {rel_posix}:{rcf.line}{loc_suffix}")

                            wt_lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
                            disp_lines = wt_lines
                            if ref_sha and git_root is not None:
                                r_lines = git_show_file(git_root, rel_posix, ref_sha, ctx)
                                if r_lines is not None:
                                    disp_lines = r_lines
                                    wt_ln = wt_lines[rcf.line - 1] if 0 < rcf.line <= len(wt_lines) else None
                                    rf_ln = r_lines[rcf.line - 1] if 0 < rcf.line <= len(r_lines) else None
                                    if wt_ln != rf_ln:
                                        code_section_lines.append(
                                            f"  ⚠️ Working-tree line {rcf.line} differs from {ref_label or 'HEAD'}!"
                                        )
                            if 0 < rcf.line <= len(disp_lines):
                                code_section_lines.extend(format_code_snippet(disp_lines, rcf.line, context_lines=2))

                            if git_root is not None and ref_sha:
                                bl = git_blame_range(git_root, rel_posix, rcf.line, rcf.line, ref_sha, ctx)
                                if bl:
                                    b = bl[0]
                                    who = f"{b.author} <{b.email}>" if (ctx.settings.show_emails and b.email) else b.author
                                    blame_summary_line = (
                                        f'  blame: {b.sha[:7]}  {who}  {b.date_str()}  "{b.summary}"'
                                    )
                                    code_section_lines.append(blame_summary_line)

                        # Next 2 app frames
                        for next_cand in [c for c in cands if c.frame != rcf][:2]:
                            nf = next_cand.frame
                            nf_files = resolve_frame_files(nf, index)
                            rel_n = nf_files[0].relative_to(git_root or index.repo_root).as_posix() if nf_files else nf.file_name
                            extra_app_frames.append(f"  next frame: {nf.fq_method} ({rel_n}:{nf.line})")
                        code_section_lines.extend(extra_app_frames)

                    if git_root is not None and ref_sha:
                        if time.monotonic() >= deadline:
                            budget_notes.append("⚠️ Time budget (60s) reached before suspect commit scoring.")
                        else:
                            suspects, ref_ts = score_suspect_commits(
                                git_root,
                                primary_analysis,
                                index,
                                link_matched=link_matched,
                                since_days=14,
                                ref_sha=ref_sha,
                                ctx=ctx,
                                max_commits=5,
                            )
                            suspect_header_date = datetime.fromtimestamp(ref_ts - 14 * 86400, tz=timezone.utc).strftime("%Y-%m-%d")
                            for sc in suspects:
                                who = f"{sc.author} <{sc.email}>" if (ctx.settings.show_emails and sc.email) else sc.author
                                why = "; ".join(sc.reasons)
                                suspect_rows.append(
                                    f"  {sc.score:<5.2f}  {sc.sha[:7]}  {sc.date_str()}  {clip(who, 16):<16}  {clip(sc.summary, 30):<30}  {why}"
                                )

            # Build section 10.7 formatted output
            count_note = f" ({plural(total_traces, 'trace')}, {distinct_traces} distinct)" if total_traces else ""
            out_lines = [f"🧭 Incident triage — {subject}{count_note}"]
            if budget_notes:
                out_lines.extend(budget_notes)

            out_lines.append("\nVerdict")
            if top_match:
                out_lines.append(f"  {top_match.rule.id}  {top_match.rule.title}  ({top_match.confidence})")
                out_lines.append(f"  {top_match.rule.explanation}")
            else:
                out_lines.append("  No known pattern matched.")

            out_lines.append("\nEvidence")
            out_lines.append(f"  • {ev.note} (type: {etype})")
            for eb in ev_bullets[:6]:
                out_lines.append(f"  • {eb}")

            if code_section_lines:
                out_lines.append("\nRoot-cause frame")
                out_lines.extend(code_section_lines)
            elif primary_analysis and primary_analysis.root_cause_frame():
                rcf0 = primary_analysis.root_cause_frame()
                out_lines.append("\nRoot-cause frame")
                out_lines.append(f"  {rcf0.fq_method}({rcf0.file_name}:{rcf0.line})")

            if suspect_rows:
                out_lines.append(f"\nSuspect commits (since {suspect_header_date}, ranked by evidence, not proven)")
                out_lines.append(f"  {'score':<5}  {'sha':<7}  {'date':<10}  {'author':<16}  {'summary':<30}  why")
                out_lines.extend(suspect_rows)

            out_lines.append("\nConfirm / refute")
            init_cause = (top_match.match.extracted or {}).get("init_cause") if top_match else ""
            if top_match:
                if init_cause:
                    out_lines.append("  ✔ Found above: the ExceptionInInitializerError and its cause (see Evidence).")
                if member_checked:
                    out_lines.append("  ✔ Checked above: the jar copies and which one lacks the member (see Evidence).")
                for c in top_match.rule.confirm[:2]:
                    if member_checked and "triage_which_jar" in c:
                        continue
                    if init_cause and "ExceptionInInitializerError" in c:
                        continue
                    out_lines.append(f"  ✔ Confirm: {c}")
                for rf in top_match.rule.refute[:2]:
                    out_lines.append(f"  ✘ Refute: {rf}")
            else:
                out_lines.append("  ✔ Confirm: Inspect the mapped source snippet and blame above.")

            out_lines.append("\nNext")
            repo_arg = repo_path.strip() or None
            search_arg = search_path.strip() or None
            steps: list[str] = []
            if top_match and top_match.rule.id == "LINK-001" and member_checked:
                steps.append(call("triage_dependency_path", repo_path=repo_arg, artifact=missing_artifact)
                             + " — which dependency brings in the copy without the member")
                steps.append("Exclude that version or pin the right one in <dependencyManagement>, rebuild, then "
                             + call("triage_which_jar", class_name=extracted_cls, search_path=search_arg))
            elif link_matched and extracted_cls and top_match.rule.id in ("LINK-001", "LINK-005", "LINK-007", "LINK-008", "LINK-009"):
                steps.append(call("triage_which_jar", class_name=extracted_cls, search_path=search_arg)
                             + " — every jar that holds the class")
                if extracted_member:
                    steps.append(call("triage_member_check", class_name=extracted_cls, member=extracted_member,
                                      search_path=search_arg) + " — which copy lacks the member")
            elif top_match and top_match.rule.id == "LINK-002" and init_cause:
                frame = top_match.match.extracted.get("init_cause_frame") or "the static initializer"
                steps.append(f"Fix what the static initializer threw: {init_cause} at {frame}")
            elif top_match:
                steps.extend(top_match.rule.next_steps[:2])
            if not repo_arg and primary_analysis is not None:
                steps.append(call("triage_incident", evidence=evidence_ref(ev.source), repo_path=None)
                             + " — add the repo to map frames to code and commits")
            steps.append("triage_report(save=True) — save a Markdown post-mortem of this incident")
            out_lines.extend(f"  {n}. {st}" for n, st in enumerate(steps[:3], start=1))

            live_calls = list(top_match.rule.live) if (top_match and top_match.rule.live) else []
            if not live_calls:
                live_calls = ["appserver_exception_summary"]
            out_lines.append("\nLive evidence (appserver-mcp)")
            for lv in live_calls[:3]:
                if lv == "jdwp_plan_from_stacktrace":
                    out_lines.append(f"  • {call(lv, stack_trace=evidence_ref(ev.source))}")
                else:
                    out_lines.append(f"  • {call(lv, target=None)}")

            rendered = "\n".join(out_lines)

            # Persist in ctx.last_incident for triage_report
            ctx.last_incident = {
                "subject": subject,
                "etype": etype,
                "source_note": ev.note,
                "rule_id": top_match.rule.id if top_match else "",
                "rule_title": top_match.rule.title if top_match else "Unclassified failure",
                "confidence": top_match.confidence if top_match else "low",
                "explanation": top_match.rule.explanation if top_match else "",
                "next_steps": list(top_match.rule.next_steps) if top_match else [],
                "live": live_calls,
                "evidence_bullets": ev_bullets,
                "jar_findings": jar_findings,
                "code_lines": code_section_lines,
                "suspect_rows": suspect_rows,
                "log_groups": [
                    {
                        "root_class": g.root_class,
                        "count": g.count,
                        "first": g.first_seen.isoformat() if g.first_seen else "-",
                        "last": g.last_seen.isoformat() if g.last_seen else "-",
                        "peak_per_min": g.peak_per_minute,
                    }
                    for g in log_groups[:10]
                ],
                "raw_excerpt": "\n".join(ev.text.splitlines()[:40]),
            }
            return rendered

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_REPORT_ANNOTATIONS)
    @_guarded
    async def triage_report(
        title: str = "",
        fix: str = "",
        impact: str = "",
        save: bool = False,
    ) -> str:
        """Generate a redacted Markdown incident post-mortem from the last `triage_incident` run.

        Includes summary, timeline (from log groups when present), impact, root cause with evidence,
        code & suspect commits, fix (user-supplied or proposed from rule next_steps), follow-ups,
        and a redacted evidence appendix. Optionally writes `<TRIAGE_REPORT_DIR>/<UTC timestamp>-<slug>.md`.

        Args:
            title: Optional post-mortem heading (defaults to the triaged incident subject).
            fix: Optional confirmed fix summary (if omitted, uses proposed steps from the matching rule).
            impact: Optional user-supplied incident impact note merged into the Impact section.
            save: When True, writes the redacted Markdown file inside TRIAGE_REPORT_DIR.
        """
        def _work() -> str:
            inc = ctx.last_incident
            if not inc:
                return (
                    "❌ No triaged incident available in session memory.\n\n"
                    "Next\n"
                    "  1. " + call("triage_incident", evidence=None, repo_path=None) + " first, then triage_report(save=True)."
                )

            rep_title = title.strip() or f"Incident Post-Mortem: {inc['subject']}"
            ts_now = datetime.now(tz=timezone.utc)
            groups = inc.get("log_groups") or []

            md: list[str] = [
                f"# {rep_title}",
                "",
                f"**Generated (UTC):** {ts_now.strftime('%Y-%m-%d %H:%M:%S UTC')}",
                f"**Verdict:** `{inc['rule_id'] or 'UNCLASSIFIED'}` — {inc['rule_title']} ({inc['confidence']})",
                "",
                "## Summary",
                inc["explanation"] or f"Investigated {inc['subject']} ({inc['source_note']}).",
                "",
                "## Timeline",
            ]
            if groups:
                for g in groups[:5]:
                    md.append(
                        f"- `{g['root_class']}`: first seen `{g['first']}`, peak `{g['peak_per_min']}/min`, last seen `{g['last']}`"
                    )
            else:
                md.append(f"- Evidence source analyzed: {inc['source_note']}")

            md.extend(["", "## Impact"])
            if impact.strip():
                md.append(impact.strip())
            if groups:
                md.append("")
                for g in groups[:10]:
                    md.append(f"- `{g['root_class']}`: **{g['count']}** occurrence(s)")
            elif not impact.strip():
                md.append(f"- Failure type observed: `{inc['subject']}`.")

            md.extend(["", "## Root Cause & Evidence"])
            for eb in inc.get("evidence_bullets") or []:
                md.append(f"- {eb}")
            for jf in inc.get("jar_findings") or []:
                md.append(f"- Artifact: `{jf}`")

            md.extend(["", "## Code & Suspect Commits"])
            if inc.get("code_lines"):
                md.append("```")
                md.extend(inc["code_lines"])
                md.append("```")
            if inc.get("suspect_rows"):
                md.append("")
                md.append("Suspect commits (ranked by evidence, not proven):")
                md.append("```")
                md.extend(inc["suspect_rows"])
                md.append("```")
            if not inc.get("code_lines") and not inc.get("suspect_rows"):
                md.append("- No repository path was supplied during triage.")

            md.extend(["", "## Fix"])
            if fix.strip():
                md.append(fix.strip())
            elif inc.get("next_steps"):
                md.append("**Proposed remediation steps (not yet verified in production):**")
                for st in inc["next_steps"]:
                    md.append(f"- {st}")
            else:
                md.append("- Proposed: inspect the root-cause frame and add targeted validation/tests.")

            md.extend(["", "## Follow-ups & Live Evidence"])
            for lv in inc.get("live") or []:
                md.append(f"- `appserver-mcp`: `{lv}`")

            md.extend(["", "## Evidence Appendix (Redacted)", "```", redact_text(inc.get("raw_excerpt", "")), "```"])

            report_text = redact_text("\n".join(md))

            saved_banner = ""
            if save:
                rdir = ctx.settings.report_dir
                rdir.mkdir(parents=True, exist_ok=True)
                fname = f"{ts_now.strftime('%Y%m%d-%H%M%SZ')}-{_slugify(rep_title)}.md"
                out_path = rdir / fname
                out_path.write_text(report_text, encoding="utf-8")
                saved_banner = f"✅ Saved Markdown post-mortem to {out_path}\n\n"

            return (
                f"{saved_banner}{report_text}\n\n"
                "Next\n"
                "  1. Review the proposed Fix and Follow-ups with the incident channel."
            )

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    def triage_redact(text: str) -> str:
        """Redact passwords, API keys, tokens, JDBC credentials, AWS keys, JWTs, PEM keys, and Luhn card numbers from text.

        Useful for sanitizing logs or stack traces before pasting them into tickets or chat.

        Args:
            text: Raw text to redact.
        """
        cleaned = redact_text(text or "")
        return (
            f"✅ Redacted text (passwords, secrets, JDBC credentials, AWS AKIA keys, JWTs, HTTP auth headers, PEM keys, Luhn cards masked; Java `.java:NN` frames preserved):\n\n"
            f"{cleaned}\n\n"
            "Next\n"
            "  1. Safe to paste into a ticket or pass to triage_incident."
        )
