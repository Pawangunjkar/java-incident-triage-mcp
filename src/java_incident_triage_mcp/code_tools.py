"""
CATEGORY 3 MCP tools: Code & History (`triage_map_source`, `triage_blame`, `triage_suspect_commits`).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

import anyio
from mcp.types import ToolAnnotations

from java_incident_triage_mcp.catalog import Signals, match_rules
from java_incident_triage_mcp.evidence import load_evidence
from java_incident_triage_mcp.git_tools import (
    detect_git_root,
    git_blame_range,
    git_show_file,
    resolve_deployed_ref,
    score_suspect_commits,
)
from java_incident_triage_mcp.safety import _clamp, _guarded, resolve_allowed
from java_incident_triage_mcp.source_map import build_source_index, format_code_snippet, resolve_frame_files
from java_incident_triage_mcp.stacktrace import parse_stack_trace

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from java_incident_triage_mcp.context import TriageContext

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def register_code_tools(mcp: "FastMCP", ctx: "TriageContext") -> None:
    """Register Category 3 (Code & History) tools."""

    # ============================================================
    # CATEGORY 3: Code & History (3 tools)
    # ============================================================

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_map_source(
        stack_trace: str,
        repo_path: str,
        deployed_ref: str = "",
        context_lines: int = 4,
        max_frames: int = 8,
    ) -> str:
        """Map application stack frames to source files in `repo_path` and show code snippets around each line.

        Reads the file at `deployed_ref` via `git show` when supplied (warning if the working tree differs),
        otherwise reads the local working tree. Handles inner classes, lambdas, CGLIB proxies, and Kotlin facades.

        Args:
            stack_trace: Stack trace text or file path inside TRIAGE_ALLOWED_ROOTS.
            repo_path: Repository path inside TRIAGE_ALLOWED_ROOTS.
            deployed_ref: Optional git tag/branch/SHA representing what is deployed (empty = working tree).
            context_lines: Number of context lines above and below each frame line (default 4, range 0-15).
            max_frames: Maximum application frames to map (default 8, range 1-20).
        """
        def _work() -> str:
            ev = load_evidence(stack_trace, ctx)
            analysis = parse_stack_trace(ev.text, app_packages=ctx.settings.app_packages)
            index = build_source_index(repo_path, ctx)
            git_root = detect_git_root(index.repo_root, ctx)
            ctx_lines = _clamp(context_lines, 0, 15, 4)
            frame_cap = _clamp(max_frames, 1, 20, 8)

            ref_sha = ""
            if deployed_ref.strip():
                if git_root is None:
                    return f"❌ `deployed_ref={deployed_ref!r}` was supplied, but '{index.repo_root}' is not a git repository."
                ref_sha, err = resolve_deployed_ref(git_root, deployed_ref, ctx)
                if err:
                    return err

            cands = analysis.candidates(frame_cap)
            if not cands:
                return (
                    f"{ev.note}\n"
                    f"🧭 Indexed {index.file_count} source file(s) under {index.repo_root}.\n"
                    "⚠️ No application stack frames with line numbers could be extracted.\n\n"
                    "Next\n"
                    "  1. Pass `app_packages` to triage_parse_stack or check framework frames manually."
                )

            lines = [
                ev.note,
                f"🧭 Mapped stack frames in {index.repo_root} ({index.file_count} source files indexed"
                + (f", ref={deployed_ref.strip()}" if deployed_ref.strip() else ", working tree")
                + ")",
            ]

            for idx, cand in enumerate(cands, start=1):
                fr = cand.frame
                matched = resolve_frame_files(fr, index)
                lines.append(f"\n[{idx}] {fr.fq_method}({fr.file_name}:{fr.line}) [{cand.link_kind}: {cand.exc_class}]")
                if not matched:
                    lines.append("  ⚠️ File not found in this repo (generated code, external library, or moved class).")
                    continue
                if len(matched) > 1:
                    lines.append(f"  ⚠️ {len(matched)} modules define this class; showing each match:")

                for fpath in matched:
                    rel_posix = fpath.relative_to(git_root or index.repo_root).as_posix()
                    ref_label = f" @ {deployed_ref.strip()}" if ref_sha else ""
                    lines.append(f"  {rel_posix}:{fr.line}{ref_label}")

                    wt_lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
                    display_lines = wt_lines
                    if ref_sha and git_root is not None:
                        ref_lines = git_show_file(git_root, rel_posix, ref_sha, ctx)
                        if ref_lines is None:
                            lines.append(f"  ⚠️ File did not exist at {deployed_ref.strip()}; showing working tree.")
                        else:
                            display_lines = ref_lines
                            wt_ln = wt_lines[fr.line - 1] if 0 < fr.line <= len(wt_lines) else None
                            rf_ln = ref_lines[fr.line - 1] if 0 < fr.line <= len(ref_lines) else None
                            if wt_ln != rf_ln:
                                lines.append(
                                    f"  ⚠️ Working-tree line {fr.line} differs from deployed ref {deployed_ref.strip()}!"
                                )

                    if 0 < fr.line <= len(display_lines):
                        lines.extend(format_code_snippet(display_lines, fr.line, context_lines=ctx_lines))
                    else:
                        lines.append(f"  ⚠️ Line {fr.line} exceeds file length ({len(display_lines)} lines).")

            lines.extend([
                "",
                "Next",
                "  1. Call triage_blame(repo_path=..., file=..., line=...) on the root-cause file and line.",
                "  2. Call triage_suspect_commits(repo_path=..., stack_trace=..., deployed_ref=...) to rank recent changes.",
            ])
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_blame(
        repo_path: str,
        file: str,
        line: int,
        around: int = 3,
        deployed_ref: str = "",
    ) -> str:
        """Show `git blame` metadata (short SHA, author, date, commit summary) around a line in a file.

        Args:
            repo_path: Repository path inside TRIAGE_ALLOWED_ROOTS.
            file: Relative file path within the repo (or absolute path inside the repo).
            line: 1-based target line number.
            around: Number of lines above and below `line` to blame (default 3, range 0-20).
            deployed_ref: Optional git tag/branch/SHA (defaults to HEAD).
        """
        def _work() -> str:
            git_root = detect_git_root(repo_path, ctx)
            if git_root is None:
                return (
                    f"ℹ️ Not a git repository: {repo_path}\n\n"
                    "Next\n"
                    "  1. Call triage_map_source(stack_trace=..., repo_path=...) to view snippets directly."
                )

            ref_sha, err = resolve_deployed_ref(git_root, deployed_ref, ctx)
            if err or not ref_sha:
                return err or "❌ Failed to resolve git ref."

            candidate_p = Path(file)
            if candidate_p.is_absolute():
                resolved_file = resolve_allowed(candidate_p, ctx.settings.allowed_roots)
            else:
                resolved_file = resolve_allowed(git_root / file, ctx.settings.allowed_roots)
            rel_posix = resolved_file.relative_to(git_root).as_posix()

            pad = _clamp(around, 0, 20, 3)
            start_ln = max(1, int(line) - pad)
            end_ln = max(start_ln, int(line) + pad)

            entries = git_blame_range(git_root, rel_posix, start_ln, end_ln, ref_sha, ctx)
            if not entries:
                return f"❌ Could not run git blame on {rel_posix} lines {start_ln}-{end_ln} at {deployed_ref or 'HEAD'}."

            lines = [
                f"🧭 git blame {rel_posix}:{start_ln}-{end_ln} @ {deployed_ref or 'HEAD'} ({ref_sha[:7]})",
            ]
            for e in entries:
                marker = "→" if e.line_no == line else " "
                who = f"{e.author} <{e.email}>" if (ctx.settings.show_emails and e.email) else e.author
                lines.append(
                    f" {marker} {e.line_no:>5} | {e.sha[:7]}  {e.date_str()}  {who:<20}  {e.summary} | {e.content}"
                )

            lines.extend([
                "",
                "Next",
                "  1. Call triage_suspect_commits(repo_path=..., stack_trace=...) to score recent related commits.",
            ])
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_suspect_commits(
        repo_path: str,
        stack_trace: str,
        since_days: int = 14,
        deployed_ref: str = "",
        max_commits: int = 10,
    ) -> str:
        """Rank recent commits touching stack-frame files (and build files for LINK errors) by evidence score.

        Scores commits [0, 1] by root-cause line overlap (+0.5), blame (+0.3), other stack frames (+0.2/+0.1),
        dependency version changes (+0.4 for LINK errors), recency (+0.1), and whitespace-only penalty (-0.2).
        Scores are ranked by evidence, never presented as proof.

        Args:
            repo_path: Repository path inside TRIAGE_ALLOWED_ROOTS.
            stack_trace: Stack trace text or file path inside TRIAGE_ALLOWED_ROOTS.
            since_days: Lookback days prior to `deployed_ref` / HEAD (default 14, range 1-365).
            deployed_ref: Optional git tag/branch/SHA (defaults to HEAD).
            max_commits: Maximum suspect commits to return (default 10, range 1-30).
        """
        def _work() -> str:
            ev = load_evidence(stack_trace, ctx)
            git_root = detect_git_root(repo_path, ctx)
            if git_root is None:
                return (
                    f"{ev.note}\n"
                    f"ℹ️ Not a git repository: {repo_path}\n\n"
                    "Next\n"
                    "  1. Call triage_map_source(stack_trace=..., repo_path=...) to inspect the files without git history."
                )

            ref_sha, err = resolve_deployed_ref(git_root, deployed_ref, ctx)
            if err or not ref_sha:
                return err or "❌ Failed to resolve git ref."

            days = _clamp(since_days, 1, 365, 14)
            cap = _clamp(max_commits, 1, 30, 10)
            analysis = parse_stack_trace(ev.text, app_packages=ctx.settings.app_packages)
            index = build_source_index(git_root, ctx)
            hits = match_rules(Signals.from_stack(analysis, ev.text))
            link_matched = any(h.rule.category == "linkage" for h in hits)

            suspects, ref_ts = score_suspect_commits(
                git_root,
                analysis,
                index,
                link_matched=link_matched,
                since_days=days,
                ref_sha=ref_sha,
                ctx=ctx,
                max_commits=cap,
            )

            since_date = datetime.fromtimestamp(ref_ts - days * 86400, tz=timezone.utc).strftime("%Y-%m-%d")
            lines = [
                ev.note,
                f"🧭 Suspect commits (since {since_date}, ranked by evidence, not proven):",
            ]

            if not suspects:
                lines.append("  ℹ️ No commits found touching the mapped stack files (or build files) in that window.")
            else:
                lines.append(f"  {'score':<6} {'sha':<8} {'date':<11} {'author':<20} {'summary':<32} why")
                for s in suspects:
                    who = f"{s.author} <{s.email}>" if (ctx.settings.show_emails and s.email) else s.author
                    why = "; ".join(s.reasons)
                    lines.append(
                        f"  {s.score:<6.2f} {s.sha[:7]:<8} {s.date_str():<11} {who[:20]:<20} {s.summary[:32]:<32} {why}"
                    )

            lines.extend([
                "",
                "Next",
                "  1. Call triage_blame(repo_path=..., file=..., line=...) to inspect the blamed lines in context.",
                "  2. Call triage_incident(evidence=..., repo_path=..., deployed_ref=...) for the full triage summary.",
            ])
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)
