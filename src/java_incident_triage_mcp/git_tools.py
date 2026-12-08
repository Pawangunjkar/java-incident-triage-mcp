"""
Read-only git repository helpers: ref validation, `git show`, `git blame --porcelain`,
and evidence-based suspect commit scoring.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from java_incident_triage_mcp.safety import resolve_allowed, run_git, validate_git_ref
from java_incident_triage_mcp.source_map import SourceIndex, resolve_frame_files
from java_incident_triage_mcp.stacktrace import StackAnalysis

if TYPE_CHECKING:
    from java_incident_triage_mcp.context import TriageContext

_BUILD_FILE_NAMES = frozenset({"pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "libs.versions.toml"})
_DEP_VERSION_LINE_RE = re.compile(
    r"(?:<version>|\bversion\b|\bimplementation\b|\bapi\b|\bcompileOnly\b|\bruntimeOnly\b|\.version\s*=)",
    re.IGNORECASE,
)


@dataclass
class BlameEntry:
    line_no: int
    sha: str
    author: str
    email: str
    timestamp: int
    summary: str
    content: str

    def date_str(self) -> str:
        return datetime.fromtimestamp(self.timestamp, tz=timezone.utc).strftime("%Y-%m-%d")


@dataclass
class SuspectCommit:
    sha: str
    timestamp: int
    author: str
    email: str
    summary: str
    score: float
    reasons: list[str]

    def date_str(self) -> str:
        return datetime.fromtimestamp(self.timestamp, tz=timezone.utc).strftime("%Y-%m-%d")


def detect_git_root(repo_path: str | Path, ctx: "TriageContext") -> Optional[Path]:
    """Return resolved git top-level root, or None if `repo_path` is not a git repo."""
    safe_dir = resolve_allowed(repo_path, ctx.settings.allowed_roots)
    code, out, _ = run_git(["rev-parse", "--show-toplevel"], safe_dir, ctx)
    if code != 0 or not out.strip():
        return None
    try:
        return resolve_allowed(out.strip(), ctx.settings.allowed_roots)
    except Exception:
        return Path(out.strip()).resolve()


def resolve_deployed_ref(repo_root: Path, ref: str, ctx: "TriageContext") -> tuple[Optional[str], Optional[str]]:
    """Resolve `ref` (or 'HEAD' when empty) to a commit SHA; return 5 recent tags on failure."""
    raw_ref = ref.strip() or "HEAD"
    validated = validate_git_ref(raw_ref)
    code, out, err = run_git(["rev-parse", "--verify", f"{validated}^{{commit}}"], repo_root, ctx)
    if code == 0 and out.strip():
        return out.strip(), None

    t_code, t_out, _ = run_git(["tag", "--sort=-creatordate"], repo_root, ctx)
    tags = [t.strip() for t in t_out.splitlines() if t.strip()][:5] if t_code == 0 else []
    tag_hint = f" Recent tags: {', '.join(tags)}." if tags else ""
    return None, f"❌ Unknown git ref {raw_ref!r}: {err.strip() or 'not found'}.{tag_hint}"


def git_show_file(repo_root: Path, rel_posix: str, ref: str, ctx: "TriageContext") -> Optional[list[str]]:
    """Read file lines at `ref` using `git show <ref>:<path>`."""
    safe_ref = validate_git_ref(ref)
    code, out, _ = run_git(["show", f"{safe_ref}:{rel_posix}"], repo_root, ctx)
    if code != 0:
        return None
    return out.splitlines()


def git_blame_range(
    repo_root: Path,
    rel_posix: str,
    start_line: int,
    end_line: int,
    ref: str,
    ctx: "TriageContext",
) -> list[BlameEntry]:
    """Run `git blame --porcelain -w -L a,b <ref> -- <path>` and parse entries."""
    safe_ref = validate_git_ref(ref)
    code, out, _ = run_git(
        ["blame", "--porcelain", "-w", "-L", f"{max(1, start_line)},{max(1, end_line)}", safe_ref, "--", rel_posix],
        repo_root,
        ctx,
    )
    if code != 0 or not out.strip():
        return []

    commit_meta: dict[str, dict[str, str]] = {}
    entries: list[BlameEntry] = []
    cur_sha = ""
    cur_line = 0

    for raw in out.splitlines():
        if raw.startswith("\t"):
            meta = commit_meta.get(cur_sha, {})
            entries.append(
                BlameEntry(
                    line_no=cur_line,
                    sha=cur_sha,
                    author=meta.get("author", "unknown"),
                    email=meta.get("author-mail", ""),
                    timestamp=int(meta.get("author-time", "0") or 0),
                    summary=meta.get("summary", ""),
                    content=raw[1:],
                )
            )
            continue

        m_hdr = re.match(r"^([0-9a-f]{40})\s+\d+\s+(\d+)(?:\s+\d+)?$", raw)
        if m_hdr:
            cur_sha = m_hdr.group(1)
            cur_line = int(m_hdr.group(2))
            commit_meta.setdefault(cur_sha, {})
            continue

        if cur_sha and " " in raw:
            k, v = raw.split(" ", 1)
            if k in ("author", "author-mail", "author-time", "summary"):
                val = v.strip()
                if k == "author-mail":
                    val = val.strip("<>")
                commit_meta[cur_sha][k] = val

    return entries


def _is_whitespace_only_diff(repo_root: Path, sha: str, ctx: "TriageContext") -> bool:
    code_raw, out_raw, _ = run_git(["diff", f"{sha}^", sha], repo_root, ctx)
    if code_raw != 0 or not out_raw.strip():
        return False
    code_w, out_w, _ = run_git(["diff", "-w", f"{sha}^", sha], repo_root, ctx)
    return code_w == 0 and not out_w.strip()


def _changes_dependency_version(repo_root: Path, sha: str, build_paths: list[str], ctx: "TriageContext") -> bool:
    if not build_paths:
        return False
    code, out, _ = run_git(["show", "--unified=0", sha, "--", *build_paths], repo_root, ctx)
    if code != 0:
        return False
    for line in out.splitlines():
        if line.startswith(("+", "-")) and not line.startswith(("+++", "---")):
            if _DEP_VERSION_LINE_RE.search(line[1:]):
                return True
    return False


def _commit_touches_range(
    repo_root: Path,
    rel_posix: str,
    line: int,
    ref: str,
    ctx: "TriageContext",
) -> set[str]:
    if line <= 0:
        return set()
    lo = max(1, line - 5)
    hi = line + 5
    code, out, _ = run_git(["log", "-L", f"{lo},{hi}:{rel_posix}", ref, "--format=COMMIT:%H", "--no-patch"], repo_root, ctx)
    if code != 0:
        # `git log -L` prints diffs unless -s is passed
        code, out, _ = run_git(["log", "-s", "-L", f"{lo},{hi}:{rel_posix}", ref, "--format=COMMIT:%H"], repo_root, ctx)
    shas: set[str] = set()
    for ln in out.splitlines():
        if ln.startswith("COMMIT:"):
            shas.add(ln.split(":", 1)[1].strip())
    return shas


def _changed_files_and_hunk_lines(repo_root: Path, sha: str, ctx: "TriageContext") -> dict[str, list[tuple[int, int]]]:
    """Return {rel_posix: [(new_start, new_count), ...]} for `sha`."""
    code, out, _ = run_git(["show", "--unified=0", "--format=", sha], repo_root, ctx)
    if code != 0:
        return {}
    result: dict[str, list[tuple[int, int]]] = {}
    cur_file = ""
    for line in out.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
            result.setdefault(cur_file, [])
        elif line.startswith("@@ ") and cur_file:
            hm = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if hm:
                st = int(hm.group(1))
                cnt = int(hm.group(2)) if hm.group(2) is not None else 1
                result[cur_file].append((st, max(1, cnt)))
    return result


def score_suspect_commits(
    repo_root: Path,
    analysis: StackAnalysis,
    index: SourceIndex,
    *,
    link_matched: bool,
    since_days: int,
    ref_sha: str,
    ctx: "TriageContext",
    max_commits: int = 10,
) -> tuple[list[SuspectCommit], int]:
    """Find and score commits in `since_days` before `ref_sha` (returns suspects + ref timestamp)."""
    # Anchor date on ref commit's author/committer timestamp
    c_ref, ref_ts_out, _ = run_git(["show", "-s", "--format=%ct", ref_sha], repo_root, ctx)
    ref_ts = int(ref_ts_out.strip()) if c_ref == 0 and ref_ts_out.strip().isdigit() else int(datetime.now(tz=timezone.utc).timestamp())
    cutoff_ts = ref_ts - max(1, int(since_days)) * 86400

    # Map stack app frames -> repo relative paths & lines
    cands = analysis.candidates(12)
    rcf = analysis.root_cause_frame()
    frame_targets: list[tuple[str, int, bool]] = []  # (rel_posix, line, is_root_cause)
    stack_paths: set[str] = set()

    if rcf:
        for p in resolve_frame_files(rcf, index):
            rel = p.relative_to(repo_root).as_posix()
            frame_targets.append((rel, rcf.line, True))
            stack_paths.add(rel)

    for c in cands:
        if rcf and c.frame == rcf:
            continue
        for p in resolve_frame_files(c.frame, index):
            rel = p.relative_to(repo_root).as_posix()
            frame_targets.append((rel, c.frame.line, False))
            stack_paths.add(rel)

    build_paths: list[str] = []
    if link_matched:
        ls_code, ls_out, _ = run_git(["ls-files"], repo_root, ctx)
        if ls_code == 0:
            for item in ls_out.splitlines():
                if Path(item.strip()).name in _BUILD_FILE_NAMES:
                    build_paths.append(item.strip())

    query_paths = sorted(stack_paths | set(build_paths))
    if not query_paths:
        return [], ref_ts

    # Collect blamed SHA for root-cause line
    blamed_rcf_sha = ""
    if frame_targets and frame_targets[0][2]:
        rcf_rel, rcf_ln, _ = frame_targets[0]
        blame_entries = git_blame_range(repo_root, rcf_rel, rcf_ln, rcf_ln, ref_sha, ctx)
        if blame_entries:
            blamed_rcf_sha = blame_entries[0].sha

    # List candidate commits in window
    log_code, log_out, _ = run_git(
        ["log", f"--since={cutoff_ts}", "--format=%H%x09%ct%x09%an%x09%ae%x09%s", ref_sha, "--", *query_paths],
        repo_root,
        ctx,
    )
    if log_code != 0 or not log_out.strip():
        return [], ref_ts

    suspects: list[SuspectCommit] = []
    seen_shas: set[str] = set()
    recent_cutoff = ref_ts - 3 * 86400

    for row in log_out.splitlines():
        parts = row.split("\t", 4)
        if len(parts) < 5:
            continue
        sha, ts_s, author, email, summary = parts
        if sha in seen_shas:
            continue
        seen_shas.add(sha)
        ts = int(ts_s) if ts_s.isdigit() else 0

        score = 0.0
        reasons: list[str] = []

        hunks = _changed_files_and_hunk_lines(repo_root, sha, ctx)

        # Check root-cause line range +/- 5 lines
        if frame_targets and frame_targets[0][2]:
            rcf_rel, rcf_ln, _ = frame_targets[0]
            if rcf_rel in hunks and any((st - 5) <= rcf_ln <= (st + cnt + 5) for st, cnt in hunks[rcf_rel]):
                score += 0.5
                reasons.append(f"changes {Path(rcf_rel).name} near root-cause line {rcf_ln}")
            elif rcf_rel in hunks:
                score += 0.1
                reasons.append(f"touches {Path(rcf_rel).name} elsewhere")

        if blamed_rcf_sha and sha == blamed_rcf_sha:
            score += 0.3
            reasons.append("blamed on root-cause line")

        # Check other app frames
        other_range_hit = False
        other_file_hit = False
        for rel, ln, is_rcf in frame_targets:
            if is_rcf:
                continue
            if rel in hunks:
                if any((st - 5) <= ln <= (st + cnt + 5) for st, cnt in hunks[rel]):
                    other_range_hit = True
                    reasons.append(f"touches {Path(rel).name} near frame line {ln}")
                    break
                else:
                    other_file_hit = True
        if other_range_hit:
            score += 0.2
        elif other_file_hit:
            score += 0.1
            reasons.append("touches another stack file")

        # Build dependency version change when LINK rule matched
        if link_matched and build_paths and _changes_dependency_version(repo_root, sha, build_paths, ctx):
            score += 0.4
            reasons.append("changes build dependency version")

        # Recent within 3 days of ref
        if ts >= recent_cutoff:
            score += 0.1
            reasons.append("within last 3 days")

        # Whitespace-only penalty
        if _is_whitespace_only_diff(repo_root, sha, ctx):
            score -= 0.2
            reasons.append("whitespace-only diff (-0.2)")

        clamped = max(0.0, min(1.0, score))
        if reasons:
            suspects.append(
                SuspectCommit(
                    sha=sha,
                    timestamp=ts,
                    author=author,
                    email=email,
                    summary=summary,
                    score=clamped,
                    reasons=reasons,
                )
            )

    suspects.sort(key=lambda s: (-s.score, -s.timestamp))
    return suspects[: max(1, max_commits)], ref_ts
