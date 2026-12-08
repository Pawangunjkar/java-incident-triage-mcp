"""
JVM source repository indexer and stack-frame to source-file mapper with disk caching.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from java_incident_triage_mcp.safety import resolve_allowed, walk_allowed
from java_incident_triage_mcp.stacktrace import Frame

if TYPE_CHECKING:
    from java_incident_triage_mcp.context import TriageContext

_SRC_EXTS = frozenset({".java", ".kt", ".scala", ".groovy"})
_PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z0-9_.]+)\s*;?", re.MULTILINE)
_JVM_NAME_RE = re.compile(r'@file\s*:\s*JvmName\s*\(\s*"([A-Za-z0-9_]+)"\s*\)')
_TYPE_DECL_RE = re.compile(
    r"\b(?:class|interface|enum|record|@interface|object)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)

_CGLIB_LAMBDA_RE = re.compile(r"(\$\$EnhancerBySpringCGLIB\$\$|\$\$SpringCGLIB\$\$|\$HibernateProxy\$|\$\$Lambda).*$")


@dataclass(frozen=True)
class SourceIndex:
    repo_root: Path
    cache_key: str
    class_to_files: dict[str, tuple[Path, ...]]
    file_count: int


def normalize_frame_class(class_name: str) -> str:
    """Strip CGLIB, Hibernate proxy, lambda, and `$Inner` suffixes to the top-level source class."""
    cleaned = _CGLIB_LAMBDA_RE.sub("", (class_name or "").strip())
    if "$" in cleaned:
        pkg_part, _, simple = cleaned.rpartition(".")
        outer = simple.split("$", 1)[0]
        cleaned = f"{pkg_part}.{outer}" if pkg_part else outer
    return cleaned


def _strip_comments_and_strings(src: str) -> str:
    out: list[str] = []
    i = 0
    n = len(src)
    in_line_comment = False
    in_block_comment = False
    in_str = False
    str_ch = ""
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append(ch)
            i += 1
        elif in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                if ch == "\n":
                    out.append(ch)
                i += 1
        elif in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
            elif ch == str_ch:
                in_str = False
                i += 1
            else:
                i += 1
        else:
            if ch == "/" and nxt == "/":
                in_line_comment = True
                i += 2
            elif ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
            elif ch in ('"', "'"):
                in_str = True
                str_ch = ch
                i += 1
            else:
                out.append(ch)
                i += 1
    return "".join(out)


def _extract_top_level_classes(text: str, fpath: Path) -> list[str]:
    """Return FQCNs declared in `fpath` (top-level brace depth 0 plus Kotlin facade names)."""
    pkg_m = _PACKAGE_RE.search(text)
    pkg = pkg_m.group(1) if pkg_m else ""
    stem = fpath.stem
    names: list[str] = []

    def _add(simple: str) -> None:
        fq = f"{pkg}.{simple}" if pkg else simple
        if fq not in names:
            names.append(fq)

    _add(stem)
    if fpath.suffix.lower() == ".kt":
        jm = _JVM_NAME_RE.search(text)
        if jm:
            _add(jm.group(1))
        _add(f"{stem}Kt")

    stripped = _strip_comments_and_strings(text)
    depth = 0
    for line in stripped.splitlines():
        if depth == 0:
            for tm in _TYPE_DECL_RE.finditer(line):
                _add(tm.group(1))
        depth += line.count("{") - line.count("}")
        if depth < 0:
            depth = 0

    return names


def _is_standard_source_path(fpath: Path, repo_root: Path) -> bool:
    rel = fpath.relative_to(repo_root).as_posix()
    return (
        "/src/main/" in f"/{rel}"
        or "/src/test/" in f"/{rel}"
        or "/target/generated-sources/" in f"/{rel}"
        or "/build/generated/" in f"/{rel}"
    )


def _path_matches_package(fpath: Path, pkg: str) -> bool:
    if not pkg:
        return True
    expected = pkg.replace(".", "/")
    parent_posix = fpath.parent.as_posix()
    return parent_posix.endswith("/" + expected) or parent_posix == expected


def _head_or_mtime_key(repo_root: Path, ctx: "TriageContext", src_files: list[Path]) -> str:
    from java_incident_triage_mcp.safety import run_git

    git_dir = repo_root / ".git"
    if git_dir.exists():
        code, out, _ = run_git(["rev-parse", "HEAD"], repo_root, ctx)
        if code == 0 and out.strip():
            return f"git:{out.strip()}"
    newest = 0.0
    for p in src_files[:5000]:
        try:
            mt = p.stat().st_mtime
            if mt > newest:
                newest = mt
        except OSError:
            pass
    return f"mtime:{int(newest)}:{len(src_files)}"


def build_source_index(repo_path: str | Path, ctx: "TriageContext") -> SourceIndex:
    """Build or load cached FQCN -> file path index for a Java/Kotlin/Scala/Groovy repo."""
    repo_root = resolve_allowed(repo_path, ctx.settings.allowed_roots)
    all_files, _ = walk_allowed(repo_root, ctx.settings.allowed_roots, include_build_dirs=True)
    src_files = [p for p in all_files if p.suffix.lower() in _SRC_EXTS]

    # Filter out compiled build artifacts unless under generated-sources / build/generated
    filtered_src: list[Path] = []
    for p in src_files:
        rel_posix = "/" + p.relative_to(repo_root).as_posix()
        if "/target/" in rel_posix and "/target/generated-sources/" not in rel_posix:
            continue
        if "/build/" in rel_posix and "/build/generated/" not in rel_posix:
            continue
        filtered_src.append(p)

    cache_key = f"{repo_root}|{len(filtered_src)}"
    ver_key = _head_or_mtime_key(repo_root, ctx, filtered_src)
    full_key = f"{repo_root}|{ver_key}"

    if full_key in ctx.source_indexes:
        return ctx.source_indexes[full_key]

    digest = hashlib.sha1(str(repo_root).encode("utf-8")).hexdigest()[:16]
    cache_file = ctx.settings.cache_dir / f"source_index_{digest}.json"
    if cache_file.exists():
        try:
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            if cached.get("cache_key") == full_key:
                mapping = {k: tuple(Path(x) for x in v) for k, v in cached["classes"].items()}
                idx = SourceIndex(repo_root=repo_root, cache_key=full_key, class_to_files=mapping, file_count=len(filtered_src))
                ctx.source_indexes[full_key] = idx
                return idx
        except Exception:
            pass

    raw_map: dict[str, list[Path]] = {}
    for fpath in filtered_src:
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not _is_standard_source_path(fpath, repo_root):
            pkg_m = _PACKAGE_RE.search(text)
            if not pkg_m or not _path_matches_package(fpath, pkg_m.group(1)):
                continue
        for fq in _extract_top_level_classes(text, fpath):
            raw_map.setdefault(fq, [])
            if fpath not in raw_map[fq]:
                raw_map[fq].append(fpath)

    frozen_map = {k: tuple(v) for k, v in raw_map.items()}
    idx = SourceIndex(repo_root=repo_root, cache_key=full_key, class_to_files=frozen_map, file_count=len(filtered_src))
    ctx.source_indexes[full_key] = idx

    try:
        ctx.settings.cache_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "cache_key": full_key,
            "classes": {k: [str(p) for p in v] for k, v in frozen_map.items()},
        }
        cache_file.write_text(json.dumps(payload), encoding="utf-8")
    except OSError:
        pass

    return idx


def resolve_frame_files(frame: Frame, index: SourceIndex) -> list[Path]:
    """Resolve a stack Frame to candidate source file(s), disambiguating by file name."""
    norm_cls = normalize_frame_class(frame.class_name)
    cands = list(index.class_to_files.get(norm_cls, ()))

    # Kotlin lambdas / facades may refer to FileKt.java or Foo.kt
    if not cands and frame.file_name:
        pkg = norm_cls.rpartition(".")[0]
        stem = Path(frame.file_name).stem
        alt = f"{pkg}.{stem}" if pkg else stem
        cands = list(index.class_to_files.get(alt, ()))
        if not cands:
            alt_kt = f"{pkg}.{stem}Kt" if pkg else f"{stem}Kt"
            cands = list(index.class_to_files.get(alt_kt, ()))

    if len(cands) > 1 and frame.file_name and frame.file_name not in ("Unknown Source", "Native Method", "<generated>"):
        exact_name = [p for p in cands if p.name == frame.file_name]
        if exact_name:
            return exact_name
    return cands


def format_code_snippet(lines: list[str], target_line: int, context_lines: int = 4) -> list[str]:
    """Render snippet lines around `target_line` with the target line marked by `→`."""
    if not lines or target_line <= 0:
        return []
    start = max(1, target_line - context_lines)
    end = min(len(lines), target_line + context_lines)
    out: list[str] = []
    for ln in range(start, end + 1):
        prefix = " →" if ln == target_line else "  "
        out.append(f"{prefix} {ln:>5} | {lines[ln - 1]}")
    return out
