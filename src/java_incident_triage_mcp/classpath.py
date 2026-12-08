"""
In-memory JAR / WAR / EAR / Spring-Boot fat-jar / exploded-classes classpath scanner:
locates class copies, compares CRCs, finds duplicate classes, checks members (including
superclass/interface traversal), and inspects class-file bytecode versions.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import io
import os
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Iterator, Optional

from java_incident_triage_mcp.classfile import (
    ClassFileError,
    MemberCheckOutcome,
    ParsedClassFile,
    check_member_in_class,
    major_to_java_release,
    parse_class_bytes,
    parse_member_query,
)
from java_incident_triage_mcp.safety import (
    MAX_ARCHIVE_ENTRY_BYTES,
    MAX_ARCHIVE_TOTAL_BYTES,
    SafetyError,
    is_safe_zip_entry,
    resolve_allowed,
    walk_allowed,
)

if TYPE_CHECKING:
    from java_incident_triage_mcp.context import TriageContext

_ARCHIVE_EXTS = frozenset({".jar", ".war", ".ear"})


@dataclass(frozen=True)
class ArchiveCoordinates:
    group_id: str = ""
    artifact_id: str = ""
    version: str = ""
    source: str = "filename"  # "pom.properties" | "MANIFEST.MF" | "filename"

    def format(self, fallback_name: str) -> str:
        if self.group_id and self.artifact_id:
            return f"{self.group_id}:{self.artifact_id}:{self.version or '?'} ({self.source})"
        if self.artifact_id and self.version:
            return f"{self.artifact_id}:{self.version} ({self.source})"
        if self.version:
            return f"{fallback_name} [v{self.version} via {self.source}]"
        return f"{fallback_name} ({self.source})"


@dataclass(frozen=True)
class ClassOccurrence:
    container: str  # jar label e.g. "app.war!WEB-INF/lib/jackson.jar" or "classes dir"
    entry: str
    crc: int
    size: int
    major_version: int
    java_release: str
    coordinates: str
    class_bytes: bytes


class _BudgetTracker:
    def __init__(self, limit: int = MAX_ARCHIVE_TOTAL_BYTES) -> None:
        self.used = 0
        self.limit = limit

    def check_and_add(self, size: int, entry_label: str) -> None:
        if size > MAX_ARCHIVE_ENTRY_BYTES:
            raise SafetyError(
                f"❌ Refusing oversized nested archive entry '{entry_label}' "
                f"({size / (1024 * 1024):.1f} MB > 64 MB limit)."
            )
        self.used += max(0, size)
        if self.used > self.limit:
            raise SafetyError(
                f"❌ Archive scan aborted: uncompressed budget exceeded {self.limit // (1024 * 1024)} MB limit."
            )


def _extract_coordinates_from_zip(zf: zipfile.ZipFile, jar_name: str) -> ArchiveCoordinates:
    # 1. META-INF/maven/*/*/pom.properties
    for info in zf.infolist():
        if not is_safe_zip_entry(info.filename):
            continue
        if info.filename.startswith("META-INF/maven/") and info.filename.endswith("/pom.properties"):
            if info.file_size <= 64 * 1024:
                raw = zf.read(info.filename).decode("utf-8", errors="replace")
                kv: dict[str, str] = {}
                for line in raw.splitlines():
                    s = line.strip()
                    if not s or s.startswith("#") or "=" not in s:
                        continue
                    k, v = s.split("=", 1)
                    kv[k.strip()] = v.strip()
                if kv.get("artifactId"):
                    return ArchiveCoordinates(
                        group_id=kv.get("groupId", ""),
                        artifact_id=kv.get("artifactId", ""),
                        version=kv.get("version", ""),
                        source="pom.properties",
                    )

    # 2. META-INF/MANIFEST.MF
    for info in zf.infolist():
        if info.filename.upper() == "META-INF/MANIFEST.MF" and info.file_size <= 256 * 1024:
            raw = zf.read(info.filename).decode("utf-8", errors="replace")
            # Unfold wrapped manifest continuation lines
            unfolded = raw.replace("\r\n ", "").replace("\n ", "")
            attrs: dict[str, str] = {}
            for line in unfolded.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    attrs[k.strip()] = v.strip()
            ver = attrs.get("Implementation-Version") or attrs.get("Bundle-Version") or attrs.get("Specification-Version") or ""
            art = attrs.get("Bundle-SymbolicName", "").split(";", 1)[0].strip() or attrs.get("Implementation-Title") or ""
            if ver or art:
                return ArchiveCoordinates(artifact_id=art, version=ver, source="MANIFEST.MF")

    return ArchiveCoordinates(artifact_id=Path(jar_name).stem, source="filename")


def _iter_jar_containers(
    search_path: Path,
    ctx: "TriageContext",
    budget: _BudgetTracker,
) -> Iterator[tuple[str, Optional[zipfile.ZipFile], Optional[Path], ArchiveCoordinates]]:
    """Yield `(label, zipfile_or_none, exploded_dir_or_none, coords)` across `search_path`."""
    safe_target = resolve_allowed(search_path, ctx.settings.allowed_roots)
    if safe_target.is_file():
        files = [safe_target]
    else:
        files, _ = walk_allowed(safe_target, ctx.settings.allowed_roots, include_build_dirs=True)

    # Exploded class roots (`WEB-INF/classes`, `BOOT-INF/classes`, or dirs containing `.class`)
    exploded_roots: set[Path] = set()
    archive_files: list[Path] = []
    for f in files:
        suf = f.suffix.lower()
        if suf in _ARCHIVE_EXTS:
            archive_files.append(f)
        elif suf == ".class":
            # Group by parent or WEB-INF/classes root
            parts = f.parts
            if "WEB-INF" in parts:
                idx = parts.index("WEB-INF")
                if idx + 1 < len(parts) and parts[idx + 1] == "classes":
                    exploded_roots.add(Path(*parts[: idx + 2]))
                    continue
            if "BOOT-INF" in parts:
                idx = parts.index("BOOT-INF")
                if idx + 1 < len(parts) and parts[idx + 1] == "classes":
                    exploded_roots.add(Path(*parts[: idx + 2]))
                    continue
            exploded_roots.add(safe_target if safe_target.is_dir() else f.parent)

    for eroot in sorted(exploded_roots):
        yield (str(eroot), None, eroot, ArchiveCoordinates(artifact_id=eroot.name, source="exploded-classes"))

    for af in sorted(archive_files):
        try:
            with zipfile.ZipFile(af, "r") as zf:
                coords = _extract_coordinates_from_zip(zf, af.name)
                yield (af.name if safe_target.is_dir() else af.name, zf, None, coords)

                # Nested jars in WAR/EAR/Spring Boot fat-jar (in-memory only!)
                for info in zf.infolist():
                    if not info.filename.lower().endswith(".jar"):
                        continue
                    if not is_safe_zip_entry(info.filename):
                        continue
                    nested_label = f"{af.name}!{info.filename}"
                    budget.check_and_add(info.file_size, nested_label)
                    nested_bytes = zf.read(info.filename)
                    budget.check_and_add(0, nested_label)
                    try:
                        with zipfile.ZipFile(io.BytesIO(nested_bytes), "r") as nzf:
                            ncoords = _extract_coordinates_from_zip(nzf, Path(info.filename).name)
                            yield (nested_label, nzf, None, ncoords)
                    except zipfile.BadZipFile:
                        continue
        except (zipfile.BadZipFile, OSError):
            continue


def _class_to_entry_variants(class_name: str) -> tuple[str, ...]:
    internal = class_name.strip().replace(".", "/")
    if not internal.endswith(".class"):
        internal += ".class"
    return (internal, f"WEB-INF/classes/{internal}", f"BOOT-INF/classes/{internal}")


def _read_class_from_zip(zf: zipfile.ZipFile, entry: str, budget: _BudgetTracker, container: str) -> Optional[tuple[bytes, int, int]]:
    try:
        info = zf.getinfo(entry)
    except KeyError:
        return None
    if not is_safe_zip_entry(info.filename):
        return None
    budget.check_and_add(info.file_size, f"{container}:{entry}")
    raw = zf.read(entry)
    return raw, info.CRC, len(raw)


def find_class_in_search_path(
    class_name: str,
    search_path: str | Path,
    ctx: "TriageContext",
) -> tuple[list[ClassOccurrence], list[str]]:
    """Find every copy of `class_name` inside `search_path` (including nested WAR/fat-jar libs)."""
    budget = _BudgetTracker()
    target = resolve_allowed(search_path, ctx.settings.allowed_roots)
    variants = _class_to_entry_variants(class_name)
    bare_internal = variants[0]

    occurrences: list[ClassOccurrence] = []
    warnings: list[str] = []

    if target.is_file() and target.suffix.lower() == ".class":
        raw = target.read_bytes()
        try:
            parsed = parse_class_bytes(raw)
            occurrences.append(
                ClassOccurrence(
                    container=str(target.parent),
                    entry=target.name,
                    crc=0,
                    size=len(raw),
                    major_version=parsed.major_version,
                    java_release=parsed.java_release,
                    coordinates=target.name,
                    class_bytes=raw,
                )
            )
        except ClassFileError as exc:
            warnings.append(f"⚠️ {target}: not a valid class file ({exc})")
        return occurrences, warnings

    for label, zf, ed_dir, coords in _iter_jar_containers(target, ctx, budget):
        if zf is not None:
            for cand_entry in variants:
                res = _read_class_from_zip(zf, cand_entry, budget, label)
                if res is not None:
                    raw, crc, sz = res
                    try:
                        parsed = parse_class_bytes(raw)
                        occurrences.append(
                            ClassOccurrence(
                                container=label,
                                entry=cand_entry,
                                crc=crc,
                                size=sz,
                                major_version=parsed.major_version,
                                java_release=parsed.java_release,
                                coordinates=coords.format(Path(label.split("!")[-1]).name),
                                class_bytes=raw,
                            )
                        )
                    except ClassFileError as exc:
                        warnings.append(f"⚠️ {label}!{cand_entry}: not a valid class file ({exc})")
                    break
        elif ed_dir is not None:
            cand_file = ed_dir / bare_internal
            if cand_file.is_file():
                raw = cand_file.read_bytes()
                try:
                    parsed = parse_class_bytes(raw)
                    occurrences.append(
                        ClassOccurrence(
                            container=label,
                            entry=bare_internal,
                            crc=0,
                            size=len(raw),
                            major_version=parsed.major_version,
                            java_release=parsed.java_release,
                            coordinates=coords.format(ed_dir.name),
                            class_bytes=raw,
                        )
                    )
                except ClassFileError as exc:
                    warnings.append(f"⚠️ {cand_file}: not a valid class file ({exc})")

    return occurrences, warnings


def _is_ignored_dup_entry(entry: str) -> bool:
    if entry.endswith(("module-info.class", "package-info.class")):
        return True
    if entry.startswith("META-INF/versions/"):
        return True
    if "/META-INF/versions/" in entry:
        return True
    return False


def find_duplicate_classes(
    search_path: str | Path,
    ctx: "TriageContext",
    package_prefix: str = "",
    max_items: int = 50,
) -> tuple[list[tuple[str, str, int, list[str]]], int]:
    """Return conflicting duplicate classes grouped by jar pair: [(jarA, jarB, diff_count, sample_classes)]."""
    budget = _BudgetTracker()
    target = resolve_allowed(search_path, ctx.settings.allowed_roots)
    pkg_internal = package_prefix.strip().replace(".", "/")

    # class_rel -> [(container_label, crc, file_size)]
    class_map: dict[str, list[tuple[str, int, int]]] = {}

    for label, zf, ed_dir, _ in _iter_jar_containers(target, ctx, budget):
        if zf is None:
            continue
        for info in zf.infolist():
            fname = info.filename
            if not fname.endswith(".class") or not is_safe_zip_entry(fname):
                continue
            if _is_ignored_dup_entry(fname):
                continue
            # Strip WEB-INF/classes/ or BOOT-INF/classes/ if scanning container archive root
            norm = fname
            for pref in ("WEB-INF/classes/", "BOOT-INF/classes/"):
                if norm.startswith(pref):
                    norm = norm[len(pref) :]
                    break
            if pkg_internal and not norm.startswith(pkg_internal):
                continue
            class_map.setdefault(norm, []).append((label, info.CRC, info.file_size))

    pair_diffs: dict[tuple[str, str], list[str]] = {}
    total_conflicting_classes = 0
    for cls_entry, entries in class_map.items():
        if len(entries) < 2:
            continue
        distinct_bytes = {(crc, sz) for _, crc, sz in entries}
        if len(distinct_bytes) < 2:
            continue
        total_conflicting_classes += 1
        cls_name = cls_entry[:-6].replace("/", ".")
        for i in range(len(entries)):
            for j in range(i + 1, len(entries)):
                if (entries[i][1], entries[i][2]) != (entries[j][1], entries[j][2]):
                    pair = tuple(sorted((entries[i][0], entries[j][0])))
                    pair_diffs.setdefault(pair, []).append(cls_name)

    ranked = [
        (pair[0], pair[1], len(clss), clss[:5])
        for pair, clss in sorted(pair_diffs.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    ][: max(1, max_items)]

    return ranked, total_conflicting_classes


def check_member_across_path(
    class_name: str,
    member: str,
    search_path: str | Path,
    ctx: "TriageContext",
) -> tuple[list[dict[str, str]], list[str]]:
    """Check `member` across every copy of `class_name` (and up to 10 superclass/interface levels)."""
    target = resolve_allowed(search_path, ctx.settings.allowed_roots)
    occurrences, warnings = find_class_in_search_path(class_name, target, ctx)
    query = parse_member_query(member)
    results: list[dict[str, str]] = []

    for occ in occurrences:
        try:
            parsed = parse_class_bytes(occ.class_bytes)
        except ClassFileError as exc:
            warnings.append(f"⚠️ {occ.container}!{occ.entry}: {exc}")
            continue

        outcome = check_member_in_class(parsed, query)
        if outcome.status != "missing":
            results.append(
                {
                    "container": occ.container,
                    "coordinates": occ.coordinates,
                    "status": outcome.status,
                    "detail": outcome.detail,
                    "found_in": outcome.found_in_class,
                }
            )
            continue

        # Follow super_class and interfaces up to 10 levels inside same search_path
        visited: set[str] = {parsed.this_class}
        queue: list[str] = [s for s in [parsed.super_class, *parsed.interfaces] if s and s != "java.lang.Object"]
        depth = 0
        inherited_hit: Optional[MemberCheckOutcome] = None

        while queue and depth < 10 and inherited_hit is None:
            depth += 1
            nxt_level: list[str] = []
            for parent_cls in queue:
                if parent_cls in visited:
                    continue
                visited.add(parent_cls)
                parent_occs, _ = find_class_in_search_path(parent_cls, target, ctx)
                for pocc in parent_occs:
                    try:
                        pparsed = parse_class_bytes(pocc.class_bytes)
                    except ClassFileError:
                        continue
                    pout = check_member_in_class(pparsed, query)
                    if pout.status != "missing":
                        inherited_hit = MemberCheckOutcome(
                            status=pout.status,
                            detail=f"{pout.detail} (inherited from {pparsed.this_class} in {pocc.container})",
                            found_in_class=pparsed.this_class,
                            candidates=pout.candidates,
                        )
                        break
                    for gp in [pparsed.super_class, *pparsed.interfaces]:
                        if gp and gp != "java.lang.Object" and gp not in visited:
                            nxt_level.append(gp)
                if inherited_hit is not None:
                    break
            queue = nxt_level

        if inherited_hit is not None:
            results.append(
                {
                    "container": occ.container,
                    "coordinates": occ.coordinates,
                    "status": inherited_hit.status,
                    "detail": inherited_hit.detail,
                    "found_in": inherited_hit.found_in_class,
                }
            )
        else:
            results.append(
                {
                    "container": occ.container,
                    "coordinates": occ.coordinates,
                    "status": "missing",
                    "detail": outcome.detail,
                    "found_in": occ.container,
                }
            )

    return results, warnings


@dataclass
class ClassVersionReport:
    target_label: str
    total_classes: int
    min_major: int
    max_major: int
    multi_release: bool
    mr_versions: dict[str, int]
    sample_classes: list[tuple[str, int, int, str]]  # (entry, major, minor, java_rel)
    warnings: list[str] = field(default_factory=list)


def inspect_class_versions(path: str | Path, ctx: "TriageContext") -> list[ClassVersionReport]:
    """Inspect class-file versions for a `.class` file, jar/war/ear, or directory."""
    budget = _BudgetTracker()
    target = resolve_allowed(path, ctx.settings.allowed_roots)
    reports: list[ClassVersionReport] = []

    if target.is_file() and target.suffix.lower() == ".class":
        raw = target.read_bytes()
        try:
            p = parse_class_bytes(raw)
            reports.append(
                ClassVersionReport(
                    target_label=target.name,
                    total_classes=1,
                    min_major=p.major_version,
                    max_major=p.major_version,
                    multi_release=False,
                    mr_versions={},
                    sample_classes=[(target.name, p.major_version, p.minor_version, p.java_release)],
                )
            )
        except ClassFileError as exc:
            reports.append(
                ClassVersionReport(
                    target_label=target.name,
                    total_classes=0,
                    min_major=0,
                    max_major=0,
                    multi_release=False,
                    mr_versions={},
                    sample_classes=[],
                    warnings=[f"⚠️ {target.name}: not a valid class file ({exc})"],
                )
            )
        return reports

    for label, zf, ed_dir, _ in _iter_jar_containers(target, ctx, budget):
        majors: list[int] = []
        mr_counts: dict[str, int] = {}
        samples: list[tuple[str, int, int, str]] = []
        warns: list[str] = []
        is_mr = False

        if zf is not None:
            for info in zf.infolist():
                if info.filename.upper() == "META-INF/MANIFEST.MF" and info.file_size <= 256 * 1024:
                    mf = zf.read(info.filename).decode("utf-8", errors="replace")
                    if "Multi-Release: true" in mf:
                        is_mr = True
                    continue
                if not info.filename.endswith(".class") or not is_safe_zip_entry(info.filename):
                    continue
                try:
                    budget.check_and_add(info.file_size, f"{label}!{info.filename}")
                    raw = zf.read(info.filename)
                    p = parse_class_bytes(raw)
                    majors.append(p.major_version)
                    if info.filename.startswith("META-INF/versions/"):
                        ver_dir = info.filename.split("/", 3)[2]
                        mr_counts[ver_dir] = mr_counts.get(ver_dir, 0) + 1
                    elif len(samples) < 5:
                        samples.append((info.filename, p.major_version, p.minor_version, p.java_release))
                except ClassFileError as exc:
                    warns.append(f"⚠️ {label}!{info.filename}: not a valid class file ({exc})")
        elif ed_dir is not None:
            ed_files, _ = walk_allowed(ed_dir, ctx.settings.allowed_roots, include_build_dirs=True)
            for cf in ed_files:
                if cf.suffix.lower() != ".class":
                    continue
                try:
                    p = parse_class_bytes(cf.read_bytes())
                    majors.append(p.major_version)
                    if len(samples) < 5:
                        samples.append((cf.relative_to(ed_dir).as_posix(), p.major_version, p.minor_version, p.java_release))
                except ClassFileError as exc:
                    warns.append(f"⚠️ {cf.name}: not a valid class file ({exc})")

        if majors or warns:
            reports.append(
                ClassVersionReport(
                    target_label=label,
                    total_classes=len(majors),
                    min_major=min(majors) if majors else 0,
                    max_major=max(majors) if majors else 0,
                    multi_release=is_mr or bool(mr_counts),
                    mr_versions=mr_counts,
                    sample_classes=samples,
                    warnings=warns,
                )
            )

    return reports
