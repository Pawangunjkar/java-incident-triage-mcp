"""
Static Maven (`pom.xml`), opt-in `mvn dependency:tree`, and static Gradle (`gradle.lockfile`,
`libs.versions.toml`, `build.gradle(.kts)`) dependency resolvers.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import os
import re
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from java_incident_triage_mcp.safety import (
    SafetyError,
    resolve_allowed,
    run_tool,
    validate_maven_artifact,
    walk_allowed,
)

if TYPE_CHECKING:
    from java_incident_triage_mcp.context import TriageContext

try:
    import tomllib  # type: ignore[attr-defined]
except ImportError:  # Python 3.10 fallback
    tomllib = None

_PROP_RE = re.compile(r"\$\{([^}]+)\}")
_GRADLE_COORD_RE = re.compile(r"""['"]([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([A-Za-z0-9_.${}-]+)['"]""")
_GRADLE_PLUGIN_VER_RE = re.compile(r"""\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*['"]([^'"]+)['"]""")


@dataclass
class MavenMatch:
    module_pom: str
    section: str  # "dependency" | "dependencyManagement"
    group_id: str
    artifact_id: str
    version: str
    scope: str
    exclusions: list[str]
    note: str = ""


def _parse_xml_safe(path: Path) -> ET.Element:
    text = path.read_text(encoding="utf-8", errors="replace")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise SafetyError(f"❌ Refusing XML file with DTD/ENTITY declaration: {path}")
    return ET.fromstring(text)


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _child_text(el: Optional[ET.Element], name: str) -> str:
    if el is None:
        return ""
    for ch in el:
        if _strip_ns(ch.tag) == name:
            return (ch.text or "").strip()
    return ""


def _child_el(el: Optional[ET.Element], name: str) -> Optional[ET.Element]:
    if el is None:
        return None
    for ch in el:
        if _strip_ns(ch.tag) == name:
            return ch
    return None


def _children_named(el: Optional[ET.Element], name: str) -> list[ET.Element]:
    if el is None:
        return []
    return [ch for ch in el if _strip_ns(ch.tag) == name]


def _resolve_props(val: str, props: dict[str, str]) -> str:
    cur = val
    for _ in range(5):
        nxt = _PROP_RE.sub(lambda m: props.get(m.group(1), m.group(0)), cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


@dataclass
class _PomInfo:
    path: Path
    group_id: str
    artifact_id: str
    version: str
    parent_coords: tuple[str, str, str]
    props: dict[str, str]
    managed_deps: dict[tuple[str, str], str]
    imported_boms: list[tuple[str, str, str]]
    deps: list[tuple[str, str, str, str, list[str]]]  # g, a, v, scope, exclusions


def _load_pom(path: Path) -> Optional[_PomInfo]:
    try:
        root = _parse_xml_safe(path)
    except (ET.ParseError, OSError):
        return None

    parent_el = _child_el(root, "parent")
    pg = _child_text(parent_el, "groupId")
    pa = _child_text(parent_el, "artifactId")
    pv = _child_text(parent_el, "version")

    g = _child_text(root, "groupId") or pg
    a = _child_text(root, "artifactId")
    v = _child_text(root, "version") or pv

    props: dict[str, str] = {}
    if v:
        props["project.version"] = v
    if g:
        props["project.groupId"] = g
    if pv:
        props["project.parent.version"] = pv

    props_el = _child_el(root, "properties")
    if props_el is not None:
        for ch in props_el:
            props[_strip_ns(ch.tag)] = (ch.text or "").strip()

    def _read_dep_list(container: Optional[ET.Element]) -> tuple[list[tuple[str, str, str, str, list[str]]], list[tuple[str, str, str]]]:
        items: list[tuple[str, str, str, str, list[str]]] = []
        boms: list[tuple[str, str, str]] = []
        if container is None:
            return items, boms
        for dep in _children_named(container, "dependency"):
            dg = _child_text(dep, "groupId")
            da = _child_text(dep, "artifactId")
            dv = _child_text(dep, "version")
            ds = _child_text(dep, "scope") or "compile"
            dt = _child_text(dep, "type")
            excls: list[str] = []
            excl_el = _child_el(dep, "exclusions")
            for ex in _children_named(excl_el, "exclusion"):
                excls.append(f"{_child_text(ex, 'groupId')}:{_child_text(ex, 'artifactId')}")
            if ds == "import" and dt == "pom":
                boms.append((dg, da, dv))
            else:
                items.append((dg, da, dv, ds, excls))
        return items, boms

    dm_el = _child_el(_child_el(root, "dependencyManagement"), "dependencies")
    dm_items, dm_boms = _read_dep_list(dm_el)
    managed_map = {(dg, da): dv for dg, da, dv, _, _ in dm_items if dv}

    deps_items, _ = _read_dep_list(_child_el(root, "dependencies"))

    return _PomInfo(
        path=path,
        group_id=g,
        artifact_id=a,
        version=v,
        parent_coords=(pg, pa, pv),
        props=props,
        managed_deps=managed_map,
        imported_boms=dm_boms,
        deps=deps_items,
    )


def analyze_static_maven(repo_root: Path, artifact_query: str, ctx: "TriageContext") -> tuple[list[MavenMatch], list[str]]:
    """Inspect all `pom.xml` files in `repo_root` with parent-POM property & dependencyManagement resolution."""
    all_files, _ = walk_allowed(repo_root, ctx.settings.allowed_roots, include_build_dirs=False)
    pom_paths = [p for p in all_files if p.name == "pom.xml"]
    if not pom_paths:
        return [], []

    poms: list[_PomInfo] = []
    by_coords: dict[tuple[str, str], _PomInfo] = {}
    for pp in pom_paths:
        info = _load_pom(pp)
        if info:
            poms.append(info)
            if info.group_id and info.artifact_id:
                by_coords[(info.group_id, info.artifact_id)] = info

    q_group, q_art = artifact_query.split(":", 1) if ":" in artifact_query else ("", artifact_query)
    matches: list[MavenMatch] = []
    bom_notes: list[str] = []

    for pom in poms:
        # Merge parent properties & managed deps from in-repo parent chain
        merged_props: dict[str, str] = {}
        merged_managed: dict[tuple[str, str], str] = {}
        merged_boms: list[tuple[str, str, str]] = []

        lineage: list[_PomInfo] = [pom]
        cur = pom
        for _ in range(5):
            pg, pa, _ = cur.parent_coords
            if pg and pa and (pg, pa) in by_coords and by_coords[(pg, pa)] not in lineage:
                par = by_coords[(pg, pa)]
                lineage.append(par)
                cur = par
            else:
                break

        for ancestor in reversed(lineage):
            merged_props.update(ancestor.props)
            for k, v in ancestor.managed_deps.items():
                merged_managed[k] = _resolve_props(v, merged_props)
            merged_boms.extend(ancestor.imported_boms)
        # Child's own project.version/groupId wins
        if pom.version:
            merged_props["project.version"] = _resolve_props(pom.version, merged_props)
        if pom.group_id:
            merged_props["project.groupId"] = _resolve_props(pom.group_id, merged_props)

        rel_pom = pom.path.relative_to(repo_root).as_posix()

        for bg, ba, bv in merged_boms:
            rbv = _resolve_props(bv, merged_props)
            note = f"managed by BOM {bg}:{ba}:{rbv} (not resolvable offline)"
            if note not in bom_notes:
                bom_notes.append(note)

        for (dg, da), dv in pom.managed_deps.items():
            if da == q_art and (not q_group or dg == q_group):
                matches.append(
                    MavenMatch(
                        module_pom=rel_pom,
                        section="dependencyManagement",
                        group_id=dg,
                        artifact_id=da,
                        version=_resolve_props(dv, merged_props),
                        scope="managed",
                        exclusions=[],
                    )
                )

        for dg, da, dv, ds, excls in pom.deps:
            if da == q_art and (not q_group or dg == q_group):
                resolved_ver = _resolve_props(dv, merged_props) if dv else merged_managed.get((dg, da), "")
                note = ""
                if not dv and resolved_ver:
                    note = "version inherited from dependencyManagement"
                elif not resolved_ver and merged_boms:
                    note = bom_notes[0]
                matches.append(
                    MavenMatch(
                        module_pom=rel_pom,
                        section="dependency",
                        group_id=dg,
                        artifact_id=da,
                        version=resolved_ver or "(managed / unspecified)",
                        scope=ds,
                        exclusions=excls,
                        note=note,
                    )
                )

    return matches, bom_notes


def run_maven_dependency_tree(repo_root: Path, artifact: str, ctx: "TriageContext") -> str:
    """Execute opt-in `mvn dependency:tree -Dverbose` safely via temp outputFile."""
    valid_art = validate_maven_artifact(artifact)
    filter_expr = valid_art if ":" in valid_art else f"*:{valid_art}"
    fd, tmp_name = tempfile.mkstemp(prefix="triage-mvn-tree-", suffix=".txt")
    os.close(fd)
    tmp_file = Path(tmp_name)
    try:
        args = ["mvn", "-B", "-q"]
        if ctx.settings.maven_offline:
            args.append("-o")
        args.extend(
            [
                "dependency:tree",
                "-Dverbose",
                f"-Dincludes={filter_expr}",
                f"-DoutputFile={tmp_file}",
            ]
        )
        code, out, err = run_tool(args, cwd=repo_root, timeout=120)
        tree_txt = tmp_file.read_text(encoding="utf-8", errors="replace").strip() if tmp_file.exists() else ""

        if code != 0:
            lines = [
                f"❌ Maven exited with code {code}:",
                (err or out or "(no output)").strip()[:1500],
            ]
            if ctx.settings.maven_offline:
                lines.extend([
                    "",
                    "If the dependency plugin or POMs are not in your local `.m2` repository, run once online:",
                    f"  mvn dependency:tree -Dverbose -Dincludes={filter_expr}",
                ])
            return "\n".join(lines)

        highlights: list[str] = []
        for ln in tree_txt.splitlines():
            if valid_art.split(":")[-1] in ln or "omitted for conflict" in ln or "version managed from" in ln:
                highlights.append(ln)

        lines = [
            "📦 Maven `dependency:tree -Dverbose` result:",
            "  Maven 3 resolution rule: nearest definition wins; at equal depth, first declaration wins; `dependencyManagement` overrides both.",
            "",
            tree_txt or "(empty dependency tree output for that filter)",
        ]
        if highlights:
            lines.append("\nConflict / management notes:")
            for h in highlights[:25]:
                lines.append(f"  • {h.strip()}")
        return "\n".join(lines)
    finally:
        try:
            tmp_file.unlink(missing_ok=True)
        except OSError:
            pass


def _parse_toml_simple(text: str) -> dict[str, Any]:
    """Minimal fallback parser for `gradle/libs.versions.toml` when running on Python 3.10 without tomli."""
    if tomllib is not None:
        return tomllib.loads(text)
    data: dict[str, dict[str, Any]] = {}
    section = ""
    for raw in text.splitlines():
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1].strip()
            data.setdefault(section, {})
            continue
        if "=" in s and section:
            k, v = s.split("=", 1)
            k = k.strip().strip('"').strip("'")
            v = v.strip()
            if v.startswith("{") and v.endswith("}"):
                inner: dict[str, str] = {}
                for part in v[1:-1].split(","):
                    if "=" in part:
                        ik, iv = part.split("=", 1)
                        inner[ik.strip()] = iv.strip().strip('"').strip("'")
                data[section][k] = inner
            else:
                data[section][k] = v.strip('"').strip("'")
    return data


@dataclass
class GradleMatch:
    source_file: str
    group_id: str
    artifact_id: str
    version: str
    detail: str


def analyze_static_gradle(repo_root: Path, artifact_query: str, ctx: "TriageContext") -> list[GradleMatch]:
    """Read `gradle.lockfile`, `gradle/libs.versions.toml`, and `build.gradle(.kts)` files statically."""
    all_files, _ = walk_allowed(repo_root, ctx.settings.allowed_roots, include_build_dirs=False)
    q_group, q_art = artifact_query.split(":", 1) if ":" in artifact_query else ("", artifact_query)
    matches: list[GradleMatch] = []

    for p in all_files:
        rel = p.relative_to(repo_root).as_posix()
        if p.name == "gradle.lockfile":
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                s = line.strip()
                if not s or s.startswith("#") or s.startswith("empty="):
                    continue
                coord, _, confs = s.partition("=")
                parts = coord.split(":")
                if len(parts) >= 3:
                    g, a, v = parts[0], parts[1], parts[2]
                    if a == q_art and (not q_group or g == q_group):
                        matches.append(GradleMatch(rel, g, a, v, f"locked configurations: {confs or 'all'}"))

        elif p.name == "libs.versions.toml":
            try:
                toml_data = _parse_toml_simple(p.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            versions = toml_data.get("versions", {}) if isinstance(toml_data.get("versions"), dict) else {}
            libs = toml_data.get("libraries", {}) if isinstance(toml_data.get("libraries"), dict) else {}
            for alias, spec in libs.items():
                g = a = v = ""
                if isinstance(spec, str) and ":" in spec:
                    pts = spec.split(":")
                    g, a = pts[0], pts[1]
                    v = pts[2] if len(pts) > 2 else ""
                elif isinstance(spec, dict):
                    mod = str(spec.get("module") or "")
                    if ":" in mod:
                        g, a = mod.split(":", 1)
                    else:
                        g = str(spec.get("group") or "")
                        a = str(spec.get("name") or "")
                    ver_obj = spec.get("version")
                    if isinstance(ver_obj, dict):
                        ref_key = str(ver_obj.get("ref") or "")
                        v = str(versions.get(ref_key, f"ref:{ref_key}"))
                    elif ver_obj is not None:
                        v = str(ver_obj)
                    elif "version.ref" in spec:
                        ref_key = str(spec["version.ref"])
                        v = str(versions.get(ref_key, f"ref:{ref_key}"))
                if a == q_art and (not q_group or g == q_group):
                    matches.append(GradleMatch(rel, g, a, v or "(unspecified)", f"version catalog alias `libs.{alias.replace('-', '.')}`"))

        elif p.name in ("build.gradle", "build.gradle.kts"):
            text = p.read_text(encoding="utf-8", errors="replace")
            for m in _GRADLE_COORD_RE.finditer(text):
                g, a, v = m.group(1), m.group(2), m.group(3)
                if a == q_art and (not q_group or g == q_group):
                    matches.append(GradleMatch(rel, g, a, v, "literal coordinate declaration"))

    return matches
