"""
CATEGORY 4 MCP tools: Classpath & Dependencies (`triage_which_jar`, `triage_duplicate_classes`,
`triage_member_check`, `triage_class_version`, `triage_dependency_path`).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import anyio
from mcp.types import ToolAnnotations

from java_incident_triage_mcp.hints import call, evidence_ref
from java_incident_triage_mcp.build_files import (
    analyze_static_gradle,
    analyze_static_maven,
    run_maven_dependency_tree,
)
from java_incident_triage_mcp.classfile import major_to_java_release
from java_incident_triage_mcp.classpath import (
    check_member_across_path,
    find_class_in_search_path,
    find_duplicate_classes,
    inspect_class_versions,
)
from java_incident_triage_mcp.safety import _clamp, _guarded, resolve_allowed, validate_maven_artifact

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from java_incident_triage_mcp.context import TriageContext

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)



def _artifact_of_missing(results: list[dict]) -> str | None:
    """groupId:artifactId of the first copy that lacks the member, when its pom.properties named it."""
    for r in results:
        if r.get("status") == "exact":
            continue
        parts = str(r.get("coordinates", "")).split(" ")[0].split(":")
        if len(parts) >= 2 and all(parts[:2]):
            return f"{parts[0]}:{parts[1]}"
    return None

def register_classpath_tools(mcp: "FastMCP", ctx: "TriageContext") -> None:
    """Register Category 4 (Classpath & Dependencies) tools."""

    # ============================================================
    # CATEGORY 4: Classpath & Dependencies (5 tools)
    # ============================================================

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_which_jar(class_name: str, search_path: str) -> str:
        """Locate every JAR (including nested WAR/EAR/fat-jar libs) or exploded classes dir containing `class_name`.

        Reports Maven coordinates from `pom.properties` (fallback `MANIFEST.MF`, then filename), bytecode version,
        CRC32, and warns when copies have differing bytecode. Read-only, in-memory archive inspection.

        Args:
            class_name: Fully-qualified Java class name (e.g. 'com.fasterxml.jackson.databind.ObjectMapper').
            search_path: Jar/WAR/EAR file or directory inside TRIAGE_ALLOWED_ROOTS.
        """
        def _work() -> str:
            target = resolve_allowed(search_path, ctx.settings.allowed_roots)
            occurrences, warnings = find_class_in_search_path(class_name, target, ctx)
            lines = [f"📦 Class lookup for `{class_name}` under {target}:"]

            if not occurrences:
                lines.append("  ℹ️ Class not found in any JAR or exploded classes directory.")
            else:
                distinct_crcs = {(o.crc, o.size) for o in occurrences}
                if len(occurrences) > 1 and len(distinct_crcs) > 1:
                    lines.append(
                        f"  ⚠️ {len(occurrences)} copies found with {len(distinct_crcs)} different bytecode versions!"
                    )
                elif len(occurrences) > 1:
                    lines.append(f"  ℹ️ {len(occurrences)} identical copies found.")

                for idx, o in enumerate(occurrences, start=1):
                    lines.append(
                        f"  [{idx}] {o.container} | coords: {o.coordinates} | "
                        f"version: {o.major_version} ({o.java_release}) | size={o.size:,}B crc=0x{o.crc:08X}"
                    )

            for w in warnings[:10]:
                lines.append(f"  {w}")

            lines.extend([
                "",
                "Next",
                "  1. " + call("triage_member_check", class_name=class_name, member=None, search_path=str(target))
                + " — does the failing method exist in each copy",
                "  2. " + call("triage_duplicate_classes", search_path=str(target)) + " — whole jars shipped twice",
            ])
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_duplicate_classes(
        search_path: str,
        package_prefix: str = "",
        max_items: int = 50,
    ) -> str:
        """Find classes present in more than one JAR with different bytes, grouped by colliding jar pair.

        Ignores `module-info.class`, `package-info.class`, and `META-INF/versions/**` Multi-Release entries.

        Args:
            search_path: Jar/WAR/EAR file or directory inside TRIAGE_ALLOWED_ROOTS.
            package_prefix: Optional package prefix filter (e.g. 'com.fasterxml.jackson').
            max_items: Maximum jar pairs to return (default 50, range 1-200).
        """
        def _work() -> str:
            target = resolve_allowed(search_path, ctx.settings.allowed_roots)
            cap = _clamp(max_items, 1, 200, 50)
            pairs, total_cls = find_duplicate_classes(target, ctx, package_prefix=package_prefix, max_items=cap)

            lines = [f"📦 Duplicate/conflicting classes scan under {target}:"]
            if not pairs:
                lines.append("  ✅ No conflicting duplicate classes found across JARs.")
            else:
                lines.append(f"  ⚠️ Found {total_cls} class(es) with differing bytes across {len(pairs)} jar pair(s):")
                for idx, (jar_a, jar_b, cnt, samples) in enumerate(pairs, start=1):
                    lines.append(f"  [{idx}] {jar_a} <-> {jar_b}: {cnt} class(es)")
                    lines.append("       e.g. " + ", ".join(samples))

            lines.extend([
                "",
                "Next",
                "  1. " + call("triage_which_jar", class_name=(pairs[0][3][0] if pairs and pairs[0][3] else None),
                               search_path=str(target)) + " — versions of a colliding class",
                "  2. " + call("triage_dependency_path", repo_path=None, artifact=None) + " — which dependency pulls in the older jar",
            ])
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_member_check(class_name: str, member: str, search_path: str) -> str:
        """Check whether a method or field exists in every copy of `class_name` across `search_path` (pure Python).

        Accepts a plain member name, Java signature (`readTree(java.lang.String)`), JVM descriptor,
        field name, or full `NoSuchMethodError` message. Walks superclasses and interfaces up to 10 levels
        within `search_path` if missing from the direct class.

        Args:
            class_name: Fully-qualified Java class name.
            member: Member name, Java signature, JVM descriptor, or full NoSuchMethodError string.
            search_path: Jar/WAR/EAR file or directory inside TRIAGE_ALLOWED_ROOTS.
        """
        def _work() -> str:
            target = resolve_allowed(search_path, ctx.settings.allowed_roots)
            results, warnings = check_member_across_path(class_name, member, target, ctx)

            lines = [f"🔎 Member check for `{class_name}` :: `{member}` in {target}:"]
            if not results:
                lines.append(f"  ℹ️ Class `{class_name}` was not found under {target}.")
            else:
                for idx, r in enumerate(results, start=1):
                    badge = "✅" if r["status"] == "exact" else ("⚠️" if "mismatch" in r["status"] else "❌")
                    lines.append(
                        f"  [{idx}] {badge} {r['container']} ({r['coordinates']}): {r['status']} — {r['detail']}"
                    )

            for w in warnings[:10]:
                lines.append(f"  {w}")

            lines.extend([
                "",
                "Next",
                "  1. " + call("triage_dependency_path", repo_path=None, artifact=_artifact_of_missing(results))
                + " — why the build ships the copy without it",
            ])
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_class_version(path: str) -> str:
        """Inspect JVM bytecode major/minor versions and Java release (plus Multi-Release entries) for a `.class`, JAR, or folder.

        Args:
            path: `.class` file, `.jar`/`.war`/`.ear`, or directory inside TRIAGE_ALLOWED_ROOTS.
        """
        def _work() -> str:
            target = resolve_allowed(path, ctx.settings.allowed_roots)
            reports = inspect_class_versions(target, ctx)
            lines = [f"📦 Class-file bytecode versions for {target}:"]

            if not reports:
                lines.append("  ℹ️ No `.class` files found.")
            else:
                for rep in reports[:40]:
                    if rep.total_classes == 0:
                        lines.append(f"  • {rep.target_label}: 0 valid class files")
                    elif rep.min_major == rep.max_major:
                        lines.append(
                            f"  • {rep.target_label}: {rep.total_classes} class(es), "
                            f"version {rep.max_major} ({major_to_java_release(rep.max_major)})"
                            + (" [Multi-Release]" if rep.multi_release else "")
                        )
                    else:
                        lines.append(
                            f"  • {rep.target_label}: {rep.total_classes} class(es), "
                            f"lowest {rep.min_major} ({major_to_java_release(rep.min_major)}) .. "
                            f"highest {rep.max_major} ({major_to_java_release(rep.max_major)})"
                            + (" [Multi-Release]" if rep.multi_release else "")
                        )
                    if rep.mr_versions:
                        mr_str = ", ".join(f"Java {k}: {v} class(es)" for k, v in sorted(rep.mr_versions.items()))
                        lines.append(f"      META-INF/versions: {mr_str}")
                    for w in rep.warnings[:5]:
                        lines.append(f"      {w}")

            lines.extend([
                "",
                "Next",
                "  1. Compare highest bytecode version against the runtime JDK shown in triage_check_environment or jvm_system_properties.",
            ])
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
    @_guarded
    async def triage_dependency_path(repo_path: str, artifact: str) -> str:
        """Explain why the build selected or declared a dependency version across Maven or Gradle files.

        Reads Maven `pom.xml` (properties, multi-module, `dependencyManagement`, BOM references) and Gradle
        (`gradle.lockfile`, `gradle/libs.versions.toml`, `build.gradle(.kts)`) statically.
        Runs `mvn dependency:tree -Dverbose` ONLY when `TRIAGE_ALLOW_BUILD_TOOLS=true`.

        Args:
            repo_path: Repository path inside TRIAGE_ALLOWED_ROOTS.
            artifact: Maven/Gradle coordinate (`groupId:artifactId` or `artifactId`).
        """
        def _work() -> str:
            repo_root = resolve_allowed(repo_path, ctx.settings.allowed_roots)
            valid_art = validate_maven_artifact(artifact)
            lines = [f"📦 Dependency path lookup for `{valid_art}` in {repo_root}:"]

            # Static Maven
            mvn_matches, bom_notes = analyze_static_maven(repo_root, valid_art, ctx)
            gradle_matches = analyze_static_gradle(repo_root, valid_art, ctx)
            has_pom = (repo_root / "pom.xml").exists() or bool(mvn_matches)

            if mvn_matches:
                lines.append("\nMaven static `pom.xml` findings:")
                for m in mvn_matches:
                    excl = f" exclusions={m.exclusions}" if m.exclusions else ""
                    note = f" ({m.note})" if m.note else ""
                    lines.append(
                        f"  • [{m.module_pom}] {m.section}: {m.group_id}:{m.artifact_id}:{m.version} scope={m.scope}{excl}{note}"
                    )
            if bom_notes:
                lines.append("\nImported BOMs:")
                for b in bom_notes:
                    lines.append(f"  • {b}")

            if has_pom:
                if ctx.settings.allow_build_tools:
                    lines.append("")
                    lines.append(run_maven_dependency_tree(repo_root, valid_art, ctx))
                else:
                    lines.append(
                        "\nℹ️ Static analysis of pom.xml only. Set TRIAGE_ALLOW_BUILD_TOOLS=true to let Maven resolve the real tree (runs project plugins)."
                    )

            if gradle_matches or (repo_root / "build.gradle").exists() or (repo_root / "build.gradle.kts").exists():
                lines.append("\nGradle static findings:")
                if gradle_matches:
                    for gm in gradle_matches:
                        lines.append(f"  • [{gm.source_file}] {gm.group_id}:{gm.artifact_id}:{gm.version} ({gm.detail})")
                else:
                    lines.append(f"  ℹ️ No direct declaration of `{valid_art}` found in Gradle files.")
                lines.append(
                    "  Gradle default conflict rule picks the highest version. Run locally for full transitive paths:"
                )
                lines.append(f"    gradle dependencyInsight --dependency {valid_art.split(':')[-1]}")

            if not has_pom and not gradle_matches and not (repo_root / "build.gradle").exists() and not (repo_root / "build.gradle.kts").exists():
                lines.append("  ℹ️ No `pom.xml` or Gradle build files found in repository.")

            lines.extend([
                "",
                "Next",
                "  1. " + call("triage_which_jar", class_name=None, search_path=None) + " — the version actually packaged",
            ])
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)
