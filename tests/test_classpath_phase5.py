"""
Phase 5 tests (items 10-12): pure-Python JVM class-file reader, WAR/fat-jar scanning,
duplicate classes, pom.properties coords, Java 25 vs --release 17 class versions,
and static Maven/Gradle dependency resolution.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import shutil
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from java_incident_triage_mcp import server  # noqa: E402
from java_incident_triage_mcp.classfile import ClassFileError, major_to_java_release, parse_class_bytes  # noqa: E402
from java_incident_triage_mcp.context import Settings  # noqa: E402
from tests.helpers import compile_jar  # noqa: E402


def _setup_ctx(tmp_path: Path, allow_build: bool = False):
    orig = server.ctx.settings
    server.ctx.settings = Settings(
        allowed_roots=(tmp_path.resolve(),),
        cache_dir=(tmp_path / "cache").resolve(),
        report_dir=(tmp_path / "reports").resolve(),
        allow_build_tools=allow_build,
    )
    return orig


@pytest.mark.skipif(not shutil.which("javac"), reason="javac not installed")
def test_class_reader_member_check_versions_war_fatjar_and_duplicates(tmp_path: Path):
    arts = compile_jar(tmp_path, release="17")
    orig = _setup_ctx(tmp_path)
    try:
        # Test 10a: Class version 69 -> Java 25 (JDK 25 native) vs --release 17 -> 61
        c25 = parse_class_bytes(arts["class_25"].read_bytes())
        assert c25.major_version == 69
        assert major_to_java_release(c25.major_version) == "Java 25"

        c17 = parse_class_bytes(arts["class_17"].read_bytes())
        assert c17.major_version == 61
        assert major_to_java_release(c17.major_version) == "Java 17"

        fn_ver = server.mcp._tool_manager.get_tool("triage_class_version").fn
        out_v25 = asyncio.run(fn_ver(path=str(arts["class_25"])))
        assert "Java 25" in out_v25
        out_v17 = asyncio.run(fn_ver(path=str(arts["class_17"])))
        assert "Java 17" in out_v17

        # Corrupt class file produces warning without crashing
        corrupt = tmp_path / "bad.class"
        corrupt.write_bytes(b"NOT_A_CLASS_FILE")
        out_bad = asyncio.run(fn_ver(path=str(corrupt)))
        assert "not a valid class file" in out_bad
        with pytest.raises(ClassFileError):
            parse_class_bytes(b"NOT_A_CLASS")

        # Test 10b & 11: which_jar reports pom.properties coordinates & conflicting copies inside WAR & fat jar
        fn_which = server.mcp._tool_manager.get_tool("triage_which_jar").fn
        out_war = asyncio.run(fn_which(class_name="com.example.lib.Parser", search_path=str(arts["war"])))
        assert "com.example:parser-lib:1.0 (pom.properties)" in out_war
        assert "com.example:parser-lib:2.0 (pom.properties)" in out_war
        assert "different bytecode versions" in out_war

        out_fat = asyncio.run(fn_which(class_name="com.example.lib.Parser", search_path=str(arts["fat_jar"])))
        assert "BOOT-INF/lib/parser-lib-1.0.jar" in out_fat
        assert "BOOT-INF/lib/parser-lib-2.0.jar" in out_fat

        # Test 10c: member_check detects 2-arg overload present in 2.0 & missing in 1.0, plus return-type change
        fn_mem = server.mcp._tool_manager.get_tool("triage_member_check").fn
        out_m2 = asyncio.run(
            fn_mem(
                class_name="com.example.lib.Parser",
                member="parse(java.lang.String, int)",
                search_path=str(arts["war"]),
            )
        )
        assert "exact" in out_m2
        assert "overload_mismatch" in out_m2

        out_ret = asyncio.run(
            fn_mem(
                class_name="com.example.lib.Parser",
                member="java.lang.String com.example.lib.Parser.parse(java.lang.String)",
                search_path=str(arts["war"]),
            )
        )
        assert "exact" in out_ret  # 1.0 returns String
        assert "return type differs" in out_ret  # 2.0 returns int!

        # Test 11: duplicate_classes pairs 1.0 vs 2.0
        fn_dup = server.mcp._tool_manager.get_tool("triage_duplicate_classes").fn
        out_dup = asyncio.run(fn_dup(search_path=str(arts["war"]), package_prefix="com.example"))
        assert "parser-lib-1.0.jar" in out_dup
        assert "parser-lib-2.0.jar" in out_dup
    finally:
        server.ctx.settings = orig


def test_static_maven_multimodule_properties_dep_mgmt_and_gradle(tmp_path: Path):
    repo = tmp_path / "shop-repo"
    mod = repo / "orders-service"
    gradle_dir = repo / "gradle"
    repo.mkdir()
    mod.mkdir()
    gradle_dir.mkdir()

    # Multi-module parent pom with property + dependencyManagement + BOM import
    (repo / "pom.xml").write_text(
        "<project xmlns='http://maven.apache.org/POM/4.0.0'>\n"
        "  <modelVersion>4.0.0</modelVersion>\n"
        "  <groupId>com.acme</groupId><artifactId>shop-parent</artifactId><version>2.0.0</version>\n"
        "  <packaging>pom</packaging>\n"
        "  <properties><jackson.version>2.15.2</jackson.version></properties>\n"
        "  <dependencyManagement><dependencies>\n"
        "    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>${jackson.version}</version></dependency>\n"
        "    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-dependencies</artifactId><version>3.2.0</version><type>pom</type><scope>import</scope></dependency>\n"
        "  </dependencies></dependencyManagement>\n"
        "</project>\n",
        encoding="utf-8",
    )
    (mod / "pom.xml").write_text(
        "<project xmlns='http://maven.apache.org/POM/4.0.0'>\n"
        "  <modelVersion>4.0.0</modelVersion>\n"
        "  <parent><groupId>com.acme</groupId><artifactId>shop-parent</artifactId><version>2.0.0</version></parent>\n"
        "  <artifactId>orders-service</artifactId>\n"
        "  <dependencies>\n"
        "    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId></dependency>\n"
        "  </dependencies>\n"
        "</project>\n",
        encoding="utf-8",
    )

    # Gradle files
    (repo / "gradle.lockfile").write_text(
        "# locked\ncom.fasterxml.jackson.core:jackson-databind:2.15.2=compileClasspath,runtimeClasspath\nempty=\n",
        encoding="utf-8",
    )
    (gradle_dir / "libs.versions.toml").write_text(
        '[versions]\njackson = "2.15.2"\n[libraries]\njackson-databind = { module = "com.fasterxml.jackson.core:jackson-databind", version.ref = "jackson" }\n',
        encoding="utf-8",
    )
    (repo / "build.gradle.kts").write_text(
        'dependencies { implementation("com.fasterxml.jackson.core:jackson-databind:2.15.2") }\n',
        encoding="utf-8",
    )

    orig = _setup_ctx(tmp_path, allow_build=False)
    try:
        fn_dep = server.mcp._tool_manager.get_tool("triage_dependency_path").fn
        out = asyncio.run(fn_dep(repo_path=str(repo), artifact="jackson-databind"))
        assert "2.15.2" in out
        assert "orders-service/pom.xml" in out
        assert "spring-boot-dependencies:3.2.0 (not resolvable offline)" in out
        # Refuse mvn when TRIAGE_ALLOW_BUILD_TOOLS=false
        assert "Set TRIAGE_ALLOW_BUILD_TOOLS=true" in out
        # Gradle static outputs + insight hint
        assert "gradle.lockfile" in out
        assert "libs.versions.toml" in out
        assert "gradle dependencyInsight --dependency jackson-databind" in out
    finally:
        server.ctx.settings = orig


def test_unsafe_zip_entry_ignored_and_oversize_nested_jar_refused(tmp_path: Path):
    evil_war = tmp_path / "evil.war"
    nested = tmp_path / "inner.jar"
    with zipfile.ZipFile(nested, "w") as nz:
        nz.writestr("../../outside.class", b"junk")
    with zipfile.ZipFile(evil_war, "w") as wz:
        wz.write(nested, "WEB-INF/lib/inner.jar")
        # Huge sparse/compressed entry (>64 MB limit) test
        wz.writestr("WEB-INF/lib/giant.jar", b"0" * (65 * 1024 * 1024))

    orig = _setup_ctx(tmp_path)
    try:
        fn_which = server.mcp._tool_manager.get_tool("triage_which_jar").fn
        out = asyncio.run(fn_which(class_name="outside", search_path=str(evil_war)))
        assert "64 MB limit" in out or "oversized nested archive entry" in out
    finally:
        server.ctx.settings = orig
