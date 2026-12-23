"""
Shared test helpers: generated git repository (`make_git_repo`) and JDK compilation (`compile_jar`).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import os
import shutil
import subprocess
import zipfile
from pathlib import Path


def _run_git_setup(cwd: Path, *args: str, env_extra: dict[str, str] | None = None) -> None:
    env = os.environ.copy()
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "A. Developer",
            "GIT_AUTHOR_EMAIL": "a.dev@example.com",
            "GIT_COMMITTER_NAME": "A. Developer",
            "GIT_COMMITTER_EMAIL": "a.dev@example.com",
        }
    )
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=True,
    )
    _ = proc


def make_git_repo(tmp: Path) -> Path:
    """Create a realistic Java/Kotlin repo with 3 commits, a v1.0.0 deployed tag, shifted lines, and a whitespace commit."""
    repo = tmp / "orders-service"
    repo.mkdir(parents=True, exist_ok=True)
    _run_git_setup(repo, "init", "-b", "main")
    _run_git_setup(repo, "config", "user.name", "A. Developer")
    _run_git_setup(repo, "config", "user.email", "a.dev@example.com")

    java_pkg = repo / "src" / "main" / "java" / "com" / "acme" / "orders"
    java_pkg.mkdir(parents=True, exist_ok=True)
    kt_pkg = repo / "src" / "main" / "kotlin" / "com" / "acme" / "orders"
    kt_pkg.mkdir(parents=True, exist_ok=True)

    # Commit 1 (v1.0.0 - deployed baseline): OrderParser.parse fails at line 12 (deployed) + pom.xml jackson 2.9.10
    pom_v1 = (
        "<project><modelVersion>4.0.0</modelVersion>\n"
        "<groupId>com.acme</groupId><artifactId>orders-service</artifactId><version>1.0.0</version>\n"
        "<dependencies>\n"
        "  <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.9.10</version></dependency>\n"
        "</dependencies></project>\n"
    )
    (repo / "pom.xml").write_text(pom_v1, encoding="utf-8")

    order_parser_v1 = (
        "package com.acme.orders;\n\n"
        "import com.fasterxml.jackson.databind.JsonNode;\n"
        "import com.fasterxml.jackson.databind.ObjectMapper;\n\n"
        "public class OrderParser {\n"
        "    private final ObjectMapper mapper = new ObjectMapper();\n"
        "    public static class Helper {}\n"
        "    public JsonNode parse(String body) throws Exception {\n"
        "        // deployed baseline\n"
        "        Runnable r = () -> body.trim();\n"
        "        return mapper.readTree(body);\n"  # line 12!
        "    }\n"
        "}\n"
    )
    (java_pkg / "OrderParser.java").write_text(order_parser_v1, encoding="utf-8")

    order_ctrl_v1 = (
        "package com.acme.orders;\n\n"
        "public class OrderController {\n"
        "    public String create(String b) { return b; }\n"
        "}\n"
    )
    (java_pkg / "OrderController.java").write_text(order_ctrl_v1, encoding="utf-8")

    kt_utils = (
        "package com.acme.orders\n\n"
        "fun normalizeId(raw: String): String {\n"
        "    return raw.trim()\n"
        "}\n"
    )
    (kt_pkg / "OrderUtils.kt").write_text(kt_utils, encoding="utf-8")

    _run_git_setup(repo, "add", "-A")
    _run_git_setup(
        repo,
        "commit",
        "-m",
        "Initial baseline with Jackson 2.9.10",
        env_extra={"GIT_AUTHOR_DATE": "2026-12-01T10:00:00Z", "GIT_COMMITTER_DATE": "2026-12-01T10:00:00Z"},
    )
    _run_git_setup(repo, "tag", "v1.0.0")

    # Commit 2: shifts root-cause line down by 3 lines + upgrades jackson in pom.xml (high suspect!)
    pom_v2 = pom_v1.replace("2.9.10", "2.15.2")
    (repo / "pom.xml").write_text(pom_v2, encoding="utf-8")
    order_parser_v2 = (
        "package com.acme.orders;\n\n"
        "import com.fasterxml.jackson.databind.JsonNode;\n"
        "import com.fasterxml.jackson.databind.ObjectMapper;\n\n"
        "public class OrderParser {\n"
        "    private final ObjectMapper mapper = new ObjectMapper();\n"
        "    public static class Helper {}\n"
        "    // Added comment 1\n"
        "    // Added comment 2\n"
        "    // Added comment 3\n"
        "    public JsonNode parse(String body) throws Exception {\n"
        "        // shifted down after refactor\n"
        "        Runnable r = () -> body.trim();\n"
        "        return mapper.readTree(body.trim());\n"  # line 15 now (shifted +3 and modified by B. Engineer)
        "    }\n"
        "}\n"
    )
    (java_pkg / "OrderParser.java").write_text(order_parser_v2, encoding="utf-8")
    _run_git_setup(repo, "add", "-A")
    _run_git_setup(
        repo,
        "commit",
        "-m",
        "Upgrade Jackson for CVE fix and add validation comments",
        env_extra={
            "GIT_AUTHOR_NAME": "B. Engineer",
            "GIT_AUTHOR_EMAIL": "b.eng@example.com",
            "GIT_AUTHOR_DATE": "2026-12-06T12:00:00Z",
            "GIT_COMMITTER_DATE": "2026-12-06T12:00:00Z",
        },
    )

    # Commit 3: whitespace-only change to OrderParser.java
    (java_pkg / "OrderParser.java").write_text(order_parser_v2.replace("// Added comment 1", "// Added comment 1   "), encoding="utf-8")
    _run_git_setup(repo, "add", "-A")
    _run_git_setup(
        repo,
        "commit",
        "-m",
        "Format OrderParser whitespace",
        env_extra={
            "GIT_AUTHOR_NAME": "C. Stylist",
            "GIT_AUTHOR_EMAIL": "c.style@example.com",
            "GIT_AUTHOR_DATE": "2026-12-07T09:00:00Z",
            "GIT_COMMITTER_DATE": "2026-12-07T09:00:00Z",
        },
    )

    return repo


def compile_jar(tmp: Path, release: str = "17") -> dict[str, Path]:
    """Compile real Java classes with `javac`/`jar` into lib-1.0.jar, lib-2.0.jar, a WAR, and a fat jar."""
    if not shutil.which("javac") or not shutil.which("jar"):
        raise RuntimeError("javac/jar not found on PATH")

    work = tmp / "jdk_build"
    work.mkdir(parents=True, exist_ok=True)
    artifacts: dict[str, Path] = {}

    sources = {
        "1.0": (
            "package com.example.lib;\n"
            "public class Parser {\n"
            "    public String parse(String input) { return input; }\n"
            "    public int extra() { return 1; }\n"
            "}\n"
        ),
        "2.0": (
            "package com.example.lib;\n"
            "public class Parser {\n"
            "    public int parse(String input) { return input.length(); }\n"
            "    public String parse(String input, int flags) { return input + flags; }\n"
            "    public int extra() { return 2; }\n"
            "}\n"
        ),
    }

    for ver, java_src in sources.items():
        cls_dir = work / f"classes_{ver}"
        src_dir = work / f"src_{ver}" / "com" / "example" / "lib"
        cls_dir.mkdir(parents=True, exist_ok=True)
        src_dir.mkdir(parents=True, exist_ok=True)
        java_file = src_dir / "Parser.java"
        java_file.write_text(java_src, encoding="utf-8")

        subprocess.run(
            ["javac", "--release", release, "-d", str(cls_dir), str(java_file)],
            check=True,
            capture_output=True,
            text=True,
        )

        # Write pom.properties inside jar
        pom_prop_dir = cls_dir / "META-INF" / "maven" / "com.example" / "parser-lib"
        pom_prop_dir.mkdir(parents=True, exist_ok=True)
        (pom_prop_dir / "pom.properties").write_text(
            f"groupId=com.example\nartifactId=parser-lib\nversion={ver}\n",
            encoding="utf-8",
        )

        jar_path = work / f"parser-lib-{ver}.jar"
        subprocess.run(
            ["jar", "cf", str(jar_path), "-C", str(cls_dir), "."],
            check=True,
            capture_output=True,
            text=True,
        )
        artifacts[f"jar_{ver}"] = jar_path

    # Native Java 25 classfile (without --release)
    c25_dir = work / "classes_25"
    c25_src = work / "src_25" / "com" / "example" / "lib"
    c25_dir.mkdir(parents=True, exist_ok=True)
    c25_src.mkdir(parents=True, exist_ok=True)
    j25 = c25_src / "Modern.java"
    j25.write_text("package com.example.lib;\npublic class Modern { public int v() { return 25; } }\n", encoding="utf-8")
    subprocess.run(["javac", "-d", str(c25_dir), str(j25)], check=True, capture_output=True, text=True)
    artifacts["class_25"] = c25_dir / "com" / "example" / "lib" / "Modern.class"
    # An older javac cannot write a Java 25 class, so set the version number (bytes 6 and 7) directly
    data = bytearray(artifacts["class_25"].read_bytes())
    data[6:8] = (69).to_bytes(2, "big")
    artifacts["class_25"].write_bytes(data)
    artifacts["class_17"] = work / "classes_1.0" / "com" / "example" / "lib" / "Parser.class"

    # Also build a jackson-databind 2.9.10 + 2.15.2 mock pair for Test 15 end-to-end
    for jver, has_method in (("2.9.10", False), ("2.15.2", True)):
        jcls = work / f"jackson_{jver}"
        jsrc_node = jcls / "src" / "com" / "fasterxml" / "jackson" / "databind"
        jsrc_node.mkdir(parents=True, exist_ok=True)
        (jsrc_node / "JsonNode.java").write_text("package com.fasterxml.jackson.databind;\npublic class JsonNode {}\n", encoding="utf-8")
        mapper_body = (
            "package com.fasterxml.jackson.databind;\n"
            "public class ObjectMapper {\n"
            "    public ObjectMapper() {}\n"
            + ("    public JsonNode readTree(String s) { return new JsonNode(); }\n" if has_method else "    public JsonNode readValue(String s) { return new JsonNode(); }\n")
            + "}\n"
        )
        (jsrc_node / "ObjectMapper.java").write_text(mapper_body, encoding="utf-8")
        out_cls = jcls / "out"
        out_cls.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["javac", "--release", "17", "-d", str(out_cls), str(jsrc_node / "JsonNode.java"), str(jsrc_node / "ObjectMapper.java")],
            check=True,
            capture_output=True,
            text=True,
        )
        mp_dir = out_cls / "META-INF" / "maven" / "com.fasterxml.jackson.core" / "jackson-databind"
        mp_dir.mkdir(parents=True, exist_ok=True)
        (mp_dir / "pom.properties").write_text(
            f"groupId=com.fasterxml.jackson.core\nartifactId=jackson-databind\nversion={jver}\n",
            encoding="utf-8",
        )
        jjar = work / f"jackson-databind-{jver}.jar"
        subprocess.run(["jar", "cf", str(jjar), "-C", str(out_cls), "."], check=True, capture_output=True, text=True)
        artifacts[f"jackson_{jver}"] = jjar

    # WAR holding both parser jars and both jackson jars
    war_path = work / "orders.war"
    with zipfile.ZipFile(war_path, "w") as wz:
        wz.write(artifacts["jar_1.0"], "WEB-INF/lib/parser-lib-1.0.jar")
        wz.write(artifacts["jar_2.0"], "WEB-INF/lib/parser-lib-2.0.jar")
        wz.write(artifacts["jackson_2.9.10"], "WEB-INF/lib/jackson-databind-2.9.10.jar")
        wz.write(artifacts["jackson_2.15.2"], "WEB-INF/lib/jackson-databind-2.15.2.jar")
    artifacts["war"] = war_path

    # Spring-Boot-style fat jar holding both parser jars
    fat_path = work / "orders-boot.jar"
    with zipfile.ZipFile(fat_path, "w") as fz:
        fz.write(artifacts["jar_1.0"], "BOOT-INF/lib/parser-lib-1.0.jar")
        fz.write(artifacts["jar_2.0"], "BOOT-INF/lib/parser-lib-2.0.jar")
    artifacts["fat_jar"] = fat_path

    return artifacts
