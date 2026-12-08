"""
Shared test helpers: generated git repository (`make_git_repo`) and JDK compilation (`compile_jar`).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import os
import subprocess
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
