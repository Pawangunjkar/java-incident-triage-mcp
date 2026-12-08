"""
Configuration settings and shared runtime context for java-incident-triage-mcp.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _parse_allowed_roots(raw: str) -> tuple[Path, ...]:
    if not raw.strip():
        return (Path.cwd().resolve(),)
    roots: list[Path] = []
    for part in raw.split(os.pathsep):
        cleaned = part.strip()
        if not cleaned:
            continue
        expanded = Path(cleaned).expanduser()
        try:
            resolved = expanded.resolve()
        except OSError:
            resolved = expanded.absolute()
        if resolved not in roots:
            roots.append(resolved)
    return tuple(roots) if roots else (Path.cwd().resolve(),)


def _parse_packages(raw: str) -> tuple[str, ...]:
    if not raw.strip():
        return ()
    pkgs: list[str] = []
    for item in raw.split(","):
        cleaned = item.strip().rstrip(".")
        if cleaned and cleaned not in pkgs:
            pkgs.append(cleaned)
    return tuple(pkgs)


@dataclass(frozen=True)
class Settings:
    """Environment-driven settings for java-incident-triage-mcp."""

    allowed_roots: tuple[Path, ...]
    app_packages: tuple[str, ...] = ()
    max_file_mb: int = 256
    allow_build_tools: bool = False
    maven_offline: bool = True
    show_emails: bool = False
    report_dir: Path = Path.home() / ".java-incident-triage-mcp" / "reports"
    git_timeout: int = 30
    cache_dir: Path = Path.home() / ".java-incident-triage-mcp" / "cache"
    host: str = "127.0.0.1"
    port: int = 8000
    http_token: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        base_home = Path.home() / ".java-incident-triage-mcp"
        report_raw = os.environ.get("TRIAGE_REPORT_DIR", "").strip()
        cache_raw = os.environ.get("TRIAGE_CACHE_DIR", "").strip()
        report_dir = Path(report_raw).expanduser().resolve() if report_raw else (base_home / "reports").resolve()
        cache_dir = Path(cache_raw).expanduser().resolve() if cache_raw else (base_home / "cache").resolve()

        return cls(
            allowed_roots=_parse_allowed_roots(os.environ.get("TRIAGE_ALLOWED_ROOTS", "")),
            app_packages=_parse_packages(os.environ.get("TRIAGE_APP_PACKAGES", "")),
            max_file_mb=_env_int("TRIAGE_MAX_FILE_MB", 256, minimum=1),
            allow_build_tools=_env_bool("TRIAGE_ALLOW_BUILD_TOOLS", False),
            maven_offline=_env_bool("TRIAGE_MAVEN_OFFLINE", True),
            show_emails=_env_bool("TRIAGE_SHOW_EMAILS", False),
            report_dir=report_dir,
            git_timeout=_env_int("TRIAGE_GIT_TIMEOUT", 30, minimum=1),
            cache_dir=cache_dir,
            host=os.environ.get("HOST", "127.0.0.1").strip() or "127.0.0.1",
            port=_env_int("PORT", 8000, minimum=1),
            http_token=os.environ.get("TRIAGE_HTTP_TOKEN", "").strip(),
        )


@dataclass
class TriageContext:
    """Shared context passed to every tool module."""

    settings: Settings
    source_indexes: dict[str, Any] = field(default_factory=dict)
    last_incident: Optional[dict[str, Any]] = None

    @classmethod
    def from_env(cls) -> "TriageContext":
        return cls(settings=Settings.from_env())

    def empty_hooks_dir(self) -> Path:
        """Return an empty directory inside cache_dir for disabling repo git hooks."""
        hooks = self.settings.cache_dir / "empty_hooks"
        hooks.mkdir(parents=True, exist_ok=True)
        return hooks
