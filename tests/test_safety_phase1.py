"""
Phase 1 unit tests for safety, path guard, subprocess hardening, redaction, and evidence loading.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import gzip
import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from java_incident_triage_mcp.context import Settings, TriageContext  # noqa: E402
from java_incident_triage_mcp.evidence import load_evidence  # noqa: E402
from java_incident_triage_mcp.redact import redact_text  # noqa: E402
from java_incident_triage_mcp.safety import (  # noqa: E402
    PathGuardError,
    SafetyError,
    is_safe_zip_entry,
    resolve_allowed,
    run_git,
    run_tool,
    validate_git_ref,
    validate_maven_artifact,
    walk_allowed,
)


def _make_ctx(tmp_path: Path, max_file_mb: int = 256) -> TriageContext:
    allowed = tmp_path / "allowed"
    allowed.mkdir(exist_ok=True)
    cache = tmp_path / "cache"
    reports = tmp_path / "reports"
    settings = Settings(
        allowed_roots=(allowed.resolve(),),
        max_file_mb=max_file_mb,
        cache_dir=cache.resolve(),
        report_dir=reports.resolve(),
    )
    return TriageContext(settings=settings)


def test_path_guard_rejects_outside_traversal_nul_device_unc(tmp_path: Path):
    ctx = _make_ctx(tmp_path)
    allowed = ctx.settings.allowed_roots[0]
    inside = allowed / "app.log"
    inside.write_text("ok\n", encoding="utf-8")
    outside = tmp_path / "secret.log"
    outside.write_text("secret\n", encoding="utf-8")

    assert resolve_allowed(inside, ctx.settings.allowed_roots) == inside.resolve()

    with pytest.raises(PathGuardError):
        resolve_allowed(outside, ctx.settings.allowed_roots)
    with pytest.raises(PathGuardError):
        resolve_allowed(str(allowed / ".." / "secret.log"), ctx.settings.allowed_roots)
    with pytest.raises(PathGuardError):
        resolve_allowed("app.log\x00.txt", ctx.settings.allowed_roots)
    with pytest.raises(PathGuardError):
        resolve_allowed(r"\\.\PhysicalDrive0", ctx.settings.allowed_roots)
    with pytest.raises(PathGuardError):
        resolve_allowed(r"\\fileserver\share\app.log", ctx.settings.allowed_roots)


def test_symlink_escape_rejected(tmp_path: Path):
    ctx = _make_ctx(tmp_path)
    allowed = ctx.settings.allowed_roots[0]
    outside = tmp_path / "outside.log"
    outside.write_text("top secret", encoding="utf-8")
    link = allowed / "escape.log"
    try:
        os.symlink(outside, link)
    except OSError as exc:
        pytest.skip(f"Symlink creation not permitted on this Windows setup: {exc}")

    with pytest.raises(PathGuardError):
        resolve_allowed(link, ctx.settings.allowed_roots)

    files, _ = walk_allowed(allowed, ctx.settings.allowed_roots)
    assert link not in files


def test_zip_entry_and_cli_validators():
    assert is_safe_zip_entry("WEB-INF/lib/jackson.jar")
    assert not is_safe_zip_entry("../evil.class")
    assert not is_safe_zip_entry("WEB-INF/../../evil.class")
    assert not is_safe_zip_entry("/etc/passwd")
    assert not is_safe_zip_entry("C:\\Windows\\system32\\cmd.exe")

    assert validate_git_ref("v1.0.0") == "v1.0.0"
    assert validate_git_ref("HEAD~2") == "HEAD~2"
    with pytest.raises(SafetyError):
        validate_git_ref("--upload-pack=evil")
    with pytest.raises(SafetyError):
        validate_git_ref("main;rm -rf /")

    assert validate_maven_artifact("com.fasterxml.jackson.core:jackson-databind")
    with pytest.raises(SafetyError):
        validate_maven_artifact("jackson;id")

    with pytest.raises(SafetyError):
        run_tool(["bash", "-c", "echo hi"], cwd=Path.cwd())


def test_git_hardening_rejects_write_subcommands(tmp_path: Path):
    ctx = _make_ctx(tmp_path)
    allowed = ctx.settings.allowed_roots[0]
    with pytest.raises(SafetyError):
        run_git(["checkout", "main"], allowed, ctx)


def test_redaction_rules_and_false_positive_protection():
    sample = "\n".join(
        [
            "at com.acme.auth.PasswordEncoder.encode(PasswordEncoder.java:42)",
            "company=AcmeCorp shipping=express span=120",
            "api_key=sk-live-9876543210abcdef password='mySecret123' userPin=4821 card_pan=9988",
            '{"client_secret": "s3cr3t!", "company": "Acme", "token": "tok_abc123"}',
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.signatureXYZ",
            "url=https://alice:hunter2@api.acme.internal/v1",
            "jdbc:postgresql://db.acme.internal:5432/orders?user=dbadmin&password=DbPass99!&ssl=true",
            "jdbc:oracle:thin:scott/tiger@ora.acme.internal:1521:ORCL",
            "aws=AKIAIOSFODNN7EXAMPLE",
            "card=4111-1111-1111-1111 noncard=12345678901234",
            "{AES}YWJjZGVmZ2hpams=",
            "{xor}Lz4sOi8=",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
        ]
    )
    out = redact_text(sample)

    # Preserved safe values
    assert "PasswordEncoder.java:42" in out
    assert "company=AcmeCorp" in out
    assert "shipping=express" in out
    assert '"company": "Acme"' in out
    assert "db.acme.internal:5432/orders" in out
    assert "ssl=true" in out
    assert "****1111" in out

    # Masked secrets
    for leaked in (
        "sk-live-9876543210abcdef",
        "mySecret123",
        "4821",
        "9988",
        "s3cr3t!",
        "tok_abc123",
        "signatureXYZ",
        "hunter2",
        "dbadmin",
        "DbPass99!",
        "scott",
        "tiger",
        "AKIAIOSFODNN7EXAMPLE",
        "4111-1111-1111-1111",
        "YWJjZGVmZ2hpams=",
        "Lz4sOi8=",
        "MIIEowIBAAKCAQEA",
    ):
        assert leaked not in out, f"Secret leaked in redacted text: {leaked!r}\n{out}"


def test_evidence_loader_text_path_gz_utf16_ansi_zip_tail(tmp_path: Path):
    ctx = _make_ctx(tmp_path, max_file_mb=1)
    allowed = ctx.settings.allowed_roots[0]

    # Inline text with CRLF and ANSI codes
    ev_txt = load_evidence("\x1b[31mERROR\x1b[0m line1\r\nline2", ctx)
    assert ev_txt.source == "text"
    assert ev_txt.text == "ERROR line1\nline2"
    assert ev_txt.lines == 2

    # .gz file
    gz_path = allowed / "app.log.gz"
    with gzip.open(gz_path, "wt", encoding="utf-8") as gz:
        gz.write("2026-12-08 10:00:00 INFO started\n")
    ev_gz = load_evidence(str(gz_path), ctx)
    assert str(gz_path.resolve()) == ev_gz.source
    assert "INFO started" in ev_gz.text

    # UTF-16 LE BOM file
    u16_path = allowed / "utf16.log"
    u16_path.write_bytes("Line A\r\nLine B\r\n".encode("utf-16"))
    ev_u16 = load_evidence(str(u16_path), ctx)
    assert "Line A\nLine B" in ev_u16.text

    # Reject .zip
    zip_path = allowed / "bundle.zip"
    zip_path.write_bytes(b"PK\x03\x04")
    with pytest.raises(SafetyError, match="Unzip it first"):
        load_evidence(str(zip_path), ctx)

    # Large file > 1 MB tails cleanly at whole line boundary
    big_path = allowed / "big.log"
    line = ("0" * 100) + "\n"
    with big_path.open("wb") as fh:
        fh.write(b"OLD_HEADER_LINE\n")
        fh.write(line.encode("utf-8") * 12_000)  # ~1.2 MB
        fh.write(b"LATEST_INCIDENT_LINE\n")
    ev_big = load_evidence(str(big_path), ctx)
    assert ev_big.truncated is True
    assert "OLD_HEADER_LINE" not in ev_big.text
    assert "LATEST_INCIDENT_LINE" in ev_big.text
