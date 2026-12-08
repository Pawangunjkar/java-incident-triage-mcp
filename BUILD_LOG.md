# Build Log (`java-incident-triage-mcp`)

Continuous autonomous build log across Phases 1 → 6.

## Phase 1 — Core Scaffold, Safety, Redaction, Evidence & Entrypoint — 2026-12-08 16:35 UTC
Gate: PASSED
Done:
- Created `java-incident-triage-mcp` project scaffold (`pyproject.toml`, `LICENSE`, `.gitignore`, `.env.example`, `DECISIONS.md`, `BUILD_LOG.md`, `uv.lock` pinned to allowed native wheels).
- Implemented `context.py` (`Settings` env vars + `TriageContext`), `redact.py` (Luhn, PEM, AWS AKIA, JWT, JDBC user/password, `{AES}`/`{xor}`, short word boundaries), `safety.py` (path guard, bounded walk, zip-entry checks, hardened git/CLI runner, centralized `@_guarded` redaction + 40 KB clamp), `evidence.py` (text-or-path, `.gz`, `.zip` rejection, UTF-16 BOM, ANSI strip, reverse 1 MB tailing), `server.py` (`FastMCP("java-triage")`, `triage_check_environment`, `/health`, loopback-guarded HTTP/Bearer auth + stdio), and `scripts/smoke_stdio.py`.
- Verified `.venv/Scripts/python.exe -m pytest -q` and stdio smoke listing 1 tool (`SMOKE OK (phase1, 1 tool)`).
Tests: 5/6 passed (1 skipped: Windows `os.symlink` privilege check in `test_symlink_escape_rejected`)
Decisions: DEC-001, DEC-002, DEC-003, DEC-004, DEC-005, DEC-006
Known gaps: none
Next: Phase 2 — Parsers (`stacktrace.py`, `logs.py`, `threaddump.py`, `gclog.py`, `hserr.py`, evidence auto-detection) and CATEGORY 1 tools (`parse_tools.py`).
