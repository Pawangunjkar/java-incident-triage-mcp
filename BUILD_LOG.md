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

## Phase 2 — Parsers, Auto-Detection & Category 1 Tools — 2026-12-08 16:45 UTC
Gate: PASSED
Done:
- Implemented `stacktrace.py` (`... N more` frame reconstruction, multi-trace splitting/grouping, logging prefix stripping, JDK 9+ module prefix preservation, StackOverflow recursion cycle finder, JEP 358 helpful NPE extractor + `<localN>` detection).
- Implemented `logs.py` (7 log timestamp parsers + access-log exclusion + JSON Logstash/ECS lines, relative `since`/`until` from newest timestamp, exception fingerprinting with email normalization, burst detection, `compare_windows`).
- Implemented `threaddump.py` (HotSpot multi-dump, OpenJ9 javacore, JDK 21 JSON virtual threads + carrier pinning, idle-frame filtered stuck thread detection across dumps, monitor deadlock computation).
- Implemented `gclog.py` (JDK 8 Parallel/CMS/G1 + JDK 9+ unified G1/Parallel/ZGC/Shenandoah, pause percentiles, back-to-back full GCs, least-squares post-GC heap slope with <5 points guard).
- Implemented `hserr.py`, `detect_evidence_type()` in `evidence.py`, and Category 1 `parse_tools.py` (6 tools).
- Created realistic fixtures across stack traces, 7 log formats (+ `.gz`), thread dumps, GC logs, and `hs_err` crash files.
Tests: 12/13 passed (1 skipped: Windows symlink privilege check in `test_symlink_escape_rejected`)
Decisions: none
Known gaps: none
Next: Phase 3 — Java knowledge catalogue (`catalog/`), match engine, Category 2 tools (`classify_tools.py`), and `triage://catalog` resource.

## Phase 3 — Java Classification Catalogue, Match Engine & Category 2 Tools — 2026-12-08 16:55 UTC
Gate: PASSED
Done:
- Implemented `catalog/__init__.py` (`Rule`, `Match`, `Signals`, wrapper-transparent chain scanning, `lookup_rule_or_term`, `render_catalog_markdown`) and all 10 rule modules covering 12 categories (`linkage`, `memory`, `gc`, `concurrency`, `database`, `network`, `spring`, `serialization`, `messaging`, `runtime`, `crash`, `startup`).
- Implemented `classify_tools.py` (`triage_classify`, `triage_explain`, `triage_catalog`, and `triage://catalog` resource) and registered in `server.py`.
- Added `nsme_jackson.txt`, `pool_db_messages.log`, positive fixtures for every rule, meta-test verifying 100% rule fixture coverage, and negative guard tests (`IllegalStateException`, `IllegalArgumentException`, bare `timeout`, `Broken pipe` precedence).
Tests: 120/121 passed (1 skipped: Windows symlink privilege check in `test_symlink_escape_rejected`)
Decisions: none
Known gaps: none
Next: Phase 4 — `source_map.py`, `git_tools.py`, and Category 3 tools (`code_tools.py`).

## Phase 4 — Source Map, Git Tools & Category 3 Tools — 2026-12-08 17:05 UTC
Gate: PASSED
Done:
- Implemented `source_map.py` (multi-module Java/Kotlin/Scala/Groovy indexer, inner/lambda/CGLIB/Kotlin facade mapping, disk cache under `TRIAGE_CACHE_DIR` keyed by git HEAD / mtime, code snippet formatter with `→` line marker).
- Implemented `git_tools.py` (read-only hardened git wrapper, ref resolution with recent tags hint, `git show`, `git blame --porcelain -w`, evidence-based suspect commit scoring with whitespace penalty and email privacy guard).
- Implemented `code_tools.py` (`triage_map_source`, `triage_blame`, `triage_suspect_commits`) and registered in `server.py`.
- Added `make_git_repo()` in `tests/helpers.py` and tests 8–9 in `tests/test_code_phase4.py`.
Tests: 122/123 passed (1 skipped: Windows symlink privilege check in `test_symlink_escape_rejected`)
Decisions: none
Known gaps: none
Next: Phase 5 — `classfile.py`, `classpath.py`, `build_files.py`, and Category 4 tools (`classpath_tools.py`).

## Phase 5 — Classpath, Pure-Python Classfile Reader, Build Files & Category 4 Tools — 2026-12-08 17:12 UTC
Gate: PASSED
Done:
- Implemented `classfile.py` (`struct`-based JVM `.class` parser up to Java 25 / major 69, constant-pool tags 1..20 with 2-slot Long/Double handling, descriptor <-> Java signature matching, return-type mismatch detection).
- Implemented `classpath.py` (in-memory JAR/WAR/EAR/fat-jar/exploded-classes scanner with 64 MB per-entry / 2 GB total zip-bomb limits, traversal entry filtering, `pom.properties` -> `MANIFEST.MF` -> filename coordinates, superclass/interface inheritance traversal up to 10 levels, duplicate-class detector, Multi-Release jar version inspection).
- Implemented `build_files.py` (DTD-safe static Maven multi-module/property/`dependencyManagement`/BOM reader, opt-in `mvn -B -q [-o] dependency:tree -Dverbose` runner, static Gradle lockfile/version-catalog/buildscript reader).
- Implemented `classpath_tools.py` (5 tools) and registered in `server.py`.
- Added `compile_jar()` in `tests/helpers.py` and tests 10–12 + archive safety tests in `tests/test_classpath_phase5.py`.
Tests: 125/126 passed (1 skipped: Windows symlink privilege check in `test_symlink_escape_rejected`; JDK compilation tests ran and passed on JDK 25 / `--release 17`)
Decisions: none
Known gaps: none
Next: Phase 6 — `incident_tools.py`, `prompts.py`, `README.md`, `CHANGELOG.md`, tests 15–16, wheel build + smoke install, and mandatory self-review.
