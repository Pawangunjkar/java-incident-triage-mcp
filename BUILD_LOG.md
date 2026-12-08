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

## Phase 6 — Incident Tools, Prompts, Packaging & Mandatory Self-Review — 2026-12-08 16:52 UTC
Gate: PASSED
Done:
- Implemented `incident_tools.py` (`triage_incident` with 60s time budget & section 10.7 format, `triage_report` Markdown post-mortem with optional file write inside `TRIAGE_REPORT_DIR`, and `triage_redact`) and `prompts.py` (6 triage prompts), wired into `server.py`.
- Completed `README.md` and `CHANGELOG.md`.
- Added `tests/test_incident_phase6.py` (Tests 13–16: end-to-end `NoSuchMethodError` with repo + WAR, `triage_report(save=True)`, exact 21 tools + 6 prompts + `triage://catalog`, secret redaction across tool outputs).
- Verified `uv build` (`dist/java_incident_triage_mcp-1.0.0-py3-none-any.whl` and `.tar.gz`), installed the wheel into a fresh `.venv-wheel` with Section 2 pins, and passed `scripts/smoke_stdio.py` (`SMOKE OK (21 tools, 6 prompts, catalog OK)`).

### Self-Review Checklist (Sections 6, 9, and 10)
- **Section 6.1 Read-only always:** ✅ Only writes reports under `TRIAGE_REPORT_DIR` (`save=True`) and index cache under `TRIAGE_CACHE_DIR`; all git commands are read-only.
- **Section 6.2 Path guard & archives:** ✅ `resolve_allowed`, traversal/device/UNC/NUL rejections, symlink/junction containment, 200k file cap, in-memory nested zip reading with 64 MB/entry and 2 GB call budgets, unsafe zip entry rejection.
- **Section 6.3 Subprocesses:** ✅ Allowlisted executables (`git`, `mvn`/`mvn.cmd`, `javap`), validated refs/artifacts, `core.fsmonitor=false`, empty `core.hooksPath`, `--no-ext-diff`, `--no-textconv`, `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`, 8 MB output cap.
- **Section 6.4 Build tools opt-in:** ✅ `mvn` blocked unless `TRIAGE_ALLOW_BUILD_TOOLS=true`; `-o` offline enforced; Gradle static-only.
- **Section 6.5 Redaction:** ✅ Centralized in `@_guarded` (`safety.py`); masks secrets, short secret parts, JDBC `user=`/`password=`, AWS `AKIA`, JWT, Bearer, PEM, Luhn cards; preserves `.java:NN` frames, `company`, `shipping`.
- **Section 9 Catalogue & `triage://catalog`:** ✅ 105 rules across 12 categories, 100% positive fixture meta-test + negative guards pass, exact `appserver-mcp` live hand-off names, resource matches rules.
- **Section 10 Tools & Prompts:** ✅ All 21 tools invoked over live stdio against real fixtures/repo/WAR; caught and fixed continuation-line thread inheritance (`thr` counts) and `triage_redact` header wording before commit.
Tests: 128/129 passed (1 skipped: Windows `os.symlink` privilege check `[WinError 1314]` in `test_symlink_escape_rejected`)
Decisions: DEC-001 through DEC-006 recorded in `DECISIONS.md`
Known gaps: none
Next: Complete — ready to publish.
