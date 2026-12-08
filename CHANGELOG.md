# Changelog

## [1.0.0] - 2026-12-08

### Added
- **Environment & Safety Core:** `triage_check_environment`, path guard (`TRIAGE_ALLOWED_ROOTS`, symlink/UNC/traversal rejection), bounded walks, 64 MB / 2 GB in-memory archive limits, hardened read-only `git` execution, opt-in `mvn` gate (`TRIAGE_ALLOW_BUILD_TOOLS`), centralized redaction (secrets, JDBC user/pass, AWS `AKIA`, JWT, PEM, Luhn, preserving `.java:NN` frames), 40 KB output clamping, and loopback-guarded HTTP/Bearer mode.
- **Category 1 — Parse & Group (6 tools):** `triage_parse_stack` (`... N more` reconstruction, multi-trace splitting, recursion cycles, JEP 358 helpful NPEs), `triage_scan_log` (7 formats + JSON ECS/Logstash, bursts, relative time bounds), `triage_compare_logs`, `triage_thread_dump` (HotSpot, OpenJ9 javacore, JDK 21+ JSON virtual threads, cross-dump stuck detection), `triage_gc_log` (JDK 8 + JDK 9+ unified G1/Parallel/CMS/ZGC/Shenandoah), and `triage_hs_err`.
- **Category 2 — Classify & Explain (3 tools + `triage://catalog`):** 105-rule catalogue across 12 categories (`linkage`, `memory`, `concurrency`, `database`, `network`, `spring`, `serialization`, `messaging`, `runtime`, `startup`, `crash`, `gc`), `triage_classify`, `triage_explain`, and `triage_catalog`.
- **Category 3 — Code & History (3 tools):** `triage_map_source` (cached multi-module Java/Kotlin/Scala/Groovy indexer, inner/lambda/CGLIB/Kotlin facades, `deployed_ref` drift warnings), `triage_blame`, and evidence-scored `triage_suspect_commits`.
- **Category 4 — Classpath & Dependencies (5 tools):** `triage_which_jar`, `triage_duplicate_classes`, pure-Python `struct` bytecode `triage_member_check` (with superclass/interface traversal) & `triage_class_version`, and static Maven/Gradle `triage_dependency_path` (plus opt-in `mvn dependency:tree`).
- **Category 5 — Incident & Report (3 tools) & Prompts (6):** one-shot `triage_incident` (60s budget), Markdown `triage_report`, `triage_redact`, and 6 triage prompts.
