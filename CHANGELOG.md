# Changelog

## [Unreleased]

### Security
- HTTP mode on localhost rejects requests for foreign host names, so a web page cannot reach the server through DNS
  rebinding.
- Locked libraries with published security fixes were updated (checked with `deps-mcp`).

## [1.0.0] - 2026-12-08

### Fixed (review against real JDK 25 output, before release)
- `triage_gc_log` parses unified GC logs written with time decorators only (`-Xlog:gc:file=...:time,uptime`, no `[info][gc]` tags), and evidence detection recognises them.
- Leak verdicts need at least 30 minutes of post-GC heap trend; shorter logs say the window is too short instead of extrapolating a per-hour rate from seconds of warm-up.
- `triage_thread_dump` reports a deadlock once across several dumps (it listed each thread twice per dump), and no longer lists JVM housekeeping threads (Reference Handler, Finalizer, compiler threads, …) or deadlocked threads as stuck.
- `Next` suggestions fill in the values the tool knows (evidence path, class, member, repo, WAR, root-cause file and line, Maven artifact) and show a labelled `<hint>` for the rest, never `...` or `'evidence'`; classify's suggestions follow the matched rule.
- LINK-002 (`Could not initialize class`) names what the static initializer threw and where, or says to search from the last restart when that first failure is not in the evidence.
- Suspect-commit tables keep their columns aligned; counts read "1 trace" / "1 line".

### Added
- **Environment & Safety Core:** `triage_check_environment`, path guard (`TRIAGE_ALLOWED_ROOTS`, symlink/UNC/traversal rejection), bounded walks, 64 MB / 2 GB in-memory archive limits, hardened read-only `git` execution, opt-in `mvn` gate (`TRIAGE_ALLOW_BUILD_TOOLS`), centralized redaction (secrets, JDBC user/pass, AWS `AKIA`, JWT, PEM, Luhn, preserving `.java:NN` frames), 40 KB output clamping, and loopback-guarded HTTP/Bearer mode.
- **Category 1 — Parse & Group (6 tools):** `triage_parse_stack` (`... N more` reconstruction, multi-trace splitting, recursion cycles, JEP 358 helpful NPEs), `triage_scan_log` (7 formats + JSON ECS/Logstash, bursts, relative time bounds), `triage_compare_logs`, `triage_thread_dump` (HotSpot, OpenJ9 javacore, JDK 21+ JSON virtual threads, cross-dump stuck detection), `triage_gc_log` (JDK 8 + JDK 9+ unified G1/Parallel/CMS/ZGC/Shenandoah), and `triage_hs_err`.
- **Category 2 — Classify & Explain (3 tools + `triage://catalog`):** 105-rule catalogue across 12 categories (`linkage`, `memory`, `concurrency`, `database`, `network`, `spring`, `serialization`, `messaging`, `runtime`, `startup`, `crash`, `gc`), `triage_classify`, `triage_explain`, and `triage_catalog`.
- **Category 3 — Code & History (3 tools):** `triage_map_source` (cached multi-module Java/Kotlin/Scala/Groovy indexer, inner/lambda/CGLIB/Kotlin facades, `deployed_ref` drift warnings), `triage_blame`, and evidence-scored `triage_suspect_commits`.
- **Category 4 — Classpath & Dependencies (5 tools):** `triage_which_jar`, `triage_duplicate_classes`, pure-Python `struct` bytecode `triage_member_check` (with superclass/interface traversal) & `triage_class_version`, and static Maven/Gradle `triage_dependency_path` (plus opt-in `mvn dependency:tree`).
- **Category 5 — Incident & Report (3 tools) & Prompts (6):** one-shot `triage_incident` (60s budget), Markdown `triage_report`, `triage_redact`, and 6 triage prompts.
