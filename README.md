# ☕ Java Incident Triage MCP Server (`java-incident-triage-mcp`)

> A Python **Model Context Protocol (MCP)** server that takes a Java failure from evidence to root cause **completely offline** — parsing exception chains, logs across 7 formats, HotSpot/OpenJ9/JDK 21 JSON thread dumps, GC logs, and `hs_err_pid` crashes, classifying failures against a 105-rule Java engineering catalogue, mapping frames to git history (`git blame` + scored suspect commits), and inspecting JAR/WAR/EAR classpaths in pure Python.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![MCP Protocol](https://img.shields.io/badge/protocol-MCP-green.svg)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## 🤝 Works with `appserver-mcp`

| Need | Server | Transport / Scope |
|---|---|---|
| **Offline evidence, git code & JAR inspection** | **`java-incident-triage-mcp`** (this server) | Reads pasted evidence, local log/dump files, git repo, and packaged JAR/WAR/EAR archives — **never opens SSH or attaches to a JVM** |
| **Live production/UAT host diagnostics** | **`appserver-mcp`** | Connects over SSH to discover JVMs, run `jcmd`, inspect live datasources, and capture **JDWP snapshot breakpoints** |

**Typical 3-step incident workflow:**
1. Run `triage_incident` in `java-incident-triage-mcp` on the pasted stack trace or downloaded log + your local git repo and WAR/fat-jar.
2. Review the classified verdict, root-cause line, suspect commits, and JAR collision findings — and read the **`Live evidence (appserver-mcp)`** section if runtime telemetry is still needed.
3. Run the suggested `appserver-mcp` tools (e.g., `appserver_list_deployments`, `appserver_datasources`, `jvm_thread_dump`, or `jdwp_plan_from_stacktrace`) on the live box, then finalize with `triage_report(save=True)`.

---

## 📥 Installation & Client Configuration

### Quick Run (`uvx` / `pip`)

This package is not on PyPI. Install it straight from GitHub:

```bash
uvx --from git+https://github.com/Pawangunjkar/java-incident-triage-mcp java-incident-triage-mcp
# or
pip install git+https://github.com/Pawangunjkar/java-incident-triage-mcp
```

**Windows says "An Application Control policy has blocked this file"?** Smart App Control blocks the small `.exe` that
`uvx` creates. Start the server through Python instead:

```bash
uvx --from git+https://github.com/Pawangunjkar/java-incident-triage-mcp python -m java_incident_triage_mcp
```

In a JSON config, use `"args": ["--from", "git+https://github.com/Pawangunjkar/java-incident-triage-mcp", "python", "-m", "java_incident_triage_mcp"]`.

### Claude Code

```bash
claude mcp add java-triage -e TRIAGE_ALLOWED_ROOTS=/path/to/repos:/path/to/incidents -- uvx --from git+https://github.com/Pawangunjkar/java-incident-triage-mcp java-incident-triage-mcp
```

### Claude Desktop / Cursor / Antigravity

Add to `claude_desktop_config.json`, `.cursor/mcp.json`, or Antigravity MCP settings:

```json
{
  "mcpServers": {
    "java-triage": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Pawangunjkar/java-incident-triage-mcp", "java-incident-triage-mcp"],
      "env": {
        "TRIAGE_ALLOWED_ROOTS": "/path/to/your/repos;/path/to/incidents",
        "TRIAGE_APP_PACKAGES": "com.acme,org.mycorp"
      }
    }
  }
}
```

> On Windows, separate `TRIAGE_ALLOWED_ROOTS` entries with `;`. On macOS/Linux, separate them with `:`.

---

## 🛠 Tools (21 tools)

### Environment (1 tool)
- `triage_check_environment`: Check server/Python/MCP versions, `TRIAGE_ALLOWED_ROOTS`, build-tool flags, and optional `git`, `mvn`, `java`, and `javap`.

### Category 1: Parse & Group (6 tools)
- `triage_parse_stack`: Parse stack trace(s), reconstruct `... N more` frames, detect `StackOverflowError` cycles and JEP 358 NPE expressions, and rank app frames.
- `triage_scan_log`: Group exceptions across Logback/Spring Boot, Log4j2, JUL (`catalina.out`), WebLogic, WebSphere, Liberty, and JSON logs; filter by relative window and find bursts.
- `triage_compare_logs`: Compare exception groups across two logs or around a `split_at` deploy timestamp (new, >=3x grown, gone).
- `triage_thread_dump`: Analyze HotSpot, OpenJ9 javacore, and JDK 21+ JSON dumps for deadlocks, lock contention, pool saturation, virtual threads, and stuck threads across dumps.
- `triage_gc_log`: Analyze JDK 8 and JDK 9+ unified GC logs (G1, Parallel, CMS, ZGC, Shenandoah) for pause percentiles, full-GC thrashing, and post-GC heap slope.
- `triage_hs_err`: Parse and classify HotSpot `hs_err_pid*.log` crashes (native `mmap`/`malloc` OOM, `[C]` native lib, `[V]` VM, or `[J]` JIT method with `-XX:CompileCommand=exclude`).

### Category 2: Classify & Explain (3 tools + `triage://catalog` resource)
- `triage_classify`: Auto-detect evidence type, match against the 105-rule catalogue, and return up to 3 verdicts with confirm/refute checks and `appserver-mcp` hand-offs.
- `triage_explain`: Show a reference card for any rule ID (`LINK-001`), exception (`NoSuchMethodError`), OOM subtype (`Metaspace`), or DB code (`ORA-01000`, `40P01`, `1213`).
- `triage_catalog`: List all catalogue rules filterable by category (`triage://catalog` exposes the full Markdown catalogue resource).

### Category 3: Code & History (3 tools)
- `triage_map_source`: Index multi-module Java/Kotlin/Scala/Groovy sources and show code snippets (at `deployed_ref` when supplied, warning on working-tree drift).
- `triage_blame`: Run read-only `git blame --porcelain` around a target line with optional author email suppression.
- `triage_suspect_commits`: Score recent commits touching stack files (and build files on `LINK-*` clashes) by line overlap, blame, dependency edits, and whitespace penalty.

### Category 4: Classpath & Dependencies (5 tools)
- `triage_which_jar`: Find every JAR/WAR/EAR/fat-jar/classes copy of a class with Maven `pom.properties` coordinates, bytecode version, CRC, and conflict warning.
- `triage_duplicate_classes`: Group conflicting classes with differing bytes across JAR pairs (ignoring `module-info`, `package-info`, and `META-INF/versions/**`).
- `triage_member_check`: Verify in pure Python whether a method signature, JVM descriptor, or field exists in every copy of a class (with superclass/interface traversal).
- `triage_class_version`: Report bytecode major/minor versions, Java releases, and Multi-Release counts for `.class` files, JARs, or directories.
- `triage_dependency_path`: Inspect static Maven POMs (`${properties}`, parent POMs, `dependencyManagement`, BOMs) and Gradle (`gradle.lockfile`, `libs.versions.toml`, `build.gradle(.kts)`), plus opt-in `mvn dependency:tree`.

### Category 5: Incident & Report (3 tools)
- `triage_incident`: One-shot triage pipeline combining parser, catalogue, JAR inspection, source mapping, blame, and suspect commits within a 60 s budget.
- `triage_report`: Render (and optionally save under `TRIAGE_REPORT_DIR`) a redacted Markdown post-mortem from the last `triage_incident`.
- `triage_redact`: Clean sensitive strings before sharing logs or stack traces in tickets.

---

## 💬 MCP Prompts (6 prompts)

- `triage_from_stack_trace`
- `triage_linkage_error`
- `triage_out_of_memory`
- `triage_pool_exhaustion`
- `triage_startup_failure`
- `triage_regression_after_deploy`

---

## 📚 What It Knows (105 Rules across 12 Categories)

| Category | Rules | Examples |
|---|---|---|
| `linkage` | 11 | `NoSuchMethodError` (JDK 11+ & JVM descriptor styles), `Could not initialize class` / `ExceptionInInitializerError`, javax/jakarta, JEP 320, `UnsupportedClassVersionError`, classloader `ClassCastException`, `--add-opens`, SLF4J conflicts |
| `memory` | 10 | All 8 `OutOfMemoryError` subtypes, container `OOMKilled` (exit 137), Tomcat redeploy thread/`ThreadLocal` leaks |
| `concurrency` | 7 | Thread deadlocks, lock contention (`>=5` waiters), cross-dump stuck threads, `RejectedExecutionException`, `ConcurrentModificationException`, recursion cycles, WebLogic `[STUCK]` / WebSphere `WSVR0605W` |
| `database` | 30 | HikariCP/Tomcat/DBCP2/WebLogic/WebSphere pool exhaustion & leaks, Oracle `ORA-*`, PostgreSQL `SQLState`, MySQL errors, JPA/Hibernate exceptions |
| `network` | 12 | Socket read vs connect timeouts, DNS, `ConnectException`, TLS `PKIX`/disabled protocols/SAN mismatch/`handshake_failure`, `ClientAbortException`/`Broken pipe`, `Too many open files`, `BindException` |
| `spring` | 8 | `APPLICATION FAILED TO START` parser, circular beans, `NoSuchBeanDefinitionException`, `NoUniqueBeanDefinitionException`, override/DataSource/port errors, `UnexpectedRollbackException` |
| `serialization` | 8 | Jackson creator/JSR-310/unrecognized property/mismatched input/invalid format/infinite recursion, `NumberFormatException`, `DateTimeParseException` |
| `messaging` | 6 | Kafka poison pill/commit timeout/metadata timeout/record size, IBM MQ `2009`/`2035` |
| `runtime` | 4 | JEP 358 helpful NPE (and `<localN>` `-g` hint), plain NPE, Resilience4j circuit open, RestTemplate/Feign HTTP 4xx/5xx |
| `startup` | 3 | Tomcat listener failure, WebLogic `BEA-149231`/`149205`, unresolved `${...}` placeholder |
| `crash` | 4 | HotSpot `hs_err` native `mmap`/`malloc` OOM, `[C]` native library crash, `[V]` VM internal crash, `[J]` JIT crash |
| `gc` | 2 | GC leak trend (`>=5` points) & back-to-back full GC thrashing, ZGC stalls / G1 `To-space exhausted` / Shenandoah degenerated pauses |

---

## ⚙️ Configuration

| Variable | Default | Meaning |
|---|---|---|
| `TRIAGE_ALLOWED_ROOTS` | Current working directory | `os.pathsep`-separated folders (`;` Windows, `:` POSIX) the server may read |
| `TRIAGE_APP_PACKAGES` | Empty | Comma-separated first-party package prefixes (fallback: non-framework filter) |
| `TRIAGE_MAX_FILE_MB` | `256` | Maximum MB read from the tail of large evidence files |
| `TRIAGE_ALLOW_BUILD_TOOLS` | `false` | Set `true` to permit `mvn dependency:tree` execution |
| `TRIAGE_MAVEN_OFFLINE` | `true` | Pass `-o` to every `mvn` invocation |
| `TRIAGE_SHOW_EMAILS` | `false` | Show commit author emails in blame/suspect output |
| `TRIAGE_REPORT_DIR` | `~/.java-incident-triage-mcp/reports` | Output folder for `triage_report(save=True)` |
| `TRIAGE_GIT_TIMEOUT` | `30` | Timeout in seconds per `git` command |
| `TRIAGE_CACHE_DIR` | `~/.java-incident-triage-mcp/cache` | Source index cache & empty git hooks directory |
| `HOST` / `PORT` / `TRIAGE_HTTP_TOKEN` | `127.0.0.1` / `8000` / empty | HTTP mode settings; non-loopback `HOST` refuses to start without `TRIAGE_HTTP_TOKEN` |

---

## 🛡️ Safety Model

- **Read-only always:** Only writes Markdown reports under `TRIAGE_REPORT_DIR` (when `save=True`) and source-index JSON cache under `TRIAGE_CACHE_DIR`. Never modifies repositories, executes checkout/fetch/stash/config, or patches source files.
- **Allowed roots:** Every path is resolved (following symlinks) and rejected outside `TRIAGE_ALLOWED_ROOTS`. Device paths, unauthorized UNC paths, `..` traversal, and `.zip` bundles are blocked. Archives are inspected strictly in memory with a 64 MB per-entry limit and 2 GB total budget.
- **Hardened subprocesses:** Git runs with `--no-pager`, `core.fsmonitor=false`, empty `core.hooksPath`, `--no-ext-diff`, `--no-textconv`, and `GIT_TERMINAL_PROMPT=0`.
- **Build tools opt-in:** `mvn` never executes unless `TRIAGE_ALLOW_BUILD_TOOLS=true` (and defaults to `-o` offline). Gradle is never executed.
- **Mandatory redaction:** Passwords, tokens, `Authorization`/`Bearer`, JDBC `user=`/`password=` params, `AKIA...` keys, JWTs, PEM blocks, `{AES}`/`{xor}`, and Luhn card numbers are scrubbed on every tool output centrally while keeping `.java:NN` frames, `company`, and `shipping` intact.
- **Nothing leaves your machine:** Zero external network/LLM/telemetry calls.

---

## 📖 Worked Example (`triage_incident` on `NoSuchMethodError`)

```text
🧭 Incident triage — java.lang.NoSuchMethodError (1 traces, 1 distinct)

Verdict
  LINK-001  Dependency version clash (NoSuchMethodError / NoSuchFieldError)  (high)
  Code was compiled against a version of a class containing a method or field signature that is missing in the version loaded at runtime.

Evidence
  • ℹ️ Read 3 lines from pasted text (type: stack_trace)
  • NoSuchMethodError: 'com.fasterxml.jackson.databind.JsonNode com.fasterxml.jackson.databind.ObjectMapper.readTree(java.lang.String)'
  • 2 copies of ObjectMapper: orders.war!WEB-INF/lib/jackson-databind-2.15.2.jar, orders.war!WEB-INF/lib/jackson-databind-2.9.10.jar
  • member present in com.fasterxml.jackson.core:jackson-databind:2.15.2 (pom.properties); missing in com.fasterxml.jackson.core:jackson-databind:2.9.10 (pom.properties)

Root-cause frame
  com.acme.orders.OrderParser.parse(OrderParser.java:15)
  src/main/java/com/acme/orders/OrderParser.java:15
     13 |         // shifted down after refactor
     14 |         Runnable r = () -> body.trim();
   → 15 |         return mapper.readTree(body.trim());
  blame: <sha>  B. Engineer  2026-12-06  "Upgrade Jackson for CVE fix and add validation comments"

Suspect commits (since 2026-11-23, ranked by evidence, not proven)
  score  sha      date        author            summary                         why
  1.00   <sha>    2026-12-06  B. Engineer       Upgrade Jackson for CVE fix...  changes OrderParser.java near root-cause line 15; blamed on root-cause line; changes build dependency version; within last 3 days

Confirm / refute
  ✔ Confirm: Run triage_which_jar and triage_member_check on the deployed artifact/lib directory
  ✘ Refute: Only a single matching version of the library exists and its class file contains the exact descriptor.

Next
  1. Run triage_which_jar(class_name=..., search_path=...) and triage_member_check(class_name=..., member=..., search_path=...).
  2. Call triage_report(save=True) to save a Markdown post-mortem of this incident.

Live evidence (appserver-mcp)
  • appserver_list_deployments(target=...)
```

---

## ⚠️ Limitations

- **Offline only:** Cannot inspect runtime heap contents, dynamic proxies created at runtime, or live connection pool gauges directly (`appserver-mcp` covers live JVMs).
- **No `.hprof` heap dump parsing:** Use Eclipse MAT or `appserver-mcp`'s `jvm_class_histogram` for heap dominators.
- **Gradle static only:** Never runs Gradle daemons; transitive Gradle conflicts require running `gradle dependencyInsight --dependency <artifact>` locally.
- **Maven BOMs:** Imported BOMs stored only in remote Maven repositories cannot be expanded offline unless the POM lives inside the scanned repository (or `TRIAGE_ALLOW_BUILD_TOOLS=true`).
