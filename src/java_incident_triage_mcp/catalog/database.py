"""
Database connection-pool exhaustion, Oracle ORA-, PostgreSQL SQLState, MySQL/MariaDB,
and JPA/Hibernate rules.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from typing import Optional

from java_incident_triage_mcp.catalog import (
    Match,
    Rule,
    Signals,
    find_exception_match,
    quote_evidence,
)

# Pool patterns
_HIKARI_TIMEOUT_RE = re.compile(
    r"Connection is not available,\s*request timed out after\s+(\d+)ms(?:\s*\(total=(\d+),\s*active=(\d+),\s*idle=(\d+),\s*waiting=(\d+)\))?",
    re.IGNORECASE,
)
_HIKARI_LEAK_RE = re.compile(r"Apparent connection leak detected", re.IGNORECASE)
_TOMCAT_POOL_RE = re.compile(r"Timeout:\s*Pool empty\.\s*Unable to fetch a connection in\s+(\d+)\s+seconds", re.IGNORECASE)
_DBCP2_RE = re.compile(r"Cannot get a connection,\s*pool error Timeout waiting for idle object", re.IGNORECASE)
_WLS_POOL_RE = re.compile(r"(?:PoolLimitSQLException|No resources currently available in pool)", re.IGNORECASE)
_WAS_POOL_RE = re.compile(r"\bJ2CA0045E\b")

# Oracle patterns
_ORA_RE_CACHE = {code: re.compile(rf"\b{code}\b") for code in ("ORA-00060", "ORA-01000", "ORA-00054", "ORA-01555", "ORA-04068", "ORA-17008")}
_ORA_LISTENER_RE = re.compile(r"\b(ORA-12516|ORA-12519|ORA-12520)\b")

# PostgreSQL SQLState codes (scoped to PSQLException/SQLException/SQLState context to avoid random number matches)
_PG_CTX_RE = re.compile(r"(?:PSQLException|SQLException|SQLState|org\.postgresql)", re.IGNORECASE)
_MYSQL_ERR_CTX_RE = re.compile(r"(?:MySQL|MariaDB|SQLSyntaxErrorException|MySQLTransactionRollbackException|SQLException|Communications link failure|com\.mysql\.|org\.mariadb\.)", re.IGNORECASE)


def _find_line(raw: str, regex: re.Pattern[str]) -> Optional[str]:
    for ln in raw.splitlines():
        if regex.search(ln):
            return ln.strip()
    return None


def _match_hikari_timeout(sig: Signals) -> Optional[Match]:
    m = _HIKARI_TIMEOUT_RE.search(sig.raw_text)
    if not m:
        return None
    line = _find_line(sig.raw_text, _HIKARI_TIMEOUT_RE) or m.group(0)
    extra: dict[str, object] = {"timeout_ms": int(m.group(1))}
    if m.group(2) is not None:
        extra.update({"total": int(m.group(2)), "active": int(m.group(3)), "idle": int(m.group(4)), "waiting": int(m.group(5))})
    return Match(confidence="high", evidence=quote_evidence(line), extracted=extra, depth=0)


def _match_hikari_leak(sig: Signals) -> Optional[Match]:
    if not _HIKARI_LEAK_RE.search(sig.raw_text):
        return None
    line = _find_line(sig.raw_text, _HIKARI_LEAK_RE) or "Apparent connection leak detected"
    return Match(confidence="high", evidence=quote_evidence(line), depth=0)


def _match_regex_rule(regex: re.Pattern[str], conf: str = "high") -> callable:
    def _fn(sig: Signals) -> Optional[Match]:
        m = regex.search(sig.raw_text)
        if not m:
            return None
        line = _find_line(sig.raw_text, regex) or m.group(0)
        return Match(confidence=conf, evidence=quote_evidence(line), extracted={"match": m.group(0)}, depth=0)

    return _fn


def _match_pg_state(sqlstate: str, extra_msg_pat: Optional[re.Pattern[str]] = None) -> callable:
    state_re = re.compile(rf"(?:SQLState[:=\s\[]+|state[:=\s]+|\b){re.escape(sqlstate)}\b")

    def _fn(sig: Signals) -> Optional[Match]:
        if not _PG_CTX_RE.search(sig.raw_text):
            return None
        m = state_re.search(sig.raw_text)
        if not m:
            return None
        line = _find_line(sig.raw_text, state_re) or m.group(0)
        extra: dict[str, object] = {"sql_code": sqlstate}
        if extra_msg_pat:
            em = extra_msg_pat.search(sig.raw_text)
            if em:
                extra["constraint"] = em.group(1)
        return Match(confidence="high", evidence=quote_evidence(line), extracted=extra, depth=0)

    return _fn


def _match_mysql(code_re: re.Pattern[str], msg_re: re.Pattern[str], code_label: str) -> callable:
    def _fn(sig: Signals) -> Optional[Match]:
        if not _MYSQL_ERR_CTX_RE.search(sig.raw_text):
            return None
        m = msg_re.search(sig.raw_text) or code_re.search(sig.raw_text)
        if not m:
            return None
        line = _find_line(sig.raw_text, msg_re) or _find_line(sig.raw_text, code_re) or m.group(0)
        return Match(confidence="high", evidence=quote_evidence(line), extracted={"sql_code": code_label}, depth=0)

    return _fn


def _match_jpa_exc(suffixes: tuple[str, ...], msg_pat: Optional[re.Pattern[str]] = None) -> callable:
    def _fn(sig: Signals) -> Optional[Match]:
        hit = find_exception_match(sig, suffixes, msg_pat)
        if not hit:
            return None
        depth, link, _ = hit
        return Match(confidence="high", evidence=quote_evidence(f"{link.exc_class}: {link.message}"), depth=depth)

    return _fn


def _match_tx_required(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("TransactionRequiredException",))
    if hit:
        return Match(confidence="high", evidence=quote_evidence(f"{hit[1].exc_class}: {hit[1].message}"), depth=hit[0])
    re_no_em = re.compile(r"No EntityManager with actual transaction available", re.IGNORECASE)
    if re_no_em.search(sig.raw_text):
        return Match(confidence="high", evidence=quote_evidence(_find_line(sig.raw_text, re_no_em) or ""), depth=0)
    return None


RULES: tuple[Rule, ...] = (
    # Connection Pools
    Rule(
        id="DB-001",
        title="HikariCP connection pool exhausted",
        category="database",
        match=_match_hikari_timeout,
        explanation="All HikariCP connections were active or leaking when a caller waited past `connectionTimeout`.",
        confirm=("Inspect the extracted `total/active/idle/waiting` counts and take a thread dump to see what queries active threads hold.",),
        refute=("DB unreachable (check ConnectException/ORA-12516 instead).",),
        next_steps=("Check for slow SQL, missing indexes, or transaction scopes wrapping remote HTTP calls.",),
        tools=("triage_thread_dump", "triage_map_source"),
        live=("appserver_datasources", "jvm_thread_dump"),
        signature_hint="HikariCP: Connection is not available, request timed out after Nms",
        aliases=("HikariPool", "DB-001"),
    ),
    Rule(
        id="DB-002",
        title="HikariCP connection leak detected",
        category="database",
        match=_match_hikari_leak,
        explanation="A borrowed connection was held longer than `leakDetectionThreshold` without being closed or returned to HikariCP.",
        confirm=("Inspect the stack trace logged directly below `Apparent connection leak detected` — that is the exact borrower.",),
        refute=("Intentional long batch query exceeding a low leak threshold.",),
        next_steps=("Run triage_map_source on the borrower frame and ensure connections/DataSourceUtils are closed in `try-with-resources`.",),
        tools=("triage_map_source",),
        live=("appserver_datasources",),
        signature_hint="Apparent connection leak detected",
        aliases=("Apparent connection leak", "DB-002"),
    ),
    Rule(
        id="DB-003",
        title="Tomcat JDBC pool exhausted",
        category="database",
        match=_match_regex_rule(_TOMCAT_POOL_RE),
        explanation="Tomcat JDBC Pool ran out of idle connections and timed out waiting for one to be returned.",
        confirm=("Check `maxActive`, active DB sessions, and slow queries.",),
        refute=("Underlying network refusal rather than pool saturation.",),
        next_steps=("Analyze a thread dump to find where connections are held and inspect datasource settings.",),
        tools=("triage_thread_dump",),
        live=("appserver_datasources", "jvm_thread_dump"),
        signature_hint="Timeout: Pool empty. Unable to fetch a connection in N seconds",
        aliases=("Pool empty", "DB-003"),
    ),
    Rule(
        id="DB-004",
        title="Commons DBCP2 pool exhausted",
        category="database",
        match=_match_regex_rule(_DBCP2_RE),
        explanation="Commons DBCP2 timed out waiting for an idle connection because all pooled connections are checked out.",
        confirm=("Check active transactions and unclosed `Connection` handles.",),
        refute=("Database refused new sockets rather than pool saturation.",),
        next_steps=("Inspect thread dump for stuck JDBC threads and verify datasource limits.",),
        tools=("triage_thread_dump",),
        live=("appserver_datasources", "jvm_thread_dump"),
        signature_hint="Cannot get a connection, pool error Timeout waiting for idle object",
        aliases=("Timeout waiting for idle object", "DB-004"),
    ),
    Rule(
        id="DB-005",
        title="WebLogic JDBC pool exhausted (PoolLimitSQLException)",
        category="database",
        match=_match_regex_rule(_WLS_POOL_RE),
        explanation="WebLogic JDBC connection pool reached `MaxCapacity` and refused additional connection requests.",
        confirm=("Check WebLogic datasource monitoring and thread dump.",),
        refute=("Transient DB listener error.",),
        next_steps=("Inspect WebLogic datasource pool capacities and JDBC caller stacks.",),
        tools=("triage_thread_dump",),
        live=("appserver_datasources", "jvm_thread_dump"),
        signature_hint="PoolLimitSQLException / No resources currently available in pool",
        aliases=("PoolLimitSQLException", "DB-005"),
    ),
    Rule(
        id="DB-006",
        title="WebSphere J2CA connection pool exhausted (J2CA0045E)",
        category="database",
        match=_match_regex_rule(_WAS_POOL_RE),
        explanation="WebSphere J2C connection manager timed out waiting for a free connection (`J2CA0045E`).",
        confirm=("Check `SystemOut.log` for J2CA0045E pool name and thread dump waiters.",),
        refute=("Authentication error at DB.",),
        next_steps=("Review WebSphere datasource `maxConnections` and check for unclosed JDBC connections.",),
        tools=("triage_thread_dump",),
        live=("appserver_datasources", "jvm_thread_dump"),
        signature_hint="J2CA0045E",
        aliases=("J2CA0045E", "DB-006"),
    ),
    # Oracle
    Rule(
        id="DB-010",
        title="Oracle deadlock (ORA-00060)",
        category="database",
        match=_match_regex_rule(_ORA_RE_CACHE["ORA-00060"]),
        explanation="Oracle detected a row/resource deadlock across concurrent SQL transactions and rolled back one statement.",
        confirm=("Inspect the SQL in the stack's DAO method and Oracle trace file.",),
        refute=("Single-row lock wait timeout.",),
        next_steps=("Enforce consistent update ordering across entities or add retry on transient deadlock.",),
        tools=("triage_map_source",),
        live=("appserver_search_log",),
        signature_hint="ORA-00060",
        aliases=("ORA-00060", "DB-010"),
    ),
    Rule(
        id="DB-011",
        title="Oracle maximum open cursors exceeded (ORA-01000)",
        category="database",
        match=_match_regex_rule(_ORA_RE_CACHE["ORA-01000"]),
        explanation="A pooled session exhausted Oracle's `OPEN_CURSORS` limit due to leaked `Statement`/`PreparedStatement`/`ResultSet` objects.",
        confirm=("Check DAO/JDBC code along the stack for unclosed `PreparedStatement` or `ResultSet` handles.",),
        refute=("Statement cache size in pool config intentionally larger than Oracle `OPEN_CURSORS`.",),
        next_steps=("Close `Statement`/`ResultSet` in `try-with-resources` or trim pool statement cache size.",),
        tools=("triage_map_source",),
        live=("appserver_datasources",),
        signature_hint="ORA-01000",
        aliases=("ORA-01000", "DB-011"),
    ),
    Rule(
        id="DB-012",
        title="Oracle listener could not allocate handler / process limit (ORA-12516/12519/12520)",
        category="database",
        match=_match_regex_rule(_ORA_LISTENER_RE),
        explanation="Oracle database `PROCESSES` or `SESSIONS` limit is saturated (or total pool `maximumPoolSize` across all app instances exceeds DB capacity).",
        confirm=("Sum `maximumPoolSize` x instance count against Oracle `V$RESOURCE_LIMIT`.",),
        refute=("Host firewall blocking port 1521.",),
        next_steps=("Cap connection pool sizes across app nodes or raise Oracle `PROCESSES`/`SESSIONS`.",),
        tools=("triage_scan_log",),
        live=("appserver_datasources",),
        signature_hint="ORA-12516 / ORA-12519 / ORA-12520",
        aliases=("ORA-12516", "ORA-12519", "ORA-12520", "DB-012"),
    ),
    Rule(
        id="DB-013",
        title="Oracle resource busy with NOWAIT (ORA-00054)",
        category="database",
        match=_match_regex_rule(_ORA_RE_CACHE["ORA-00054"]),
        explanation="A `SELECT ... FOR UPDATE NOWAIT` or DDL operation encountered a row/table lock held by another session.",
        confirm=("Check the DAO query for `NOWAIT` or concurrent batch DDL.",),
        refute=("Wait deadlock.",),
        next_steps=("Switch `NOWAIT` to `WAIT N` or add backoff retry.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="ORA-00054",
        aliases=("ORA-00054", "DB-013"),
    ),
    Rule(
        id="DB-014",
        title="Oracle snapshot too old (ORA-01555)",
        category="database",
        match=_match_regex_rule(_ORA_RE_CACHE["ORA-01555"]),
        explanation="A long-running query needed older undo data that Oracle already overwrote because `UNDO_RETENTION` or undo tablespace was too small.",
        confirm=("Check duration of the failing batch query.",),
        refute=("Row lock issue.",),
        next_steps=("Tune/paginate the long query or increase Oracle `UNDO_RETENTION` / undo tablespace.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="ORA-01555",
        aliases=("ORA-01555", "DB-014"),
    ),
    Rule(
        id="DB-015",
        title="Oracle PL/SQL package state discarded (ORA-04068)",
        category="database",
        match=_match_regex_rule(_ORA_RE_CACHE["ORA-04068"]),
        explanation="A stateful PL/SQL package was recompiled while pooled JVM connections still held cached package state.",
        confirm=("Check whether a DB package deployment coincided with the error.",),
        refute=("Connection closed.",),
        next_steps=("Flush/recycle connection pools after PL/SQL deployments or make packages stateless (`SERIALLY_REUSABLE`).",),
        tools=("triage_scan_log",),
        live=("appserver_datasources",),
        signature_hint="ORA-04068",
        aliases=("ORA-04068", "DB-015"),
    ),
    Rule(
        id="DB-016",
        title="Oracle closed connection (ORA-17008)",
        category="database",
        match=_match_regex_rule(re.compile(r"\bORA-17008\b|oracle\.jdbc[^\n]*Closed Connection")),
        explanation="A pooled connection died (idle timeout, firewall, or DB restart) and was handed out without liveness validation.",
        confirm=("Check pool `maxLifetime` / validation query configuration.",),
        refute=("Caller explicitly closed the connection twice in code.",),
        next_steps=("Enable connection validation on borrow or set pool `maxLifetime` below DB/firewall idle timeout.",),
        tools=("triage_map_source",),
        live=("appserver_datasources",),
        signature_hint="ORA-17008 / Oracle Closed Connection",
        aliases=("ORA-17008", "Closed Connection", "DB-016"),
    ),
    # PostgreSQL
    Rule(
        id="DB-020",
        title="PostgreSQL deadlock detected (SQLState 40P01)",
        category="database",
        match=_match_pg_state("40P01"),
        explanation="PostgreSQL aborted a transaction because two sessions waited on locks held by each other.",
        confirm=("Inspect lock ordering in the failing service/repository methods.",),
        refute=("Non-deadlock lock timeout.",),
        next_steps=("Ensure consistent row update ordering or retry idempotent transactions on 40P01.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="PSQLException / SQLException with SQLState 40P01",
        aliases=("40P01", "DB-020"),
    ),
    Rule(
        id="DB-021",
        title="PostgreSQL serialization failure (SQLState 40001)",
        category="database",
        match=_match_pg_state("40001"),
        explanation="Concurrent `SERIALIZABLE` or `REPEATABLE READ` transactions conflicted and PostgreSQL requires the application to retry.",
        confirm=("Check transaction isolation level on the repository/service.",),
        refute=("Deadlock (40P01).",),
        next_steps=("Wrap the operation in a retry loop for SQLState `40001`.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="PSQLException / SQLException with SQLState 40001",
        aliases=("40001", "DB-021"),
    ),
    Rule(
        id="DB-022",
        title="PostgreSQL too many connections (SQLState 53300)",
        category="database",
        match=_match_pg_state("53300"),
        explanation="PostgreSQL `max_connections` has been exhausted across all clients and application instances.",
        confirm=("Compare total pool `maximumPoolSize` across pods/nodes against Postgres `max_connections`.",),
        refute=("Local client pool limit reached first.",),
        next_steps=("Lower per-instance pool size, introduce PgBouncer, or raise `max_connections`.",),
        tools=("triage_scan_log",),
        live=("appserver_datasources",),
        signature_hint="PSQLException / SQLException with SQLState 53300",
        aliases=("53300", "DB-022"),
    ),
    Rule(
        id="DB-023",
        title="PostgreSQL query canceled / statement timeout (SQLState 57014)",
        category="database",
        match=_match_pg_state("57014"),
        explanation="PostgreSQL canceled the query because it exceeded `statement_timeout` (or was canceled by client).",
        confirm=("Check slow SQL execution plan at the repository line.",),
        refute=("Connection drop.",),
        next_steps=("Inspect query/indexes at the root-cause DAO frame via triage_map_source.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="PSQLException / SQLException with SQLState 57014",
        aliases=("57014", "DB-023"),
    ),
    Rule(
        id="DB-024",
        title="PostgreSQL lock not available (SQLState 55P03)",
        category="database",
        match=_match_pg_state("55P03"),
        explanation="A `NOWAIT` query or `lock_timeout` expired because another transaction held the target row/table lock.",
        confirm=("Check concurrent job or `FOR UPDATE NOWAIT` query.",),
        refute=("Deadlock (40P01).",),
        next_steps=("Inspect the locking query and retry or widen `lock_timeout`.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="PSQLException / SQLException with SQLState 55P03",
        aliases=("55P03", "DB-024"),
    ),
    Rule(
        id="DB-025",
        title="PostgreSQL unique constraint violation (SQLState 23505)",
        category="database",
        match=_match_pg_state("23505", re.compile(r'unique constraint\s+"([^"]+)"', re.IGNORECASE)),
        explanation="An INSERT/UPDATE violated a unique index or primary key constraint in PostgreSQL.",
        confirm=("Check duplicate request handling or race conditions in idempotency keys.",),
        refute=("Deadlock or connection failure.",),
        next_steps=("Inspect constraint name and handle conflict (`ON CONFLICT` / idempotent check) in code.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="PSQLException / SQLException with SQLState 23505",
        aliases=("23505", "DB-025"),
    ),
    # MySQL / MariaDB
    Rule(
        id="DB-030",
        title="MySQL / MariaDB deadlock (error 1213)",
        category="database",
        match=_match_mysql(re.compile(r"\b1213\b"), re.compile(r"Deadlock found when trying to get lock", re.IGNORECASE), "1213"),
        explanation="InnoDB detected a transaction deadlock (MySQL error 1213) and rolled back the transaction.",
        confirm=("Inspect lock ordering and `SHOW ENGINE INNODB STATUS`.",),
        refute=("Lock wait timeout (1205).",),
        next_steps=("Order updates consistently and add transaction retry on deadlock.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="MySQL/MariaDB error 1213 / Deadlock found when trying to get lock",
        aliases=("1213", "DB-030"),
    ),
    Rule(
        id="DB-031",
        title="MySQL / MariaDB lock wait timeout (error 1205)",
        category="database",
        match=_match_mysql(re.compile(r"\b1205\b"), re.compile(r"Lock wait timeout exceeded", re.IGNORECASE), "1205"),
        explanation="An InnoDB transaction waited longer than `innodb_lock_wait_timeout` for a row lock held by another long transaction.",
        confirm=("Check long-running uncommitted transactions holding row locks.",),
        refute=("Cycle deadlock (1213).",),
        next_steps=("Shorten transaction boundaries and avoid external network calls inside `@Transactional`.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="MySQL/MariaDB error 1205 / Lock wait timeout exceeded",
        aliases=("1205", "DB-031"),
    ),
    Rule(
        id="DB-032",
        title="MySQL / MariaDB too many connections (error 1040)",
        category="database",
        match=_match_mysql(re.compile(r"\b1040\b"), re.compile(r"Too many connections", re.IGNORECASE), "1040"),
        explanation="MySQL reached its `max_connections` cap across all connected clients.",
        confirm=("Compare aggregate pool sizes across instances to MySQL `max_connections`.",),
        refute=("Single-pool exhaustion (DB-001).",),
        next_steps=("Reduce per-node `maximumPoolSize` or increase MySQL `max_connections`.",),
        tools=("triage_scan_log",),
        live=("appserver_datasources",),
        signature_hint="MySQL/MariaDB error 1040 / Too many connections",
        aliases=("1040", "DB-032"),
    ),
    Rule(
        id="DB-033",
        title="MySQL Communications link failure / stale idle connection",
        category="database",
        match=_match_mysql(
            re.compile(r"Communications link failure", re.IGNORECASE),
            re.compile(r"The last packet successfully received from the server was \d+ milliseconds ago", re.IGNORECASE),
            "Communications link failure",
        ),
        explanation="MySQL (`wait_timeout`) or a firewall dropped an idle pooled connection before the pool evicted it.",
        confirm=("Compare the elapsed milliseconds reported with pool `maxLifetime` and MySQL `wait_timeout`.",),
        refute=("Database process crashed or hostname unreachable (check ConnectException).",),
        next_steps=("Set pool `maxLifetime` comfortably below MySQL `wait_timeout` and firewall idle timeout.",),
        tools=("triage_map_source",),
        live=("appserver_datasources",),
        signature_hint="Communications link failure / last packet successfully received ... milliseconds ago",
        aliases=("Communications link failure", "DB-033"),
    ),
    # JPA / Hibernate
    Rule(
        id="DB-040",
        title="Hibernate LazyInitializationException (no Session)",
        category="database",
        match=_match_jpa_exc(("LazyInitializationException",)),
        explanation="Code accessed an uninitialized lazy association or proxy outside an active Hibernate `Session` / `@Transactional` boundary.",
        confirm=("Inspect the getter/mapper frame in `triage_map_source`.",),
        refute=("Active transaction still open.",),
        next_steps=("Fetch the association eagerly in the query (`JOIN FETCH` / `@EntityGraph`) or project to a DTO inside the transaction.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="LazyInitializationException: could not initialize proxy - no Session",
        aliases=("LazyInitializationException", "DB-040"),
    ),
    Rule(
        id="DB-041",
        title="JPA / Hibernate optimistic locking conflict",
        category="database",
        match=_match_jpa_exc(("OptimisticLockException", "OptimisticLockingFailureException", "ObjectOptimisticLockingFailureException", "StaleObjectStateException")),
        explanation="Two concurrent transactions read the same entity `@Version`, and the second update failed because the row was updated or deleted first.",
        confirm=("Inspect `@Version` column and concurrent writers in logs.",),
        refute=("Database row lock wait.",),
        next_steps=("Retry idempotent updates on optimistic lock failure or review concurrent workflow ordering.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="OptimisticLockException / StaleObjectStateException",
        aliases=("OptimisticLockException", "StaleObjectStateException", "DB-041"),
    ),
    Rule(
        id="DB-042",
        title="Hibernate MultipleBagFetchException",
        category="database",
        match=_match_jpa_exc(("MultipleBagFetchException",)),
        explanation="A query `JOIN FETCH`ed two or more `List` (`Bag`) collections simultaneously, which produces an unsafe Cartesian product in Hibernate.",
        confirm=("Inspect the JPQL/HQL query or `@EntityGraph` at the failing repository method.",),
        refute=("Set collections (`Set<...>`) already used.",),
        next_steps=("Split into two queries, use `@OrderColumn`, or switch `List` collections to `Set`.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="MultipleBagFetchException",
        aliases=("MultipleBagFetchException", "DB-042"),
    ),
    Rule(
        id="DB-043",
        title="Hibernate detached entity passed to persist (PersistentObjectException)",
        category="database",
        match=_match_jpa_exc(("PersistentObjectException",)),
        explanation="`EntityManager.persist()` was called on an entity that already has a generated ID / exists in detached state instead of using `merge()` or re-loading.",
        confirm=("Check whether an ID was pre-populated before calling `persist`/`save`.",),
        refute=("Entity is genuinely new with null ID.",),
        next_steps=("Use `merge()` for updates or leave generated `@Id` null for inserts.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="PersistentObjectException: detached entity passed to persist",
        aliases=("PersistentObjectException", "DB-043"),
    ),
    Rule(
        id="DB-044",
        title="Unsaved transient entity reference (TransientObjectException / TransientPropertyValueException)",
        category="database",
        match=_match_jpa_exc(("TransientObjectException", "TransientPropertyValueException")),
        explanation="An entity references a newly created child/parent entity that has not been persisted yet and has no `CascadeType.PERSIST`.",
        confirm=("Check the property name reported in the exception message.",),
        refute=("Child entity already has a managed reference.",),
        next_steps=("Persist/fetch the referenced entity first or add appropriate `cascade` on the association.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="TransientObjectException / TransientPropertyValueException",
        aliases=("TransientObjectException", "TransientPropertyValueException", "DB-044"),
    ),
    Rule(
        id="DB-045",
        title="Query returned more than one row (NonUniqueResultException)",
        category="database",
        match=_match_jpa_exc(("NonUniqueResultException", "IncorrectResultSizeDataAccessException")),
        explanation="A query expecting a single result matched multiple rows in the database.",
        confirm=("Run the query filters against the target table to inspect duplicate rows.",),
        refute=("Method return type changed to `List`.",),
        next_steps=("Tighten query predicates / unique constraints or return a collection.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="NonUniqueResultException",
        aliases=("NonUniqueResultException", "DB-045"),
    ),
    Rule(
        id="DB-046",
        title="Transaction required (TransactionRequiredException / No EntityManager with actual transaction)",
        category="database",
        match=_match_tx_required,
        explanation=(
            "A modifying JPA operation (`UPDATE`/`DELETE`/`flush`/`persist`) executed without an active transaction. "
            "Check that `@Transactional` (Spring, non-`readOnly`) wraps the service call (and note: `@Transactional` self-invocation via `this` bypasses the Spring proxy)."
        ),
        confirm=("Check `@Transactional` presence and readOnly setting at the service entry point.",),
        refute=("Transaction already active on caller thread.",),
        next_steps=("Add `@Transactional` on the public service boundary; also check for internal `this.method()` self-invocation.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="TransactionRequiredException / No EntityManager with actual transaction available",
        aliases=("TransactionRequiredException", "DB-046"),
    ),
)
