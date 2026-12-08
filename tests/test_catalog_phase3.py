"""
Phase 3 tests (items 1-2): positive fixtures for every rule, meta-test for full rule coverage,
negative classification guards, Category 2 tools, and `triage://catalog` resource.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from java_incident_triage_mcp import server  # noqa: E402
from java_incident_triage_mcp.catalog import (  # noqa: E402
    Signals,
    get_rules,
    match_rules,
    render_catalog_markdown,
)
from java_incident_triage_mcp.catalog.linkage import parse_linkage_target  # noqa: E402
from java_incident_triage_mcp.context import Settings  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"

POSITIVE_FIXTURES: dict[str, str] = {
    # Linkage
    "LINK-001": "java.lang.NoSuchMethodError: 'com.fasterxml.jackson.databind.JsonNode com.fasterxml.jackson.databind.ObjectMapper.readTree(java.lang.String)'\n\tat com.acme.OrderParser.parse(OrderParser.java:42)",
    "LINK-002": "java.lang.ExceptionInInitializerError\n\tat com.acme.Config.<clinit>(Config.java:10)\njava.lang.NoClassDefFoundError: Could not initialize class com.acme.Config\n\tat com.acme.App.run(App.java:20)",
    "LINK-003": "java.lang.NoClassDefFoundError: javax/servlet/http/HttpServletRequest\n\tat org.springframework.boot.SpringApplication.run(SpringApplication.java:311)\n\tat jakarta.servlet.http.HttpServlet.service(HttpServlet.java:590)",
    "LINK-004": "java.lang.NoClassDefFoundError: javax/xml/bind/JAXBException\n\tat com.acme.xml.XmlMapper.parse(XmlMapper.java:18)",
    "LINK-005": "java.lang.ClassNotFoundException: com.acme.missing.Helper\n\tat java.base/java.net.URLClassLoader.findClass(URLClassLoader.java:445)",
    "LINK-006": "java.lang.UnsupportedClassVersionError: com/acme/Main has been compiled by a more recent version of the Java Runtime (class file version 65.0), this version of the Java Runtime only recognizes class file versions up to 61.0",
    "LINK-007": "java.lang.AbstractMethodError: Receiver class com.acme.OldDriver does not define or inherit an implementation of the resolved method 'abstract java.sql.ShardingKeyBuilder createShardingKeyBuilder()'",
    "LINK-008": "java.lang.ClassCastException: class com.acme.dto.OrderEvent cannot be cast to class com.acme.dto.OrderEvent (com.acme.dto.OrderEvent is in unnamed module of loader RestartClassLoader; com.acme.dto.OrderEvent is in unnamed module of loader AppClassLoader)",
    "LINK-009": 'java.lang.LinkageError: loader constraint violation: when resolving method "void com.acme.Svc.send(javax.xml.namespace.QName)" the class loader has different Class objects',
    "LINK-010": 'java.lang.reflect.InaccessibleObjectException: Unable to make field private final byte[] java.lang.String.value accessible: module java.base does not "opens java.lang" to unnamed module @4c1909a3',
    "LINK-011": "SLF4J: Class path contains multiple SLF4J bindings.",
    # Memory & GC
    "MEM-001": "java.lang.OutOfMemoryError: Java heap space\n\tat com.acme.Cache.put(Cache.java:22)",
    "MEM-002": "java.lang.OutOfMemoryError: GC overhead limit exceeded\n\tat java.base/java.util.Arrays.copyOf(Arrays.java:3512)",
    "MEM-003": "java.lang.OutOfMemoryError: Metaspace\n\tat java.lang.ClassLoader.defineClass1(Native Method)",
    "MEM-004": "java.lang.OutOfMemoryError: Compressed class space\n\tat java.lang.ClassLoader.defineClass1(Native Method)",
    "MEM-005": "java.lang.OutOfMemoryError: Cannot reserve 1048576 bytes of direct buffer memory (allocated: 536870912, limit: 536870912)",
    "MEM-006": "java.lang.OutOfMemoryError: unable to create new native thread\n\tat java.base/java.lang.Thread.start0(Native Method)",
    "MEM-007": "java.lang.OutOfMemoryError: Requested array size exceeds VM limit\n\tat com.acme.Buffer.alloc(Buffer.java:14)",
    "MEM-008": "java.lang.OutOfMemoryError: Map failed\n\tat java.base/sun.nio.ch.FileChannelImpl.map0(Native Method)",
    "MEM-009": "kernel: Out of memory: Killed process 4211 (java) total-vm:4194304kB (OOMKilled, exit code 137)",
    "MEM-010": "WARNING: The web application [orders] appears to have started a thread named [worker-1] but has failed to stop it. OutOfMemoryError: Metaspace",
    "GC-001": (FIXTURES / "gc" / "jdk17_g1_leak.log").read_text(encoding="utf-8"),
    "GC-002": (FIXTURES / "gc" / "jdk21_zgc_stalls.log").read_text(encoding="utf-8"),
    # Concurrency
    "CONC-001": (FIXTURES / "threaddumps" / "hotspot_deadlock.txt").read_text(encoding="utf-8"),
    "CONC-002": (FIXTURES / "threaddumps" / "hotspot_contention_40.txt").read_text(encoding="utf-8"),
    "CONC-003": (FIXTURES / "threaddumps" / "hotspot_stuck_3dumps.txt").read_text(encoding="utf-8"),
    "CONC-004": "java.util.concurrent.RejectedExecutionException: Task java.util.concurrent.FutureTask@1234 rejected from ThreadPoolExecutor (pool size = 8, active threads = 8)",
    "CONC-005": "java.util.ConcurrentModificationException\n\tat java.base/java.util.ArrayList$Itr.checkForComodification(ArrayList.java:1013)\n\tat com.acme.OrderService.prune(OrderService.java:77)",
    "CONC-006": (FIXTURES / "stacks" / "stackoverflow_cycle.txt").read_text(encoding="utf-8"),
    "CONC-007": "[12/7/26 10:15:30:123 IST] 0000004a ThreadMonitor W WSVR0605W: Thread \"WebContainer : 14\" has been active for 672103 milliseconds and may be hung.",
    # Database
    "DB-001": "java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available, request timed out after 30000ms (total=20, active=20, idle=0, waiting=14).",
    "DB-002": "WARN com.zaxxer.hikari.pool.ProxyLeakTask - Connection leak detection triggered, Apparent connection leak detected\njava.lang.Exception: Apparent connection leak detected\n\tat com.acme.repo.OrderRepo.findAll(OrderRepo.java:31)",
    "DB-003": "org.apache.tomcat.jdbc.pool.PoolExhaustedException: Timeout: Pool empty. Unable to fetch a connection in 30 seconds, none available[size:50; busy:50;].",
    "DB-004": "java.sql.SQLException: Cannot get a connection, pool error Timeout waiting for idle object",
    "DB-005": "weblogic.jdbc.extensions.PoolLimitSQLException: No resources currently available in pool OrdersDS to allocate to applications",
    "DB-006": "com.ibm.websphere.ce.cm.ConnectionWaitTimeoutException: J2CA0045E: Connection not available while invoking method createOrWaitForConnection for resource jdbc/OrdersDS",
    "DB-010": "java.sql.SQLException: ORA-00060: deadlock detected while waiting for resource",
    "DB-011": "java.sql.SQLException: ORA-01000: maximum open cursors exceeded",
    "DB-012": "java.sql.SQLException: ORA-12516: TNS:listener could not find available handler with matching protocol stack",
    "DB-013": "java.sql.SQLException: ORA-00054: resource busy and acquire with NOWAIT specified",
    "DB-014": "java.sql.SQLException: ORA-01555: snapshot too old: rollback segment number 9 too small",
    "DB-015": "java.sql.SQLException: ORA-04068: existing state of packages has been discarded",
    "DB-016": "java.sql.SQLRecoverableException: ORA-17008: Closed Connection",
    "DB-020": "org.postgresql.util.PSQLException: ERROR: deadlock detected (SQLState 40P01)",
    "DB-021": "org.postgresql.util.PSQLException: ERROR: could not serialize access due to concurrent update (SQLState 40001)",
    "DB-022": "org.postgresql.util.PSQLException: FATAL: sorry, too many clients already (SQLState 53300)",
    "DB-023": "org.postgresql.util.PSQLException: ERROR: canceling statement due to statement timeout (SQLState 57014)",
    "DB-024": "org.postgresql.util.PSQLException: ERROR: could not obtain lock on row (SQLState 55P03)",
    "DB-025": 'org.postgresql.util.PSQLException: ERROR: duplicate key value violates unique constraint "uk_orders_ref" (SQLState 23505)',
    "DB-030": "com.mysql.cj.jdbc.exceptions.MySQLTransactionRollbackException: Deadlock found when trying to get lock (1213)",
    "DB-031": "com.mysql.cj.jdbc.exceptions.MySQLTransactionRollbackException: Lock wait timeout exceeded; try restarting transaction (1205)",
    "DB-032": "java.sql.SQLException: MySQL server error 1040 Too many connections",
    "DB-033": "com.mysql.cj.jdbc.exceptions.CommunicationsException: Communications link failure\nThe last packet successfully received from the server was 28800000 milliseconds ago.",
    "DB-040": "org.hibernate.LazyInitializationException: could not initialize proxy [com.acme.Customer#1] - no Session\n\tat com.acme.dto.Mapper.toDto(Mapper.java:18)",
    "DB-041": "jakarta.persistence.OptimisticLockException: Row was updated or deleted by another transaction\n\tat com.acme.OrderService.save(OrderService.java:44)",
    "DB-042": "org.hibernate.loader.MultipleBagFetchException: cannot simultaneously fetch multiple bags",
    "DB-043": "org.hibernate.PersistentObjectException: detached entity passed to persist: com.acme.Order",
    "DB-044": "org.hibernate.TransientPropertyValueException: object references an unsaved transient instance - save the transient instance before flushing",
    "DB-045": "jakarta.persistence.NonUniqueResultException: query did not return a unique result: 2",
    "DB-046": "jakarta.persistence.TransactionRequiredException: No EntityManager with actual transaction available for current thread",
    # Network
    "NET-001": "java.net.SocketTimeoutException: Read timed out\n\tat java.net.SocketInputStream.socketRead0(Native Method)",
    "NET-002": "java.net.SocketTimeoutException: connect timed out\n\tat java.net.PlainSocketImpl.socketConnect(Native Method)",
    "NET-003": "java.net.ConnectException: Connection refused (Connection refused)\n\tat java.net.PlainSocketImpl.socketConnect(Native Method)",
    "NET-004": "java.net.UnknownHostException: api.partner.internal\n\tat java.net.InetAddress.getAllByName(InetAddress.java:1162)",
    "NET-005": "java.net.NoRouteToHostException: No route to host (Host unreachable)",
    "NET-006": "javax.net.ssl.SSLHandshakeException: PKIX path building failed: sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target",
    "NET-007": "javax.net.ssl.SSLHandshakeException: No appropriate protocol (protocol is disabled or cipher suites are inappropriate)",
    "NET-008": "javax.net.ssl.SSLHandshakeException: java.security.cert.CertificateException: No subject alternative names matching IP address 10.1.2.3 found",
    "NET-009": "javax.net.ssl.SSLHandshakeException: Received fatal alert: handshake_failure",
    "NET-010": "org.apache.catalina.connector.ClientAbortException: java.io.IOException: Broken pipe\n\tat com.acme.Controller.stream(Controller.java:90)",
    "NET-011": "java.io.IOException: Too many open files\n\tat java.base/java.io.UnixFileSystem.createFileExclusively(Native Method)",
    "NET-012": "java.net.BindException: Address already in use\n\tat java.base/sun.nio.ch.Net.bind0(Native Method)",
    # Spring
    "SPR-001": "***************************\nAPPLICATION FAILED TO START\n***************************\n\nDescription:\n\nParameter 0 of constructor in com.acme.OrderService required a bean of type 'com.acme.PayClient' that could not be found.\n\nAction:\n\nConsider defining a bean of type 'com.acme.PayClient' in your configuration.\n",
    "SPR-002": "org.springframework.beans.factory.BeanCurrentlyInCreationException: Error creating bean with name 'serviceA': Requested bean is currently in creation: Is there an unresolvable circular reference?",
    "SPR-003": "org.springframework.beans.factory.UnsatisfiedDependencyException: Error creating bean with name 'orderController': Unsatisfied dependency expressed through field 'payClient'\nCaused by: org.springframework.beans.factory.NoSuchBeanDefinitionException: No qualifying bean of type 'com.acme.PayClient' available",
    "SPR-004": "org.springframework.beans.factory.NoUniqueBeanDefinitionException: No qualifying bean of type 'com.acme.Gateway' available: expected single matching bean but found 2: stripeGateway,paypalGateway",
    "SPR-005": "org.springframework.beans.factory.support.BeanDefinitionOverrideException: Invalid bean definition with name 'dataSource' defined in class path",
    "SPR-006": "Description:\n\nFailed to configure a DataSource: 'url' attribute is not specified and no embedded datasource could be configured.",
    "SPR-007": "Web server failed to start. Port 8080 was already in use.",
    "SPR-008": "org.springframework.transaction.UnexpectedRollbackException: Transaction silently rolled back because it has been marked as rollback-only",
    # Serialization
    "SER-001": "com.fasterxml.jackson.databind.exc.InvalidDefinitionException: Cannot construct instance of `com.acme.dto.OrderReq` (no Creators, like default constructor, exist)",
    "SER-002": "com.fasterxml.jackson.databind.exc.InvalidDefinitionException: Java 8 date/time type `java.time.Instant` not supported by default: add Module com.fasterxml.jackson.datatype:jackson-datatype-jsr310",
    "SER-003": 'com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException: Unrecognized field "extraFlag" (class com.acme.dto.OrderReq)',
    "SER-004": "com.fasterxml.jackson.databind.exc.MismatchedInputException: Cannot deserialize value of type `java.util.ArrayList` from Object value",
    "SER-005": 'com.fasterxml.jackson.databind.exc.InvalidFormatException: Cannot deserialize value of type `java.math.BigDecimal` from String "N/A"',
    "SER-006": "com.fasterxml.jackson.databind.JsonMappingException: Infinite recursion (StackOverflowError) (through reference chain: com.acme.Order[\"customer\"]->com.acme.Customer[\"orders\"])",
    "SER-007": 'java.lang.NumberFormatException: For input string: "abc"\n\tat java.base/java.lang.Integer.parseInt(Integer.java:663)',
    "SER-008": "java.time.format.DateTimeParseException: Text '2026/13/01' could not be parsed at index 4\n\tat java.base/java.time.format.DateTimeFormatter.parseResolved0(DateTimeFormatter.java:2108)",
    # Messaging
    "MSG-001": "org.apache.kafka.common.errors.SerializationException: Error deserializing key/value for partition orders-events-0 at offset 42",
    "MSG-002": "org.apache.kafka.clients.consumer.CommitFailedException: Commit cannot be completed since the group has already rebalanced",
    "MSG-003": "org.apache.kafka.common.errors.TimeoutException: Topic orders.events not present in metadata after 60000 ms.",
    "MSG-004": "org.apache.kafka.common.errors.RecordTooLargeException: The message is 2097152 bytes when serialized which is larger than 1048576",
    "MSG-005": "com.ibm.mq.MQException: MQJE001: Completion Code '2', Reason '2009' (MQRC_CONNECTION_BROKEN)",
    "MSG-006": "com.ibm.mq.MQException: JMSWMQ2013: The security authentication was not valid, reason code 2035 (MQRC_NOT_AUTHORIZED)",
    # Runtime + Crash
    "RUN-001": (FIXTURES / "stacks" / "npe_helpful.txt").read_text(encoding="utf-8"),
    "RUN-002": "java.lang.NullPointerException\n\tat com.acme.LegacyService.process(LegacyService.java:42)",
    "RUN-003": "io.github.resilience4j.circuitbreaker.CallNotPermittedException: CircuitBreaker 'paymentGateway' is OPEN and does not permit further calls",
    "RUN-004": 'org.springframework.web.client.HttpServerErrorException$ServiceUnavailable: 503 Service Unavailable from GET "https://payments.acme.internal/charge"',
    "CRASH-001": (FIXTURES / "hserr" / "hs_err_native_oom.log").read_text(encoding="utf-8"),
    "CRASH-002": (FIXTURES / "hserr" / "hs_err_native_lib.log").read_text(encoding="utf-8"),
    "CRASH-003": "# A fatal error has been detected by the Java Runtime Environment:\n#  SIGSEGV (0xb) at pc=0x0001\n# Problematic frame:\n# V  [libjvm.so+0x81234]\n",
    "CRASH-004": (FIXTURES / "hserr" / "hs_err_jit.log").read_text(encoding="utf-8"),
    # Startup
    "BOOT-001": "07-Dec-2026 10:16:05.300 SEVERE [main] org.apache.catalina.core.StandardContext.startInternal One or more listeners failed to start.",
    "BOOT-002": "####<Dec 7, 2026 10:16:00,000 AM IST> <Error> <Deployer> <managed1> <> <> <> <0002> <1700000030000> <BEA-149231> <Unable to activate>",
    "BOOT-003": "java.lang.IllegalArgumentException: Could not resolve placeholder 'payment.api.endpoint' in value \"${payment.api.endpoint}\"",
}


def test_meta_every_catalogue_rule_has_positive_fixture():
    rule_ids = {r.id for r in get_rules()}
    missing = rule_ids - set(POSITIVE_FIXTURES.keys())
    extra = set(POSITIVE_FIXTURES.keys()) - rule_ids
    assert not missing, f"Rules missing positive fixtures: {sorted(missing)}"
    assert not extra, f"Unknown fixture rule ids: {sorted(extra)}"


@pytest.mark.parametrize("rule_id,sample", sorted(POSITIVE_FIXTURES.items()))
def test_every_rule_matches_its_positive_fixture(rule_id: str, sample: str):
    sig = Signals.from_evidence(sample)
    hits = match_rules(sig)
    matched_ids = [h.rule.id for h in hits]
    assert rule_id in matched_ids, f"{rule_id} did not match its positive fixture (got {matched_ids})"


def test_negative_guards_and_precedence():
    # 1. NPE must not match LINK rules
    npe_sig = Signals.from_evidence(POSITIVE_FIXTURES["RUN-001"])
    npe_hits = [h.rule.id for h in match_rules(npe_sig)]
    assert not any(rid.startswith("LINK-") for rid in npe_hits)

    # 2. Bare word 'timeout' in log matches no rule
    bare = Signals.from_evidence("2026-12-08T10:00:00Z INFO Worker - request timeout budget set to 30 seconds for checkout")
    assert match_rules(bare) == []

    # 3. IllegalStateException and IllegalArgumentException alone match NO rule
    ise = Signals.from_evidence("java.lang.IllegalStateException: order already submitted\n\tat com.acme.Order.submit(Order.java:20)")
    assert match_rules(ise) == []
    iae = Signals.from_evidence("java.lang.IllegalArgumentException: negative qty\n\tat com.acme.Order.add(Order.java:10)")
    assert match_rules(iae) == []

    # 4. Broken pipe is NEVER top verdict when another rule matches
    combo = Signals.from_evidence(
        "java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available, request timed out after 30000ms.\n"
        "\tat com.zaxxer.hikari.pool.HikariPool.createTimeoutException(HikariPool.java:696)\n"
        "Caused by: org.apache.catalina.connector.ClientAbortException: java.io.IOException: Broken pipe\n"
        "\tat com.acme.Controller.stream(Controller.java:50)"
    )
    hits = match_rules(combo)
    assert len(hits) >= 2
    assert hits[0].rule.id != "NET-010"
    assert hits[0].rule.id == "DB-001"


def test_nsme_both_styles_and_category2_tools():
    cls1, mem1 = parse_linkage_target("'com.fasterxml.jackson.databind.JsonNode com.fasterxml.jackson.databind.ObjectMapper.readTree(java.lang.String)'")
    assert cls1 == "com.fasterxml.jackson.databind.ObjectMapper"
    assert mem1 == "readTree(java.lang.String)"

    cls2, mem2 = parse_linkage_target("com.acme.Foo.bar(I)Ljava/lang/String;")
    assert cls2 == "com.acme.Foo"
    assert mem2 == "bar(I)Ljava/lang/String;"

    orig = server.ctx.settings
    server.ctx.settings = Settings(allowed_roots=(FIXTURES.resolve(),))
    try:
        fn_classify = server.mcp._tool_manager.get_tool("triage_classify").fn
        out_cl = asyncio.run(fn_classify(evidence=str(FIXTURES / "stacks" / "nsme_jackson.txt")))
        assert "LINK-001" in out_cl
        assert "appserver_list_deployments" in out_cl

        # Unmatched trace never guesses
        out_unk = asyncio.run(fn_classify(evidence="java.lang.IllegalStateException: custom\n\tat com.acme.A.b(A.java:12)"))
        assert "No known pattern" in out_unk
        assert "Root-cause frame: com.acme.A.b(A.java:12)" in out_unk

        fn_explain = server.mcp._tool_manager.get_tool("triage_explain").fn
        assert "ORA-01000" in fn_explain(name="ORA-01000")
        assert "40P01" in fn_explain(name="40P01")
        assert "1213" in fn_explain(name="1213")
        unk_exp = fn_explain(name="CompletelyBogusError")
        assert "Closest 5" in unk_exp

        fn_cat = server.mcp._tool_manager.get_tool("triage_catalog").fn
        assert "LINK-001" in fn_cat(category="linkage")
        assert "DB-001" not in fn_cat(category="linkage")

        md = render_catalog_markdown()
        assert "LINK-001" in md
        assert "DB-020" in md
    finally:
        server.ctx.settings = orig
