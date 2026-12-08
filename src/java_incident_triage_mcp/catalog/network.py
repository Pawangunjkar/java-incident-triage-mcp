"""
Network, socket, TLS/SSL, file-descriptor, and port-binding rules.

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

_HOST_PORT_RE = re.compile(r"([A-Za-z0-9._-]+(?::\d+)?)")


def _match_exc_with_msg(suffixes: tuple[str, ...], pat: Optional[re.Pattern[str]] = None, conf: str = "high", depth_override: Optional[int] = None) -> callable:
    def _fn(sig: Signals) -> Optional[Match]:
        hit = find_exception_match(sig, suffixes, pat)
        if not hit:
            return None
        depth, link, _ = hit
        d = depth_override if depth_override is not None else depth
        return Match(
            confidence=conf,
            evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
            depth=d,
        )

    return _fn


def _match_ssl_msg(pat: re.Pattern[str]) -> callable:
    def _fn(sig: Signals) -> Optional[Match]:
        hit = find_exception_match(sig, ("SSLHandshakeException", "SSLException", "ValidatorException", "CertificateException"), pat)
        if hit:
            return Match(confidence="high", evidence=quote_evidence(f"{hit[1].exc_class}: {hit[1].message}"), depth=hit[0])
        if pat.search(sig.raw_text):
            line = next((ln.strip() for ln in sig.raw_text.splitlines() if pat.search(ln)), "")
            return Match(confidence="high", evidence=quote_evidence(line), depth=1)
        return None

    return _fn


def _match_too_many_open_files(sig: Signals) -> Optional[Match]:
    pat = re.compile(r"Too many open files", re.IGNORECASE)
    hit = find_exception_match(sig, ("IOException", "FileSystemException", "SocketException"), pat)
    if hit:
        return Match(confidence="high", evidence=quote_evidence(f"{hit[1].exc_class}: {hit[1].message}"), depth=hit[0])
    if pat.search(sig.raw_text):
        line = next((ln.strip() for ln in sig.raw_text.splitlines() if pat.search(ln)), "Too many open files")
        return Match(confidence="high", evidence=quote_evidence(line), depth=1)
    return None


def _match_client_abort(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("ClientAbortException",))
    if hit:
        return Match(
            confidence="low",
            evidence=quote_evidence(f"{hit[1].exc_class}: {hit[1].message}"),
            depth=50,
        )
    bp_pat = re.compile(r"(?:Broken pipe|Connection reset by peer)", re.IGNORECASE)
    hit2 = find_exception_match(sig, ("IOException", "SocketException"), bp_pat)
    if hit2:
        return Match(
            confidence="low",
            evidence=quote_evidence(f"{hit2[1].exc_class}: {hit2[1].message}"),
            depth=50,
        )
    return None


RULES: tuple[Rule, ...] = (
    Rule(
        id="NET-001",
        title="Socket read timed out (downstream slowness)",
        category="network",
        match=_match_exc_with_msg(("SocketTimeoutException",), re.compile(r"Read timed out|SocketTimeoutException", re.IGNORECASE)),
        explanation=(
            "TCP connection succeeded, but the remote endpoint failed to send a response within the socket read timeout. "
            "This points to slow downstream processing, overloaded remote servers, or an undersized read timeout."
        ),
        confirm=("Check response latency on the downstream service and compare with client read timeout settings.",),
        refute=("Message specifically says `connect timed out` (NET-002).",),
        next_steps=("Inspect downstream latency and timeouts configured at the client call site via triage_map_source.",),
        tools=("triage_map_source",),
        live=("appserver_search_log", "jvm_thread_dump"),
        signature_hint="SocketTimeoutException: Read timed out",
        aliases=("SocketTimeoutException", "Read timed out", "NET-001"),
    ),
    Rule(
        id="NET-002",
        title="Socket connect timed out (TCP handshake unreachable)",
        category="network",
        match=_match_exc_with_msg(("SocketTimeoutException",), re.compile(r"connect timed out", re.IGNORECASE)),
        explanation=(
            "The TCP SYN packet received no SYN-ACK or RST before the connect timeout expired — typical of a firewall drop, "
            "wrong security group/network ACL, or a dead host IP."
        ),
        confirm=("Verify target host/port reachability and firewall rules from the server.",),
        refute=("Connection succeeded and timed out waiting for HTTP body (`Read timed out`).",),
        next_steps=("Check target endpoint host, port, and firewall rules.",),
        tools=("triage_map_source",),
        live=("appserver_read_config",),
        signature_hint="SocketTimeoutException: connect timed out",
        aliases=("connect timed out", "NET-002"),
    ),
    Rule(
        id="NET-003",
        title="Connection refused (port not listening)",
        category="network",
        match=_match_exc_with_msg(("ConnectException",)),
        explanation=(
            "The target host actively refused the TCP connection with RST because no process is listening on that port or service is down."
        ),
        confirm=("Check if the downstream service is running and bound to the expected interface/port.",),
        refute=("Silent firewall drop (`connect timed out`).",),
        next_steps=("Verify downstream process health and configured URL/port in config.",),
        tools=("triage_map_source",),
        live=("appserver_read_config", "appserver_health_signals"),
        signature_hint="ConnectException: Connection refused",
        aliases=("ConnectException", "Connection refused", "NET-003"),
    ),
    Rule(
        id="NET-004",
        title="DNS lookup failed (UnknownHostException)",
        category="network",
        match=_match_exc_with_msg(("UnknownHostException",)),
        explanation="The JVM could not resolve the hostname via DNS or `/etc/hosts`.",
        confirm=("Check the hostname in the exception message for typos or missing DNS entries.",),
        refute=("DNS succeeded and TCP port refused (`ConnectException`).",),
        next_steps=("Verify DNS resolution and configuration property values for the target hostname.",),
        tools=("triage_map_source",),
        live=("appserver_read_config",),
        signature_hint="UnknownHostException",
        aliases=("UnknownHostException", "NET-004"),
    ),
    Rule(
        id="NET-005",
        title="No route to host (NoRouteToHostException)",
        category="network",
        match=_match_exc_with_msg(("NoRouteToHostException",)),
        explanation="Network routing failed (host unreachable, routing table missing, or ICMP host-unreachable reject).",
        confirm=("Inspect subnet routes/VPN/gateway from the host.",),
        refute=("Service process simply stopped on listening host (`ConnectException`).",),
        next_steps=("Verify network routes and target IP address.",),
        tools=("triage_map_source",),
        live=(),
        signature_hint="NoRouteToHostException",
        aliases=("NoRouteToHostException", "NET-005"),
    ),
    Rule(
        id="NET-006",
        title="TLS truststore missing CA chain (PKIX path building failed)",
        category="network",
        match=_match_ssl_msg(re.compile(r"PKIX path building failed|unable to find valid certification path", re.IGNORECASE)),
        explanation=(
            "The JVM could not chain the remote server's TLS certificate back to any trusted root/intermediate CA in `cacerts` or the configured truststore."
        ),
        confirm=("Check `-Djavax.net.ssl.trustStore` / JVM `cacerts` for the peer's root or intermediate CA.",),
        refute=("Hostname mismatch (`No subject alternative names`).",),
        next_steps=("Import the server's CA certificate chain into the truststore (do not disable verification).",),
        tools=("triage_scan_log",),
        live=("jvm_system_properties", "appserver_jvm_options"),
        signature_hint="SSLHandshakeException: PKIX path building failed",
        aliases=("PKIX", "SSLHandshakeException", "NET-006"),
    ),
    Rule(
        id="NET-007",
        title="TLS protocol version mismatch (No appropriate protocol)",
        category="network",
        match=_match_ssl_msg(re.compile(r"No appropriate protocol\s*\(protocol is disabled", re.IGNORECASE)),
        explanation=(
            "The remote endpoint only offered an old protocol (such as TLS 1.0/1.1) that modern JDK `jdk.tls.disabledAlgorithms` blocks by default."
        ),
        confirm=("Check `java.security` `jdk.tls.disabledAlgorithms` and upgrade the peer's TLS configuration.",),
        refute=("CA trust failure (`PKIX`).",),
        next_steps=("Upgrade the remote endpoint/driver to support TLS 1.2 or TLS 1.3.",),
        tools=("triage_scan_log",),
        live=("jvm_system_properties", "appserver_jvm_options"),
        signature_hint="No appropriate protocol (protocol is disabled or cipher suites are inappropriate)",
        aliases=("No appropriate protocol", "NET-007"),
    ),
    Rule(
        id="NET-008",
        title="TLS certificate hostname mismatch (missing SAN)",
        category="network",
        match=_match_ssl_msg(re.compile(r"(?:No subject alternative|No name matching .+ found)", re.IGNORECASE)),
        explanation="The remote TLS certificate's Subject Alternative Names (SANs) do not include the hostname the client dialed.",
        confirm=("Inspect the dialed URL hostname vs SANs on the peer certificate.",),
        refute=("CA missing (`PKIX`).",),
        next_steps=("Connect using a hostname matching the certificate SAN or reissue the certificate with the proper SAN.",),
        tools=("triage_map_source",),
        live=("appserver_read_config",),
        signature_hint="No subject alternative names / No name matching ... found",
        aliases=("No subject alternative names", "No name matching", "NET-008"),
    ),
    Rule(
        id="NET-009",
        title="TLS handshake rejected by peer (handshake_failure)",
        category="network",
        match=_match_ssl_msg(re.compile(r"Received fatal alert:\s*handshake_failure", re.IGNORECASE)),
        explanation=(
            "The remote server aborted the TLS handshake (`handshake_failure`), usually because mutual TLS (client cert) is missing "
            "or client/server share no supported cipher suites."
        ),
        confirm=("Check whether mTLS (`-Djavax.net.ssl.keyStore`) or specific cipher suites are required by the peer.",),
        refute=("Client-side CA validation error (`PKIX`).",),
        next_steps=("Verify client keystore / mTLS certificate and cipher suite compatibility.",),
        tools=("triage_scan_log",),
        live=("jvm_system_properties", "appserver_jvm_options"),
        signature_hint="Received fatal alert: handshake_failure",
        aliases=("handshake_failure", "NET-009"),
    ),
    Rule(
        id="NET-010",
        title="Client or proxy disconnected early (ClientAbortException / Broken pipe)",
        category="network",
        match=_match_client_abort,
        explanation=(
            "The client or upstream reverse proxy closed the HTTP socket before the server finished writing its response. "
            "This is usually a symptom of slow server responses exceeding proxy/client timeouts rather than the root cause."
        ),
        confirm=("Compare server request latency against reverse-proxy/load-balancer read timeout.",),
        refute=("A separate root-cause error earlier in the same request caused slowness.",),
        next_steps=("Look for slow queries, GC pauses, or downstream stalls occurring just before the client aborted.",),
        tools=("triage_scan_log", "triage_thread_dump"),
        live=("appserver_health_signals",),
        signature_hint="ClientAbortException / Broken pipe / Connection reset by peer",
        aliases=("ClientAbortException", "Broken pipe", "Connection reset by peer", "NET-010"),
    ),
    Rule(
        id="NET-011",
        title="File descriptor limit exhausted (Too many open files)",
        category="network",
        match=_match_too_many_open_files,
        explanation=(
            "The JVM process hit its OS `nofile` (`ulimit -n`) limit due to leaked sockets/file streams or an undersized descriptor limit."
        ),
        confirm=("Check `ulimit -n` and open file/socket count (`lsof -p <pid>`) on the host.",),
        refute=("Single-socket connection refusal.",),
        next_steps=("Close streams/HTTP responses/sockets in `try-with-resources` and raise `LimitNOFILE`/`ulimit -n`.",),
        tools=("triage_map_source",),
        live=("appserver_health_signals",),
        signature_hint="Too many open files",
        aliases=("Too many open files", "NET-011"),
    ),
    Rule(
        id="NET-012",
        title="Port already bound (BindException: Address already in use)",
        category="network",
        match=_match_exc_with_msg(("BindException",), re.compile(r"Address already in use", re.IGNORECASE)),
        explanation="Another process (or a stale previous instance of this server) is already listening on the configured TCP port.",
        confirm=("Check running JVMs and listening sockets on the host.",),
        refute=("Permission denied on privileged port <1024.",),
        next_steps=("Stop the conflicting process or change `server.port` / connector port.",),
        tools=("triage_scan_log",),
        live=("appserver_read_config",),
        signature_hint="BindException: Address already in use",
        aliases=("BindException", "Address already in use", "NET-012"),
    ),
)
