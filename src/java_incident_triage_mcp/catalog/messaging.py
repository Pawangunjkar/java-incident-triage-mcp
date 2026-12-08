"""
Kafka consumer/producer and IBM MQ / JMS failure rules.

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

_MQRC_2009_RE = re.compile(r"(?:MQRC[_:\s=]+2009|reason code\s*['\"]?2009['\"]?|MQRC_CONNECTION_BROKEN)", re.IGNORECASE)
_MQRC_2035_RE = re.compile(r"(?:MQRC[_:\s=]+2035|reason code\s*['\"]?2035['\"]?|MQRC_NOT_AUTHORIZED)", re.IGNORECASE)


def _match_kafka_deser(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("RecordDeserializationException",))
    if hit:
        return Match(confidence="high", evidence=quote_evidence(f"{hit[1].exc_class}: {hit[1].message}"), depth=hit[0])
    hit2 = find_exception_match(
        sig,
        ("SerializationException",),
        re.compile(r"Error deserializing (?:key/value|key|value) for partition", re.IGNORECASE),
    )
    if hit2:
        return Match(confidence="high", evidence=quote_evidence(f"{hit2[1].exc_class}: {hit2[1].message}"), depth=hit2[0])
    return None


def _match_kafka_commit_failed(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("CommitFailedException",))
    if not hit:
        return None
    return Match(confidence="high", evidence=quote_evidence(f"{hit[1].exc_class}: {hit[1].message}"), depth=hit[0])


def _match_kafka_topic_timeout(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(
        sig,
        ("TimeoutException",),
        re.compile(r"Topic\s+\S+\s+not present in metadata after", re.IGNORECASE),
    )
    if not hit:
        return None
    return Match(confidence="high", evidence=quote_evidence(f"{hit[1].exc_class}: {hit[1].message}"), depth=hit[0])


def _match_kafka_record_too_large(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("RecordTooLargeException",))
    if not hit:
        return None
    return Match(confidence="high", evidence=quote_evidence(f"{hit[1].exc_class}: {hit[1].message}"), depth=hit[0])


def _match_mqrc(regex: re.Pattern[str], code: str) -> callable:
    def _fn(sig: Signals) -> Optional[Match]:
        m = regex.search(sig.raw_text)
        if not m:
            return None
        line = next((ln.strip() for ln in sig.raw_text.splitlines() if regex.search(ln)), m.group(0))
        return Match(confidence="high", evidence=quote_evidence(line), extracted={"mqrc": code}, depth=0)

    return _fn


RULES: tuple[Rule, ...] = (
    Rule(
        id="MSG-001",
        title="Kafka poison message / deserialization failure",
        category="messaging",
        match=_match_kafka_deser,
        explanation=(
            "A Kafka consumer failed to deserialize a record key or value, which causes infinite retry loops unless "
            "wrapped with Spring Kafka's `ErrorHandlingDeserializer` and routed to a Dead Letter Topic (DLT)."
        ),
        confirm=("Check the partition/offset and underlying serialization cause in the chain.",),
        refute=("Consumer rebalance failure (`CommitFailedException`).",),
        next_steps=("Wrap the deserializer with `ErrorHandlingDeserializer` and configure a `DeadLetterPublishingRecoverer`.",),
        tools=("triage_parse_stack", "triage_map_source"),
        live=("appserver_read_config",),
        signature_hint="RecordDeserializationException / SerializationException: Error deserializing key/value for partition",
        aliases=("RecordDeserializationException", "SerializationException", "MSG-001"),
    ),
    Rule(
        id="MSG-002",
        title="Kafka consumer CommitFailedException (poll loop exceeded max.poll.interval.ms)",
        category="messaging",
        match=_match_kafka_commit_failed,
        explanation=(
            "Processing a batch took longer than `max.poll.interval.ms`, so the broker evicted the consumer from the group "
            "and triggered a rebalance before offsets could be committed."
        ),
        confirm=("Compare batch processing duration against `max.poll.interval.ms` and `max.poll.records`.",),
        refute=("Broker down (`TimeoutException`).",),
        next_steps=("Lower `max.poll.records`, speed up per-record I/O, or raise `max.poll.interval.ms`.",),
        tools=("triage_thread_dump", "triage_map_source"),
        live=("jvm_thread_dump", "appserver_read_config"),
        signature_hint="CommitFailedException",
        aliases=("CommitFailedException", "max.poll.interval.ms", "MSG-002"),
    ),
    Rule(
        id="MSG-003",
        title="Kafka topic missing from broker metadata (TimeoutException)",
        category="messaging",
        match=_match_kafka_topic_timeout,
        explanation=(
            "Producer/client waited `max.block.ms` for topic metadata, meaning either the topic does not exist "
            "(with auto-create disabled) or bootstrap brokers are unreachable."
        ),
        confirm=("Check the exact topic name in the exception and verify cluster ACLs/topic list.",),
        refute=("Wrong serialization format.",),
        next_steps=("Verify topic name, `bootstrap.servers`, and broker connectivity.",),
        tools=("triage_map_source",),
        live=("appserver_read_config",),
        signature_hint="TimeoutException: Topic X not present in metadata after N ms",
        aliases=("not present in metadata", "MSG-003"),
    ),
    Rule(
        id="MSG-004",
        title="Kafka RecordTooLargeException",
        category="messaging",
        match=_match_kafka_record_too_large,
        explanation="The serialized message exceeded producer `max.request.size` or broker `message.max.bytes`.",
        confirm=("Inspect message payload size and producer batch compression config.",),
        refute=("Topic missing.",),
        next_steps=("Compress payloads, store large blobs externally (claim check), or raise size limits if intentional.",),
        tools=("triage_map_source",),
        live=("appserver_read_config",),
        signature_hint="RecordTooLargeException",
        aliases=("RecordTooLargeException", "MSG-004"),
    ),
    Rule(
        id="MSG-005",
        title="IBM MQ connection broken (MQRC 2009)",
        category="messaging",
        match=_match_mqrc(_MQRC_2009_RE, "2009"),
        explanation="IBM MQ closed or lost the client channel connection (`MQRC_CONNECTION_BROKEN` / 2009), often from queue manager restart or idle channel timeout.",
        confirm=("Check MQ queue manager channel status and firewall idle timeouts.",),
        refute=("Authorization denial (2035).",),
        next_steps=("Enable JMS connection reconnection/validation and inspect queue manager logs.",),
        tools=("triage_scan_log",),
        live=("appserver_read_config",),
        signature_hint="IBM MQ MQRC / reason code 2009",
        aliases=("2009", "MQRC_CONNECTION_BROKEN", "MSG-005"),
    ),
    Rule(
        id="MSG-006",
        title="IBM MQ not authorized (MQRC 2035)",
        category="messaging",
        match=_match_mqrc(_MQRC_2035_RE, "2035"),
        explanation="IBM MQ rejected the connection or queue open with `MQRC_NOT_AUTHORIZED` (2035) due to missing user/MCAUSER permissions or CHLAUTH rules.",
        confirm=("Check `AMQERR01.LOG` on the queue manager for the failing principal and object.",),
        refute=("Broken network socket (2009).",),
        next_steps=("Verify service account credentials, MQ `SET CHLAUTH`, and `setmqaut` grants.",),
        tools=("triage_scan_log",),
        live=("appserver_read_config",),
        signature_hint="IBM MQ MQRC / reason code 2035",
        aliases=("2035", "MQRC_NOT_AUTHORIZED", "MSG-006"),
    ),
)
