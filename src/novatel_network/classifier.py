"""Free-text network fault-event classification.

Classifies an event's type and severity from the raw alarm message using
keyword/feature scoring. Purely deterministic — no external services.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from novatel_network.model import EventType, Severity

#: Keyword set per event type. The type with the highest score wins. Ties are
#: broken by the order in this mapping (more specific/impactful first).
_TYPE_KEYWORDS: dict[EventType, tuple[str, ...]] = {
    EventType.DDOS: (
        "ddos",
        "dos attack",
        "distributed denial",
        "amplification attack",
        "flood attack",
        "syn flood",
        "attack traffic",
        "botnet",
    ),
    EventType.INTRUSION: (
        "intrusion",
        "ids",
        "intrusion detection",
        "unauthorized access",
        "breach",
        "malware",
        "ransomware",
        "compromised",
        "exploit",
        "anomaly detected",
        "signature match",
    ),
    EventType.BGP_DOWN: (
        "bgp",
        "border gateway",
        "bgp session",
        "bgp down",
        "bgp flapping",
        "neighbor down",
        "as path",
        "routing session lost",
        "peer down",
    ),
    EventType.PORT_FLAPPING: (
        "flapping",
        "flap",
        "port flap",
        "port oscillation",
        "link flap",
        "interface flapping",
        "oscillating",
        "link bouncing",
    ),
    EventType.LINK_DOWN: (
        "link down",
        "link state down",
        "interface down",
        "physical down",
        "line down",
        "circuit down",
        "port down",
        "carrier lost",
    ),
    EventType.DEVICE_UNREACHABLE: (
        "unreachable",
        "no response",
        "device down",
        "router down",
        "node down",
        "ping fail",
        "not responding",
        "timeout on icmp",
        "agent down",
        "snmp fail",
        "host down",
    ),
    EventType.HIGH_LATENCY: (
        "latency",
        "delay",
        "high delay",
        "slow response",
        "rtt",
        "response time high",
        "round trip time",
        "jitter",
    ),
    EventType.PACKET_LOSS: (
        "packet loss",
        "loss",
        "dropped packets",
        "packets dropped",
        "high drop rate",
        "frame loss",
    ),
    EventType.CONGESTION: (
        "congestion",
        "congested",
        "oversubscription",
        "overutilization",
        "queue full",
        "discard",
        "utilization high",
        "bottleneck",
        "traffic overload",
    ),
    EventType.CAPACITY: (
        "capacity",
        "saturation",
        "exhaustion",
        "out of capacity",
        "insufficient bandwidth",
        "limit reached",
        "threshold exceeded",
        "scaling limit",
        "resource exhaustion",
    ),
}

#: Default severity applied per event type when no severity is otherwise found.
_TYPE_DEFAULT_SEVERITY: dict[EventType, Severity] = {
    EventType.DDOS: Severity.CRITICAL,
    EventType.INTRUSION: Severity.CRITICAL,
    EventType.BGP_DOWN: Severity.CRITICAL,
    EventType.PORT_FLAPPING: Severity.MAJOR,
    EventType.LINK_DOWN: Severity.MAJOR,
    EventType.DEVICE_UNREACHABLE: Severity.MAJOR,
    EventType.HIGH_LATENCY: Severity.WARNING,
    EventType.PACKET_LOSS: Severity.WARNING,
    EventType.CONGESTION: Severity.MAJOR,
    EventType.CAPACITY: Severity.WARNING,
    EventType.UNKNOWN: Severity.WARNING,
}

#: Severity words found in a message that override the default.
_SEVERITY_WORDS: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "major": Severity.MAJOR,
    "minor": Severity.WARNING,
    "warning": Severity.WARNING,
    "informational": Severity.INFO,
    "info": Severity.INFO,
}

_BGP_SESSION_PATTERN = re.compile(
    r"\b(?:bgp|as\s*\d+)\b|\bneighbor\b", re.IGNORECASE
)


@dataclass
class ClassificationResult:
    """Outcome of classifying a raw message."""

    event_type: EventType
    severity: Severity
    scores: dict[EventType, int]


def _clean(text: str) -> str:
    return (text or "").lower()


def _score_keywords(message: str) -> dict[EventType, int]:
    """Count total matching keywords per event type."""
    text = _clean(message)
    scores: dict[EventType, int] = {}
    for event_type, keywords in _TYPE_KEYWORDS.items():
        total = 0
        for keyword in keywords:
            if keyword in text:
                total += 1
        if total:
            scores[event_type] = total
    return scores


def _detect_severity(message: str, fallback: Severity) -> Severity:
    """Look for explicit severity wording, otherwise use the fallback."""
    text = _clean(message)
    for word, severity in _SEVERITY_WORDS.items():
        if word in text:
            return severity
    return fallback


def classify(
    message: str,
    struct_type: EventType | None = None,
    struct_severity: Severity | None = None,
) -> ClassificationResult:
    """Classify a raw alarm message into an event type and severity.

    Structured hints (``struct_type`` / ``struct_severity``), when provided,
    take precedence as a strong signal; keyword scoring still runs and is used
    as a tie-breaker and to avoid downgrading explicit messages.

    Returns the most likely ``EventType`` and ``Severity``. Unknown messages
    fall back to ``EventType.UNKNOWN`` (never raises).
    """
    scores = _score_keywords(message)

    if struct_type is not None:
        # Structured hints dominate: bump the score so classification stays
        # stable even if an ambiguous message is supplied.
        scores[struct_type] = scores.get(struct_type, 0) + 100

    if not scores:
        event_type = EventType.UNKNOWN
    else:
        # Highest score wins; ties resolved by first-seen (declaration order).
        event_type = max(scores, key=lambda t: (scores[t], -list(_TYPE_KEYWORDS).index(t)))

    if struct_severity is not None:
        severity = struct_severity
    else:
        severity = _detect_severity(message, _TYPE_DEFAULT_SEVERITY[event_type])

    # A message that only mentions a BGP neighbor (without the BGP word) should
    # still count as a potential BGP concern.
    if event_type is EventType.UNKNOWN and _BGP_SESSION_PATTERN.search(message or ""):
        event_type = EventType.BGP_DOWN
        if struct_severity is None:
            severity = _detect_severity(message, _TYPE_DEFAULT_SEVERITY[EventType.BGP_DOWN])

    return ClassificationResult(event_type=event_type, severity=severity, scores=scores)
