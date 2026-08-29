"""Core data model for network operations.

Defines enums and dataclasses used across the classification, correlation,
root-cause analysis, and health reporting modules.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Severity(Enum):
    """Operational severity of a fault event or incident."""

    INFO = "INFO"
    WARNING = "WARNING"
    MAJOR = "MAJOR"
    CRITICAL = "CRITICAL"


    @property
    def rank(self) -> int:
        """Higher rank means more severe (useful for ordering/comparison)."""
        return {
            Severity.INFO: 0,
            Severity.WARNING: 1,
            Severity.MAJOR: 2,
            Severity.CRITICAL: 3,
        }[self]


class EventType(Enum):
    """Canonical fault-event types recognized by the classifier."""

    LINK_DOWN = "LINK_DOWN"
    PORT_FLAPPING = "PORT_FLAPPING"
    HIGH_LATENCY = "HIGH_LATENCY"
    PACKET_LOSS = "PACKET_LOSS"
    BGP_DOWN = "BGP_DOWN"
    DEVICE_UNREACHABLE = "DEVICE_UNREACHABLE"
    CONGESTION = "CONGESTION"
    DDOS = "DDOS"
    INTRUSION = "INTRUSION"
    CAPACITY = "CAPACITY"
    UNKNOWN = "UNKNOWN"


@dataclass
class NetworkEvent:
    """A single fault event observed from a network element.

    ``event_id`` is automatically assigned a UUID when omitted. The
    ``timestamp`` defaults to the current UTC time in ISO 8601 format.
    """

    device_id: str
    region: str
    device_type: str
    event_type: EventType = EventType.UNKNOWN
    severity: Severity = Severity.INFO
    raw_message: str = ""
    event_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )
    timestamp: str = field(default_factory=_now_iso)
    extra: dict = field(default_factory=dict)


@dataclass
class Incident:
    """A correlated group of related fault events representing one issue."""

    primary_type: EventType
    severity: Severity
    device_id: str
    region: str
    related_events: list[NetworkEvent] = field(default_factory=list)
    id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )
    discovered_at: str = field(default_factory=_now_iso)

    def __post_init__(self) -> None:
        if not self.related_events:
            self.related_events = []


@dataclass
class RcaHypothesis:
    """A proposed root cause and its recommended remediation."""

    incident_id: str
    likely_root_cause: str
    confidence: float
    recommended_actions: list[str]
    matched_runbook: str
