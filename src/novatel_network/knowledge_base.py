"""Runbook knowledge base.

Maps each event/incident type to a likely root cause, a confidence score,
recommended remediation actions, and a matching runbook name. This is a static,
deterministic knowledge base — no external services.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from novatel_network.model import EventType


@dataclass(frozen=True)
class RunbookRef:
    """Metadata describing a runbook that applies to a type of issue."""

    name: str
    applies_to: EventType
    keywords: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class EventKnowledge:
    """Knowledge base entry for a specific event type."""

    event_type: EventType
    root_cause: str
    confidence: float
    actions: tuple[str, ...]
    runbook: str


class KnowledgeBase:
    """Holds deterministic incident-type guidance and runbook references."""

    def __init__(self) -> None:
        self._by_type: dict[EventType, EventKnowledge] = {}
        self._register_all()

    def _register(
        self,
        event_type: EventType,
        root_cause: str,
        confidence: float,
        actions: Iterable[str],
        runbook: str,
    ) -> None:
        if not 0.0 <= confidence <= 1.0:
            raise ValueError("confidence must be within [0, 1]")
        self._by_type[event_type] = EventKnowledge(
            event_type=event_type,
            root_cause=root_cause,
            confidence=confidence,
            actions=tuple(actions),
            runbook=runbook,
        )

    def _register_all(self) -> None:
        self._register(
            EventType.LINK_DOWN,
            "Physical-layer fault or administrative shutdown on the switch/router port.",
            0.9,
            ("Verify optics/transceiver and physical cabling at the site.",
             "Confirm remote-end interface is not administratively down.",
             "Check power/battery on the edge device and re-seat the line card."),
            "link-down-recovery",
        )
        self._register(
            EventType.PORT_FLAPPING,
            "Unstable physical link (bad optics, duplex mismatch, or marginal cable) causing repeated link oscillations.",
            0.85,
            ("Inspect historical flap counters on the interface.",
             "Test and replace the suspect cable or SFP module.",
             "Verify auto-negotiation and duplex settings match the far end."),
            "port-flapping-troubleshoot",
        )
        self._register(
            EventType.HIGH_LATENCY,
            "Congested upstream segment or an over-loaded forwarding path introducing added queueing delay.",
            0.75,
            ("Compare latency to the alternate path and baseline.",
             "Check queue depths on interfaces along the measured path.",
             "Escalate to transport team if optical-layer delay is suspected."),
            "latency-investigation",
        )
        self._register(
            EventType.PACKET_LOSS,
            "Interface congestion dropping packets or a failing physical medium introducing errors.",
            0.8,
            ("Review interface drop and error counters on the affected path.",
             "Trace the end-to-end path and isolate the dropping hop.",
             "Schedule maintenance to replace suspected faulty hardware."),
            "packet-loss-diagnosis",
        )
        self._register(
            EventType.BGP_DOWN,
            "BGP session reset by hold-timer expiry, admin change, or peering misconfiguration.",
            0.88,
            ("Reconfirm BGP neighbor configuration and keepalive timers.",
             "Check for route flapping or a filter accidently removing the peer route.",
             "Re-establish the session and monitor the routing table convergence."),
            "bgp-session-recovery",
        )
        self._register(
            EventType.DEVICE_UNREACHABLE,
            "Device crashed, lost power, or its management plane became unresponsive.",
            0.8,
            ("Attempt console/out-of-band access to confirm device state.",
             "Verify power and all installed modules.",
             "Restart the management agent or reload the device if safe."),
            "device-unreachable-runbook",
        )
        self._register(
            EventType.CONGESTION,
            "Interface or aggregate link exceeds engineered utilization, causing queueing and drops.",
            0.82,
            ("Identify the top talkers causing utilization.",
             "Shift traffic to alternate paths or apply QoS marking.",
             "Plan capacity augmentation on the saturated link."),
            "congestion-mitigation",
        )
        self._register(
            EventType.DDOS,
            "Volumetric or protocol-based attack saturating the internet-facing uplink.",
            0.9,
            ("Enable/confirm DDoS scrubbing or mitigation provider protection.",
             "Apply ACL/filters at the edge for suspected attack vectors.",
             "Engage security operations and preserve packet captures."),
            "ddos-mitigation-runbook",
        )
        self._register(
            EventType.INTRUSION,
            "IDS/IPS signature match or behavioral anomaly indicating unauthorized activity.",
            0.72,
            ("Quarantine the affected host or interface.",
             "Review IDS logs and correlate with auth/flow records.",
             "Contain the event and escalate to security operations."),
            "intrusion-response-runbook",
        )
        self._register(
            EventType.CAPACITY,
            "Subscriber or service demand approaching engineered capacity limits.",
            0.7,
            ("Review growth projection against current utilization.",
             "Validate the provisioning threshold configuration.",
             "Queue capacity upgrade and re-balance services if possible."),
            "capacity-planning-runbook",
        )
        self._register(
            EventType.UNKNOWN,
            "Unrecognized alarm; requires manual verification before remediation.",
            0.5,
            ("Correlate the message with linked interface/device counters.",
             "Confirm the alarm generator and its source truth table.",
             "Open a ticket and attach the raw event for triage review."),
            "generic-triage-runbook",
        )

    def lookup(self, event_type: EventType) -> EventKnowledge | None:
        """Return the knowledge entry for an event type (or None if absent)."""
        return self._by_type.get(event_type)

    def event_types(self) -> list[EventType]:
        return list(self._by_type.keys())

    @property
    def runbook_refs(self) -> list[RunbookRef]:
        """All runbook references with the keywords used for matching."""
        keyword_sets: dict[EventType, tuple[str, ...]] = {
            EventType.LINK_DOWN: ("link", "down", "interface", "port", "carrier", "line"),
            EventType.PORT_FLAPPING: ("flapping", "flap", "oscillation", "bouncing", "link flap"),
            EventType.HIGH_LATENCY: ("latency", "delay", "jitter", "rtt", "mpls", "response"),
            EventType.PACKET_LOSS: ("packet", "loss", "dropped", "drop", "frame"),
            EventType.BGP_DOWN: ("bgp", "neighbor", "routing", "session", "peer", "as path"),
            EventType.DEVICE_UNREACHABLE: ("unreachable", "unresponsive", "ping", "snmp", "device down", "host down", "timeout"),
            EventType.CONGESTION: ("congestion", "congested", "queue", "utilization", "oversubscription", "discard"),
            EventType.DDOS: ("ddos", "attack", "flood", "amplification", "botnet", "syn"),
            EventType.INTRUSION: ("intrusion", "ids", "malware", "access", "anomaly", "unauthorized"),
            EventType.CAPACITY: ("capacity", "exhaustion", "saturation", "threshold", "limit", "provisioning"),
            EventType.UNKNOWN: ("triage", "unknown", "manual", "alarm", "verify"),
        }
        return [
            RunbookRef(
                name=entry.runbook,
                applies_to=entry.event_type,
                keywords=(entry.event_type.value.lower(),) + keyword_sets[entry.event_type],
            )
            for entry in self._by_type.values()
        ]


DEFAULT_KNOWLEDGE_BASE = KnowledgeBase()
