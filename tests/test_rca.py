import pytest

from novatel_network.knowledge_base import KnowledgeBase
from novatel_network.model import EventType, Incident, NetworkEvent, Severity
from novatel_network.rca import RcaEngine

ALL_TYPES = [
    EventType.LINK_DOWN,
    EventType.PORT_FLAPPING,
    EventType.HIGH_LATENCY,
    EventType.PACKET_LOSS,
    EventType.BGP_DOWN,
    EventType.DEVICE_UNREACHABLE,
    EventType.CONGESTION,
    EventType.DDOS,
    EventType.INTRUSION,
    EventType.CAPACITY,
    EventType.UNKNOWN,
]


def _incident(event_type: EventType, count: int = 1, severity: Severity = Severity.MAJOR) -> Incident:
    events = [
        NetworkEvent(
            device_id=f"r{idx}",
            region="eu-west",
            device_type="switch",
            event_type=event_type,
            severity=severity,
            raw_message="fault",
        )
        for idx in range(count)
    ]
    return Incident(
        primary_type=event_type,
        severity=severity,
        device_id="r0",
        region="eu-west",
        related_events=events,
    )


@pytest.mark.parametrize("event_type", ALL_TYPES)
def test_every_known_type_yields_valid_hypothesis(event_type):
    kb = KnowledgeBase()
    engine = RcaEngine(kb)
    incident = _incident(event_type)
    hypothesis = engine.analyze(incident)
    assert hypothesis.incident_id == incident.id
    assert hypothesis.likely_root_cause
    assert 0.0 < hypothesis.confidence <= 1.0
    assert len(hypothesis.recommended_actions) >= 1
    assert all(isinstance(action, str) and action for action in hypothesis.recommended_actions)
    assert hypothesis.matched_runbook


def test_confidence_nudged_up_with_more_evidence():
    kb = KnowledgeBase()
    engine = RcaEngine(kb)
    base = engine.analyze(_incident(EventType.LINK_DOWN, count=1))
    boosted = engine.analyze(_incident(EventType.LINK_DOWN, count=5))
    assert boosted.confidence > base.confidence
    assert boosted.confidence <= 1.0


def test_knowledge_base_confidence_always_in_range():
    kb = KnowledgeBase()
    for event_type in kb.event_types():
        entry = kb.lookup(event_type)
        assert 0.0 <= entry.confidence <= 1.0
        assert entry.runbook


def test_unknown_incident_still_returns_hypothesis():
    engine = RcaEngine(KnowledgeBase())
    hypothesis = engine.analyze(_incident(EventType.UNKNOWN))
    assert hypothesis.matched_runbook == "generic-triage-runbook"
    assert len(hypothesis.recommended_actions) >= 1
