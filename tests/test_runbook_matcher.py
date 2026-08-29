from novatel_network.model import EventType, Incident, NetworkEvent, Severity
from novatel_network.runbook_matcher import RunbookMatcher


def _event(event_type: EventType, message: str, extra: dict | None = None):
    return NetworkEvent(
        device_id="r1",
        region="eu-west",
        device_type="switch",
        event_type=event_type,
        severity=Severity.MAJOR,
        raw_message=message,
        extra=extra or {},
    )


def _incident(event_type: EventType):
    return Incident(
        primary_type=event_type,
        severity=Severity.MAJOR,
        device_id="r1",
        region="eu-west",
        related_events=[],
    )


def test_best_match_selected_for_clear_case():
    matcher = RunbookMatcher()
    result = matcher.match(event=_event(EventType.BGP_DOWN, "BGP session down with upstream AS 64512"))
    assert result.matched
    assert result.runbook == "bgp-session-recovery"
    assert result.score > 0.5


def test_best_match_via_incident_primary_type():
    matcher = RunbookMatcher()
    result = matcher.match(incident=_incident(EventType.DDOS))
    assert result.matched
    assert result.runbook == "ddos-mitigation-runbook"


def test_incident_matches_and_matches_flag_is_true():
    matcher = RunbookMatcher()
    result = matcher.match(event=_event(EventType.DEVICE_UNREACHABLE, "core router not responding to ping"))
    assert result.matched
    assert result.runbook == "device-unreachable-runbook"


def test_poor_match_scores_lower_than_good_match():
    matcher = RunbookMatcher()
    good = matcher.match(event=_event(EventType.CONGESTION, "aggregation uplink congestion and queue full"))
    poor = matcher.match(event=_event(EventType.CONGESTION, "peripheral sensor occasionally drops packets"))
    assert good.score > poor.score


def test_no_match_returns_handled_unmatched_result():
    matcher = RunbookMatcher()
    event = _event(EventType.UNKNOWN, "xxyz unrelated struct diagnostics")
    result = matcher.match(event=event)
    assert result.matched is False
    assert result.runbook == ""


def test_match_requires_object():
    matcher = RunbookMatcher()
    try:
        matcher.match()
        raised = False
    except ValueError:
        raised = True
    assert raised


def test_extra_field_contributes_to_matching():
    matcher = RunbookMatcher()
    event = _event(
        EventType.HIGH_LATENCY,
        "unexplained baseline",
        extra={"detail": "high latency on the mpls path"},
    )
    result = matcher.match(event=event)
    assert result.matched
    assert result.runbook == "latency-investigation"
