from novatel_network.agent import NetworkOpsAgent
from novatel_network.model import EventType, NetworkEvent, Severity


def _evt(device, region, event_type, severity, message, ts):
    return NetworkEvent(
        device_id=device,
        region=region,
        device_type="switch",
        event_type=event_type,
        severity=severity,
        raw_message=message,
        timestamp=ts,
    )


def test_agent_end_to_end_batch():
    agent = NetworkOpsAgent(window_seconds=900)
    events = [
        _evt("r1", "eu-west", EventType.LINK_DOWN, Severity.MAJOR, "link down on interface", "2026-08-30T10:00:00+00:00"),
        _evt("r1", "eu-west", EventType.CONGESTION, Severity.CRITICAL, "uplink congestion", "2026-08-30T10:03:00+00:00"),
        _evt("r2", "us-east", EventType.BGP_DOWN, Severity.CRITICAL, "BGP session down", "2026-08-30T10:00:00+00:00"),
        _evt("r3", "eu-west", EventType.DDOS, Severity.CRITICAL, "DDoS attack detected", "2026-08-30T10:01:00+00:00"),
    ]
    incidents = agent.process_batch(events)

    # r1's two events within the window collapse into one incident.
    assert len(incidents) == 3
    r1_incidents = [i for i in incidents if i.device_id == "r1"]
    assert len(r1_incidents) == 1
    assert r1_incidents[0].severity == Severity.CRITICAL

    # Every incident has a root-cause hypothesis.
    for incident in incidents:
        hyp = agent.hypothesis(incident.id)
        assert hyp is not None
        assert hyp.likely_root_cause
        assert 0.0 < hyp.confidence <= 1.0
        assert len(hyp.recommended_actions) >= 1
        assert hyp.incident_id == incident.id

    # Health report reflects all ingested events.
    report = agent.health_report()
    assert report["overall"].total == 4
    assert report["by_region"]["eu-west"].total == 3
    assert report["by_region"]["us-east"].total == 1
    worst_region, _rollup = report["worst_region"]
    assert worst_region == "eu-west"


def test_agent_ingest_raw_produces_incident_and_hypothesis():
    agent = NetworkOpsAgent(window_seconds=900)
    hyp = agent.ingest_raw(
        message="MAJOR link down on core interface",
        device_id="c1",
        region="ap-south",
        device_type="router",
    )
    assert hyp.incident_id
    assert hyp.matched_runbook == "link-down-recovery"
    assert len(agent.incidents) == 1
    assert agent.incidents[0].device_id == "c1"
    assert agent.health_report()["by_region"]["ap-south"].total == 1


def test_agent_triage_classifies_and_matches():
    agent = NetworkOpsAgent()
    result = agent.triage("DDoS attack saturating the edge uplink")
    assert result.event_type == EventType.DDOS
    assert result.severity == Severity.CRITICAL
    assert result.matched_runbook == "ddos-mitigation-runbook"
    assert result.score > 0


def test_agent_triage_no_runbook_for_vague_input():
    agent = NetworkOpsAgent()
    result = agent.triage("periodic self-test completed normally")
    assert result.matched_runbook == ""
    assert result.severity in (Severity.INFO, Severity.WARNING)
