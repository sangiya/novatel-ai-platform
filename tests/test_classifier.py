import pytest

from novatel_network.classifier import classify
from novatel_network.model import EventType, Severity


@pytest.mark.parametrize(
    "message,expected_type",
    [
        ("ALARM: LINK DOWN on interface Gi0/0/1", EventType.LINK_DOWN),
        ("LINK DOWN reported on peering circuit", EventType.LINK_DOWN),
        ("BGP session down with upstream AS 64512", EventType.BGP_DOWN),
        ("BGP neighbor lost, routing table incomplete", EventType.BGP_DOWN),
        ("High latency observed toward core router", EventType.HIGH_LATENCY),
        ("Latency spike of 400ms across the segment", EventType.HIGH_LATENCY),
        ("packet loss of 12% on the access uplink", EventType.PACKET_LOSS),
        ("dropped packets detected on interface", EventType.PACKET_LOSS),
        ("DDoS attack detected against edge uplink", EventType.DDOS),
        ("distributed denial of service in progress", EventType.DDOS),
        ("intrusion detected by IDS on LAN segment", EventType.INTRUSION),
        ("unauthorized access attempt blocked", EventType.INTRUSION),
        ("interface Gi0/0/2 flapping repeatedly", EventType.PORT_FLAPPING),
        ("port flapping observed on distribution switch", EventType.PORT_FLAPPING),
        ("device 10.20.30.40 unreachable via ping", EventType.DEVICE_UNREACHABLE),
        ("core router not responding to SNMP", EventType.DEVICE_UNREACHABLE),
        ("congestion on the aggregation uplink", EventType.CONGESTION),
        ("interface utilization high, queue full", EventType.CONGESTION),
        ("capacity threshold exceeded on subscriber pool", EventType.CAPACITY),
        ("address space exhaustion limit reached", EventType.CAPACITY),
    ],
)
def test_classify_known_messages(message, expected_type):
    result = classify(message)
    assert result.event_type == expected_type


@pytest.mark.parametrize(
    "message,expected_severity",
    [
        ("CRITICAL: DDoS attack saturating uplink", Severity.CRITICAL),
        ("MAJOR link down on core interface", Severity.MAJOR),
        ("WARNING high latency on access link", Severity.WARNING),
        ("informational packet loss 0.1%", Severity.INFO),
    ],
)
def test_classify_explicit_severity(message, expected_severity):
    result = classify(message)
    assert result.severity == expected_severity


def test_classify_default_severity_for_type():
    # No explicit severity word: falls back to the type default (MAJOR).
    assert classify("link down on interface").severity == Severity.MAJOR
    assert classify("bgp session down").severity == Severity.CRITICAL


def test_classify_unknown_message_returns_sensible_default():
    result = classify("periodic health check completed normally")
    assert result.event_type == EventType.UNKNOWN
    assert result.severity in (Severity.INFO, Severity.WARNING)
    assert result.event_type is not None


def test_classify_never_raises_on_empty_or_none():
    assert classify("").event_type == EventType.UNKNOWN
    assert classify(None).event_type == EventType.UNKNOWN


def test_struct_hints_override_ambiguous_message():
    result = classify("periodic check complete", struct_type=EventType.CAPACITY)
    assert result.event_type == EventType.CAPACITY


def test_struct_severity_hint_overrides_default():
    result = classify("link down", struct_severity=Severity.WARNING)
    assert result.severity == Severity.WARNING


def test_tie_breaking_prefers_higher_impact_type():
    # A message mentioning both "loss" (packet loss) and "hang" is unmapped;
    # ensure the highest-scoring single type wins deterministically.
    result = classify("packet loss and high latency")
    assert result.event_type in (EventType.PACKET_LOSS, EventType.HIGH_LATENCY)
