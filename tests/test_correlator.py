from novatel_network.correlator import EventCorrelator, correlate_batch
from novatel_network.model import EventType, NetworkEvent, Severity


def _evt(
    device,
    region,
    event_type=EventType.LINK_DOWN,
    severity=Severity.MAJOR,
    ts="2026-08-30T10:00:00+00:00",
):
    return NetworkEvent(
        device_id=device,
        region=region,
        device_type="switch",
        event_type=event_type,
        severity=severity,
        raw_message="fault",
        timestamp=ts,
    )


def test_same_device_within_window_one_incident():
    events = [
        _evt("r1", "eu-west", ts="2026-08-30T10:00:00+00:00"),
        _evt("r1", "eu-west", ts="2026-08-30T10:05:00+00:00"),
    ]
    incidents = correlate_batch(events, window_seconds=900)
    assert len(incidents) == 1
    assert len(incidents[0].related_events) == 2


def test_same_device_within_window_merged_max_severity():
    events = [
        _evt("r1", "eu-west", severity=Severity.WARNING, ts="2026-08-30T10:00:00+00:00"),
        _evt("r1", "eu-west", event_type=EventType.CONGESTION, severity=Severity.CRITICAL, ts="2026-08-30T10:04:00+00:00"),
    ]
    incidents = correlate_batch(events, window_seconds=900)
    assert incidents[0].severity == Severity.CRITICAL


def test_different_devices_separate_incidents():
    events = [
        _evt("r1", "eu-west", ts="2026-08-30T10:00:00+00:00"),
        _evt("r2", "eu-west", ts="2026-08-30T10:00:00+00:00"),
    ]
    incidents = correlate_batch(events, window_seconds=900)
    assert len(incidents) == 2


def test_different_regions_separate_incidents():
    events = [
        _evt("r1", "eu-west", ts="2026-08-30T10:00:00+00:00"),
        _evt("r1", "us-east", ts="2026-08-30T10:00:00+00:00"),
    ]
    incidents = correlate_batch(events, window_seconds=900)
    assert len(incidents) == 2


def test_events_outside_window_separate_incidents():
    events = [
        _evt("r1", "eu-west", ts="2026-08-30T10:00:00+00:00"),
        _evt("r1", "eu-west", event_type=EventType.PORT_FLAPPING, ts="2026-08-30T10:30:00+00:00"),
    ]
    incidents = correlate_batch(events, window_seconds=900)
    assert len(incidents) == 2


def test_merged_incident_primary_type_from_most_severe():
    events = [
        _evt("r1", "eu-west", event_type=EventType.LINK_DOWN, severity=Severity.MAJOR, ts="2026-08-30T10:00:00+00:00"),
        _evt("r1", "eu-west", event_type=EventType.DDOS, severity=Severity.CRITICAL, ts="2026-08-30T10:02:00+00:00"),
    ]
    incidents = correlate_batch(events, window_seconds=900)
    assert incidents[0].primary_type == EventType.DDOS


def test_streaming_feed_and_close():
    corr = EventCorrelator(window_seconds=900)
    corr.feed(_evt("r1", "eu-west", ts="2026-08-30T10:00:00+00:00"))
    corr.feed(_evt("r1", "eu-west", ts="2026-08-30T10:03:00+00:00"))
    incidents = corr.close()
    assert len(incidents) == 1


def test_window_closes_then_new_incident_for_same_device():
    corr = EventCorrelator(window_seconds=300)
    corr.feed(_evt("r1", "eu-west", ts="2026-08-30T10:00:00+00:00"))
    # 10 minutes later the previous window is closed -> new incident
    corr.feed(_evt("r1", "eu-west", event_type=EventType.CONGESTION, ts="2026-08-30T10:10:00+00:00"))
    incidents = corr.close()
    assert len(incidents) == 2


def test_zero_window_rejected():
    try:
        EventCorrelator(window_seconds=0)
        raised = False
    except ValueError:
        raised = True
    assert raised
