from novatel_network.health import HealthAggregator, aggregated_report
from novatel_network.model import EventType, NetworkEvent, Severity


def _evt(region, device_type="switch", severity=Severity.MAJOR, event_type=EventType.LINK_DOWN):
    return NetworkEvent(
        device_id="r1",
        region=region,
        device_type=device_type,
        event_type=event_type,
        severity=severity,
        raw_message="fault",
    )


def test_rollup_counts_per_severity_correct():
    agg = HealthAggregator()
    agg.add(_evt("eu-west", severity=Severity.CRITICAL))
    agg.add(_evt("eu-west", severity=Severity.MAJOR))
    agg.add(_evt("eu-west", severity=Severity.MAJOR))
    rollup = agg.snapshot()["overall"]
    assert rollup.counts[Severity.CRITICAL] == 1
    assert rollup.counts[Severity.MAJOR] == 2
    assert rollup.total == 3


def test_rollup_counts_per_region_correct():
    agg = HealthAggregator()
    agg.add(_evt("eu-west", severity=Severity.MAJOR))
    agg.add(_evt("eu-west", severity=Severity.CRITICAL))
    agg.add(_evt("us-east", severity=Severity.WARNING))
    by_region = agg.snapshot()["by_region"]
    assert by_region["eu-west"].total == 2
    assert by_region["us-east"].total == 1
    assert by_region["eu-west"].counts[Severity.CRITICAL] == 1


def test_max_severity_tracks_worst():
    agg = HealthAggregator()
    agg.add(_evt("eu-west", severity=Severity.WARNING))
    assert agg.snapshot()["overall"].max_severity == Severity.WARNING
    agg.add(_evt("eu-west", severity=Severity.CRITICAL))
    assert agg.snapshot()["overall"].max_severity == Severity.CRITICAL


def test_worst_region_determination():
    agg = HealthAggregator()
    agg.add(_evt("eu-west", severity=Severity.WARNING))
    agg.add(_evt("us-east", severity=Severity.CRITICAL))
    worst = agg.worst_region()
    assert worst is not None
    region, rollup = worst
    assert region == "us-east"
    assert rollup.max_severity == Severity.CRITICAL


def test_worst_region_tie_breaks_by_count():
    agg = HealthAggregator()
    agg.add(_evt("eu-west", severity=Severity.CRITICAL))
    agg.add(_evt("us-east", severity=Severity.CRITICAL))
    agg.add(_evt("us-east", severity=Severity.CRITICAL))
    worst = agg.worst_region()
    assert worst[0] == "us-east"


def test_empty_input_returns_zeroed_rollup():
    report = aggregated_report([])
    assert report["overall"].total == 0
    assert report["by_region"] == {}
    assert report["by_device_type"] == {}
    assert report["worst_region"] is None


def test_device_type_rollup_separates_by_type():
    agg = HealthAggregator()
    agg.add(_evt("eu-west", device_type="router", severity=Severity.CRITICAL))
    agg.add(_evt("eu-west", device_type="switch", severity=Severity.MAJOR))
    by_type = agg.snapshot()["by_device_type"]
    assert by_type["router"].counts[Severity.CRITICAL] == 1
    assert by_type["switch"].counts[Severity.MAJOR] == 1
    assert agg.snapshot()["overall"].total == 2
