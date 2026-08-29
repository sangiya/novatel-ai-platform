"""Network health aggregation.

Rolls up batches of events into per-region and per-device-type severity
metrics for a NOC dashboard view.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from novatel_network.model import NetworkEvent, Severity


@dataclass
class Rollup:
    """Per-severity counts plus the worst severity and a total event count."""

    counts: dict[Severity, int] = field(default_factory=lambda: {s: 0 for s in Severity})
    max_severity: Severity | None = None

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    def add(self, severity: Severity) -> None:
        self.counts[severity] += 1
        if self.max_severity is None or severity.rank > self.max_severity.rank:
            self.max_severity = severity


def _empty_rollup() -> Rollup:
    return Rollup()


class HealthAggregator:
    """Aggregates events into region/device-type/severity dashboards."""

    def __init__(self) -> None:
        self._region: dict[str, Rollup] = defaultdict(_empty_rollup)
        self._device_type: dict[str, Rollup] = defaultdict(_empty_rollup)
        self._overall: Rollup = _empty_rollup()

    def add(self, event: NetworkEvent) -> None:
        self._region[event.region].add(event.severity)
        self._device_type[event.device_type].add(event.severity)
        self._overall.add(event.severity)

    def snapshot(self) -> dict:
        """Return rollups keyed for the dashboard."""
        return {
            "overall": self._overall,
            "by_region": dict(self._region),
            "by_device_type": dict(self._device_type),
        }

    def worst_region(self) -> tuple[str, Rollup] | None:
        """Return the (region, rollup) with the highest worst severity."""
        if not self._region:
            return None
        best = max(
            self._region.items(),
            key=lambda item: (item[1].max_severity.rank if item[1].max_severity else -1, item[1].total),
        )
        return best

    def clear(self) -> None:
        self._region.clear()
        self._device_type.clear()
        self._overall = _empty_rollup()


def aggregated_report(events: list[NetworkEvent]) -> dict:
    """Convenience: aggregate a batch of events into a report dict."""
    agg = HealthAggregator()
    for event in events:
        agg.add(event)
    return {
        **agg.snapshot(),
        "worst_region": agg.worst_region(),
    }
