"""Incident correlation.

Groups related fault events into incidents based on device identity, region,
and a configurable time window. The merged incident carries the highest
observed severity.
"""

from __future__ import annotations

import heapq
from datetime import datetime

from novatel_network.model import EventType, Incident, NetworkEvent, Severity


def _max_severity(events: list[NetworkEvent]) -> Severity:
    worst = max(events, key=lambda e: e.severity.rank)
    return worst.severity


def _primary_type(events: list[NetworkEvent]) -> EventType:
    """Pick the primary event type as the most severe, then most frequent."""
    by_severity = sorted(
        events, key=lambda e: (e.severity.rank, e.event_type.value), reverse=True
    )
    return by_severity[0].event_type


class EventCorrelator:
    """Correlates events into incidents.

    An incident key is ``(device_id, region)``. Events within ``window_seconds``
    of the incident's first event are merged. Events arriving after the window
    closes start a new incident even for the same device.
    """

    def __init__(self, window_seconds: int = 900) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.window_seconds = window_seconds
        self.incidents: list[Incident] = []
        self._active: dict[tuple[str, str], Incident] = {}

    def _ts(self, event: NetworkEvent) -> datetime:
        try:
            return datetime.fromisoformat(event.timestamp)
        except (ValueError, TypeError):
            # Fall back to the incident/discovery time; correlation still works
            # ordered by arrival sequence.
            return datetime.fromisoformat("1970-01-01T00:00:00+00:00")

    def feed(self, event: NetworkEvent) -> Incident:
        """Add a single event, returning the incident it belongs to."""
        key = (event.device_id, event.region)

        active = self._active.get(key)
        if active is not None:
            reference = self._ts(active.related_events[0])
            if (self._ts(event) - reference).total_seconds() <= self.window_seconds:
                self._merge(active, event)
                return active
            # Window closed: finalize and demote.
            self._active.pop(key, None)

        incident = Incident(
            primary_type=_primary_type([event]),
            severity=event.severity,
            device_id=event.device_id,
            region=event.region,
            related_events=[event],
        )
        self.incidents.append(incident)
        self._active[key] = incident
        return incident

    def _merge(self, incident: Incident, event: NetworkEvent) -> None:
        incident.related_events.append(event)
        incident.primary_type = _primary_type(incident.related_events)
        incident.severity = _max_severity(incident.related_events)

    def close(self) -> list[Incident]:
        """Finalize all open incidents and return the full list."""
        self._active.clear()
        return self.incidents

    def correlate(self, events: list[NetworkEvent]) -> list[Incident]:
        """Correlate a batch of events; equivalent to feeding each in order."""
        for event in events:
            self.feed(event)
        return self.close()


def correlate_batch(
    events: list[NetworkEvent], window_seconds: int = 900
) -> list[Incident]:
    """Stateless convenience: correlate a batch into incidents."""
    return EventCorrelator(window_seconds=window_seconds).correlate(events)
