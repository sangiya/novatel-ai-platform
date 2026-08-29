"""NetworkOpsAgent orchestration.

Ties together classification, correlation, root-cause analysis, runbook
matching, and health aggregation into a single deterministic agent.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from novatel_network.classifier import classify
from novatel_network.correlator import EventCorrelator
from novatel_network.health import HealthAggregator
from novatel_network.knowledge_base import KnowledgeBase
from novatel_network.model import EventType, NetworkEvent, RcaHypothesis, Severity
from novatel_network.rca import RcaEngine
from novatel_network.runbook_matcher import RunbookMatcher


@dataclass
class TriageResult:
    """Outcome of free-text triage of a raw alarm message."""

    event_type: EventType
    severity: Severity
    matched_runbook: str
    score: float


class NetworkOpsAgent:
    """Deterministic network-operations assistant.

    Ingest raw fault events, classify them, correlate into incidents, attach
    root-cause hypotheses, and produce a NOC health dashboard.
    """

    def __init__(
        self,
        window_seconds: int = 900,
        knowledge_base: KnowledgeBase | None = None,
    ) -> None:
        self.knowledge_base = knowledge_base or KnowledgeBase()
        self.correlator = EventCorrelator(window_seconds=window_seconds)
        self.rca = RcaEngine(self.knowledge_base)
        self.runbook_matcher = RunbookMatcher(self.knowledge_base)
        self.health = HealthAggregator()
        self.incidents: list = []
        self._hypotheses: dict[str, RcaHypothesis] = {}

    def triage(self, message: str) -> TriageResult:
        """Classify a raw message and identify the best runbook (no incident)."""
        result = classify(message)
        match = self.runbook_matcher.match(
            event=NetworkEvent(
                device_id="triage",
                region="triage",
                device_type="triage",
                event_type=result.event_type,
                severity=result.severity,
                raw_message=message,
            )
        )
        return TriageResult(
            event_type=result.event_type,
            severity=result.severity,
            matched_runbook=match.runbook if match.matched else "",
            score=match.score if match.matched else 0.0,
        )

    def ingest(self, event: NetworkEvent) -> RcaHypothesis:
        """Ingest a classified event, correlate it, and produce its RCA.

        Returns the root-cause hypothesis for the incident the event joined.
        """
        incident = self.correlator.feed(event)
        self.health.add(event)
        hypothesis = self.rca.analyze(incident)
        self._hypotheses[incident.id] = hypothesis
        if incident not in self.incidents:
            self.incidents.append(incident)
        return hypothesis

    def ingest_raw(
        self,
        message: str,
        device_id: str,
        region: str,
        device_type: str,
        timestamp: str | None = None,
        severity: Severity | None = None,
        event_type: EventType | None = None,
        extra: dict | None = None,
    ) -> RcaHypothesis:
        """Classify a raw message, then ingest the resulting event."""
        result = classify(message, struct_type=event_type, struct_severity=severity)
        if not timestamp:
            timestamp = datetime.now(timezone.utc).isoformat()
        event = NetworkEvent(
            device_id=device_id,
            region=region,
            device_type=device_type,
            event_type=result.event_type,
            severity=result.severity,
            raw_message=message,
            timestamp=timestamp,
            extra=extra or {},
        )
        return self.ingest(event)

    def process_batch(self, events: list[NetworkEvent]) -> list:
        """Correlate all events and produce RCA for each resulting incident."""
        incidents = self.correlator.correlate(events)
        for event in events:
            self.health.add(event)
        self.incidents = incidents
        self._hypotheses = {}
        for incident in incidents:
            self._hypotheses[incident.id] = self.rca.analyze(incident)
        return incidents

    def hypothesis(self, incident_id: str) -> RcaHypothesis | None:
        return self._hypotheses.get(incident_id)

    def health_report(self) -> dict:
        """Return the current NOC health dashboard snapshot."""
        snapshot = self.health.snapshot()
        return {
            "overall": snapshot["overall"],
            "by_region": snapshot["by_region"],
            "by_device_type": snapshot["by_device_type"],
            "worst_region": self.health.worst_region(),
        }
