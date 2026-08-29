"""Root-cause analysis.

Builds an :class:`RcaHypothesis` for an incident by looking up the knowledge
base for the incident's primary type and adjusting confidence based on the
supporting evidence in the correlated events.
"""

from __future__ import annotations

from novatel_network.knowledge_base import KnowledgeBase
from novatel_network.model import EventType, Incident, RcaHypothesis


def _evidence_boost(incident: Incident) -> float:
    """Small confidence adjustment from the amount of supporting evidence.

    Multiple correlated events strengthen the diagnosis (up to a cap); a
    single event contributes nothing.
    """
    count = len(incident.related_events)
    return min(0.05, (count - 1) * 0.01)


class RcaEngine:
    """Deterministic root-cause analysis over correlated incidents."""

    def __init__(self, knowledge_base: KnowledgeBase | None = None) -> None:
        self.knowledge_base = knowledge_base or KnowledgeBase()

    def analyze(self, incident: Incident) -> RcaHypothesis:
        """Build a root-cause hypothesis with recommended actions."""
        entry = self.knowledge_base.lookup(incident.primary_type)
        if entry is None:
            entry = self.knowledge_base.lookup(EventType.UNKNOWN)

        confidence = max(0.0, min(1.0, entry.confidence + _evidence_boost(incident)))

        return RcaHypothesis(
            incident_id=incident.id,
            likely_root_cause=entry.root_cause,
            confidence=confidence,
            recommended_actions=list(entry.actions),
            matched_runbook=entry.runbook,
        )
