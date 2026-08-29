"""Runbook matching.

Scores every known runbook against an event or incident and returns the best
match. Scoring combines a strong signal from the event's classified type with
keyword overlap against the runbook's vocabulary. If no runbook clears a
minimum threshold, the result reports no match rather than forcing a poor
recommendation. Unknown/unclassified types rely purely on keyword overlap.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from novatel_network.knowledge_base import KnowledgeBase, RunbookRef
from novatel_network.model import EventType, Incident, NetworkEvent

_WORD = re.compile(r"[a-z0-9_]+")

#: Weight given to the classified type signal vs. raw keyword overlap.
_TYPE_WEIGHT = 0.6
_OVERLAP_WEIGHT = 0.4


def _tokens(text: str) -> set[str]:
    return set(_WORD.findall((text or "").lower()))


@dataclass
class MatchResult:
    """Outcome of matching an event/incident against the runbook library."""

    runbook: str
    score: float
    matched: bool


class RunbookMatcher:
    """Deterministic runbook scoring and selection."""

    def __init__(self, knowledge_base: KnowledgeBase | None = None) -> None:
        self.knowledge_base = knowledge_base or KnowledgeBase()
        self.min_score = 0.25

    def _candidate_text(
        self, event: NetworkEvent | None, incident: Incident | None
    ) -> str:
        parts: list[str] = []
        if incident is not None:
            parts.append(incident.primary_type.value)
        if event is not None:
            parts.append(event.event_type.value)
            parts.append(event.raw_message)
            parts.extend(str(v) for v in event.extra.values())
        return " ".join(parts)

    def _primary_type(
        self, event: NetworkEvent | None, incident: Incident | None
    ) -> EventType | None:
        if incident is not None:
            return incident.primary_type
        if event is not None:
            return event.event_type
        return None

    def _score(
        self,
        text_tokens: set[str],
        primary_type: EventType | None,
        ref: RunbookRef,
    ) -> float:
        """Combine a type-match signal with keyword overlap into a score."""
        ref_tokens = _tokens(" ".join(ref.keywords))

        overlap = 0.0
        if ref_tokens:
            overlap = len(text_tokens & ref_tokens) / len(ref_tokens)

        type_match = 0.0
        if primary_type is not None and primary_type != EventType.UNKNOWN:
            if ref.applies_to == primary_type:
                type_match = 1.0

        return _TYPE_WEIGHT * type_match + _OVERLAP_WEIGHT * overlap

    def match(
        self,
        event: NetworkEvent | None = None,
        incident: Incident | None = None,
    ) -> MatchResult:
        """Return the best-scoring runbook, else a no-match result.

        At least one of ``event`` / ``incident`` must be provided.
        """
        if event is None and incident is None:
            raise ValueError("provide an event or an incident to match")

        text_tokens = _tokens(self._candidate_text(event, incident))
        primary_type = self._primary_type(event, incident)

        refs = self.knowledge_base.runbook_refs

        if not refs:
            return MatchResult(runbook="", score=0.0, matched=False)

        best: tuple[float, RunbookRef] | None = None
        for ref in refs:
            score = self._score(text_tokens, primary_type, ref)
            if best is None or score > best[0]:
                best = (score, ref)

        assert best is not None
        score, ref = best
        if score >= self.min_score:
            return MatchResult(runbook=ref.name, score=round(score, 4), matched=True)
        return MatchResult(runbook="", score=round(score, 4), matched=False)
