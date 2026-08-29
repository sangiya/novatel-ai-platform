"""AI-assisted network operations.

Fault-event classification, incident correlation, root-cause analysis,
runbook matching, and NOC health metrics for service-provider networks.
"""

from novatel_network.model import (
    EventType,
    Incident,
    NetworkEvent,
    RcaHypothesis,
    Severity,
)
from novatel_network.agent import NetworkOpsAgent, TriageResult

__all__ = [
    "EventType",
    "Incident",
    "NetworkEvent",
    "NetworkOpsAgent",
    "RcaHypothesis",
    "Severity",
    "TriageResult",
]

__version__ = "1.0.0"
