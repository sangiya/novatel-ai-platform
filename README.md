# novatel-ai-platform

AI-assisted network operations: fault-event classification, incident correlation, root-cause analysis, runbook matching, and NOC health metrics.

This deterministic Python agent ingests fault events from routers, switches, transport, and CDN elements, classifies them by type and severity, correlates related events into incidents, proposes likely root causes with recommended remediation actions, matches each issue to the best runbook, and aggregates a network-health dashboard for a NOC. It is fully rule-based — no external services or model calls at runtime.

## Architecture

```
             ┌─────────────┐     ┌───────────┐     ┌───────────┐
 Event Ingest│  Classifier │     │Correlator │     │RCA / KB   │
 (alarm) ───▶│ (keywords)  │────▶│ (window)  │────▶│ (rules)   │
             └─────────────┘     └───────────┘     └─────┬─────┘
                                                          │
                                          ┌───────────────▼──────────────┐
                                          │      Incident(s) + RCA       │
                                          └───────────────┬──────────────┘
                                                          ▼
                                            ┌─────────────────────────┐
                                            │  NOC Dashboard / Health │
                                            └─────────────────────────┘
```

The pipeline: `Event Ingest → Classifier → Correlator → RCA/Knowledge base → Incident(s) → NOC Dashboard`.

## Event types

| Type | Example trigger | Default severity |
|------|-----------------|------------------|
| `LINK_DOWN` | Physical or admin port down | MAJOR |
| `PORT_FLAPPING` | Repeated link oscillations | MAJOR |
| `HIGH_LATENCY` | Elevated RTT / queueing delay | WARNING |
| `PACKET_LOSS` | Dropped or errored frames | WARNING |
| `BGP_DOWN` | BGP session / peer loss | CRITICAL |
| `DEVICE_UNREACHABLE` | Device/SNMP unresponsive | MAJOR |
| `CONGESTION` | Oversubscription / queue full | MAJOR |
| `DDOS` | Volumetric or protocol attack | CRITICAL |
| `INTRUSION` | IDS/IPS signature or anomaly | CRITICAL |
| `CAPACITY` | Provisioning limit reached | WARNING |
| `UNKNOWN` | Unrecognized alarm | WARNING |

## Usage

```python
from novatel_network import NetworkOpsAgent

agent = NetworkOpsAgent(window_seconds=900)

hyp = agent.ingest_raw(
    message="MAJOR link down on core interface Gi0/0/1",
    device_id="r1",
    region="eu-west",
    device_type="router",
)
print(hyp.likely_root_cause)
print(hyp.recommended_actions)
print(hyp.matched_runbook)

# Free-text triage without an incident
t = agent.triage("DDoS attack saturating the edge uplink")
print(t.event_type, t.severity, t.matched_runbook)

# Health dashboard for the NOC
report = agent.health_report()
print(report["overall"].total)
print(report["worst_region"])
```

## Running the tests

```bash
pip install -r requirements.txt
pytest --tb=short
```
