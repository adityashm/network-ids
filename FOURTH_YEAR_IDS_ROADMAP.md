# 4th-Year Upgrade Roadmap for IDS Project

This document defines the next-stage features to transform your current IDS (ML + rule engine + web dashboard) into a final-year, production-style cybersecurity platform.

Format used for every addon:
1. Feature Name
2. Functionality to Implement
3. Prompt to Complete that Feature

## 1. Feature Name: Persistent Alert and Incident Database
Functionality to Implement:
- Move alerts from transient memory into persistent database storage (SQLite for MVP, PostgreSQL for full version).
- Create core entities: `Alert`, `FlowRecord`, `Incident`, `AlertStatusHistory`, `AnalystNote`.
- Add alert status lifecycle: `new`, `triaged`, `false_positive`, `confirmed`, `resolved`.
- Add APIs for list/filter/search/pagination by source IP, severity, type, and date range.
- Add immutable audit trail for every status or note update.

Prompt to Complete that Feature:
- Implement persistent alert/incident storage for this Flask IDS. Add SQLAlchemy models and migrations for Alert, Incident, AlertStatusHistory, and AnalystNote. Refactor current alert emission flow to write to DB first, then broadcast over Socket.IO. Build REST endpoints for filtering, pagination, and status updates. Add tests and sample seed data.

## 2. Feature Name: Authentication and Role-Based Access Control (RBAC)
Functionality to Implement:
- Add secure authentication (login/logout/session).
- Add user roles: `admin`, `analyst`, `viewer`.
- Restrict sensitive operations (start/stop capture, config edit, model reload) by role.
- Add account lockout after repeated failed logins.
- Add route and Socket.IO authorization checks.

Prompt to Complete that Feature:
- Add authentication and RBAC to this IDS app. Implement User model with password hashing, session auth, role guards for Flask routes and Socket.IO events, login lockout protection, and role-aware frontend controls. Add unit and integration tests for unauthorized access paths.

## 3. Feature Name: Threat Intelligence Enrichment
Functionality to Implement:
- Enrich suspicious IPs/domains with reputation, ASN, geo, and blacklist context.
- Build provider adapter layer so multiple threat-intel feeds can be plugged in.
- Cache enrichment results to reduce API calls and latency.
- Show confidence score and source feed in UI.

Prompt to Complete that Feature:
- Integrate threat intelligence enrichment into IDS alerts. Add enrichment service adapters, caching layer, and async enrichment worker. Extend alert schema with reputation metadata and feed source. Update dashboard to show enriched alert details and fallback behavior when external APIs are unavailable.

## 4. Feature Name: Explainable AI for ML Alerts (XAI)
Functionality to Implement:
- For each ML-positive alert, compute feature contributions using SHAP/LIME-like methods.
- Show top contributing features and plain-language reason in the dashboard.
- Store explanation payload with alert record.
- Add downloadable explanation report (JSON/PDF).

Prompt to Complete that Feature:
- Add explainability to ML detections in this IDS. For every malicious prediction, compute and persist top feature contributions. Build API and UI panel to visualize contributions and human-readable explanation text. Add export endpoint and tests validating explanation schema.

## 5. Feature Name: Adaptive Thresholding and Analyst Feedback Loop
Functionality to Implement:
- Learn baseline traffic behavior per host/time window.
- Auto-adjust detection thresholds (scan/flood/bruteforce) based on baseline.
- Use analyst feedback labels (`true_positive`, `false_positive`) to tune thresholds.
- Keep threshold version history and rollback support.

Prompt to Complete that Feature:
- Implement adaptive threshold tuning in enhanced_detection.py using rolling traffic baselines and analyst feedback labels. Add threshold state persistence, auto-tuning scheduler, rollback capability, and dashboard controls to review/approve threshold changes. Include before/after false-positive metrics.

## 6. Feature Name: Attack Correlation Engine and Timeline Graph
Functionality to Implement:
- Correlate low-level alerts into single high-confidence incidents.
- Build attack timeline: reconnaissance -> exploitation -> post-exploitation indicators.
- Create graph model for entities (source, destination, ports, protocols, event types).
- Compute incident risk score from sequence and temporal proximity.

Prompt to Complete that Feature:
- Build an alert correlation engine that clusters related events into incidents using shared entities and time windows. Add attack timeline generation and graph-ready data model. Expose incident scoring API and render timeline/graph views in dashboard.

## 7. Feature Name: Multi-Sensor Distributed Architecture
Functionality to Implement:
- Create remote sensor agents for different machines/subnets.
- Central server receives normalized telemetry from all sensors.
- Add secure transport and sensor identity verification.
- Add heartbeat, health status, and automatic reconnect.
- Filter alerts by sensor location/network segment.

Prompt to Complete that Feature:
- Design distributed IDS sensors with a central coordinator. Implement a lightweight sensor client that captures local traffic, preprocesses flows, and sends signed telemetry to the central server. Add heartbeat/health APIs and UI pages for sensor fleet monitoring.

## 8. Feature Name: SIEM and Webhook Export Integrations
Functionality to Implement:
- Export alerts in standard formats (JSON, CEF, ECS-like schema).
- Add outbound connectors: webhook, Elastic-compatible, Splunk-style endpoint.
- Add retry queue and dead-letter handling for failed deliveries.
- Track per-destination delivery status and failures.

Prompt to Complete that Feature:
- Implement outbound alert integrations for SIEM/webhooks. Add pluggable exporters, async delivery queue with retries, dead-letter handling, and delivery status persistence. Build configuration UI and health dashboard for each integration.

## 9. Feature Name: MLOps Lifecycle (Versioning, Drift Detection, Retraining)
Functionality to Implement:
- Register model versions with training metadata (dataset hash, metrics, feature schema).
- Detect data drift and concept drift on live traffic.
- Trigger retraining workflow when drift exceeds threshold.
- Support canary model rollout before full promotion.

Prompt to Complete that Feature:
- Upgrade this IDS ML workflow to MLOps: add model registry, drift monitors, retraining trigger pipeline, and canary deployment between model versions. Track and display active model version, drift indicators, and candidate model performance in dashboard.

## 10. Feature Name: Automated Evaluation Harness and Benchmark Reports
Functionality to Implement:
- Build replay framework for benign + attack PCAP scenarios.
- Measure detection KPIs: precision, recall, F1, false-positive rate, detection latency, MTTD.
- Generate benchmark report (HTML/PDF) after each run.
- Add one-command benchmark script for pre-demo validation.

Prompt to Complete that Feature:
- Build an IDS benchmarking harness that replays curated traffic scenarios, collects detections, computes quality and latency metrics, and generates a report. Integrate it as a repeatable command for release/demo checks.

## 11. Feature Name: Analyst Case Management Workflow
Functionality to Implement:
- Convert alerts into assignable cases.
- Add case priority, SLA timer, owner, notes, and closure reason.
- Attach evidence artifacts (pcap snippet, explanation, flow stats).
- Export case summary for reports and viva.

Prompt to Complete that Feature:
- Implement SOC-style case management in the IDS dashboard. Add Case entities, assignment workflow, SLA tracking, evidence attachments, and report export templates. Link alerts to cases and provide analyst activity timeline.

## 12. Feature Name: Production Deployment Hardening (Docker + TLS)
Functionality to Implement:
- Containerize app, DB, and worker services.
- Add reverse proxy with TLS termination.
- Separate dev/prod config and secrets handling.
- Add health checks, backup plan, and resource limits.

Prompt to Complete that Feature:
- Containerize this IDS platform with Docker Compose (app + DB + worker), add reverse proxy TLS, production environment configuration, health checks, and deployment docs. Include backup/restore instructions and operational runbook.

## Suggested Implementation Sequence (Best for 4th-Year Project Delivery)
1. Persistent Alert DB
2. Auth + RBAC
3. Threat Intel Enrichment
4. XAI for ML Alerts
5. Adaptive Thresholding
6. Correlation Timeline Graph
7. SIEM/Webhook Integrations
8. MLOps Lifecycle
9. Multi-Sensor Architecture
10. Benchmark Harness + Deployment Hardening

## Milestone Plan
1. Milestone A (Month 1-2): Platform Core
- Deliver DB persistence, RBAC, audit logs, and improved dashboard state.

2. Milestone B (Month 3-4): Detection Intelligence
- Deliver enrichment, explainability, adaptive thresholds, and incident correlation.

3. Milestone C (Month 5-6): Industry-Grade Operations
- Deliver SIEM exports, MLOps pipeline, distributed sensors, and benchmark automation.

4. Final Showcase Package
- Architecture diagram
- KPI comparison chart (before vs after)
- 3-minute guided demo script
- Deployment and runbook documentation
