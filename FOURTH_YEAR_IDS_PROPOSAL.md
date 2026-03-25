# Final-Year Project Proposal
## Title: Next-Generation Hybrid Intrusion Detection and Incident Intelligence Platform

## 1. Problem Statement
Modern networks generate high-volume, heterogeneous traffic where traditional signature-only Intrusion Detection Systems (IDS) miss novel attack behavior, while pure anomaly-based systems often produce high false positives. In academic and small enterprise environments, this creates two practical gaps:

1. Detection Quality Gap: Existing lightweight IDS deployments identify suspicious events but struggle to correlate them into actionable incidents, leading to alert fatigue.
2. Operational Gap: Many student-built IDS prototypes focus on detection only and lack analyst workflow features such as incident tracking, prioritization, explainability, and auditability.
3. Lifecycle Gap: Models are trained once and deployed statically, without drift monitoring, versioning, or retraining governance.

The current project already implements a hybrid IDS using ML and rule-based detection with a Flask dashboard. The proposed final-year work upgrades this into a research-to-practice platform that is measurable, explainable, and operationally mature.

## 2. Objectives
### 2.1 Primary Objective
Design and implement a scalable, explainable, and operations-ready IDS platform that improves detection relevance and analyst decision support over the current baseline system.

### 2.2 Specific Objectives
1. Add persistent incident data management with alert lifecycle and audit history.
2. Introduce secure multi-user access control for safe operation in lab or departmental environments.
3. Integrate threat intelligence enrichment to improve context for alerts.
4. Add explainable AI for ML predictions to improve analyst trust.
5. Implement adaptive detection thresholds based on baseline behavior and analyst feedback.
6. Build attack correlation and timeline generation for incident-level understanding.
7. Add SIEM/webhook export for interoperability with standard security tooling.
8. Introduce MLOps capabilities: model versioning, drift detection, and controlled retraining.
9. Provide automated evaluation harness for reproducible benchmarking.
10. Package the system with deployment hardening for production-like demonstration.

## 3. Methodology
### 3.1 Research and Development Approach
The project will follow an iterative, milestone-driven applied research methodology:

1. Baseline Establishment:
- Use the existing hybrid IDS as baseline.
- Record baseline KPIs: precision, recall, F1, false positive rate, detection latency.

2. Modular Enhancement:
- Implement one addon module at a time.
- Validate each module independently using synthetic and replayed network traces.

3. Integration and Hardening:
- Integrate modules into unified backend and dashboard.
- Add security controls and operational guardrails.

4. Comparative Evaluation:
- Compare pre-upgrade vs post-upgrade performance on identical scenarios.
- Report quantitative gains and qualitative analyst usability improvements.

### 3.2 Technical Work Packages
#### WP1: Data and Incident Core
- Implement relational schema for alerts/incidents/status history.
- Add API endpoints for filter/search/pagination and incident updates.

#### WP2: Security and Access Control
- Add authentication and role-based authorization.
- Protect privileged actions and enforce secure session controls.

#### WP3: Detection Intelligence Enhancements
- Add threat-intel enrichment.
- Add explainability for ML verdicts.
- Add adaptive thresholding and feedback loop.
- Implement incident correlation graph and timeline.

#### WP4: Interoperability and Operations
- Add SIEM/webhook exports with delivery tracking.
- Add model lifecycle controls with drift monitoring.
- Add benchmark harness and release validation scripts.

#### WP5: Deployment and Demonstration
- Containerize components.
- Add reverse proxy/TLS and operational runbook.
- Prepare final live demo scenarios and benchmark report.

### 3.3 Tools and Technology Stack
- Backend: Python, Flask, Flask-SocketIO
- Detection: Rule engine (`enhanced_detection.py`) + ML model (`scikit-learn`)
- Feature extraction: `pyshark` + flow feature engineering
- Data: SQLite/PostgreSQL
- Frontend: HTML/Tailwind + Socket.IO
- MLOps/Evaluation: Python pipelines, drift metrics, report generation
- Deployment: Docker, reverse proxy (Nginx/Caddy), TLS

## 4. Expected Outcomes
1. A production-style hybrid IDS prototype with persistent incident intelligence.
2. Improved detection quality and reduced false-positive overhead.
3. Explainable alert outputs for analyst trust and academic defensibility.
4. Incident correlation and timeline visualization for faster triage.
5. Interoperability with external systems via standard alert export channels.
6. Reproducible benchmark framework for continuous performance measurement.
7. Deployable package with clear operational documentation.

### 4.1 Innovation and Academic Contribution
- Demonstrates integration of ML + heuristic detection + analyst workflow in one platform.
- Shows practical approach to reducing alert fatigue using correlation and feedback tuning.
- Provides measurable model governance through drift and retraining triggers.
- Offers an end-to-end cybersecurity engineering artifact suitable for academic evaluation and industry portfolio.

## 5. Timeline (Proposed 24-Week Plan)
### Phase 1: Foundation (Weeks 1-6)
1. Week 1-2:
- Finalize architecture and schema design.
- Establish baseline metrics and benchmark datasets.
2. Week 3-4:
- Implement persistent alert/incident DB and APIs.
3. Week 5-6:
- Implement authentication + RBAC and secure endpoint gating.

### Phase 2: Intelligence Upgrades (Weeks 7-14)
1. Week 7-8:
- Threat intelligence enrichment module.
2. Week 9-10:
- Explainable AI integration for ML alerts.
3. Week 11-12:
- Adaptive thresholding with analyst feedback loop.
4. Week 13-14:
- Correlation engine and attack timeline graph.

### Phase 3: Operational Maturity (Weeks 15-20)
1. Week 15-16:
- SIEM/webhook export integrations and retry queue.
2. Week 17-18:
- Model versioning + drift monitoring pipeline.
3. Week 19-20:
- Automated evaluation harness and report generation.

### Phase 4: Deployment and Final Validation (Weeks 21-24)
1. Week 21-22:
- Containerization, reverse proxy, and TLS hardening.
2. Week 23:
- End-to-end integrated testing and performance tuning.
3. Week 24:
- Final demo rehearsal, report consolidation, and viva documentation.

## 6. Evaluation Metrics
### 6.1 Detection Performance Metrics
1. Precision
2. Recall
3. F1-Score
4. False Positive Rate (FPR)
5. False Negative Rate (FNR)
6. Detection Latency (event-to-alert time)

### 6.2 Incident Quality and Analyst Workflow Metrics
1. Mean Time to Detect (MTTD)
2. Mean Time to Triage (MTTT)
3. Alert-to-Incident Compression Ratio (how many alerts become one correlated incident)
4. Analyst Actionability Score (expert feedback scale)
5. Percentage of alerts with explainability payload

### 6.3 Operational and System Metrics
1. API response latency (p50/p95)
2. Socket event throughput under load
3. Export delivery success rate (SIEM/webhook)
4. System uptime during capture sessions
5. Resource consumption (CPU, RAM) under benchmark load

### 6.4 Model Lifecycle Metrics
1. Drift score trend over time
2. Retraining trigger frequency
3. Candidate vs active model performance delta
4. Canary rollout success criteria

## 7. Risk Assessment and Mitigation
1. High false positives in dynamic network environments:
- Mitigation: adaptive thresholding, correlation, analyst feedback loop.
2. External threat-intel API instability:
- Mitigation: caching, fallback mode, provider abstraction.
3. Dataset bias and model drift:
- Mitigation: drift monitoring and scheduled retraining validation.
4. Deployment complexity:
- Mitigation: phased containerization and runbook-driven operations.

## 8. Deliverables
1. Source code for all enhancement modules.
2. Database schema and migration scripts.
3. Updated dashboard with intelligence and case-management views.
4. Evaluation harness and benchmark report generator.
5. Deployment bundle (containers + config templates + runbook).
6. Final dissertation/report with comparative KPI analysis.
7. Viva-ready demo script and architecture diagrams.

## 9. Conclusion
This proposal upgrades the existing IDS from a detection prototype into an analyst-centric, measurable, and deployment-ready cybersecurity platform. By combining persistent incident intelligence, explainable ML, adaptive detection, operational integrations, and rigorous benchmarking, the final-year project will deliver both academic depth and practical relevance.
