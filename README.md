# Cloud Security Monitoring Platform

A simulation-first portfolio project that demonstrates a multi-cloud security monitoring workflow with Terraform + Python + Streamlit.

## Tech Stack

- Python
- Terraform
- Streamlit

## Project Structure

- `terraform/` - provisions log collection definitions for AWS CloudTrail, Azure Activity Log, and GCP Audit Logs (simulation mode)
- `pipeline/` - log generation, normalization, and SIEM-style correlation engine
- `scanners/` - vulnerability scanning modules for AWS/Azure/GCP misconfigurations
- `dashboard/` - unified web UI for logs, alerts, findings, and risk metrics
- `reports/` - HTML/JSON risk assessment report generation

## Feature Mapping

### 1) Multi-cloud log aggregation dashboard

- Sample logs generated in provider-native schema:
  - AWS CloudTrail-like events
  - Azure Activity Log-like events
  - GCP Cloud Audit Log-like events
- Pipeline normalizes all events into a single schema.
- Streamlit dashboard provides filtering by:
  - provider
  - timestamp
  - severity
  - event type

### 2) SIEM-style correlation pipeline

Rule-based near real-time style detections:
- `R1`: suspicious IP seen across multiple clouds in a time window
- `R2`: brute-force style repeated failed logins
- `R3`: privilege escalation sequence (multiple IAM-risk actions in time window)

### 3) Vulnerability scanning modules

Implemented checks:
- AWS: S3 public access detection
- Azure: storage account HTTPS enforcement check
- GCP: overly permissive firewall rules (0.0.0.0/0 + admin ports)

Each finding includes what is wrong and why it is risky.

### 4) Risk assessment reports + severity scoring

- Severity classes: Critical/High/Medium/Low
- Per-cloud aggregate risk score
- Before/After MTTR timeline
- Simulated 50% MTTR reduction metric:
  - manual triage: 120 min
  - automated correlation: 60 min

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

1) (Optional) Generate Terraform collector definitions
```bash
cd terraform
terraform init
terraform apply -auto-approve
cd ..
```

2) Generate and process logs
```bash
python pipeline/generate_sample_logs.py
python pipeline/normalize.py
python pipeline/correlator.py
```

3) Run vulnerability scans
```bash
python scanners/run_scans.py
```

4) Generate risk reports
```bash
python reports/report_generator.py
```

5) Launch dashboard
```bash
streamlit run dashboard/app.py
```

## Notes

- This project intentionally avoids heavy infrastructure (no Kubernetes, Kafka, or microservices).
- It is designed to be explainable in a technical interview and maps directly to core cloud security monitoring concepts.
