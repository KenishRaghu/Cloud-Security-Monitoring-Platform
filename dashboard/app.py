import json
from pathlib import Path

import pandas as pd
import streamlit as st

BASE = Path(__file__).parent.parent
NORMALIZED_FILE = BASE / "pipeline" / "data" / "normalized" / "normalized_logs.json"
ALERTS_FILE = BASE / "pipeline" / "data" / "normalized" / "correlated_alerts.json"
FINDINGS_FILE = BASE / "scanners" / "findings.json"
REPORT_FILE = BASE / "reports" / "report_summary.json"

st.set_page_config(page_title="Cloud Security Monitoring Platform", layout="wide")
st.title("Cloud Security Monitoring Platform")

if not NORMALIZED_FILE.exists():
    st.warning("No normalized logs found. Run pipeline scripts first.")
    st.stop()

logs = json.loads(NORMALIZED_FILE.read_text())
df = pd.DataFrame(logs)

st.sidebar.header("Filters")
provider_filter = st.sidebar.multiselect("Provider", sorted(df["provider"].unique()), default=sorted(df["provider"].unique()))
severity_filter = st.sidebar.multiselect("Severity", sorted(df["severity"].unique()), default=sorted(df["severity"].unique()))
event_filter = st.sidebar.multiselect("Event Type", sorted(df["event_type"].unique()), default=sorted(df["event_type"].unique()))

min_ts = pd.to_datetime(df["timestamp"]).min().to_pydatetime()
max_ts = pd.to_datetime(df["timestamp"]).max().to_pydatetime()
start_ts, end_ts = st.sidebar.slider("Timestamp Window", min_value=min_ts, max_value=max_ts, value=(min_ts, max_ts))

filtered = df[
    df["provider"].isin(provider_filter)
    & df["severity"].isin(severity_filter)
    & df["event_type"].isin(event_filter)
    & (pd.to_datetime(df["timestamp"]) >= pd.to_datetime(start_ts))
    & (pd.to_datetime(df["timestamp"]) <= pd.to_datetime(end_ts))
]

st.subheader("Unified Multi-cloud Log View")
st.dataframe(filtered[["provider", "timestamp", "severity", "event_type", "source_ip", "identity", "status"]], use_container_width=True)

col1, col2 = st.columns(2)
with col1:
    st.subheader("Correlation Alerts")
    alerts = json.loads(ALERTS_FILE.read_text()) if ALERTS_FILE.exists() else []
    st.write(f"Total alerts: {len(alerts)}")
    st.json(alerts)

with col2:
    st.subheader("Vulnerability Findings")
    findings = json.loads(FINDINGS_FILE.read_text()) if FINDINGS_FILE.exists() else []
    st.write(f"Total findings: {len(findings)}")
    st.json(findings)

st.subheader("Risk & MTTR Summary")
if REPORT_FILE.exists():
    report = json.loads(REPORT_FILE.read_text())
    st.metric("MTTR Reduction", f"{report['mttr']['reduction_percent']}%")
    st.bar_chart(pd.DataFrame([report["cloud_scores"]]).T.rename(columns={0: "risk_score"}))
else:
    st.info("No report summary found. Run report generation first.")
