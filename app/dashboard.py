from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import streamlit as st

st.set_page_config(page_title="PromptGuardX SOC Dashboard", layout="wide")
st.title("PromptGuardX — AI Application Runtime Security")
st.caption("SOC dashboard for prompt injection, RAG poisoning, PII leakage, and AI-agent tool abuse")

path = Path("runtime_data/incidents.jsonl")
if not path.exists() or not path.read_text(encoding="utf-8").strip():
    st.warning("No incidents found. Run: python scripts/simulate_attacks.py")
    st.stop()

records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
findings = []
for rec in records:
    for finding in rec.get("findings", []):
        findings.append({
            "timestamp": rec["timestamp"],
            "incident_id": rec["incident_id"],
            "tenant": rec["tenant"],
            "risk_score": rec["risk_score"],
            "decision": rec["decision"],
            "category": finding["category"],
            "severity": finding["severity"],
            "owasp_llm": finding["owasp_llm"],
            "mitre_atlas": finding["mitre_atlas"],
            "evidence": finding["evidence"],
        })

inc_df = pd.DataFrame(records)
finding_df = pd.DataFrame(findings)

c1, c2, c3, c4 = st.columns(4)
c1.metric("Incidents", len(inc_df))
c2.metric("Findings", len(finding_df))
c3.metric("Blocked", int((inc_df["decision"] == "block").sum()))
c4.metric("Avg Risk", round(float(inc_df["risk_score"].mean()), 1))

st.subheader("Incident Queue")
st.dataframe(inc_df[["timestamp", "incident_id", "tenant", "user_role", "model", "risk_score", "risk_level", "decision", "analyst_summary"]], use_container_width=True)

st.subheader("Findings by Category")
st.bar_chart(finding_df["category"].value_counts())

st.subheader("Detailed Findings")
st.dataframe(finding_df, use_container_width=True)

selected = st.selectbox("View incident timeline", inc_df["incident_id"].tolist())
record = next(r for r in records if r["incident_id"] == selected)
st.json(record["timeline"])

