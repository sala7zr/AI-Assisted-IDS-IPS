"""dashboard.py - Streamlit supervision dashboard.

Run with:  streamlit run scripts/dashboard.py --server.address 0.0.0.0
"""
import os

import pandas as pd
import streamlit as st

from config import (ALERT_COLUMNS, ALERTS_CSV, ANOMALIES_CSV, BLOCKED_CSV,
                    CONNECTIONS_CSV, MITRE_MAPPING)

# set_page_config must be the first Streamlit call
st.set_page_config(page_title="AI IDS/IPS Dashboard", layout="wide")

# auto-refresh every 10 seconds (same cycle as realtime_engine.py)
st.markdown("""<meta http-equiv="refresh" content="10">""", unsafe_allow_html=True)

st.title("AI-Assisted IDS / IPS Dashboard")


def load_csv(path, columns=None):
    """Robust CSV loader: missing, empty or half-written files never crash the page."""
    empty = pd.DataFrame(columns=columns) if columns else pd.DataFrame()
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return empty
    try:
        return pd.read_csv(path)
    except Exception:
        return empty


connections = load_csv(CONNECTIONS_CSV)
anomalies = load_csv(ANOMALIES_CSV)
alerts = load_csv(ALERTS_CSV, ALERT_COLUMNS)
blocked_ips = load_csv(BLOCKED_CSV, ["ip", "attack", "time"])

# ---------------- Global threat score ----------------
threat_score = min(100, (len(alerts) * 15) + (len(anomalies) * 3))

col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Total Connections", len(connections))
col2.metric("AI Anomalies", len(anomalies))
col3.metric("Security Alerts", len(alerts))
col4.metric("Blocked IPs", len(blocked_ips))
col5.metric("Threat Score", f"{threat_score}/100")

if threat_score >= 80:
    st.error("Critical Threat Level")
elif threat_score >= 50:
    st.warning("Elevated Threat Level")
else:
    st.success("Normal Threat Level")

st.divider()

# ---------------- Alerts ----------------
st.subheader("Detected Alerts")
if len(alerts) > 0:
    st.dataframe(alerts.drop(columns=["time"], errors="ignore"),
                 use_container_width=True)

    st.subheader("Top Attackers")
    st.bar_chart(alerts["source_ip"].value_counts().head(10))

    st.subheader("Attack Types")
    st.bar_chart(alerts["attack_type"].value_counts())

    st.subheader("Severity Distribution")
    st.bar_chart(alerts["severity"].value_counts())

    st.subheader("MITRE ATT&CK Mapping")
    alerts["MITRE"] = alerts["attack_type"].map(MITRE_MAPPING)
    st.dataframe(alerts[["source_ip", "attack_type", "MITRE", "severity"]],
                 use_container_width=True)

    st.subheader("Attack Timeline")
    alerts["time"] = pd.to_datetime(alerts["time"], errors="coerce")
    timeline = (alerts.groupby(alerts["time"].dt.floor("min"))
                .size().reset_index(name="count"))
    if len(timeline) > 0:
        st.line_chart(timeline.set_index("time")["count"])
else:
    st.info("No alerts detected.")

if len(connections) > 0 and "source_ip" in connections.columns:
    st.subheader("Top Source IPs")
    st.bar_chart(connections["source_ip"].value_counts().head(10))

# ---------------- Campaign prediction ----------------
prediction = "No active campaign detected."
if len(alerts) > 0:
    attack_list = alerts["attack_type"].tolist()
    if "Port Scan" in attack_list and "HTTP Enumeration" in attack_list:
        prediction = "Possible Web Exploitation Campaign"
    elif "Port Scan" in attack_list and "SSH Brute Force" in attack_list:
        prediction = "Credential Attack Campaign"

st.subheader("Attack Campaign Prediction")
st.info(prediction)

# ---------------- SOC recommendations ----------------
st.subheader("AI SOC Recommendations")
if len(alerts) > 0:
    recommendation = """
- Review firewall logs.
- Investigate suspicious hosts.
- Verify authentication attempts.
- Keep malicious IPs blocked.
- Review recent attack timeline.
- Check Zeek and Suricata logs.
"""
else:
    recommendation = """
- No action required.
- System appears healthy.
"""
st.warning(recommendation)

# ---------------- Blocked IPs ----------------
st.subheader("Blocked IPs")
if len(blocked_ips) > 0:
    st.dataframe(blocked_ips, use_container_width=True)
else:
    st.info("No IP blocked yet.")

# ---------------- AI anomalies ----------------
st.subheader("AI Detected Anomalies")
if len(anomalies) > 0:
    shown = [c for c in ["source_ip", "destination_ip", "destination_port",
                         "risk_score", "explanation"] if c in anomalies.columns]
    st.dataframe(anomalies[shown], use_container_width=True)

    if "risk_score" in anomalies.columns:
        st.subheader("Risk Scores")
        st.bar_chart(anomalies.groupby("source_ip")["risk_score"].max())

    for _, row in anomalies.iterrows():
        with st.expander(f"{row['source_ip']} -> {row['destination_ip']}"):
            if "risk_score" in row:
                st.write(f"Risk Score: {row['risk_score']}")
            st.write(row["explanation"])
else:
    st.info("No anomalies detected.")
