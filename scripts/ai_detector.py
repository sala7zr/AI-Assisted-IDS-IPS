"""ai_detector.py - unsupervised anomaly detection with Isolation Forest."""
import sys

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest

from config import (ANALYZED_CSV, ANOMALIES_CSV, CONNECTIONS_CSV, MODEL_PATH,
                    ensure_dirs)

# Zeek conn_state -> numeric value (unknown states -> 0)
CONN_STATE_ENCODED = {
    "SF": 1,    # normally terminated
    "S0": 2,    # no reply (typical of a scan)
    "REJ": 3,   # rejected
    "RSTO": 4,  # reset by originator
}

FEATURES = ["source_port", "destination_port", "duration",
            "orig_bytes", "resp_bytes", "conn_state_num"]


def explain_anomaly(row):
    reasons = []
    if row["duration"] > 60:
        reasons.append("Unusually long connection")
    if row["destination_port"] > 10000:
        reasons.append("Rare destination port")
    if row["orig_bytes"] > 50000:
        reasons.append("High outbound traffic")
    if row["resp_bytes"] > 50000:
        reasons.append("High inbound traffic")
    if str(row["service"]) in ["0", "-", "unknown"]:
        reasons.append("Unknown service")
    if row["destination_ip"] == "255.255.255.255":
        reasons.append("Broadcast traffic")
    if len(reasons) == 0:
        reasons.append("Statistical anomaly detected")
    return "; ".join(reasons)


def calculate_risk(row):
    score = 0
    if row["destination_port"] > 10000:
        score += 25
    if row["duration"] > 60:
        score += 20
    if row["orig_bytes"] > 50000:
        score += 20
    if row["resp_bytes"] > 50000:
        score += 20
    if str(row["service"]) in ["0", "-", "unknown"]:
        score += 15
    return min(score, 100)


def main():
    ensure_dirs()
    print("Anomalies detection process initialized.")

    try:
        df = pd.read_csv(CONNECTIONS_CSV)
    except (FileNotFoundError, pd.errors.EmptyDataError):
        print("connections.csv missing or empty.")
        sys.exit(0)
    if len(df) < 2:
        print("Not enough connections to analyse.")
        sys.exit(0)

    # Zeek uses "-" for missing values
    df.replace("-", 0, inplace=True)

    df["conn_state_num"] = df["conn_state"].map(CONN_STATE_ENCODED).fillna(0)

    for col in FEATURES:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)
    X = df[FEATURES]

    # contamination=0.01 -> we assume ~1% of connections are anomalous
    model = IsolationForest(contamination=0.01, random_state=42)
    model.fit(X)
    joblib.dump(model, MODEL_PATH)

    df["anomaly"] = model.predict(X)               # -1 = anomaly, 1 = normal
    df["anomaly_score"] = model.decision_function(X)  # lower = more abnormal

    # Ignore well-known destination ports (<= 1024)
    anomalies = df[(df["anomaly"] == -1) & (df["destination_port"] > 1024)].copy()

    if len(anomalies) > 0:
        anomalies["explanation"] = anomalies.apply(explain_anomaly, axis=1)
        anomalies["risk_score"] = anomalies.apply(calculate_risk, axis=1)
    else:
        anomalies["explanation"] = []
        anomalies["risk_score"] = []

    df.to_csv(ANALYZED_CSV, index=False)
    anomalies.to_csv(ANOMALIES_CSV, index=False)

    print("\n=== AI DETECTED ANOMALIES ===\n")
    if len(anomalies) > 0:
        print(anomalies[["source_ip", "destination_ip", "destination_port",
                         "protocol", "service", "risk_score",
                         "explanation"]].to_string())
    print(f"\nTotal anomalies detected: {len(anomalies)}")
    print("\nAnalysis completed.")


if __name__ == "__main__":
    main()
