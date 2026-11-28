"""analyzer.py - rule/threshold based attack detection + campaign correlation."""
import sys
from datetime import datetime

import pandas as pd

from config import ALERT_COLUMNS, ALERTS_CSV, CONNECTIONS_CSV, THRESHOLDS, ensure_dirs

alerts = []


def create_alert(source_ip, attack_type, severity, intent, confidence, explanation):
    alerts.append({
        "source_ip": source_ip,
        "attack_type": attack_type,
        "severity": severity,
        "intent": intent,
        "confidence": confidence,
        "explanation": explanation,
        "time": datetime.now(),
    })


def count_per_source(frame):
    return frame["source_ip"].value_counts()


def detect(df):
    dport = df["destination_port"].astype(str)

    # --- Port Scan: many distinct destination ports ---
    ports = df.groupby("source_ip")["destination_port"].nunique()
    for ip, n in ports.items():
        if n > THRESHOLDS["port_scan"]:
            create_alert(ip, "Port Scan", "HIGH", "Reconnaissance", 92,
                         f"Host contacted {n} different ports. "
                         f"This behavior strongly matches network discovery")

    # --- ICMP Flood ---
    for ip, n in count_per_source(df[df["protocol"] == "icmp"]).items():
        if n > THRESHOLDS["icmp_flood"]:
            create_alert(ip, "ICMP Flood", "CRITICAL", "Denial of Service", 95,
                         f"Host generated {n} ICMP packets. "
                         f"This behavior resembles a flooding attack.")

    # --- DNS Flood ---
    for ip, n in count_per_source(df[df["service"] == "dns"]).items():
        if n > THRESHOLDS["dns_flood"]:
            create_alert(ip, "DNS Flood", "HIGH", "Service Disruption", 88,
                         f"Host generated {n} DNS requests "
                         f"in a short period of time.")

    # --- SMB Enumeration (ports 139 / 445) ---
    for ip, n in count_per_source(df[dport.isin(["139", "445"])]).items():
        if n > THRESHOLDS["smb_enum"]:
            create_alert(ip, "SMB Enumeration", "HIGH", "Lateral Movement", 85,
                         f"Host contacted SMB services {n} times.")

    # --- SSH Brute Force (port 22) ---
    for ip, n in count_per_source(df[dport == "22"]).items():
        if n > THRESHOLDS["brute_force"]:
            create_alert(ip, "SSH Brute Force", "CRITICAL", "Credential Access", 96,
                         f"Host generated {n} SSH login attempts.")

    # --- FTP Brute Force (port 21) ---
    for ip, n in count_per_source(df[dport == "21"]).items():
        if n > THRESHOLDS["brute_force"]:
            create_alert(ip, "FTP Brute Force", "CRITICAL", "Credential Access", 94,
                         f"Host generated {n} FTP login attempts.")

    # --- HTTP Enumeration (ports 80 / 443) ---
    for ip, n in count_per_source(df[dport.isin(["80", "443"])]).items():
        if n > THRESHOLDS["http_enum"]:
            create_alert(ip, "HTTP Enumeration", "HIGH", "Web Reconnaissance", 87,
                         f"Host generated {n} HTTP requests. "
                         f"This resembles web resource discovery.")


def correlate_campaigns():
    """Escalate intent/confidence when one IP shows a coherent attack sequence."""
    attacks_by_ip = {}
    for alert in alerts:
        attacks_by_ip.setdefault(alert["source_ip"], []).append(alert["attack_type"])

    for alert in alerts:
        observed = attacks_by_ip[alert["source_ip"]]
        if "Port Scan" in observed and "HTTP Enumeration" in observed:
            alert["intent"] = "Possible exploitation Preparation"
            alert["confidence"] = 95
            alert["explanation"] += (" Attack sequence indicates "
                                     "preparation for exploitation.")
        elif "Port Scan" in observed and "SSH Brute Force" in observed:
            alert["intent"] = "Credential attack Campaign"
            alert["confidence"] = 98
            alert["explanation"] += (" Attacker is likely attempting "
                                     "credential compromise.")


def main():
    ensure_dirs()
    try:
        df = pd.read_csv(CONNECTIONS_CSV, dtype=str)
    except (FileNotFoundError, pd.errors.EmptyDataError):
        print("connections.csv missing or empty.")
        sys.exit(0)

    detect(df)
    correlate_campaigns()

    alerts_df = pd.DataFrame(alerts, columns=ALERT_COLUMNS)
    print("\n=== ALERTS DETECTED ===\n")
    if len(alerts_df) > 0:
        print(alerts_df[["source_ip", "attack_type", "intent",
                         "confidence", "severity"]])
        print("\nAlerts exported successfully.")
    else:
        print("No alerts detected.")
    # An empty (but well-formed) file is written so other modules can read it
    alerts_df.to_csv(ALERTS_CSV, index=False)


if __name__ == "__main__":
    main()
