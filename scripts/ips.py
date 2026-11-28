"""ips.py - automatic IP blocking with iptables (the "prevention" part).

Environment variables:
    IDS_WHITELIST  comma-separated IPs that must never be blocked
                   (gateway, admin workstation, the IDS server itself...)
    IDS_DRY_RUN=1  print the firewall commands instead of running them
"""
import ipaddress
import os
import subprocess
import sys
from datetime import datetime

import pandas as pd

from config import ALERTS_CSV, BLOCKED_CSV

WHITELIST = {ip.strip() for ip in os.environ.get("IDS_WHITELIST", "").split(",") if ip.strip()}
DRY_RUN = os.environ.get("IDS_DRY_RUN") == "1"


def main():
    if not ALERTS_CSV.exists() or ALERTS_CSV.stat().st_size == 0:
        print("No alerts to process.")
        sys.exit(0)

    alerts = pd.read_csv(ALERTS_CSV)
    if len(alerts) == 0:
        print("No alerts to process.")
        sys.exit(0)

    # one blocking attempt per source IP and per cycle
    alerts = alerts.drop_duplicates(subset=["source_ip"])

    blocked_ips = []
    if BLOCKED_CSV.exists() and BLOCKED_CSV.stat().st_size > 0:
        blocked_ips = pd.read_csv(BLOCKED_CSV)["ip"].tolist()

    for _, alert in alerts.iterrows():
        ip = str(alert["source_ip"])
        if ip in blocked_ips:
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            print(f"Skipping invalid address: {ip}")
            continue
        if ip in WHITELIST:
            print(f"Skipping whitelisted address: {ip}")
            continue

        tool = "ip6tables" if ":" in ip else "iptables"
        cmd = ["sudo", tool, "-A", "INPUT", "-s", ip, "-j", "DROP"]

        if DRY_RUN:
            print("[dry-run]", " ".join(cmd))
        else:
            result = subprocess.run(cmd)
            if result.returncode != 0:
                print(f"Failed to block {ip} (return code {result.returncode})")
                continue

        blocked_ips.append(ip)
        row = pd.DataFrame([{"ip": ip, "attack": alert["attack_type"],
                             "time": datetime.now()}])
        row.to_csv(BLOCKED_CSV, mode="a",
                   header=not BLOCKED_CSV.exists() or BLOCKED_CSV.stat().st_size == 0,
                   index=False)
        print(f"Blocked {ip}")


if __name__ == "__main__":
    main()
