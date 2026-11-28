"""Central configuration: paths, thresholds and the MITRE ATT&CK mapping.

Paths can be overridden with environment variables so the project does not
depend on a specific home directory:
    IDS_BASE_DIR       project root (default: parent of scripts/)
    IDS_ZEEK_CONN_LOG  path to Zeek's conn.log (default: ~/conn.log)
"""
import os
from pathlib import Path

BASE_DIR = Path(os.environ.get("IDS_BASE_DIR", Path(__file__).resolve().parent.parent))
SCRIPTS_DIR = BASE_DIR / "scripts"
DB_DIR = BASE_DIR / "database"
MODEL_DIR = BASE_DIR / "model"

ZEEK_CONN_LOG = Path(os.environ.get("IDS_ZEEK_CONN_LOG", Path.home() / "conn.log"))

CONNECTIONS_CSV = DB_DIR / "connections.csv"
ANALYZED_CSV = DB_DIR / "analyzed_connections.csv"
ANOMALIES_CSV = DB_DIR / "anomalies.csv"
ALERTS_CSV = DB_DIR / "alerts.csv"
BLOCKED_CSV = DB_DIR / "blocked_ips.csv"
EMAIL_HISTORY_CSV = DB_DIR / "email_history.csv"
MODEL_PATH = MODEL_DIR / "isolation_forest.pkl"

ALERT_COLUMNS = ["source_ip", "attack_type", "severity", "intent",
                 "confidence", "explanation", "time"]

# Detection thresholds (rule-based detection, analyzer.py)
THRESHOLDS = {
    "port_scan": 50,     # distinct destination ports from one source
    "icmp_flood": 20,    # ICMP connections from one source
    "dns_flood": 200,    # DNS connections from one source
    "smb_enum": 20,      # connections to ports 139/445
    "brute_force": 10,   # connections to port 22 (SSH) or 21 (FTP)
    "http_enum": 60,     # connections to ports 80/443
}

CYCLE_SECONDS = 10
EMAIL_COOLDOWN_MINUTES = 15

MITRE_MAPPING = {
    "Port Scan": "T1046 - Network Service Discovery",
    "HTTP Enumeration": "T1595 - Active Scanning",
    "SSH Brute Force": "T1110 - Brute Force",
    "FTP Brute Force": "T1110 - Brute Force",
    "SMB Enumeration": "T1021 - Remote Services",
    "ICMP Flood": "T1498 - Network DoS",
    "DNS Flood": "T1498 - Network DoS",
}


def ensure_dirs():
    DB_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
