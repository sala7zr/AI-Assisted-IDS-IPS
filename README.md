# AI-Assisted IDS/IPS Platform

> End-of-studies project (PFE) — BTS Systèmes et Réseaux Informatiques, Lycée Technique Al Idrissi, 2025/2026.
> **Design and development of an intelligent IDS/IPS platform assisted by Artificial Intelligence:
> automated detection, analysis and prevention of network intrusions.**

A small but complete network-security pipeline: passive traffic capture with **Zeek**, rule-based detection of
known attacks, **Isolation Forest** anomaly detection, automatic IP blocking with **iptables**, e-mail alerts,
and a real-time **Streamlit** dashboard. Every alert is enriched with an explanation, a confidence level,
the probable attacker intent and a **MITRE ATT&CK** technique.

## Architecture

```
Switch (port mirroring) ──► Zeek ──► conn.log
                                        │
                                   parser.py ──► database/connections.csv
                                        │
                      ┌─────────────────┴──────────────────┐
              ai_detector.py                          analyzer.py
        (Isolation Forest, risk score)        (rules + campaign correlation)
                      │                                    │
              anomalies.csv                           alerts.csv
                      │                       ┌────────────┴────────────┐
                      │                    ips.py                  email_alert.py
                      │              (iptables DROP)            (Gmail SMTP, cooldown)
                      └────────────┬────────────┘
                              dashboard.py (Streamlit)
```

`realtime_engine.py` runs parser → ai_detector → analyzer → ips → email_alert every 10 seconds.
Modules exchange data through CSV files in `database/` (no DBMS needed).

| Module | Role |
|---|---|
| `parser.py` | Zeek `conn.log` → `connections.csv` |
| `ai_detector.py` | Isolation Forest (contamination 0.01), explanation + risk score (0–100) |
| `analyzer.py` | Threshold rules, intent, confidence, campaign correlation |
| `ips.py` | Blocks attacker IPs with iptables, keeps `blocked_ips.csv` |
| `email_alert.py` | E-mail notification with 15-minute cooldown |
| `dashboard.py` | Real-time dashboard (metrics, timeline, MITRE mapping, recommendations) |
| `realtime_engine.py` | Orchestrates the pipeline in a loop |
| `config.py` | Paths, thresholds, MITRE mapping |

### Detected attacks

| Attack | Rule (default threshold) | Severity | MITRE ATT&CK |
|---|---|---|---|
| Port Scan | > 50 distinct destination ports | HIGH | T1046 |
| SSH / FTP Brute Force | > 10 connections to port 22 / 21 | CRITICAL | T1110 |
| HTTP Enumeration | > 60 connections to ports 80/443 | HIGH | T1595 |
| SMB Enumeration | > 20 connections to ports 139/445 | HIGH | T1021 |
| ICMP Flood | > 20 ICMP connections | CRITICAL | T1498 |
| DNS Flood | > 200 DNS connections | HIGH | T1498 |

Port Scan + SSH Brute Force from the same IP → *Credential attack Campaign*;
Port Scan + HTTP Enumeration → *Possible exploitation preparation*.

## Test lab

TP-Link TL-SG105P switch with **port mirroring** (ports 1, 2, 5 mirrored to port 3):

| Port | Machine | Role |
|---|---|---|
| 1 | Kali Linux | Attacker (nmap, hydra, gobuster, smbclient, ping -f, dnsperf) |
| 2 | Windows | Victim |
| 3 | Ubuntu Server | IDS/IPS (mirror port) |
| 5 | Router | Network access |

## Installation

```bash
git clone https://github.com/sala7zr/AI-Assisted-IDS-IPS.git
cd AI-Assisted-IDS-IPS
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # then edit it (e-mail credentials)
```

Install Zeek, capture on the mirrored interface and make sure it writes a **TSV** `conn.log`
(not JSON), then point the project to it:

```bash
export IDS_ZEEK_CONN_LOG=/path/to/conn.log
```

`ips.py` calls `sudo iptables`. Allow it without a password for the user running the engine
(edit with `sudo visudo -f /etc/sudoers.d/ids`):

```
youruser ALL=(root) NOPASSWD: /usr/sbin/iptables, /usr/sbin/ip6tables
```

## Run

```bash
python3 scripts/realtime_engine.py                      # detection pipeline
streamlit run scripts/dashboard.py --server.address 0.0.0.0   # dashboard on :8501
```

Safe testing (prints the firewall commands instead of running them):

```bash
IDS_DRY_RUN=1 python3 scripts/ips.py
```

Set `IDS_WHITELIST=ip1,ip2` to make sure the gateway/admin machines are never blocked.

## Known limitations

- The IDS sits on a mirror port, so iptables on the IDS server does **not** block traffic between attacker and
  victim; in production `ips.py` should drive an in-line firewall (pfSense, ACLs, SDN…).
- Fixed thresholds can produce false positives (monitoring tools, busy workstations) → whitelist / config file.
- The Isolation Forest is retrained on every cycle; a model trained on clean traffic and used only for
  prediction would be more robust against large attacks.
- The dashboard has no authentication.
- CSV files are used instead of a database (simple, but not suited to large volumes).

See chapter 6 of the report for the full discussion and roadmap.

## Authors

Salaheddine Azrou and Mohammed Amine Moussa.

> For educational use only. Run attack tools only on networks you own or are authorised to test.
