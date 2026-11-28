"""parser.py - convert Zeek's conn.log (TSV) into database/connections.csv."""
import sys

import pandas as pd

from config import CONNECTIONS_CSV, ZEEK_CONN_LOG, ensure_dirs

COLUMNS = ["timestamp", "source_ip", "source_port", "destination_ip",
           "destination_port", "protocol", "service", "duration",
           "orig_bytes", "resp_bytes", "conn_state"]


def parse_conn_log(path):
    connections = []
    with open(path, "r") as f:
        for line in f:
            # skip Zeek metadata lines (#separator, #fields, #types, ...)
            if line.startswith("#"):
                continue
            fields = line.rstrip("\n").split("\t")
            # skip malformed / truncated lines
            if len(fields) > 20:
                connections.append({
                    "timestamp": fields[0],
                    "source_ip": fields[2],
                    "source_port": fields[3],
                    "destination_ip": fields[4],
                    "destination_port": fields[5],
                    "protocol": fields[6],
                    "service": fields[7],
                    "duration": fields[8],
                    "orig_bytes": fields[9],
                    "resp_bytes": fields[10],
                    "conn_state": fields[11],
                })
    return pd.DataFrame(connections, columns=COLUMNS)


def main():
    ensure_dirs()
    if not ZEEK_CONN_LOG.exists():
        print(f"conn.log not found: {ZEEK_CONN_LOG}")
        sys.exit(1)

    df = parse_conn_log(ZEEK_CONN_LOG)
    print("\n=== Captured Connections ===\n")
    print(df.head(10))
    print("\nTotal connections captured:", len(df))

    df.to_csv(CONNECTIONS_CSV, index=False)
    print("\nCSV exported successfully.")


if __name__ == "__main__":
    main()
