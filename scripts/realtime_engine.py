"""realtime_engine.py - runs the whole pipeline in a loop (every 10 s).

The dashboard is started separately:  streamlit run scripts/dashboard.py
"""
import subprocess
import sys
import time

from config import CYCLE_SECONDS, SCRIPTS_DIR

PIPELINE = [
    ("Running parser...", "parser.py"),
    ("Running AI...", "ai_detector.py"),
    ("Running analyzer...", "analyzer.py"),
    ("Running IPS...", "ips.py"),
    ("Sending email...", "email_alert.py"),
]

print("IDS Engine Started...")

while True:
    for label, script in PIPELINE:
        print(label)
        # each module runs as an independent process: one failure does not
        # stop the engine, the cycle is simply retried 10 s later
        subprocess.run([sys.executable, str(SCRIPTS_DIR / script)])
    print("Cycle completed")
    time.sleep(CYCLE_SECONDS)
