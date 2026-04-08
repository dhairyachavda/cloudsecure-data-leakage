import os
import time
import hashlib
import sqlite3
import json
import re
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

DB_PATH     = "cloud_security.db"
MONITOR_DIR = "./monitored_files"
os.makedirs(MONITOR_DIR, exist_ok=True)

SENSITIVE_PATTERNS = [
    r"\b\d{3}-\d{2}-\d{4}\b",             # SSN
    r"\b(?:\d[ -]?){13,16}\b",               # Credit card
    r"(?i)(password|passwd|pwd)\s*[=:]\s*\S+",
    r"(?i)(api[_-]?key|apikey|secret)\s*[=:]\s*\S+",
    r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",  # Email
    r"(?i)(private[_-]?key|access[_-]?token)",
]

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c    = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS file_events (
        id INTEGER PRIMARY KEY, timestamp TEXT, user TEXT,
        department TEXT, action TEXT, file_path TEXT,
        file_size INTEGER, risk_score REAL, is_anomaly INTEGER, ip_address TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY, timestamp TEXT, user TEXT,
        action TEXT, file_path TEXT, risk_score REAL,
        level TEXT, description TEXT)""")
    conn.commit()
    conn.close()

def score_file(file_path):
    risk = 0.0
    try:
        if os.path.getsize(file_path) > 20_000_000:
            return 0.1
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        for pattern in SENSITIVE_PATTERNS:
            if re.search(pattern, content):
                risk += 0.2
    except Exception:
        risk = 0.1
    return min(risk, 1.0)

def log_event(action, file_path, risk_score):
    conn = sqlite3.connect(DB_PATH)
    c    = conn.cursor()
    size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
    ts   = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute("INSERT INTO file_events VALUES (NULL,?,?,?,?,?,?,?,?,?)",
              (ts, "monitor_agent", "System", action, file_path,
               size, risk_score, 0, "127.0.0.1"))
    if risk_score >= 0.7:
        level = "High"
        desc  = f"High risk file {action}: {os.path.basename(file_path)} (score: {risk_score:.2f})"
        c.execute("INSERT INTO alerts VALUES (NULL,?,?,?,?,?,?,?)",
                  (ts, "monitor_agent", action, file_path, risk_score, level, desc))
        print(f"[ALERT] {level.upper()} — {desc}")
    elif risk_score >= 0.3:
        level = "Medium"
        print(f"[WARN]  Medium risk — {os.path.basename(file_path)} (score: {risk_score:.2f})")
    else:
        print(f"[INFO]  Low risk   — {os.path.basename(file_path)} (score: {risk_score:.2f})")
    conn.commit()
    conn.close()

class LeakHandler(FileSystemEventHandler):
    def on_created(self, event):
        if not event.is_directory:
            risk = score_file(event.src_path)
            log_event("created", event.src_path, risk)

    def on_modified(self, event):
        if not event.is_directory:
            risk = score_file(event.src_path)
            log_event("modified", event.src_path, risk)

    def on_deleted(self, event):
        if not event.is_directory:
            log_event("deleted", event.src_path, 0.1)

def main():
    init_db()
    print(f"[*] CloudSecure File Monitor started")
    print(f"[*] Watching: {os.path.abspath(MONITOR_DIR)}")
    print("[*] Press Ctrl+C to stop\n")
    observer = Observer()
    observer.schedule(LeakHandler(), MONITOR_DIR, recursive=True)
    observer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        print("\n[*] File Monitor stopped")
    observer.join()

if __name__ == "__main__":
    main()
