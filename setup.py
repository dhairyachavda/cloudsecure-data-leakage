import os, sys, subprocess

DIRS = ["monitored_files", "models", "exports"]

print("=" * 50)
print("  CloudSecure — Setup Script")
print("=" * 50)

print("[1/3] Creating directories...")
for d in DIRS:
    os.makedirs(d, exist_ok=True)
    print(f"      Created: {d}/")

print("[2/3] Installing dependencies...")
subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", "requirements.txt", "-q"])
print("      Done.")

print("[3/3] Verifying setup...")
import sqlite3
conn = sqlite3.connect("cloud_security.db")
conn.execute("""CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT, password TEXT,
    role TEXT, department TEXT, created_at TEXT)""")
conn.commit()
conn.close()
print("      Database initialized.")

print("\n[OK] Setup complete!")
print("\nRun:")
print("  streamlit run data_leakage_dashboard.py   <- Dashboard")
print("  python file_monitor.py                    <- File Monitor")
print("  python ml_anomaly_detector.py             <- ML Engine")
print("  python demo.py                            <- Demo Script")
