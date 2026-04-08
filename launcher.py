import subprocess, sys, os, time

def print_menu():
    print("\n" + "="*50)
    print("   CloudSecure Launcher")
    print("="*50)
    print("  1. Launch Dashboard (browser)")
    print("  2. Start File Monitor")
    print("  3. Run ML Anomaly Detector")
    print("  4. Run Demo Script")
    print("  5. Exit")
    print("="*50)

def run(cmd):
    print(f"\n[*] Running: {' '.join(cmd)}")
    subprocess.Popen(cmd)
    time.sleep(1)

while True:
    print_menu()
    choice = input("  Choose (1-5): ").strip()
    if choice == "1":
        run([sys.executable, "-m", "streamlit", "run", "data_leakage_dashboard.py"])
        print("[*] Dashboard should open in browser at http://localhost:8501")
    elif choice == "2":
        run([sys.executable, "file_monitor.py"])
    elif choice == "3":
        run([sys.executable, "ml_anomaly_detector.py"])
    elif choice == "4":
        run([sys.executable, "demo.py"])
    elif choice == "5":
        print("Goodbye!")
        break
    else:
        print("Invalid choice. Try again.")
