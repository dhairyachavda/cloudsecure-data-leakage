import os, time, random, string

MONITOR_DIR = "./monitored_files"
os.makedirs(MONITOR_DIR, exist_ok=True)

NORMAL_CONTENT = [
    "Q4 2024 Sales Report\nTotal Revenue: $1.2M\nUnits Sold: 8,400",
    "Meeting notes — Project Alpha\nAttendees: John, Sarah, Mike",
    "README\nThis project demonstrates cloud security monitoring.",
    "Employee handbook section 3: Leave Policy",
    "Product roadmap for Q1 2025: Feature A, Feature B",
]

SENSITIVE_CONTENT = [
    "SSN: 123-45-6789\nName: John Doe\nAccount: 4111111111111111",
    "API_KEY=sk-secret-abc123xyz\nDB_PASSWORD=admin@123\nSECRET_TOKEN=tok_xyz",
    "PRIVATE_KEY=-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAK...",
    "Employee records\nemail: ceo@company.com\npassword: P@ssw0rd!",
    "Credit card: 4111 1111 1111 1111 Exp: 12/26 CVV: 123",
]

def rand_name(prefix, ext):
    return f"{prefix}_{''.join(random.choices(string.ascii_lowercase, k=5))}{ext}"

def create_file(name, content):
    path = os.path.join(MONITOR_DIR, name)
    with open(path, "w") as f:
        f.write(content)
    return path

print("=" * 50)
print("  CloudSecure — Demo Script")
print("=" * 50)
print(f"Writing demo files to: {os.path.abspath(MONITOR_DIR)}\n")

print("[1/3] Creating normal files...")
for i, content in enumerate(NORMAL_CONTENT):
    path = create_file(rand_name("normal", ".txt"), content)
    print(f"      Created: {os.path.basename(path)}")
    time.sleep(0.5)

print("\n[2/3] Creating SENSITIVE files (should trigger alerts)...")
for i, content in enumerate(SENSITIVE_CONTENT):
    path = create_file(rand_name("SENSITIVE", ".txt"), content)
    print(f"      Created: {os.path.basename(path)} ← HIGH RISK")
    time.sleep(0.5)

print("\n[3/3] Modifying a sensitive file...")
files = [f for f in os.listdir(MONITOR_DIR) if f.startswith("SENSITIVE")]
if files:
    with open(os.path.join(MONITOR_DIR, files[0]), "a") as f:
        f.write("\nSSN: 987-65-4321 — appended by insider")
    print(f"      Modified: {files[0]}")

print("\n[OK] Demo complete! Check file_monitor.py output and refresh dashboard.")
