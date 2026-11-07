"""
CyberSentinel — Configuration & Settings
"""
import os
from dotenv import load_dotenv

load_dotenv()

# ─── App Metadata ────────────────────────────────────────────────────────────
APP_TITLE = os.getenv("APP_TITLE", "CyberSentinel")
APP_VERSION = os.getenv("APP_VERSION", "1.0.0")
APP_SUBTITLE = "Blue Team Log Analysis & Threat Detection"
APP_ICON = "🛡️"

# ─── Detection Thresholds ─────────────────────────────────────────────────────
BRUTE_FORCE_THRESHOLD = int(os.getenv("BRUTE_FORCE_THRESHOLD", "5"))
BRUTE_FORCE_WINDOW = int(os.getenv("BRUTE_FORCE_WINDOW_SECONDS", "300"))
PORT_SCAN_THRESHOLD = int(os.getenv("PORT_SCAN_THRESHOLD", "15"))
PORT_SCAN_WINDOW = 60
ANOMALY_CONTAMINATION = float(os.getenv("ANOMALY_CONTAMINATION", "0.05"))

AFTER_HOURS_START = 22  # 10 PM
AFTER_HOURS_END = 6     # 6 AM

# ─── Severity Levels ─────────────────────────────────────────────────────────
SEVERITY_LEVELS = {
    "CRITICAL": {"score": 10, "color": "#FF4444", "icon": "🔴"},
    "HIGH":     {"score": 7,  "color": "#FF8800", "icon": "🟠"},
    "MEDIUM":   {"score": 5,  "color": "#FFCC00", "icon": "🟡"},
    "LOW":      {"score": 2,  "color": "#44AA44", "icon": "🟢"},
    "INFO":     {"score": 1,  "color": "#4488FF", "icon": "🔵"},
}

# ─── Supported Log Formats ───────────────────────────────────────────────────
LOG_FORMATS = {
    "auth":     "Linux Auth Log (auth.log)",
    "syslog":   "Linux Syslog",
    "apache":   "Apache/Nginx Access Log",
    "windows":  "Windows Event Log (JSON/CSV)",
    "json":     "Generic JSON Log",
    "csv":      "CSV Log File",
    "firewall": "Firewall/iptables Log",
}

# ─── Suspicious User Agents ──────────────────────────────────────────────────
SUSPICIOUS_AGENTS = [
    "sqlmap", "nikto", "nmap", "masscan", "dirbuster", "gobuster",
    "wfuzz", "burpsuite", "havij", "acunetix", "nessus", "openvas",
    "metasploit", "hydra", "medusa", "john", "hashcat", "aircrack",
    "maltego", "recon-ng", "shodan", "zgrab", "nuclei", "ffuf",
]

# ─── Known Malicious Ports ───────────────────────────────────────────────────
MALICIOUS_PORTS = [4444, 1337, 31337, 1234, 6666, 9001, 8888]

# ─── MITRE ATT&CK Colors ────────────────────────────────────────────────────
MITRE_TACTIC_COLORS = {
    "Reconnaissance":       "#6C5CE7",
    "Initial Access":       "#E17055",
    "Execution":            "#D63031",
    "Persistence":          "#FDCB6E",
    "Privilege Escalation": "#E84393",
    "Defense Evasion":      "#00B894",
    "Credential Access":    "#0984E3",
    "Discovery":            "#74B9FF",
    "Lateral Movement":     "#A29BFE",
    "Collection":           "#55EFC4",
    "Command and Control":  "#FF7675",
    "Exfiltration":         "#FD79A8",
    "Impact":               "#B2BEC3",
}

# ─── Paths ───────────────────────────────────────────────────────────────────
import pathlib
BASE_DIR = pathlib.Path(__file__).parent.parent
DATA_DIR = BASE_DIR / "data"
SAMPLE_DIR = DATA_DIR / "sample_logs"
RULES_PATH = DATA_DIR / "rules" / "detection_rules.json"
ENV_PATH = BASE_DIR / ".env"


def get_config() -> dict:
    """Return dictionary of current configuration settings."""
    return {
        "APP_TITLE": APP_TITLE,
        "APP_VERSION": APP_VERSION,
        "BRUTE_FORCE_THRESHOLD": BRUTE_FORCE_THRESHOLD,
        "BRUTE_FORCE_WINDOW_SECONDS": BRUTE_FORCE_WINDOW,
        "PORT_SCAN_THRESHOLD": PORT_SCAN_THRESHOLD,
        "PORT_SCAN_WINDOW": PORT_SCAN_WINDOW,
        "ANOMALY_CONTAMINATION": ANOMALY_CONTAMINATION,
        "AFTER_HOURS_START": AFTER_HOURS_START,
        "AFTER_HOURS_END": AFTER_HOURS_END,
    }


def update_config(key: str, value: str, persist: bool = True) -> bool:
    """Update runtime configuration and optionally persist to .env."""
    global BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW, PORT_SCAN_THRESHOLD, ANOMALY_CONTAMINATION
    key_upper = key.strip().upper()
    try:
        if key_upper == "BRUTE_FORCE_THRESHOLD":
            BRUTE_FORCE_THRESHOLD = int(value)
        elif key_upper in ("BRUTE_FORCE_WINDOW_SECONDS", "BRUTE_FORCE_WINDOW"):
            BRUTE_FORCE_WINDOW = int(value)
        elif key_upper == "PORT_SCAN_THRESHOLD":
            PORT_SCAN_THRESHOLD = int(value)
        elif key_upper == "ANOMALY_CONTAMINATION":
            ANOMALY_CONTAMINATION = float(value)
        else:
            return False

        if persist:
            env_file = ENV_PATH if ENV_PATH.exists() else (BASE_DIR / ".env.example")
            lines = []
            if env_file.exists():
                lines = env_file.read_text(encoding="utf-8").splitlines()
            found = False
            new_lines = []
            for line in lines:
                if line.startswith(f"{key_upper}="):
                    new_lines.append(f"{key_upper}={value}")
                    found = True
                else:
                    new_lines.append(line)
            if not found:
                new_lines.append(f"{key_upper}={value}")
            ENV_PATH.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        return True
    except Exception:
        return False
