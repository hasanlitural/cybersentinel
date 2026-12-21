"""
Siftwarden — Configuration & Settings
"""

import logging
import os
from io import StringIO
from pathlib import Path

from dotenv import dotenv_values

from .local import read_limited, write_private

BASE_DIR = Path(__file__).parent.parent
DATA_DIR = BASE_DIR / "data"
SAMPLE_DIR = DATA_DIR / "sample_logs"
RULES_PATH = DATA_DIR / "rules" / "detection_rules.json"
ENV_PATH = BASE_DIR / ".env"
MAX_CONFIG_BYTES = 64 * 1024
logger = logging.getLogger(__name__)


def _options() -> dict[str, str | None]:
    # Never search parent directories or expand process secrets into display fields.
    try:
        raw = read_limited(ENV_PATH, MAX_CONFIG_BYTES).decode("utf-8")
        return dotenv_values(stream=StringIO(raw), interpolate=False)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        logger.warning("Ignoring unreadable or unsafe CLI configuration.")
        return {}


_OPTIONS = _options()


def _setting(key: str, default: str) -> str:
    return os.getenv(key, _OPTIONS.get(key) or default)


def _number(key: str, text: str) -> float | int:
    if not text.isprintable():
        raise ValueError("Unexpected control character")
    if key == "ANOMALY_CONTAMINATION":
        value = float(text)
        if 0 < value <= 0.5:
            return value
    elif key in (
        "BRUTE_FORCE_THRESHOLD",
        "BRUTE_FORCE_WINDOW_SECONDS",
        "PORT_SCAN_THRESHOLD",
    ):
        count = int(text)
        maximum = 86400 if key.endswith("_SECONDS") else 250000
        if 1 <= count <= maximum:
            return count
    raise ValueError("Unknown or out of range setting")


def _threshold(key: str, default: float) -> int | float:
    try:
        return _number(key, _setting(key, str(default)))
    except ValueError:
        logger.warning("Invalid %s, using default %s.", key, default)
        return default


# ─── App Metadata ────────────────────────────────────────────────────────────
APP_TITLE = _setting("APP_TITLE", "Siftwarden")
if APP_TITLE == "CyberSentinel":
    APP_TITLE = "Siftwarden"
APP_VERSION = _setting("APP_VERSION", "1.0 Beta 7")
if APP_VERSION in ("1.0.0", "1.0 Beta 4", "1.0 Beta 5", "1.0 Beta 6"):
    APP_VERSION = "1.0 Beta 7"
APP_SUBTITLE = "Blue Team Log Analysis & Threat Detection"
APP_ICON = "🛡️"

# ─── Detection Thresholds ─────────────────────────────────────────────────────
BRUTE_FORCE_THRESHOLD = int(_threshold("BRUTE_FORCE_THRESHOLD", 5))
BRUTE_FORCE_WINDOW = int(_threshold("BRUTE_FORCE_WINDOW_SECONDS", 300))
PORT_SCAN_THRESHOLD = int(_threshold("PORT_SCAN_THRESHOLD", 15))
PORT_SCAN_WINDOW = 60
ANOMALY_CONTAMINATION = float(_threshold("ANOMALY_CONTAMINATION", 0.05))

AFTER_HOURS_START = 22  # 10 PM
AFTER_HOURS_END = 6  # 6 AM

# ─── Severity Levels ─────────────────────────────────────────────────────────
SEVERITY_LEVELS = {
    "CRITICAL": {"score": 10, "color": "#FF4444", "icon": "🔴"},
    "HIGH": {"score": 7, "color": "#FF8800", "icon": "🟠"},
    "MEDIUM": {"score": 5, "color": "#FFCC00", "icon": "🟡"},
    "LOW": {"score": 2, "color": "#44AA44", "icon": "🟢"},
    "INFO": {"score": 1, "color": "#4488FF", "icon": "🔵"},
}

# ─── Supported Log Formats ───────────────────────────────────────────────────
LOG_FORMATS = {
    "auth": "Linux Auth Log (auth.log)",
    "syslog": "Linux Syslog",
    "apache": "Apache/Nginx Access Log",
    "windows": "Windows Event Log (JSON/CSV)",
    "json": "Generic JSON Log",
    "csv": "CSV Log File",
    "firewall": "Firewall/iptables Log",
}

# ─── Suspicious User Agents ──────────────────────────────────────────────────
SUSPICIOUS_AGENTS = [
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "dirbuster",
    "gobuster",
    "wfuzz",
    "burpsuite",
    "havij",
    "acunetix",
    "nessus",
    "openvas",
    "metasploit",
    "hydra",
    "medusa",
    "john",
    "hashcat",
    "aircrack",
    "maltego",
    "recon-ng",
    "shodan",
    "zgrab",
    "nuclei",
    "ffuf",
]

# ─── Known Malicious Ports ───────────────────────────────────────────────────
MALICIOUS_PORTS = [4444, 1337, 31337, 1234, 6666, 9001, 8888]

# ─── MITRE ATT&CK Colors ────────────────────────────────────────────────────
MITRE_TACTIC_COLORS = {
    "Reconnaissance": "#6C5CE7",
    "Initial Access": "#E17055",
    "Execution": "#D63031",
    "Persistence": "#FDCB6E",
    "Privilege Escalation": "#E84393",
    "Defense Evasion": "#00B894",
    "Credential Access": "#0984E3",
    "Discovery": "#74B9FF",
    "Lateral Movement": "#A29BFE",
    "Collection": "#55EFC4",
    "Command and Control": "#FF7675",
    "Exfiltration": "#FD79A8",
    "Impact": "#B2BEC3",
}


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
    option = key.strip().upper()
    if option == "BRUTE_FORCE_WINDOW":
        option = "BRUTE_FORCE_WINDOW_SECONDS"
    try:
        number = _number(option, value)
        if persist:
            existing = ENV_PATH if ENV_PATH.exists() else BASE_DIR / ".env.example"
            lines = (
                read_limited(existing, MAX_CONFIG_BYTES).decode("utf-8").splitlines()
                if existing.exists()
                else []
            )
            replacement = f"{option}={number}"
            found = False
            for i, line in enumerate(lines):
                if line.partition("=")[0].strip() == option:
                    lines[i] = replacement
                    found = True
            if not found:
                lines.append(replacement)
            config_text = "\n".join(lines) + "\n"
            if len(config_text.encode("utf-8")) > MAX_CONFIG_BYTES:
                return False
            write_private(ENV_PATH, config_text)
    except (OSError, ValueError):
        return False
    global \
        BRUTE_FORCE_WINDOW, \
        BRUTE_FORCE_THRESHOLD, \
        PORT_SCAN_THRESHOLD, \
        ANOMALY_CONTAMINATION
    if option == "BRUTE_FORCE_WINDOW_SECONDS":
        BRUTE_FORCE_WINDOW = int(number)
    elif option == "BRUTE_FORCE_THRESHOLD":
        BRUTE_FORCE_THRESHOLD = int(number)
    elif option == "PORT_SCAN_THRESHOLD":
        PORT_SCAN_THRESHOLD = int(number)
    else:
        ANOMALY_CONTAMINATION = float(number)
    return True
