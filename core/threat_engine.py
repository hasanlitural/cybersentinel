"""
CyberSentinel — Rule-Based Threat Detection Engine
"""

import re
import json
import logging
from datetime import datetime, timezone, timedelta
from collections import defaultdict
from typing import Optional

import pandas as pd

from config import settings
from config.settings import (
    RULES_PATH,
    PORT_SCAN_THRESHOLD, PORT_SCAN_WINDOW, AFTER_HOURS_START, AFTER_HOURS_END,
    SUSPICIOUS_AGENTS, MALICIOUS_PORTS, SEVERITY_LEVELS,
)

logger = logging.getLogger(__name__)


def _load_rules() -> list[dict]:
    """Load detection rules from JSON file."""
    try:
        with open(RULES_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("rules", [])
    except Exception as e:
        logger.error(f"Failed to load rules: {e}")
        return []


RULES = _load_rules()


# ─── Helper builders ──────────────────────────────────────────────────────────

def _make_alert(rule: dict, df_row: pd.Series, detail: str = "",
                evidence: list = None) -> dict:
    return {
        "alert_id": f"{rule['id']}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f')}",
        "rule_id": rule["id"],
        "rule_name": rule["name"],
        "category": rule["category"],
        "severity": rule["severity"],
        "severity_score": SEVERITY_LEVELS.get(rule["severity"], {}).get("score", 1),
        "description": rule["description"],
        "detail": detail,
        "timestamp": df_row.get("timestamp"),
        "src_ip": df_row.get("src_ip"),
        "username": df_row.get("username"),
        "log_type": df_row.get("log_type"),
        "raw": df_row.get("raw", ""),
        "mitre_tactic": rule.get("mitre_tactic", ""),
        "mitre_technique": rule.get("mitre_technique", ""),
        "action": rule.get("action", "ALERT"),
        "evidence": evidence or [],
    }


# ─── Core detection functions ─────────────────────────────────────────────────

def detect_brute_force(df: pd.DataFrame) -> list[dict]:
    """Detect brute-force authentication attacks."""
    alerts = []
    if df.empty:
        return alerts

    fail_patterns = re.compile(
        r'\bFAILED\b|\bFAILURE\b|'
        r'Failed password|authentication failure|Invalid user|'
        r'Failed publickey|FAILED LOGIN|Bad password|'
        r'Authentication Failed|failed to log on|Event\s*4625', re.IGNORECASE
    )

    fail_df = df[df["message"].str.contains(fail_patterns, na=False)].copy()
    if fail_df.empty:
        return alerts

    # Group by source IP within time window
    ip_groups = fail_df.groupby("src_ip")
    for ip, grp in ip_groups:
        if pd.isna(ip) or not ip:
            continue
        grp = grp.sort_values("timestamp")
        # Sliding window count
        timestamps = grp["timestamp"].dropna().tolist()
        end = 0
        for i, ts in enumerate(timestamps):
            if pd.isna(ts):
                continue
            window_end = ts + timedelta(seconds=settings.BRUTE_FORCE_WINDOW)
            while end < len(timestamps) and timestamps[end] <= window_end:
                end += 1
            if end - i >= settings.BRUTE_FORCE_THRESHOLD:
                window_hits = timestamps[i:end]
                rule = next((r for r in RULES if r["id"] == "AUTH-001"), {
                    "id": "AUTH-001", "name": "SSH Brute Force Attack",
                    "category": "Authentication", "severity": "CRITICAL",
                    "description": "Multiple failed login attempts from single IP",
                    "mitre_tactic": "Credential Access",
                    "mitre_technique": "T1110.001", "action": "ALERT",
                })
                first_row = grp.iloc[i]
                alerts.append(_make_alert(
                    rule, first_row,
                    detail=f"IP {ip}: {len(window_hits)} failed attempts in "
                           f"{settings.BRUTE_FORCE_WINDOW}s window",
                    evidence=[str(t) for t in window_hits],
                ))
                break  # one alert per IP burst

    return alerts


def detect_root_login(df: pd.DataFrame) -> list[dict]:
    """Detect root login attempts."""
    alerts = []
    if df.empty:
        return alerts

    root_pattern = re.compile(
        r'Failed password for root|Invalid user root|'
        r'ROOT LOGIN|login as: root|\broot\b.*(?:FAILED|SUCCESS|Accepted|Failed)', re.IGNORECASE
    )
    is_root_user = df["username"].fillna("").astype(str).str.lower() == "root"
    has_root_msg = df["message"].str.contains(root_pattern, na=False)
    matched = df[is_root_user | has_root_msg]
    rule = next((r for r in RULES if r["id"] == "AUTH-002"), {
        "id": "AUTH-002", "name": "Root Login Attempt",
        "category": "Authentication", "severity": "HIGH",
        "description": "Direct root login attempt",
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique": "T1078.003", "action": "ALERT",
    })
    for _, row in matched.iterrows():
        alerts.append(_make_alert(
            rule, row,
            detail=f"Root login attempt from {row.get('src_ip', 'unknown')}",
        ))
    return alerts


def detect_privilege_escalation(df: pd.DataFrame) -> list[dict]:
    """Detect sudo failures and privilege escalation."""
    alerts = []
    if df.empty:
        return alerts

    sudo_fail = re.compile(
        r'sudo.*FAILED|sudo.*incorrect password|'
        r'sudo.*authentication failure|su: FAILED SU', re.IGNORECASE
    )
    matched = df[df["message"].str.contains(sudo_fail, na=False)]
    if matched.empty:
        return alerts

    rule = next((r for r in RULES if r["id"] == "PRIV-001"), {
        "id": "PRIV-001", "name": "Sudo Privilege Escalation",
        "category": "Privilege Escalation", "severity": "HIGH",
        "description": "Repeated sudo command failures",
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique": "T1548.003", "action": "ALERT",
    })

    user_counts = matched.groupby("username").size()
    for user, count in user_counts.items():
        if count >= 3:
            row = matched[matched["username"] == user].iloc[0]
            alerts.append(_make_alert(
                rule, row,
                detail=f"User '{user}' had {count} sudo failures",
            ))
    return alerts


def _sql_tokens(uri: str) -> bool:
    """Match ordered tokens with linear searches instead of chained wildcards."""
    uri = uri.lower()
    for tokens in (("union", "select"), ("select", "from"), ("insert", "into"),
                   ("drop", "table"), ("'", "or", "'", "=", "'")):
        cursor = 0
        for token in tokens:
            index = uri.find(token, cursor)
            if index < 0:
                break
            cursor = index + len(token)
        else:
            return True
    return False


def detect_web_attacks(df: pd.DataFrame) -> list[dict]:
    """Detect web application attacks: SQLi, XSS, traversal, scanners."""
    alerts = []
    if df.empty:
        return alerts

    web_df = df[df["log_type"].isin(["apache", "web"])].copy()
    if web_df.empty:
        return alerts

    checks = {
        "WEB-001": {
            "pattern": re.compile(
                r"--\s*$|;\s*drop|exec\(|xp_cmdshell",
                re.IGNORECASE
            ),
            "detail_tmpl": "SQL injection attempt: {uri}",
        },
        "WEB-002": {
            "pattern": re.compile(
                r"\.\./|\.\.\\|%2e%2e%2f|%252e%252e|\.\.%2f",
                re.IGNORECASE
            ),
            "detail_tmpl": "Directory traversal attempt: {uri}",
        },
        "WEB-005": {
            "pattern": re.compile(
                r"cmd=|exec=|system\(|passthru\(|shell_exec|%7Ccmd|;ls|;id;|%3Bls",
                re.IGNORECASE
            ),
            "detail_tmpl": "Command injection attempt: {uri}",
        },
        "WEB-006": {
            "pattern": re.compile(
                r"<script|%3Cscript|javascript:|onerror=|onload=|alert\(|%3Csvg",
                re.IGNORECASE
            ),
            "detail_tmpl": "XSS attempt: {uri}",
        },
    }

    for rule_id, cfg in checks.items():
        rule = next((r for r in RULES if r["id"] == rule_id), {"id": rule_id,
            "name": rule_id, "category": "Web Attack", "severity": "CRITICAL",
            "description": "", "mitre_tactic": "Initial Access",
            "mitre_technique": "T1190", "action": "ALERT"})
        uri_col = "uri" if "uri" in web_df.columns else "message"
        values = web_df[uri_col].fillna("").astype(str)
        mask = values.str.contains(cfg["pattern"], na=False, regex=True)
        if rule_id == "WEB-001":
            mask |= values.map(_sql_tokens)
        matched = web_df[mask]
        for _, row in matched.iterrows():
            uri = row.get("uri") or row.get("message", "")
            alerts.append(_make_alert(
                rule, row,
                detail=cfg["detail_tmpl"].format(uri=str(uri)[:200]),
            ))

    # Scanner user agents
    if "user_agent" in web_df.columns:
        ua_pattern = re.compile("|".join(SUSPICIOUS_AGENTS), re.IGNORECASE)
        matched_ua = web_df[web_df["user_agent"].fillna("").str.contains(
            ua_pattern, na=False
        )]
        rule = next((r for r in RULES if r["id"] == "WEB-003"), {
            "id": "WEB-003", "name": "Suspicious Scanner User Agent",
            "category": "Reconnaissance", "severity": "MEDIUM",
            "description": "Security scanner user agent detected",
            "mitre_tactic": "Reconnaissance",
            "mitre_technique": "T1595", "action": "ALERT",
        })
        seen_agents = set()
        for _, row in matched_ua.iterrows():
            agent = str(row.get("user_agent", ""))
            ip = row.get("src_ip", "unknown")
            key = f"{ip}:{agent[:30]}"
            if key not in seen_agents:
                seen_agents.add(key)
                alerts.append(_make_alert(
                    rule, row,
                    detail=f"Scanner detected from {ip}: {agent[:100]}",
                ))

    return alerts


def detect_after_hours(df: pd.DataFrame) -> list[dict]:
    """Detect successful logins during after-hours."""
    alerts = []
    if df.empty:
        return alerts

    success_pattern = re.compile(
        r'\bSUCCESS\b|\bSUCCESSFUL\b|'
        r'Accepted password|Accepted publickey|session opened|'
        r'Successful logon|authentication successful|successfully logged on|Event\s*4624', re.IGNORECASE
    )
    matched = df[
        df["message"].str.contains(success_pattern, na=False) &
        df["is_after_hours"].fillna(False)
    ]
    rule = next((r for r in RULES if r["id"] == "AUTH-005"), {
        "id": "AUTH-005", "name": "After-Hours Access",
        "category": "Authentication", "severity": "LOW",
        "description": "Authentication outside business hours",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1078", "action": "INVESTIGATE",
    })
    for _, row in matched.iterrows():
        hour = row.get("hour")
        alerts.append(_make_alert(
            rule, row,
            detail=f"Login at {int(hour):02d}:xx from {row.get('src_ip', 'unknown')} "
                   f"as {row.get('username', 'unknown')}",
        ))
    return alerts


def detect_suspicious_processes(df: pd.DataFrame) -> list[dict]:
    """Detect suspicious command execution patterns."""
    alerts = []
    if df.empty:
        return alerts

    proc_pattern = re.compile(
        r'nc -e|/bin/sh|wget http|curl http|base64 -d|'
        r'chmod 777|chmod 4755|python -c|perl -e|'
        r'bash -i|sh -i|mkfifo|/dev/tcp', re.IGNORECASE
    )
    matched = df[df["message"].str.contains(proc_pattern, na=False)]
    rule = next((r for r in RULES if r["id"] == "SYS-001"), {
        "id": "SYS-001", "name": "Suspicious Process Execution",
        "category": "Execution", "severity": "HIGH",
        "description": "Suspicious command execution detected",
        "mitre_tactic": "Execution",
        "mitre_technique": "T1059", "action": "ALERT",
    })
    for _, row in matched.iterrows():
        alerts.append(_make_alert(
            rule, row,
            detail=f"Suspicious command: {str(row.get('message', ''))[:200]}",
        ))
    return alerts


def detect_account_lockouts(df: pd.DataFrame) -> list[dict]:
    """Detect account lockout events."""
    alerts = []
    if df.empty:
        return alerts

    lock_pattern = re.compile(
        r'account locked|pam_tally|user locked out|'
        r'too many failures|LOCKED|locked out|Event\s*4740', re.IGNORECASE
    )
    matched = df[df["message"].str.contains(lock_pattern, na=False)]
    rule = next((r for r in RULES if r["id"] == "AUTH-003"), {
        "id": "AUTH-003", "name": "Account Lockout",
        "category": "Authentication", "severity": "MEDIUM",
        "description": "Account lockout detected",
        "mitre_tactic": "Defense Evasion",
        "mitre_technique": "T1531", "action": "ALERT",
    })
    for _, row in matched.iterrows():
        alerts.append(_make_alert(
            rule, row,
            detail=f"Account lockout for user: {row.get('username', 'unknown')}",
        ))
    return alerts


def detect_multiple_usernames_same_ip(df: pd.DataFrame) -> list[dict]:
    """Detect credential stuffing: same IP trying multiple usernames."""
    alerts = []
    if df.empty or "src_ip" not in df.columns:
        return alerts

    fail_pattern = re.compile(r'\bFAILED\b|\bFAILURE\b|Failed|Invalid', re.IGNORECASE)
    fail_df = df[df["message"].str.contains(fail_pattern, na=False)]

    if fail_df.empty:
        return alerts

    ip_users = fail_df.groupby("src_ip")["username"].nunique()
    suspicious_ips = ip_users[ip_users >= 3]

    rule = {
        "id": "AUTH-006", "name": "Credential Stuffing / Username Enumeration",
        "category": "Authentication", "severity": "HIGH",
        "description": "Single IP attempting multiple usernames",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.004", "action": "ALERT",
    }
    for ip, ucount in suspicious_ips.items():
        row = fail_df[fail_df["src_ip"] == ip].iloc[0]
        alerts.append(_make_alert(
            rule, row,
            detail=f"IP {ip} attempted {ucount} distinct usernames",
        ))
    return alerts


def detect_http_error_spikes(df: pd.DataFrame) -> list[dict]:
    """Detect HTTP 4xx/5xx error spikes indicating scanning."""
    alerts = []
    if df.empty or "status" not in df.columns:
        return alerts

    error_df = df[df["status"].between(400, 599, inclusive="both")].copy()
    if error_df.empty:
        return alerts

    ip_errors = error_df.groupby("src_ip").size()
    threshold = 50
    spiked = ip_errors[ip_errors >= threshold]

    rule = next((r for r in RULES if r["id"] == "WEB-004"), {
        "id": "WEB-004", "name": "HTTP Error Spike",
        "category": "Reconnaissance", "severity": "MEDIUM",
        "description": "High volume of HTTP errors from single source",
        "mitre_tactic": "Reconnaissance",
        "mitre_technique": "T1595", "action": "INVESTIGATE",
    })
    for ip, count in spiked.items():
        row = error_df[error_df["src_ip"] == ip].iloc[0]
        alerts.append(_make_alert(
            rule, row,
            detail=f"IP {ip} generated {count} HTTP errors",
        ))
    return alerts


def detect_login_after_failures(df: pd.DataFrame) -> list[dict]:
    """Detect successful login following multiple failed attempts (AUTH-004)."""
    alerts = []
    if df.empty:
        return alerts

    fail_pat = re.compile(
        r'\bFAILED\b|\bFAILURE\b|'
        r'Failed password|authentication failure|Invalid user|'
        r'Failed publickey|FAILED LOGIN|Bad password|'
        r'failed to log on|Event\s*4625', re.IGNORECASE
    )
    succ_pat = re.compile(
        r'\bSUCCESS\b|\bSUCCESSFUL\b|'
        r'Accepted password|Accepted publickey|session opened|'
        r'Successful logon|authentication successful|successfully logged on|Event\s*4624', re.IGNORECASE
    )

    rule = next((r for r in RULES if r["id"] == "AUTH-004"), {
        "id": "AUTH-004", "name": "Successful Login After Multiple Failures",
        "category": "Authentication", "severity": "HIGH",
        "description": "Successful login following multiple failed attempts",
        "mitre_tactic": "Initial Access", "mitre_technique": "T1078", "action": "INVESTIGATE"
    })

    seen_alerts = set()
    # Track by IP and username
    for key in ["src_ip", "username"]:
        if key not in df.columns or df[key].isna().all():
            continue
        grouped = df[df[key].notna()].sort_values("timestamp").groupby(key)
        for val, grp in grouped:
            if not val or val == "unknown":
                continue
            fail_streak = 0
            for _, row in grp.iterrows():
                msg = str(row.get("message", ""))
                if fail_pat.search(msg):
                    fail_streak += 1
                elif succ_pat.search(msg):
                    if fail_streak >= 2:
                        alert_id_key = f"{row.get('timestamp')}:{row.get('src_ip')}:{row.get('username')}"
                        if alert_id_key not in seen_alerts:
                            seen_alerts.add(alert_id_key)
                            alerts.append(_make_alert(
                                rule, row,
                                detail=f"{key.upper()} '{val}' logged in successfully after {fail_streak} consecutive failed attempts",
                            ))
                    fail_streak = 0
    return alerts


def detect_port_scan(df: pd.DataFrame) -> list[dict]:
    """Detect port scanning activity (NET-001)."""
    alerts = []
    if df.empty or "src_ip" not in df.columns:
        return alerts

    scan_pat = re.compile(
        r'connection refused|port.*unreachable|SYN.*RST|'
        r'DROP.*DPT=|REJECT.*DPT=|firewall drop|iptables.*DROP', re.IGNORECASE
    )
    matched = df[df["message"].str.contains(scan_pat, na=False)]
    if matched.empty:
        return alerts

    rule = next((r for r in RULES if r["id"] == "NET-001"), {
        "id": "NET-001", "name": "Port Scan Detection",
        "category": "Reconnaissance", "severity": "HIGH",
        "description": "Rapid connection attempts / port scan",
        "mitre_tactic": "Reconnaissance", "mitre_technique": "T1046", "action": "ALERT"
    })

    ip_counts = matched.groupby("src_ip").size()
    for ip, count in ip_counts.items():
        if count >= 3:
            row = matched[matched["src_ip"] == ip].iloc[0]
            alerts.append(_make_alert(
                rule, row,
                detail=f"IP {ip} generated {count} port scan / dropped connection events",
            ))
    return alerts


def detect_malicious_ports(df: pd.DataFrame) -> list[dict]:
    """Detect connections to known C2/malicious ports (NET-002)."""
    alerts = []
    if df.empty:
        return alerts

    c2_pat = re.compile(
        r'DPT=(?:4444|1337|31337|9001|8888)\b|'
        r'port\s+(?:4444|1337|31337|9001)\b|'
        r'\b(?:4444|1337|31337|9001)\b.*(?:reverse|shell|nc|bash)', re.IGNORECASE
    )
    matched = df[df["message"].str.contains(c2_pat, na=False)]
    rule = next((r for r in RULES if r["id"] == "NET-002"), {
        "id": "NET-002", "name": "Outbound Connection to Known Malicious Port",
        "category": "Command and Control", "severity": "CRITICAL",
        "description": "Connection to known C2/malicious port detected",
        "mitre_tactic": "Command and Control", "mitre_technique": "T1571", "action": "ALERT"
    })
    for _, row in matched.iterrows():
        alerts.append(_make_alert(
            rule, row,
            detail=f"Suspicious port/C2 connection detected: {str(row.get('message', ''))[:200]}",
        ))
    return alerts


def detect_file_permission_changes(df: pd.DataFrame) -> list[dict]:
    """Detect suspicious file permission changes (SYS-002)."""
    alerts = []
    if df.empty:
        return alerts

    perm_pat = re.compile(r'chmod\s+777|chmod\s+4755|chmod\s+\+s|setuid|SUID.*set', re.IGNORECASE)
    matched = df[df["message"].str.contains(perm_pat, na=False)]
    rule = next((r for r in RULES if r["id"] == "SYS-002"), {
        "id": "SYS-002", "name": "File Permission Change",
        "category": "Defense Evasion", "severity": "MEDIUM",
        "description": "Suspicious file permission modification",
        "mitre_tactic": "Defense Evasion", "mitre_technique": "T1222", "action": "INVESTIGATE"
    })
    for _, row in matched.iterrows():
        alerts.append(_make_alert(
            rule, row,
            detail=f"Permission change: {str(row.get('message', ''))[:200]}",
        ))
    return alerts


def detect_windows_privilege_events(df: pd.DataFrame) -> list[dict]:
    """Detect Windows account creation (WIN-001) and privileged group changes (WIN-002)."""
    alerts = []
    if df.empty:
        return alerts

    # WIN-001: User creation (Event 4720)
    rule_u = next((r for r in RULES if r["id"] == "WIN-001"), {
        "id": "WIN-001", "name": "User Account Created",
        "category": "Persistence", "severity": "MEDIUM",
        "description": "User account was created (EventID 4720)",
        "mitre_tactic": "Persistence", "mitre_technique": "T1136.001", "action": "INVESTIGATE"
    })
    u_pat = re.compile(r'Event\s*4720|account was created', re.IGNORECASE)
    u_matched = df[df["message"].str.contains(u_pat, na=False)]
    for _, row in u_matched.iterrows():
        alerts.append(_make_alert(
            rule_u, row,
            detail=f"User account created: {str(row.get('message', ''))[:200]}",
        ))

    # WIN-002: Member added to high-privilege group (Event 4728)
    rule_g = next((r for r in RULES if r["id"] == "WIN-002"), {
        "id": "WIN-002", "name": "Privileged Group Membership Change",
        "category": "Privilege Escalation", "severity": "HIGH",
        "description": "Member added to security-enabled group (EventID 4728)",
        "mitre_tactic": "Privilege Escalation", "mitre_technique": "T1098", "action": "ALERT"
    })
    g_pat = re.compile(r'Event\s*4728|member was added', re.IGNORECASE)
    g_matched = df[df["message"].str.contains(g_pat, na=False)]
    for _, row in g_matched.iterrows():
        alerts.append(_make_alert(
            rule_g, row,
            detail=f"Privilege escalation - member added to security group: {str(row.get('message', ''))[:200]}",
        ))

    return alerts


# ─── Main entrypoint ─────────────────────────────────────────────────────────

def run_all_rules(df: pd.DataFrame) -> pd.DataFrame:
    """
    Run all detection rules against a parsed log DataFrame.
    Returns a DataFrame of alerts sorted by severity score (descending).
    """
    all_alerts = []

    detectors = [
        detect_brute_force,
        detect_root_login,
        detect_privilege_escalation,
        detect_web_attacks,
        detect_after_hours,
        detect_suspicious_processes,
        detect_account_lockouts,
        detect_multiple_usernames_same_ip,
        detect_http_error_spikes,
        detect_login_after_failures,
        detect_port_scan,
        detect_malicious_ports,
        detect_file_permission_changes,
        detect_windows_privilege_events,
    ]

    for detector in detectors:
        try:
            found = detector(df)
            all_alerts.extend(found)
        except Exception as e:
            logger.error("Detector %s failed (%s)", detector.__name__, type(e).__name__)

    if not all_alerts:
        return pd.DataFrame(columns=[
            "alert_id", "rule_id", "rule_name", "category", "severity",
            "severity_score", "description", "detail", "timestamp",
            "src_ip", "username", "log_type", "raw", "mitre_tactic",
            "mitre_technique", "action", "evidence",
        ])

    alerts_df = pd.DataFrame(all_alerts)
    alerts_df = alerts_df.sort_values("severity_score", ascending=False)
    alerts_df["timestamp"] = pd.to_datetime(
        alerts_df["timestamp"], errors="coerce", utc=True
    )
    return alerts_df.reset_index(drop=True)
