"""
Regression test suite for custom authentication logs.
Format: YYYY-MM-DD HH:MM:SS IP_ADDRESS SUCCESS|FAILED USERNAME
"""

import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

import pandas as pd
from core.log_parser import parse_log, detect_log_format
from core.threat_engine import run_all_rules
from core.ml_detector import run_ml_analysis
from core.alert_manager import deduplicate_alerts, enrich_alerts, summarise_alerts
from core.report_generator import generate_html_report
from utils.visualizations import chart_login_success_vs_failure


def generate_synthetic_auth_log() -> str:
    """Generate 55 realistic events matching YYYY-MM-DD HH:MM:SS IP SUCCESS|FAILED USER."""
    lines = [
        # Normal activity - day 1 (Nov 1)
        "2026-11-01 09:00:15 192.168.1.10 SUCCESS alice",
        "2026-11-01 09:15:22 192.168.1.20 SUCCESS bob",
        "2026-11-01 09:30:45 192.168.1.30 SUCCESS charlie",
        "2026-11-01 10:02:11 192.168.1.10 SUCCESS alice",
        "2026-11-01 11:20:00 192.168.1.40 SUCCESS david",
        "2026-11-01 12:45:10 192.168.1.20 SUCCESS bob",
        "2026-11-01 13:10:05 192.168.1.30 SUCCESS charlie",
        "2026-11-01 14:00:30 192.168.1.10 SUCCESS alice",
        "2026-11-01 15:30:12 192.168.1.40 SUCCESS david",
        "2026-11-01 16:45:50 192.168.1.20 SUCCESS bob",
        # Accidental mistype by legitimate user
        "2026-11-01 17:01:00 192.168.1.30 FAILED charlie",
        "2026-11-01 17:01:15 192.168.1.30 SUCCESS charlie",

        # Brute force & credential stuffing attack from 192.168.1.105 (Nov 2)
        "2026-11-02 02:10:01 192.168.1.105 FAILED admin",
        "2026-11-02 02:10:05 192.168.1.105 FAILED administrator",
        "2026-11-02 02:10:09 192.168.1.105 FAILED root",
        "2026-11-02 02:10:14 192.168.1.105 FAILED test",
        "2026-11-02 02:10:19 192.168.1.105 FAILED guest",
        "2026-11-02 02:10:25 192.168.1.105 FAILED user",
        "2026-11-02 02:10:30 192.168.1.105 FAILED oracle",
        "2026-11-02 02:10:35 192.168.1.105 FAILED postgres",
        "2026-11-02 02:10:40 192.168.1.105 FAILED support",
        "2026-11-02 02:10:45 192.168.1.105 FAILED deploy",

        # Successful login after multiple failures from 10.0.1.47 (Nov 2)
        "2026-11-02 03:15:00 10.0.1.47 FAILED alice",
        "2026-11-02 03:15:10 10.0.1.47 FAILED alice",
        "2026-11-02 03:15:20 10.0.1.47 FAILED alice",
        "2026-11-02 03:15:35 10.0.1.47 SUCCESS alice",  # Success after 3 failures + after-hours!

        # More normal day 2 activity
        "2026-11-02 09:05:00 192.168.1.10 SUCCESS alice",
        "2026-11-02 09:20:11 192.168.1.20 SUCCESS bob",
        "2026-11-02 10:15:00 192.168.1.30 SUCCESS charlie",
        "2026-11-02 11:30:22 192.168.1.40 SUCCESS david",
        "2026-11-02 14:10:15 192.168.1.10 SUCCESS alice",
        "2026-11-02 15:40:00 192.168.1.20 SUCCESS bob",

        # Direct root login attempts from 45.33.32.156 (Nov 3)
        "2026-11-03 11:00:00 45.33.32.156 FAILED root",
        "2026-11-03 11:00:15 45.33.32.156 FAILED root",
        "2026-11-03 11:00:30 45.33.32.156 FAILED root",

        # Daytime normal logins
        "2026-11-03 12:00:00 192.168.1.10 SUCCESS alice",
        "2026-11-03 13:00:00 192.168.1.20 SUCCESS bob",
        "2026-11-03 14:00:00 192.168.1.30 SUCCESS charlie",
        "2026-11-03 15:00:00 192.168.1.40 SUCCESS david",

        # Scanner IP 198.51.100.22 scanning logins (Nov 4)
        "2026-11-04 08:00:01 198.51.100.22 FAILED service_backup",
        "2026-11-04 08:00:05 198.51.100.22 FAILED service_db",
        "2026-11-04 08:00:10 198.51.100.22 FAILED service_api",
        "2026-11-04 08:00:15 198.51.100.22 FAILED service_web",

        # Daytime normal logins
        "2026-11-04 09:30:00 192.168.1.10 SUCCESS alice",
        "2026-11-04 10:45:00 192.168.1.20 SUCCESS bob",
        "2026-11-04 11:15:00 192.168.1.30 SUCCESS charlie",
        "2026-11-04 13:20:00 192.168.1.40 SUCCESS david",
        "2026-11-04 15:10:00 192.168.1.10 SUCCESS alice",
        "2026-11-04 16:30:00 192.168.1.20 SUCCESS bob",
        "2026-11-04 17:15:00 192.168.1.30 SUCCESS charlie",
        "2026-11-04 18:00:00 192.168.1.40 SUCCESS david",

        # Final night-time access
        "2026-11-04 23:30:00 192.168.1.10 SUCCESS alice",
    ]
    return "\n".join(lines)


def test_custom_auth_log_pipeline():
    print("=" * 60)
    print("TESTING CUSTOM AUTH LOG FORMAT PIPELINE")
    print("=" * 60)

    log_content = generate_synthetic_auth_log()
    lines = log_content.splitlines()
    print(f"[+] Total input lines: {len(lines)}")

    # 1. Format detection
    detected = detect_log_format(log_content, "custom_auth.log")
    print(f"[+] Auto-detected format: '{detected}'")
    assert detected == "auth", f"Expected format 'auth', got '{detected}'"

    # Also test with non-hinted filename
    detected_generic = detect_log_format(log_content, "events.txt")
    print(f"[+] Auto-detected format for 'events.txt': '{detected_generic}'")
    assert detected_generic == "auth", f"Expected 'auth' from content detection, got '{detected_generic}'"

    # 2. Parsing
    df = parse_log(log_content, "auto", "custom_auth.log")
    print(f"[+] Parsed rows: {len(df)}")
    assert len(df) == len(lines), f"Expected {len(lines)} parsed rows, got {len(df)}"

    # 3. Field validation
    valid_ts = df["timestamp"].notna().sum()
    print(f"[+] Valid timestamps parsed: {valid_ts}/{len(df)}")
    assert valid_ts == len(df), f"Expected all {len(df)} timestamps parsed, but {valid_ts} were valid"

    valid_ips = df["src_ip"].notna().sum()
    print(f"[+] Valid source IPs parsed: {valid_ips}/{len(df)}")
    assert valid_ips == len(df), f"Expected all {len(df)} source IPs parsed, but {valid_ips} were valid"

    valid_users = df["username"].notna().sum()
    unique_users = df["username"].nunique()
    print(f"[+] Valid usernames parsed: {valid_users}/{len(df)} (Unique users: {unique_users})")
    assert valid_users == len(df), f"Expected all usernames parsed, but {valid_users} were valid"
    assert unique_users >= 5, f"Expected >= 5 unique users, got {unique_users}"

    unique_ips = df["src_ip"].nunique()
    print(f"[+] Unique source IPs: {unique_ips}")
    assert unique_ips >= 5, f"Expected >= 5 unique IPs, got {unique_ips}"

    # 4. Timestamp Span Calculation (Dashboard metric consistency)
    ts_min = df["timestamp"].min()
    ts_max = df["timestamp"].max()
    days = max(1, (ts_max - ts_min).days + 1)
    print(f"[+] Time range: {ts_min} to {ts_max} (Span: {days} days)")
    assert days > 0, "Log span must be > 0"

    # 5. Detection Alerts
    raw_alerts = run_all_rules(df)
    print(f"[+] Raw alerts generated: {len(raw_alerts)}")
    assert not raw_alerts.empty, "Alerts should be generated for suspicious activity"

    alerts = deduplicate_alerts(raw_alerts)
    alerts = enrich_alerts(alerts)
    summary = summarise_alerts(alerts)

    print(f"[+] Deduped alerts: {len(alerts)}")
    print(f"[+] Severity breakdown: {summary['by_severity']}")
    print(f"[+] Triggered rules: {list(alerts['rule_id'].unique())}")

    rule_ids = set(alerts["rule_id"].unique())
    # Verify expected detections
    assert "AUTH-001" in rule_ids, "Expected AUTH-001 (SSH Brute Force) to trigger!"
    assert "AUTH-002" in rule_ids, "Expected AUTH-002 (Root Login) to trigger!"
    assert "AUTH-004" in rule_ids, "Expected AUTH-004 (Login After Multiple Failures) to trigger!"
    assert "AUTH-005" in rule_ids, "Expected AUTH-005 (After-Hours Access) to trigger!"
    assert "AUTH-006" in rule_ids, "Expected AUTH-006 (Credential Stuffing / User Enum) to trigger!"

    # 6. ML Anomaly Detection
    ml_results = run_ml_analysis(df, contamination=0.05)
    ml_summary = ml_results.get("summary", {})
    print(f"[+] ML total anomalies: {ml_summary.get('total_anomalies', 0)}")
    print(f"[+] ML high-risk IPs: {ml_summary.get('high_risk_ips', 0)}")
    assert "ip_reputation" in ml_results
    assert not ml_results["ip_reputation"].empty

    # 7. Chart builder check
    fig = chart_login_success_vs_failure(df)
    assert fig is not None, "Login success vs failure chart should generate cleanly"

    # 8. Report Generator
    report_html = generate_html_report(df, alerts, ml_summary, "custom_auth.log")
    assert len(report_html) > 1000, "Report HTML length too short"
    assert "Executive Summary" in report_html
    assert "Security Alerts" in report_html
    print(f"[+] HTML Report generated: {len(report_html)} bytes")

    print("\n" + "=" * 60)
    print("ALL CUSTOM AUTH LOG REGRESSION TESTS PASSED!")
    print("=" * 60)


if __name__ == "__main__":
    test_custom_auth_log_pipeline()
