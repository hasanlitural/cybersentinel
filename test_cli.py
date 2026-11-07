"""
test_cli.py — Comprehensive Test Suite for CyberSentinel Terminal CLI

Tests:
1. Command Line Interface subcommands: analyze, alerts, rules, config, report
2. All supported log formats:
   - Linux auth.log (SSH, sudo, su)
   - Apache / Nginx combined access log
   - Standard Linux syslog
   - Windows security event log (JSON format)
   - Custom authentication log format (YYYY-MM-DD HH:MM:SS IP SUCCESS|FAILED USER)
3. Severity filtering and threshold adjustments
4. HTML and JSON report export validations
5. Fallback behavior (invoking 'python cli.py <logfile>' directly)
6. App entry point parity ('python app.py ...' vs 'python cli.py ...')
"""

import sys
import os
import json
import subprocess
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).parent.resolve()
PYTHON_EXE = sys.executable

SAMPLE_DIR = ROOT / "data" / "sample_logs"
AUTH_LOG = SAMPLE_DIR / "auth.log.sample"
APACHE_LOG = SAMPLE_DIR / "apache_access.log.sample"
SYSLOG = SAMPLE_DIR / "syslog.sample"
WINDOWS_JSON = SAMPLE_DIR / "windows_events.json.sample"

# Temporary outputs
TEMP_CUSTOM_LOG = ROOT / "test_custom_temp.log"
TEMP_HTML = ROOT / "test_report_temp.html"
TEMP_JSON = ROOT / "test_report_temp.json"


def run_cli_cmd(args: list[str]) -> subprocess.CompletedProcess:
    """Run python cli.py with specified arguments and capture output."""
    cmd = [PYTHON_EXE, str(ROOT / "cli.py")] + args
    return subprocess.run(
        cmd,
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def run_app_cmd(args: list[str]) -> subprocess.CompletedProcess:
    """Run python app.py with specified arguments and capture output."""
    cmd = [PYTHON_EXE, str(ROOT / "app.py")] + args
    return subprocess.run(
        cmd,
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def setup_custom_log():
    """Create a synthetic custom authentication log file."""
    lines = [
        "2026-11-05 02:10:00 192.168.10.50 FAILED admin invalid credentials",
        "2026-11-05 02:10:05 192.168.10.50 FAILED admin wrong password",
        "2026-11-05 02:10:10 192.168.10.50 FAILED admin bad secret",
        "2026-11-05 02:10:15 192.168.10.50 FAILED admin auth failure",
        "2026-11-05 02:10:20 192.168.10.50 FAILED admin access denied",
        "2026-11-05 02:10:25 192.168.10.50 FAILED admin reject",
        "2026-11-05 02:11:00 192.168.10.50 SUCCESS admin authenticated successfully",
        "2026-11-05 03:00:00 10.0.0.99 SUCCESS root remote root session opened",
        "2026-11-05 09:30:00 172.16.1.5 SUCCESS alice standard user login",
        "2026-11-05 09:45:00 172.16.1.6 SUCCESS bob regular user login",
    ]
    TEMP_CUSTOM_LOG.write_text("\n".join(lines), encoding="utf-8")


def cleanup_temp_files():
    for f in [TEMP_CUSTOM_LOG, TEMP_HTML, TEMP_JSON]:
        if f.exists():
            try:
                f.unlink()
            except Exception:
                pass


def test_cli_help():
    print("\n[+] 1. Testing CLI Help Display...")
    res = run_cli_cmd(["--help"])
    assert res.returncode == 0, f"cli --help failed: {res.stderr}"
    assert "cybersentinel" in res.stdout
    assert "analyze" in res.stdout
    assert "alerts" in res.stdout
    assert "rules" in res.stdout
    assert "config" in res.stdout
    assert "report" in res.stdout
    print("    ✔ CLI top-level help working properly.")


def test_app_parity():
    print("\n[+] 2. Testing app.py CLI Forwarding Parity...")
    res = run_app_cmd(["--help"])
    assert res.returncode == 0, f"app.py --help failed: {res.stderr}"
    assert "cybersentinel" in res.stdout
    print("    ✔ app.py cleanly forwards arguments to cli.main().")


def test_rules_command():
    print("\n[+] 3. Testing 'rules' Command and Category Filtering...")
    res = run_cli_cmd(["rules"])
    assert res.returncode == 0, f"rules command failed: {res.stderr}"
    assert "AUTH-001" in res.stdout
    assert "WEB-001" in res.stdout
    assert "NET-001" in res.stdout
    assert "SYS-001" in res.stdout
    assert "Total Active Detection Rules" in res.stdout

    # Category filter
    res_auth = run_cli_cmd(["rules", "--category", "Authentication"])
    assert res_auth.returncode == 0
    assert "AUTH-001" in res_auth.stdout
    assert "WEB-001" not in res_auth.stdout
    print("    ✔ Rules table and category filters verified.")


def test_config_command():
    print("\n[+] 4. Testing 'config' Command and Dynamic Threshold Updates...")
    # View config
    res = run_cli_cmd(["config"])
    assert res.returncode == 0
    assert "BRUTE_FORCE_THRESHOLD" in res.stdout
    assert "ANOMALY_CONTAMINATION" in res.stdout

    # Update config
    res_set = run_cli_cmd(["config", "--set", "BRUTE_FORCE_THRESHOLD=6"])
    assert res_set.returncode == 0
    assert "Updated BRUTE_FORCE_THRESHOLD = 6" in res_set.stdout
    print("    ✔ Config viewing and threshold setting verified.")


def test_analyze_linux_auth():
    print("\n[+] 5. Testing 'analyze' on Linux auth.log...")
    res = run_cli_cmd(["analyze", str(AUTH_LOG), "--limit", "5"])
    assert res.returncode == 0, f"Analyze auth.log failed: {res.stderr}"
    assert "EXECUTIVE AUDIT SUMMARY" in res.stdout
    assert "AUTH-001" in res.stdout or "AUTH" in res.stdout
    assert "MACHINE LEARNING" in res.stdout
    assert "TOP SUSPICIOUS SOURCE IPS" in res.stdout
    print("    ✔ Linux auth.log analyzed with alerts and ML metrics.")


def test_analyze_apache():
    print("\n[+] 6. Testing 'analyze' on Apache Access Log...")
    res = run_cli_cmd(["analyze", str(APACHE_LOG), "--limit", "5"])
    assert res.returncode == 0, f"Analyze apache log failed: {res.stderr}"
    assert "APACHE" in res.stdout
    assert "SQL Injection Attempt" in res.stdout or "WEB-001" in res.stdout
    assert "Log Timespan" in res.stdout
    assert "N/A" not in res.stdout.split("Log Timespan:")[1].split("\n")[0]
    print("    ✔ Apache access log parsed with web threats and valid timestamps.")


def test_analyze_syslog():
    print("\n[+] 7. Testing 'analyze' on Syslog...")
    res = run_cli_cmd(["analyze", str(SYSLOG), "--limit", "5"])
    assert res.returncode == 0, f"Analyze syslog failed: {res.stderr}"
    assert "SYSLOG" in res.stdout
    assert "Port Scan Detection" in res.stdout or "NET-001" in res.stdout or "SYS-001" in res.stdout
    print("    ✔ Syslog analyzed with network and system threat detections.")


def test_analyze_windows_events():
    print("\n[+] 8. Testing 'analyze' on Windows Security Events (JSON)...")
    res = run_cli_cmd(["analyze", str(WINDOWS_JSON), "--limit", "5"])
    assert res.returncode == 0, f"Analyze windows events failed: {res.stderr}"
    assert "JSON" in res.stdout
    assert "TOTAL ALERTS" in res.stdout
    print("    ✔ Windows Security Event JSON analyzed with alerts and ML scoring.")


def test_analyze_custom_auth_log():
    print("\n[+] 9. Testing 'analyze' on Custom Auth Log (YYYY-MM-DD HH:MM:SS IP SUCCESS|FAILED USER)...")
    setup_custom_log()
    res = run_cli_cmd(["analyze", str(TEMP_CUSTOM_LOG)])
    assert res.returncode == 0, f"Analyze custom auth log failed: {res.stderr}"
    assert "EXECUTIVE AUDIT SUMMARY" in res.stdout
    assert "192.168.10.50" in res.stdout
    assert "AUTH-001" in res.stdout or "AUTH-004" in res.stdout or "AUTH-002" in res.stdout
    assert "admin" in res.stdout or "root" in res.stdout
    print("    ✔ Custom authentication log analyzed successfully with threat detection.")


def test_direct_file_invocation():
    print("\n[+] 10. Testing Direct File Argument (Convenience Fallback)...")
    # python cli.py <file> without explicitly writing 'analyze'
    res = run_cli_cmd([str(AUTH_LOG), "--quiet", "--limit", "2"])
    assert res.returncode == 0, f"Direct file invocation failed: {res.stderr}"
    assert "EXECUTIVE AUDIT SUMMARY" in res.stdout
    print("    ✔ Direct log file invocation automatically routed to analyze.")


def test_alerts_subcommand():
    print("\n[+] 11. Testing 'alerts' Subcommand with Severity Filter...")
    res = run_cli_cmd(["alerts", str(AUTH_LOG), "--severity", "CRITICAL"])
    assert res.returncode == 0, f"Alerts subcommand failed: {res.stderr}"
    assert "CRIT" in res.stdout
    assert "AUTH-001" in res.stdout
    assert "LOW" not in res.stdout.split("SEV")[1].split("SECURITY ALERTS")[0] if "SEV" in res.stdout else True
    print("    ✔ 'alerts' command filtered exclusively by CRITICAL severity.")


def test_report_export_html_and_json():
    print("\n[+] 12. Testing Report Generation and Exports (HTML & JSON)...")
    if TEMP_HTML.exists():
        TEMP_HTML.unlink()
    if TEMP_JSON.exists():
        TEMP_JSON.unlink()

    # 1. Export via analyze options
    res = run_cli_cmd([
        "analyze", str(AUTH_LOG),
        "-o", str(TEMP_HTML),
        "-j", str(TEMP_JSON),
        "--quiet",
    ])
    assert res.returncode == 0, f"Export via analyze failed: {res.stderr}"
    assert TEMP_HTML.exists() and TEMP_HTML.stat().st_size > 1000, "HTML report was not created or empty"
    assert TEMP_JSON.exists() and TEMP_JSON.stat().st_size > 500, "JSON report was not created or empty"

    # Validate JSON contents
    with open(TEMP_JSON, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert "metadata" in data
    assert "summary" in data
    assert "alerts" in data
    assert "ip_reputation" in data
    assert len(data["alerts"]) > 0
    print("    ✔ HTML and JSON reports successfully generated and verified.")

    # 2. Export via dedicated 'report' subcommand
    TEMP_JSON.unlink()
    res_rep = run_cli_cmd([
        "report", str(AUTH_LOG),
        "-o", str(TEMP_JSON),
        "-t", "json",
    ])
    assert res_rep.returncode == 0, f"Dedicated report command failed: {res_rep.stderr}"
    assert TEMP_JSON.exists(), "Report command did not generate JSON report"
    print("    ✔ Dedicated 'report' subcommand successfully exported JSON report.")


def test_event_explorer_option():
    print("\n[+] 13. Testing Event Explorer (--show-events N)...")
    res = run_cli_cmd(["analyze", str(AUTH_LOG), "--show-events", "3", "--quiet"])
    assert res.returncode == 0
    assert "FIRST 3 LOG EVENTS" in res.stdout
    print("    ✔ Event explorer rendered tabular log samples.")


def main():
    print("=" * 70)
    print("CYBERSENTINEL TERMINAL CLI REGRESSION TEST SUITE")
    print("=" * 70)

    try:
        test_cli_help()
        test_app_parity()
        test_rules_command()
        test_config_command()
        test_analyze_linux_auth()
        test_analyze_apache()
        test_analyze_syslog()
        test_analyze_windows_events()
        test_analyze_custom_auth_log()
        test_direct_file_invocation()
        test_alerts_subcommand()
        test_report_export_html_and_json()
        test_event_explorer_option()

        print("\n" + "=" * 70)
        print("ALL 13 CLI SUITE TESTS PASSED SUCCESSFULLY! ✔")
        print("=" * 70)
    finally:
        cleanup_temp_files()


if __name__ == "__main__":
    main()
