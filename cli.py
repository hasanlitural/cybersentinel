"""
CyberSentinel — Terminal CLI Entry Point
Professional Blue Team log analysis, threat detection, and report generation CLI.
"""

import sys
import argparse
from pathlib import Path

# Add project root to path
ROOT = Path(__file__).parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import pandas as pd
from config.local import FilePolicyError, write_private
from config.settings import (
    APP_TITLE, APP_VERSION, APP_SUBTITLE, RULES_PATH, LOG_FORMATS,
    get_config, update_config,
)
from core.log_parser import parse_log_file, detect_log_format, parse_log
from core.threat_engine import run_all_rules, RULES
from core.ml_detector import run_ml_analysis
from core.alert_manager import deduplicate_alerts, enrich_alerts, filter_alerts, summarise_alerts
from core.report_generator import generate_html_report, generate_json_report
from utils.terminal_view import (
    print_banner, print_section, Colors, plain,
    display_executive_summary, display_alerts_table,
    display_ml_insights, display_rules_table, render_table,
)


def cmd_analyze(args):
    """Run full log analysis, threat detection, and ML anomaly detection on a file."""
    filepath = Path(args.file)

    if not args.quiet:
        print_banner()

    fmt = args.format
    if not args.quiet:
        print(f"{Colors.DIM}[*] Reading and parsing '{plain(filepath.name)}'...{Colors.RESET}")

    # Temporary runtime overrides
    if args.brute_force_threshold is not None and not update_config(
        "BRUTE_FORCE_THRESHOLD", str(args.brute_force_threshold), persist=False
    ):
        raise FilePolicyError("Expected a positive threshold up to 250,000")
    if args.contamination is not None and not update_config(
        "ANOMALY_CONTAMINATION", str(args.contamination), persist=False
    ):
        raise FilePolicyError("Expected contamination above zero and at most 0.5")

    df = parse_log_file(str(filepath), log_format=fmt)
    if df.empty:
        print(f"{Colors.RED}Error: Could not parse any log events from '{plain(args.file)}'.{Colors.RESET}", file=sys.stderr)
        sys.exit(1)

    detected_format = df["log_type"].mode()[0] if "log_type" in df.columns and not df["log_type"].empty else "unknown"

    # Threat engine detection
    if not args.quiet:
        print(f"{Colors.DIM}[*] Running rule-based threat engine (18+ rules)...{Colors.RESET}")
    raw_alerts = run_all_rules(df)
    alerts_df = deduplicate_alerts(raw_alerts)
    if not alerts_df.empty:
        alerts_df = enrich_alerts(alerts_df)

    # ML Anomaly detection
    ml_results = None
    if not args.no_ml:
        if not args.quiet:
            print(f"{Colors.DIM}[*] Running ML behavioral anomaly detection...{Colors.RESET}")
        contamination = get_config()["ANOMALY_CONTAMINATION"]
        ml_results = run_ml_analysis(df, contamination=contamination)
    else:
        ml_results = {
            "df": df, "ip_reputation": pd.DataFrame(),
            "timeseries": {}, "summary": {"total_anomalies": 0, "anomaly_rate": 0.0}
        }

    # Display Executive Summary
    display_executive_summary(
        log_df=df,
        alerts_df=alerts_df,
        ml_summary=ml_results.get("summary", {}),
        filename=filepath.name,
        log_format=detected_format,
    )

    # Display Alerts Table
    display_alerts_table(
        alerts_df=alerts_df,
        severity_filter=args.severity,
        limit=args.limit or 50,
    )

    # Display ML Insights
    if not args.no_ml and ml_results:
        display_ml_insights(ml_results)

    # Display Event Explorer sample if requested
    if args.show_events and args.show_events > 0:
        print_section(f"FIRST {args.show_events} LOG EVENTS", icon="📄")
        cols = [c for c in ["timestamp", "src_ip", "username", "service", "message"] if c in df.columns]
        headers = [c.upper() for c in cols]
        rows = []
        for _, row in df.head(args.show_events).iterrows():
            ts_str = row["timestamp"].strftime("%Y-%m-%d %H:%M:%S") if pd.notna(row.get("timestamp")) else "—"
            row_vals = []
            for c in cols:
                if c == "timestamp":
                    row_vals.append(ts_str)
                else:
                    row_vals.append(str(row.get(c) or "—"))
            rows.append(row_vals)
        render_table(headers, rows, max_col_widths={len(cols) - 1: 50})

    # Export Reports if requested
    if args.export_html:
        html_out = Path(args.export_html)
        report_html = generate_html_report(df, alerts_df, ml_results.get("summary"), filepath.name)
        write_private(html_out, report_html, source=filepath)
        print(f"\n{Colors.GREEN}{Colors.BOLD}✔ HTML Report exported to: {plain(html_out.resolve())}{Colors.RESET}")

    if args.export_json:
        json_out = Path(args.export_json)
        report_json = generate_json_report(df, alerts_df, ml_results, filepath.name)
        write_private(json_out, report_json, source=filepath)
        print(f"\n{Colors.GREEN}{Colors.BOLD}✔ JSON Report exported to: {plain(json_out.resolve())}{Colors.RESET}")


def cmd_alerts(args):
    """Scan and list security alerts for a log file directly."""
    filepath = Path(args.file)

    df = parse_log_file(str(filepath), log_format=args.format or "auto")
    if df.empty:
        print(f"{Colors.RED}Error: Could not parse any log events from '{plain(args.file)}'.{Colors.RESET}", file=sys.stderr)
        sys.exit(1)

    raw_alerts = run_all_rules(df)
    alerts_df = deduplicate_alerts(raw_alerts)
    if not alerts_df.empty:
        alerts_df = enrich_alerts(alerts_df)

    display_alerts_table(alerts_df, severity_filter=args.severity, limit=args.limit or 50)


def cmd_rules(args):
    """List detection rules and MITRE ATT&CK coverage."""
    print_banner()
    display_rules_table(RULES, category_filter=args.category)
    print(f"\n  Total Active Detection Rules: {Colors.BOLD}{len(RULES)}{Colors.RESET}")


def cmd_config(args):
    """View or update configuration settings and thresholds."""
    print_banner()
    failed = False
    if args.set:
        for item in args.set:
            if "=" not in item:
                failed = True
                print(f"{Colors.RED}Error: Format must be KEY=VALUE (got '{plain(item)}'){Colors.RESET}", file=sys.stderr)
                continue
            k, v = item.split("=", 1)
            success = update_config(k, v, persist=True)
            if success:
                print(f"{Colors.GREEN}✔ Updated {plain(k.strip().upper())} = {plain(v.strip())} (saved to .env){Colors.RESET}")
            else:
                failed = True
                print(f"{Colors.RED}✖ Failed to update '{plain(k)}'. Invalid key or value.{Colors.RESET}", file=sys.stderr)

    # Show current settings
    cfg = get_config()
    print_section("CURRENT DETECTION THRESHOLDS & CONFIGURATION", icon="⚙️")
    headers = ["SETTING KEY", "CURRENT VALUE", "DESCRIPTION"]
    descriptions = {
        "APP_TITLE": "Application branding title",
        "APP_VERSION": "Engine version identifier",
        "BRUTE_FORCE_THRESHOLD": "Failed authentication count before brute-force alert",
        "BRUTE_FORCE_WINDOW_SECONDS": "Time window in seconds for brute-force grouping",
        "PORT_SCAN_THRESHOLD": "Legacy setting (NET-001 uses 3 events)",
        "PORT_SCAN_WINDOW": "Legacy setting (NET-001 groups by source)",
        "ANOMALY_CONTAMINATION": "Isolation Forest anomaly sensitivity ratio (0 < value <= 0.5)",
        "AFTER_HOURS_START": "Hour (24h) when after-hours policy begins (e.g. 22 = 10 PM)",
        "AFTER_HOURS_END": "Hour (24h) when after-hours policy ends (e.g. 6 = 6 AM)",
    }
    rows = []
    for k, v in cfg.items():
        desc = descriptions.get(k, "Configuration parameter")
        rows.append([k, str(v), desc])
    render_table(headers, rows)
    if failed:
        sys.exit(1)


def cmd_report(args):
    """Generate and export a security report (HTML or JSON) from a log file."""
    filepath = Path(args.file)

    df = parse_log_file(str(filepath), log_format=args.format or "auto")
    if df.empty:
        print(f"{Colors.RED}Error: Could not parse log events from '{plain(args.file)}'.{Colors.RESET}", file=sys.stderr)
        sys.exit(1)

    alerts_df = deduplicate_alerts(run_all_rules(df))
    if not alerts_df.empty:
        alerts_df = enrich_alerts(alerts_df)

    ml_results = run_ml_analysis(df, contamination=get_config()["ANOMALY_CONTAMINATION"])
    out_path = Path(args.output)

    report_fmt = args.type.lower() if args.type else ("json" if out_path.suffix.lower() == ".json" else "html")

    if report_fmt == "json":
        report_str = generate_json_report(df, alerts_df, ml_results, filepath.name)
    else:
        report_str = generate_html_report(df, alerts_df, ml_results.get("summary"), filepath.name)

    write_private(out_path, report_str, source=filepath)
    print(f"{Colors.GREEN}{Colors.BOLD}✔ Successfully generated {report_fmt.upper()} report: {plain(out_path.resolve())}{Colors.RESET}")


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the CyberSentinel CLI."""
    parser = argparse.ArgumentParser(
        prog="cybersentinel",
        description=f"🛡️ {plain(APP_TITLE)} v{plain(APP_VERSION)} — {APP_SUBTITLE}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    subparsers = parser.add_subparsers(dest="subcommand", help="Available commands")

    # 1. analyze command
    p_analyze = subparsers.add_parser("analyze", help="Analyze log file, detect threats, and run ML anomaly detection")
    p_analyze.add_argument("file", help="Path to log file (syslog, auth.log, Apache access, Windows JSON, custom auth)")
    p_analyze.add_argument("-f", "--format", choices=["auto", "auth", "syslog", "apache", "windows", "json", "csv", "firewall"], default="auto", help="Log format (default: auto)")
    p_analyze.add_argument("-s", "--severity", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], help="Filter alerts by severity")
    p_analyze.add_argument("-c", "--contamination", type=float, help="ML anomaly sensitivity threshold (default: 0.05)")
    p_analyze.add_argument("-b", "--brute-force-threshold", type=int, help="Override brute force threshold count")
    p_analyze.add_argument("-n", "--limit", type=int, default=50, help="Maximum number of alerts to display (default: 50)")
    p_analyze.add_argument("--show-events", type=int, metavar="N", help="Display first N parsed log events in terminal")
    p_analyze.add_argument("--no-ml", action="store_true", help="Disable ML anomaly detection (rule-based only)")
    p_analyze.add_argument("-o", "--export-html", metavar="PATH", help="Export self-contained HTML audit report")
    p_analyze.add_argument("-j", "--export-json", metavar="PATH", help="Export structured JSON threat report")
    p_analyze.add_argument("-q", "--quiet", action="store_true", help="Quiet mode with minimal banner")
    p_analyze.set_defaults(func=cmd_analyze)

    # 2. alerts command
    p_alerts = subparsers.add_parser("alerts", help="Display security alerts detected in a log file")
    p_alerts.add_argument("file", help="Path to log file")
    p_alerts.add_argument("-f", "--format", default="auto", help="Log format")
    p_alerts.add_argument("-s", "--severity", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], help="Filter by severity")
    p_alerts.add_argument("-n", "--limit", type=int, default=50, help="Max alerts to display")
    p_alerts.set_defaults(func=cmd_alerts)

    # 3. rules command
    p_rules = subparsers.add_parser("rules", help="List active detection rules and MITRE ATT&CK coverage")
    p_rules.add_argument("-c", "--category", help="Filter rules by category (e.g. Authentication, Web Attack)")
    p_rules.set_defaults(func=cmd_rules)

    # 4. config command
    p_config = subparsers.add_parser("config", help="View or modify detection thresholds and settings")
    p_config.add_argument("--set", action="append", metavar="KEY=VALUE", help="Update threshold (e.g. --set BRUTE_FORCE_THRESHOLD=3)")
    p_config.set_defaults(func=cmd_config)

    # 5. report command
    p_report = subparsers.add_parser("report", help="Generate and export HTML or JSON security report")
    p_report.add_argument("file", help="Path to log file")
    p_report.add_argument("-o", "--output", required=True, help="Destination output file path")
    p_report.add_argument("-t", "--type", choices=["html", "json"], help="Report format (default: auto-detected from file extension)")
    p_report.add_argument("-f", "--format", default="auto", help="Log format (default: auto)")
    p_report.set_defaults(func=cmd_report)

    return parser


def main():
    parser = build_parser()

    # Convenience shortcut: if first arg is an existing file, default to 'analyze <file>'
    if len(sys.argv) > 1 and sys.argv[1] not in ("analyze", "alerts", "rules", "config", "report", "-h", "--help"):
        if not sys.argv[1].startswith("-"):
            sys.argv.insert(1, "analyze")

    args = parser.parse_args()

    if not hasattr(args, "func"):
        print_banner()
        parser.print_help()
        sys.exit(0)

    try:
        args.func(args)
    except FileNotFoundError:
        parser.error("File not found. Check the source path.")
    except OSError as exc:
        parser.error(f"File operation failed ({type(exc).__name__}). Check paths and permissions.")
    except FilePolicyError as exc:
        parser.error(str(exc))
    except (ValueError, RecursionError, OverflowError):
        parser.error("Malformed or deeply nested input. Check the selected format.")


if __name__ == "__main__":
    main()
