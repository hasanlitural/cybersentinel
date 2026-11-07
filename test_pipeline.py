"""
CyberSentinel Test Pipeline
Runs end-to-end tests on all parser, detection, ML, and reporting modules.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))

from core.log_parser import parse_log_file, parse_log, detect_log_format
from core.threat_engine import run_all_rules
from core.ml_detector import run_ml_analysis
from core.alert_manager import deduplicate_alerts, enrich_alerts, summarise_alerts
from core.report_generator import generate_html_report
from utils.visualizations import (
    chart_severity_donut,
    chart_category_bar,
    chart_timeline,
    chart_top_ips,
    chart_mitre_heatmap,
    chart_heatmap_hour_day,
    chart_ip_reputation,
    chart_timeseries_anomaly,
    chart_anomaly_scatter,
    chart_http_status_distribution,
    chart_login_success_vs_failure,
)


def run_tests():
    sample_dir = ROOT / "data" / "sample_logs"
    sample_files = [
        "auth.log.sample",
        "apache_access.log.sample",
        "syslog.sample",
        "windows_events.json.sample",
    ]

    print("=" * 60)
    print("RUNNING CYBERSENTINEL END-TO-END TEST SUITE")
    print("=" * 60)

    for s in sample_files:
        p = sample_dir / s
        assert p.exists(), f"Sample file {s} not found!"
        print(f"\n[+] Testing sample: {s}")

        df = parse_log_file(str(p))
        print(f"    - Parsed rows: {len(df)}")
        assert len(df) > 0, f"Parser produced 0 rows for {s}"
        assert "timestamp" in df.columns, "timestamp column missing"
        assert "src_ip" in df.columns, "src_ip column missing"
        assert "message" in df.columns, "message column missing"

        alerts = run_all_rules(df)
        print(f"    - Raw alerts generated: {len(alerts)}")

        if not alerts.empty:
            alerts = deduplicate_alerts(alerts)
            alerts = enrich_alerts(alerts)
            summary = summarise_alerts(alerts)
            print(f"    - Deduped alerts: {len(alerts)}")
            print(f"    - Alert severity breakdown: {summary['by_severity']}")

        ml_results = run_ml_analysis(df, contamination=0.05)
        ml_summary = ml_results.get("summary", {})
        print(f"    - ML anomalies: {ml_summary.get('total_anomalies', 0)}")
        print(f"    - High-risk IPs: {ml_summary.get('high_risk_ips', 0)}")

        # Test visualizations
        if not alerts.empty:
            fig1 = chart_severity_donut(alerts)
            fig2 = chart_category_bar(alerts)
            fig3 = chart_timeline(alerts)
            fig4 = chart_top_ips(alerts)
            fig5 = chart_mitre_heatmap(alerts)

        fig6 = chart_heatmap_hour_day(df)
        if not ml_results["ip_reputation"].empty:
            fig7 = chart_ip_reputation(ml_results["ip_reputation"])
        fig8 = chart_timeseries_anomaly(ml_results["timeseries"])
        fig9 = chart_anomaly_scatter(ml_results["df"])
        fig10 = chart_http_status_distribution(df)
        fig11 = chart_login_success_vs_failure(df)

        # Test report generator
        html_report = generate_html_report(df, alerts, ml_summary, s)
        assert len(html_report) > 500, "HTML report output too short!"
        print(f"    - Report generated: {len(html_report)} bytes")

    print("\n" + "=" * 60)
    print("ALL TESTS PASSED SUCCESSFULLY!")
    print("=" * 60)


if __name__ == "__main__":
    run_tests()
