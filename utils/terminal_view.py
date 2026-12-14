"""
CyberSentinel — Terminal Visualizer and CLI Formatting Utility
Provides formatted tables, color-coded alert badges, and executive summaries for the CLI.
"""

import os
import sys
import shutil
from typing import Optional, List, Dict, Any
import pandas as pd

# ─── Color Support ────────────────────────────────────────────────────────────

USE_COLOR = sys.stdout.isatty() and not os.getenv("NO_COLOR")

class Colors:
    RESET   = "\033[0m"  if USE_COLOR else ""
    BOLD    = "\033[1m"  if USE_COLOR else ""
    DIM     = "\033[2m"  if USE_COLOR else ""
    RED     = "\033[91m" if USE_COLOR else ""
    GREEN   = "\033[92m" if USE_COLOR else ""
    YELLOW  = "\033[93m" if USE_COLOR else ""
    BLUE    = "\033[94m" if USE_COLOR else ""
    MAGENTA = "\033[95m" if USE_COLOR else ""
    CYAN    = "\033[96m" if USE_COLOR else ""
    WHITE   = "\033[97m" if USE_COLOR else ""
    BG_RED  = "\033[41m" if USE_COLOR else ""

SEV_COLORS = {
    "CRITICAL": Colors.RED + Colors.BOLD,
    "HIGH":     Colors.YELLOW + Colors.BOLD,
    "MEDIUM":   Colors.YELLOW,
    "LOW":      Colors.GREEN,
    "INFO":     Colors.CYAN,
}

SEV_BADGES = {
    "CRITICAL": "[CRITICAL]",
    "HIGH":     "[HIGH]    ",
    "MEDIUM":   "[MEDIUM]  ",
    "LOW":      "[LOW]     ",
    "INFO":     "[INFO]    ",
}


def print_banner():
    """Print the main CyberSentinel CLI banner."""
    term_width = min(shutil.get_terminal_size((80, 20)).columns, 100)
    line = "═" * (term_width - 2)
    print(f"{Colors.CYAN}{Colors.BOLD}╔{line}╗{Colors.RESET}")
    title = "🛡️  CYBERSENTINEL — Blue Team Threat Detection & Log Analysis"
    sub   = "Autonomous SOC Log Defense & Behavioral Anomaly Engine"
    print(f"{Colors.CYAN}{Colors.BOLD}║ {title.ljust(term_width - 4)} ║{Colors.RESET}")
    print(f"{Colors.CYAN}║ {sub.ljust(term_width - 4)} ║{Colors.RESET}")
    print(f"{Colors.CYAN}{Colors.BOLD}╚{line}╝{Colors.RESET}\n")


def print_section(title: str, icon: str = "▶"):
    """Print a section header."""
    print(f"\n{Colors.BOLD}{Colors.CYAN}{icon} {title}{Colors.RESET}")
    print(f"{Colors.DIM}{'─' * (len(title) + 4)}{Colors.RESET}")


class _Styled(str):
    """A cell styled here with trusted ANSI sequences."""


def plain(value: object) -> str:
    """Escape non-printable characters before terminal presentation."""
    text = str(value)
    if text.isprintable():
        return text
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def _cell(value: object, width: int) -> str:
    if isinstance(value, _Styled):
        return value
    text = plain(str(value)[:width + 1])
    return text if len(text) <= width else text[:width - 3] + "..."


def render_table(headers: List[str], rows: List[List[Any]], max_col_widths: Optional[Dict[int, int]] = None):
    """Render a clean, aligned ASCII table."""
    if not rows:
        print(f"{Colors.DIM}  (No entries){Colors.RESET}")
        return

    rows = [[_cell(value, (max_col_widths or {}).get(i, 120))
             for i, value in enumerate(row)] for row in rows]
    # Calculate column widths
    col_count = len(headers)
    widths = [len(str(h)) for h in headers]
    for row in rows:
        for i in range(min(col_count, len(row))):
            widths[i] = max(widths[i], len(str(row[i])))

    if max_col_widths:
        for idx, max_w in max_col_widths.items():
            if idx < len(widths):
                widths[idx] = min(widths[idx], max_w)

    # Format header
    sep = "┼".join("─" * (w + 2) for w in widths)
    top = "┌" + "┬".join("─" * (w + 2) for w in widths) + "┐"
    mid = "├" + "┼".join("─" * (w + 2) for w in widths) + "┤"
    bot = "└" + "┴".join("─" * (w + 2) for w in widths) + "┘"

    header_strs = [f" {str(headers[i]).ljust(widths[i])} " for i in range(col_count)]
    print(f"{Colors.DIM}{top}{Colors.RESET}")
    print(f"{Colors.BOLD}│" + "│".join(header_strs) + f"│{Colors.RESET}")
    print(f"{Colors.DIM}{mid}{Colors.RESET}")

    for row in rows:
        cells = []
        for i in range(col_count):
            val = str(row[i]) if i < len(row) else ""
            if max_col_widths and i in max_col_widths and len(val) > max_col_widths[i]:
                val = val[:max_col_widths[i] - 3] + "..."
            cells.append(f" {val.ljust(widths[i])} ")
        print("│" + "│".join(cells) + "│")

    print(f"{Colors.DIM}{bot}{Colors.RESET}")


def display_executive_summary(log_df: pd.DataFrame, alerts_df: pd.DataFrame, ml_summary: dict, filename: str, log_format: str):
    """Print the executive summary and KPI dashboard in terminal."""
    total_events = len(log_df)
    unique_ips   = log_df["src_ip"].nunique() if "src_ip" in log_df.columns else 0
    unique_users = log_df["username"].nunique() if "username" in log_df.columns else 0

    sev_counts = alerts_df["severity"].value_counts().to_dict() if not alerts_df.empty else {}
    crit_count = sev_counts.get("CRITICAL", 0)
    high_count = sev_counts.get("HIGH", 0)
    med_count  = sev_counts.get("MEDIUM", 0)
    low_count  = sev_counts.get("LOW", 0)

    # Determine risk level
    if crit_count > 0:
        risk_lvl = f"{Colors.RED}{Colors.BOLD}🔴 CRITICAL{Colors.RESET}"
    elif high_count > 2:
        risk_lvl = f"{Colors.YELLOW}{Colors.BOLD}🟠 HIGH{Colors.RESET}"
    elif high_count > 0 or med_count > 5:
        risk_lvl = f"{Colors.YELLOW}🟡 MEDIUM{Colors.RESET}"
    elif not alerts_df.empty:
        risk_lvl = f"{Colors.GREEN}🟢 LOW{Colors.RESET}"
    else:
        risk_lvl = f"{Colors.BLUE}🔵 NO ALERTS{Colors.RESET}"

    # Time range
    ts_span_str = "N/A"
    if log_df["timestamp"].notna().any():
        t_min = log_df["timestamp"].min()
        t_max = log_df["timestamp"].max()
        span_days = max(1, (t_max - t_min).days + 1)
        ts_span_str = f"{t_min.strftime('%Y-%m-%d %H:%M')} -> {t_max.strftime('%Y-%m-%d %H:%M')} UTC ({span_days} day(s))"

    print_section("EXECUTIVE AUDIT SUMMARY", icon="📊")
    print(f"  • Source File:       {Colors.BOLD}{plain(filename)}{Colors.RESET}")
    print(f"  • Log Type:          {Colors.BOLD}{plain(log_format.upper())}{Colors.RESET}")
    print(f"  • Log Timespan:      {ts_span_str}")
    print(f"  • Total Events:      {Colors.BOLD}{total_events:,}{Colors.RESET}")
    print(f"  • Unique Source IPs: {Colors.BOLD}{unique_ips}{Colors.RESET}")
    print(f"  • Unique Users:      {Colors.BOLD}{unique_users}{Colors.RESET}")
    print(f"  • Overall Threat:    {risk_lvl}")

    # KPI table
    headers = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "TOTAL ALERTS", "ML ANOMALIES"]
    rows = [[
        f"{Colors.RED}{crit_count}{Colors.RESET}",
        f"{Colors.YELLOW}{high_count}{Colors.RESET}",
        f"{Colors.YELLOW}{med_count}{Colors.RESET}",
        f"{Colors.GREEN}{low_count}{Colors.RESET}",
        f"{Colors.BOLD}{len(alerts_df)}{Colors.RESET}",
        f"{Colors.CYAN}{ml_summary.get('total_anomalies', 0)}{Colors.RESET}",
    ]]
    render_table(headers, [[_Styled(cell) for cell in rows[0]]])


def display_alerts_table(alerts_df: pd.DataFrame, severity_filter: Optional[str] = None, limit: int = 50):
    """Print formatted alerts table."""
    print_section("SECURITY ALERTS & DETECTED THREATS", icon="🚨")

    if alerts_df.empty:
        print(f"  {Colors.GREEN}✔ No matching security alerts. Review input coverage.{Colors.RESET}")
        return

    df = alerts_df.copy()
    if severity_filter:
        df = df[df["severity"].str.upper() == severity_filter.upper()]

    if df.empty:
        print(f"  {Colors.GREEN}✔ No alerts matching severity '{severity_filter}'.{Colors.RESET}")
        return

    headers = ["SEV", "RULE ID", "THREAT NAME", "SOURCE IP", "USER", "MITRE", "TIMESTAMP", "ACTION", "DETAILS"]
    rows = []
    for _, row in df.head(limit).iterrows():
        sev = plain(row.get("severity", "INFO"))
        color = SEV_COLORS.get(sev, Colors.WHITE)
        sev_label = f"{color}{sev[:4].center(4)}{Colors.RESET}"

        ts = row.get("timestamp")
        ts_str = ts.strftime("%m-%d %H:%M") if pd.notna(ts) else "—"

        rows.append([
            _Styled(sev_label),
            str(row.get("rule_id", "—")),
            str(row.get("rule_name", "—")),
            str(row.get("src_ip") or "—"),
            str(row.get("username") or "—"),
            str(row.get("mitre_technique") or "—"),
            ts_str,
            str(row.get("action", "ALERT")),
            str(row.get("detail") or row.get("description") or ""),
        ])

    max_widths = {2: 25, 8: 45}
    render_table(headers, rows, max_col_widths=max_widths)
    if len(df) > limit:
        print(f"  {Colors.DIM}... showing top {limit} of {len(df)} alerts.{Colors.RESET}")


def display_ml_insights(ml_results: dict):
    """Print ML anomaly detection summary and suspicious IP ranking."""
    print_section("MACHINE LEARNING & BEHAVIORAL ANOMALIES", icon="🤖")

    if not ml_results:
        print("  (No ML analysis results available)")
        return

    summary = ml_results.get("summary", {})
    total_anom = summary.get("total_anomalies", 0)
    anom_rate  = summary.get("anomaly_rate", 0.0)

    print(f"  • Isolation Forest Anomalies: {Colors.BOLD}{summary.get('if_anomalies', 0)}{Colors.RESET}")
    print(f"  • Local Outlier Factor (LOF): {Colors.BOLD}{summary.get('lof_anomalies', 0)}{Colors.RESET}")
    print(f"  • Statistical Z-Score Spikes: {Colors.BOLD}{summary.get('zscore_anomalies', 0)}{Colors.RESET}")
    print(f"  • Composite Anomaly Count:    {Colors.BOLD}{Colors.YELLOW}{total_anom}{Colors.RESET} ({anom_rate:.1%} of events)")

    # Suspicious IP Reputation Table
    ip_rep = ml_results.get("ip_reputation", pd.DataFrame())
    if not ip_rep.empty:
        print_section("TOP SUSPICIOUS SOURCE IPS (RISK RANKING)", icon="🌐")
        headers = ["SOURCE IP", "RISK SCORE", "EVENTS", "ERROR RATE", "AFTER-HRS", "UNIQUE USERS"]
        rows = []
        for _, row in ip_rep.head(10).iterrows():
            score = float(row.get("risk_score", 0))
            if score >= 70:
                score_str = f"{Colors.RED}{Colors.BOLD}{score:.1f} / 100{Colors.RESET}"
            elif score >= 40:
                score_str = f"{Colors.YELLOW}{score:.1f} / 100{Colors.RESET}"
            else:
                score_str = f"{Colors.GREEN}{score:.1f} / 100{Colors.RESET}"

            err_rate = float(row.get("error_rate", 0)) * 100
            ah_ratio = float(row.get("after_hours_ratio", 0)) * 100

            rows.append([
                str(row.get("src_ip", "—")),
                _Styled(score_str),
                str(row.get("event_count", 0)),
                f"{err_rate:.1f}%",
                f"{ah_ratio:.1f}%",
                str(row.get("unique_usernames", 0)),
            ])
        render_table(headers, rows)


def display_rules_table(rules_list: List[dict], category_filter: Optional[str] = None):
    """Print the configured detection rules table."""
    print_section("CYBERSENTINEL DETECTION RULES", icon="📋")

    headers = ["RULE ID", "SEVERITY", "CATEGORY", "MITRE TACTIC", "TECHNIQUE", "NAME", "DESCRIPTION"]
    rows = []
    for r in rules_list:
        if category_filter and r.get("category", "").lower() != category_filter.lower():
            continue
        sev = plain(r.get("severity", "INFO"))
        color = SEV_COLORS.get(sev, Colors.WHITE)
        sev_cell = f"{color}{sev}{Colors.RESET}"
        rows.append([
            r.get("id", "—"),
            _Styled(sev_cell),
            r.get("category", "—"),
            r.get("mitre_tactic", "—"),
            r.get("mitre_technique", "—"),
            r.get("name", "—"),
            r.get("description", "—"),
        ])
    max_w = {5: 28, 6: 45}
    render_table(headers, rows, max_col_widths=max_w)
