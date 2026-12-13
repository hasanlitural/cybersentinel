"""
CyberSentinel — Report Generator
Produces self-contained HTML reports.
"""

import json
from datetime import UTC, datetime

import pandas as pd
from jinja2 import Template

from config.settings import APP_SUBTITLE, APP_TITLE, APP_VERSION

# ─── HTML template ────────────────────────────────────────────────────────────

_REPORT_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{ title }} — Security Report</title>
<style>
  :root {
    --bg: #0F1117; --card: #1A1D27; --border: #2D3147;
    --text: #E8EAF6; --muted: #9298B0;
    --critical: #FF4444; --high: #FF8800;
    --medium: #FFCC00; --low: #44AA44; --info: #4488FF;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', system-ui, sans-serif;
         background: var(--bg); color: var(--text); padding: 2rem; }
  h1 { font-size: 2rem; color: #fff; margin-bottom: 0.25rem; }
  h2 { font-size: 1.3rem; color: var(--text); margin: 2rem 0 1rem; border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; }
  h3 { font-size: 1rem; color: var(--muted); margin-bottom: 0.5rem; }
  .subtitle { color: var(--muted); margin-bottom: 2rem; font-size: 0.9rem; }
  .meta { color: var(--muted); font-size: 0.85rem; margin-bottom: 1.5rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 1rem; margin-bottom: 2rem; }
  .metric-card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem; text-align: center; }
  .metric-value { font-size: 2rem; font-weight: 700; }
  .metric-label { color: var(--muted); font-size: 0.8rem; margin-top: 0.25rem; }
  .critical .metric-value { color: var(--critical); }
  .high .metric-value { color: var(--high); }
  .medium .metric-value { color: var(--medium); }
  .low .metric-value { color: var(--low); }
  .info .metric-value { color: var(--info); }
  table { width: 100%; border-collapse: collapse; font-size: 0.85rem; margin-bottom: 2rem; }
  th { background: var(--card); color: var(--muted); text-align: left; padding: 0.75rem 1rem; border-bottom: 2px solid var(--border); font-weight: 600; }
  td { padding: 0.65rem 1rem; border-bottom: 1px solid var(--border); vertical-align: top; }
  tr:hover td { background: rgba(255,255,255,0.03); }
  .badge { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 20px; font-size: 0.75rem; font-weight: 600; }
  .badge-CRITICAL { background: rgba(255,68,68,0.2); color: var(--critical); border: 1px solid var(--critical); }
  .badge-HIGH     { background: rgba(255,136,0,0.2); color: var(--high);     border: 1px solid var(--high); }
  .badge-MEDIUM   { background: rgba(255,204,0,0.2); color: var(--medium);   border: 1px solid var(--medium); }
  .badge-LOW      { background: rgba(68,170,68,0.2); color: var(--low);      border: 1px solid var(--low); }
  .badge-INFO     { background: rgba(68,136,255,0.2); color: var(--info);    border: 1px solid var(--info); }
  .section { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1.5rem; margin-bottom: 2rem; }
  .ip-row { display: flex; align-items: center; gap: 0.5rem; margin-bottom: 0.5rem; }
  .ip-bar { background: var(--critical); height: 8px; border-radius: 4px; }
  .recommendation { background: rgba(68,136,255,0.1); border-left: 3px solid var(--info); padding: 0.75rem 1rem; border-radius: 0 6px 6px 0; margin-bottom: 0.75rem; font-size: 0.875rem; }
  footer { color: var(--muted); font-size: 0.8rem; text-align: center; margin-top: 3rem; padding-top: 1.5rem; border-top: 1px solid var(--border); }
  .shield { font-size: 2.5rem; vertical-align: middle; margin-right: 0.5rem; }
</style>
</head>
<body>

<h1><span class="shield">🛡️</span>{{ title }}</h1>
<div class="subtitle">{{ subtitle }}</div>
<div class="meta">
  Generated: {{ generated_at }} &nbsp;|&nbsp;
  Log entries analysed: {{ total_events_str }} &nbsp;|&nbsp;
  Total alerts: {{ total_alerts }} &nbsp;|&nbsp;
  Version: {{ version }}
</div>

<h2>📊 Executive Summary</h2>
<div class="grid">
  <div class="metric-card critical">
    <div class="metric-value">{{ critical_count }}</div>
    <div class="metric-label">🔴 Critical</div>
  </div>
  <div class="metric-card high">
    <div class="metric-value">{{ high_count }}</div>
    <div class="metric-label">🟠 High</div>
  </div>
  <div class="metric-card medium">
    <div class="metric-value">{{ medium_count }}</div>
    <div class="metric-label">🟡 Medium</div>
  </div>
  <div class="metric-card low">
    <div class="metric-value">{{ low_count }}</div>
    <div class="metric-label">🟢 Low</div>
  </div>
  <div class="metric-card info">
    <div class="metric-value">{{ ml_anomalies }}</div>
    <div class="metric-label">🤖 ML Anomalies</div>
  </div>
  <div class="metric-card info">
    <div class="metric-value">{{ unique_ips }}</div>
    <div class="metric-label">🌐 Unique IPs</div>
  </div>
</div>

{% if top_ips %}
<h2>🌐 Top Source IPs by Alert Count</h2>
<div class="section">
{% for ip, count, max_count in top_ips %}
  <div class="ip-row">
    <span style="width:140px;font-family:monospace;font-size:0.85rem;">{{ ip }}</span>
    <div class="ip-bar" style="width:{{ [count / max_count * 300, 300]|min }}px"></div>
    <span style="color:var(--muted);font-size:0.85rem;">{{ count }} alerts</span>
  </div>
{% endfor %}
</div>
{% endif %}

{% if alerts %}
<h2>🚨 Security Alerts (showing {{ alerts|length }} of {{ total_alerts }})</h2>
<table>
  <thead>
    <tr>
      <th>Severity</th>
      <th>Rule</th>
      <th>Category</th>
      <th>Source IP</th>
      <th>Username</th>
      <th>Detail</th>
      <th>MITRE</th>
      <th>Timestamp</th>
    </tr>
  </thead>
  <tbody>
  {% for a in alerts %}
    <tr>
      <td><span class="badge badge-{{ a.severity }}">{{ a.severity }}</span></td>
      <td>{{ a.rule_name }}</td>
      <td>{{ a.category }}</td>
      <td><code>{{ a.src_ip or '—' }}</code></td>
      <td>{{ a.username or '—' }}</td>
      <td>{{ a.detail or a.description }}</td>
      <td><code>{{ a.mitre_technique or '—' }}</code></td>
      <td style="white-space:nowrap;color:var(--muted);">{{ a.timestamp_str }}</td>
    </tr>
  {% endfor %}
  </tbody>
</table>
{% endif %}

{% if category_stats %}
<h2>📂 Alerts by Category</h2>
<table>
  <thead><tr><th>Category</th><th>Count</th></tr></thead>
  <tbody>
  {% for cat, cnt in category_stats %}
    <tr><td>{{ cat }}</td><td>{{ cnt }}</td></tr>
  {% endfor %}
  </tbody>
</table>
{% endif %}

<h2>💡 Security Recommendations</h2>
<div class="section">
{% for rec in recommendations %}
  <div class="recommendation">{{ rec }}</div>
{% endfor %}
</div>

<footer>
  {{ title }} v{{ version }} &nbsp;|&nbsp;
  Blue Team Log Analysis &amp; Threat Detection System &nbsp;|&nbsp;
  {{ generated_at }}
</footer>

</body>
</html>
"""


def _get_recommendations(alerts_df: pd.DataFrame) -> list[str]:
    """Generate contextual security recommendations based on detected alerts."""
    recs = []
    if alerts_df.empty:
        return ["No alerts in this analysis. Review source coverage and continue monitoring."]

    categories = set(alerts_df.get("category", pd.Series()).tolist())
    rules = set(alerts_df.get("rule_id", pd.Series()).tolist())

    if "AUTH-001" in rules or "Authentication" in categories:
        recs.append("🔐 Implement account lockout after 5 failed login attempts and enable MFA on all remote access services.")
        recs.append("🔐 Consider deploying fail2ban or similar intrusion prevention to automatically block brute-force IPs.")

    if "AUTH-002" in rules:
        recs.append("🔒 Disable direct root SSH login (PermitRootLogin no in sshd_config) and use sudo for privileged tasks.")

    if "PRIV-001" in rules or "Privilege Escalation" in categories:
        recs.append("🔒 Audit sudoers file and apply least-privilege principles. Enable PAM auditing for privilege use.")

    if "WEB-001" in rules or "Web Attack" in categories:
        recs.append("🌐 Deploy a Web Application Firewall (WAF) with OWASP Core Rule Set and ensure input sanitisation in all web applications.")
        recs.append("🌐 Review and patch web application code for injection vulnerabilities (OWASP Top 10).")

    if "WEB-003" in rules or "Reconnaissance" in categories:
        recs.append("🔍 Block known scanner user agents at the reverse proxy/CDN level and monitor for reconnaissance activity.")

    if "NET-001" in rules:
        recs.append("🌐 Implement network segmentation and firewall rules to limit port exposure. Enable IDS/IPS (Suricata/Snort).")

    if "Command and Control" in categories:
        recs.append("⚠️ Investigate outbound connections to suspicious ports. Implement egress filtering and DNS monitoring.")

    if "SYS-001" in rules:
        recs.append("💻 Enable process auditing (auditd) and consider application whitelisting to prevent unauthorized execution.")

    recs.append("📊 Establish baseline behaviour profiles and set up automated alerting for deviations.")
    recs.append("📋 Conduct regular log review sessions and ensure logs are centralized in a SIEM solution.")
    recs.append("🔄 Keep all systems patched and maintain an updated vulnerability management programme.")

    return recs


def generate_html_report(
    log_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
    ml_summary: dict | None = None,
    filename: str = "",
) -> str:
    """
    Generate a complete self-contained HTML security report.

    Parameters
    ----------
    log_df      : Parsed log DataFrame
    alerts_df   : Alerts DataFrame from threat engine
    ml_summary  : Optional ML analysis summary dict
    filename    : Source log filename (for display)

    Returns
    -------
    HTML string
    """
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Alert stats
    total_events = len(log_df) if not log_df.empty else 0
    total_alerts = len(alerts_df) if not alerts_df.empty else 0

    sev_counts = {}
    if not alerts_df.empty and "severity" in alerts_df.columns:
        sev_counts = alerts_df["severity"].value_counts().to_dict()

    critical_count = sev_counts.get("CRITICAL", 0)
    high_count     = sev_counts.get("HIGH",     0)
    medium_count   = sev_counts.get("MEDIUM",   0)
    low_count      = sev_counts.get("LOW",      0)

    ml_anomalies = ml_summary.get("total_anomalies", 0) if ml_summary else "N/A"

    unique_ips = 0
    if not log_df.empty and "src_ip" in log_df.columns:
        unique_ips = log_df["src_ip"].nunique()

    # Top IPs
    top_ips = []
    if not alerts_df.empty and "src_ip" in alerts_df.columns:
        ip_counts = alerts_df["src_ip"].dropna().value_counts().head(10)
        max_c = ip_counts.max() if not ip_counts.empty else 1
        top_ips = [(ip, cnt, max_c) for ip, cnt in ip_counts.items()]

    # Alerts list (top 100 for report)
    alerts_list = []
    if not alerts_df.empty:
        for _, row in alerts_df.head(100).iterrows():
            ts = row.get("timestamp")
            ts_str = ts.strftime("%Y-%m-%d %H:%M") if pd.notna(ts) else "—"
            alerts_list.append({
                "severity": row.get("severity", "INFO"),
                "rule_name": row.get("rule_name", ""),
                "category": row.get("category", ""),
                "src_ip": row.get("src_ip") or "—",
                "username": row.get("username") or "—",
                "detail": str(row.get("detail") or row.get("description", ""))[:200],
                "mitre_technique": row.get("mitre_technique") or "",
                "timestamp_str": ts_str,
                "description": row.get("description", ""),
            })

    # Category stats
    cat_stats = []
    if not alerts_df.empty and "category" in alerts_df.columns:
        cat_stats = list(alerts_df["category"].value_counts().items())

    recommendations = _get_recommendations(alerts_df)
    subtitle = f"Source: {filename}" if filename else APP_SUBTITLE

    template = Template(_REPORT_TEMPLATE, autoescape=True)
    return template.render(
        title=APP_TITLE,
        subtitle=subtitle,
        version=APP_VERSION,
        generated_at=now,
        total_events=total_events,
        total_events_str=f"{total_events:,}",
        total_alerts=total_alerts,
        critical_count=critical_count,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
        ml_anomalies=ml_anomalies,
        unique_ips=unique_ips,
        top_ips=top_ips,
        alerts=alerts_list,
        category_stats=cat_stats,
        recommendations=recommendations,
    )


def generate_json_report(
    log_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
    ml_results: dict | None = None,
    filename: str = "",
) -> str:
    """
    Generate a comprehensive structured JSON security report.

    Parameters
    ----------
    log_df      : Parsed log DataFrame
    alerts_df   : Alerts DataFrame from threat engine
    ml_results  : Optional ML analysis results dict
    filename    : Source log filename

    Returns
    -------
    JSON string
    """
    now = datetime.now(UTC).isoformat()
    total_events = len(log_df) if not log_df.empty else 0
    total_alerts = len(alerts_df) if not alerts_df.empty else 0

    sev_counts = {}
    if not alerts_df.empty and "severity" in alerts_df.columns:
        sev_counts = alerts_df["severity"].value_counts().to_dict()

    ml_summary = ml_results.get("summary", {}) if ml_results else {}

    unique_ips = log_df["src_ip"].dropna().unique().tolist() if ("src_ip" in log_df.columns and not log_df.empty) else []
    unique_users = log_df["username"].dropna().unique().tolist() if ("username" in log_df.columns and not log_df.empty) else []

    alerts_list = []
    if not alerts_df.empty:
        for _, row in alerts_df.iterrows():
            ts = row.get("timestamp")
            ts_str = ts.isoformat() if pd.notna(ts) else None
            alerts_list.append({
                "alert_id": row.get("alert_id"),
                "rule_id": row.get("rule_id"),
                "rule_name": row.get("rule_name"),
                "category": row.get("category"),
                "severity": row.get("severity"),
                "severity_score": row.get("severity_score"),
                "timestamp": ts_str,
                "src_ip": row.get("src_ip"),
                "username": row.get("username"),
                "detail": row.get("detail"),
                "description": row.get("description"),
                "mitre_tactic": row.get("mitre_tactic"),
                "mitre_technique": row.get("mitre_technique"),
                "action": row.get("action"),
            })

    ip_rep_list = []
    if ml_results and "ip_reputation" in ml_results:
        ip_rep_df = ml_results["ip_reputation"]
        if not ip_rep_df.empty:
            for _, row in ip_rep_df.head(25).iterrows():
                ip_rep_list.append({
                    "src_ip": row.get("src_ip"),
                    "risk_score": round(float(row.get("risk_score", 0)), 1),
                    "event_count": int(row.get("event_count", 0)),
                    "error_rate": round(float(row.get("error_rate", 0)), 3),
                    "after_hours_ratio": round(float(row.get("after_hours_ratio", 0)), 3),
                    "unique_usernames": int(row.get("unique_usernames", 0)),
                })

    report_data = {
        "metadata": {
            "title": APP_TITLE,
            "version": APP_VERSION,
            "generated_at": now,
            "source_file": filename or "unknown",
        },
        "summary": {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "severity_breakdown": {
                "CRITICAL": sev_counts.get("CRITICAL", 0),
                "HIGH": sev_counts.get("HIGH", 0),
                "MEDIUM": sev_counts.get("MEDIUM", 0),
                "LOW": sev_counts.get("LOW", 0),
                "INFO": sev_counts.get("INFO", 0),
            },
            "unique_ip_count": len(unique_ips),
            "unique_user_count": len(unique_users),
            "ml_anomalies_detected": ml_summary.get("total_anomalies", 0),
            "ml_anomaly_rate": ml_summary.get("anomaly_rate", 0.0),
        },
        "alerts": alerts_list,
        "ip_reputation": ip_rep_list,
        "recommendations": _get_recommendations(alerts_df),
    }

    return json.dumps(report_data, indent=2, default=str)
