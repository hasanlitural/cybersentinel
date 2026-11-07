"""
CyberSentinel — Plotly Visualization Builders
"""

import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import pandas as pd
import numpy as np
from config.settings import SEVERITY_LEVELS, MITRE_TACTIC_COLORS

# ─── Color palette ────────────────────────────────────────────────────────────
PALETTE = {
    "CRITICAL": "#FF4444",
    "HIGH":     "#FF8800",
    "MEDIUM":   "#FFCC00",
    "LOW":      "#44AA44",
    "INFO":     "#4488FF",
}

DARK_BG = "rgba(0,0,0,0)"
GRID_COLOR = "rgba(128,128,128,0.15)"
FONT_COLOR = "#E0E0E0"


def _base_layout(title: str = "", height: int = 400) -> dict:
    return dict(
        title=dict(text=title, font=dict(size=15, color=FONT_COLOR)),
        paper_bgcolor=DARK_BG,
        plot_bgcolor=DARK_BG,
        font=dict(color=FONT_COLOR, size=12),
        height=height,
        margin=dict(l=40, r=20, t=50, b=40),
        xaxis=dict(gridcolor=GRID_COLOR, zerolinecolor=GRID_COLOR),
        yaxis=dict(gridcolor=GRID_COLOR, zerolinecolor=GRID_COLOR),
    )


# ─── Alert charts ─────────────────────────────────────────────────────────────

def chart_severity_donut(alerts_df: pd.DataFrame) -> go.Figure:
    """Donut chart of alert severity distribution."""
    if alerts_df.empty:
        return go.Figure()

    counts = alerts_df["severity"].value_counts()
    fig = go.Figure(go.Pie(
        labels=counts.index.tolist(),
        values=counts.values.tolist(),
        hole=0.55,
        marker=dict(colors=[PALETTE.get(s, "#888") for s in counts.index]),
        textinfo="label+percent",
        hovertemplate="%{label}: %{value} alerts<extra></extra>",
    ))
    fig.update_layout(
        **_base_layout("Alerts by Severity", height=350),
        showlegend=True,
        legend=dict(orientation="v", x=1.02, y=0.5),
    )
    return fig


def chart_category_bar(alerts_df: pd.DataFrame) -> go.Figure:
    """Horizontal bar chart of alerts by category."""
    if alerts_df.empty:
        return go.Figure()

    counts = alerts_df["category"].value_counts().sort_values()
    fig = go.Figure(go.Bar(
        x=counts.values,
        y=counts.index,
        orientation="h",
        marker=dict(
            color=counts.values,
            colorscale="Reds",
            showscale=False,
        ),
        hovertemplate="%{y}: %{x} alerts<extra></extra>",
    ))
    fig.update_layout(**_base_layout("Alerts by Category", height=350))
    return fig


def chart_timeline(df: pd.DataFrame, group_col: str = "severity",
                   resample: str = "1h") -> go.Figure:
    """Events over time, stacked by group_col."""
    if df.empty or not df["timestamp"].notna().any():
        return go.Figure()

    fig = go.Figure()
    if group_col in df.columns:
        groups = df[group_col].dropna().unique()
        for grp in groups:
            sub = df[df[group_col] == grp].set_index("timestamp")
            ts = sub.resample(resample).size()
            color = PALETTE.get(str(grp), "#7F8C8D")
            fig.add_trace(go.Scatter(
                x=ts.index, y=ts.values,
                mode="lines+markers",
                name=str(grp),
                line=dict(color=color, width=2),
                fill="tozeroy",
                fillcolor=color.replace(")", ",0.12)").replace("rgb", "rgba") if "rgb" in color else color + "1f",
                hovertemplate=f"{grp}: %{{y}} events at %{{x}}<extra></extra>",
            ))
    else:
        ts = df.set_index("timestamp").resample(resample).size()
        fig.add_trace(go.Scatter(
            x=ts.index, y=ts.values,
            mode="lines+markers",
            name="Events",
            line=dict(color="#4488FF", width=2),
        ))

    fig.update_layout(**_base_layout("Events Timeline", height=350))
    fig.update_xaxes(title_text="Time")
    fig.update_yaxes(title_text="Event Count")
    return fig


def chart_top_ips(alerts_df: pd.DataFrame, top_n: int = 15) -> go.Figure:
    """Top source IPs by alert count."""
    if alerts_df.empty or "src_ip" not in alerts_df.columns:
        return go.Figure()

    counts = alerts_df["src_ip"].dropna().value_counts().head(top_n)
    if counts.empty:
        return go.Figure()

    fig = go.Figure(go.Bar(
        x=counts.values,
        y=counts.index,
        orientation="h",
        marker=dict(color="#E74C3C"),
        hovertemplate="IP %{y}: %{x} alerts<extra></extra>",
    ))
    fig.update_layout(**_base_layout("Top Source IPs", height=400))
    return fig


def chart_mitre_heatmap(alerts_df: pd.DataFrame) -> go.Figure:
    """MITRE ATT&CK tactic distribution."""
    if alerts_df.empty or "mitre_tactic" not in alerts_df.columns:
        return go.Figure()

    counts = alerts_df["mitre_tactic"].dropna().value_counts()
    if counts.empty:
        return go.Figure()

    colors = [MITRE_TACTIC_COLORS.get(t, "#888") for t in counts.index]
    fig = go.Figure(go.Bar(
        x=counts.index,
        y=counts.values,
        marker=dict(color=colors),
        hovertemplate="%{x}: %{y} alerts<extra></extra>",
    ))
    fig.update_layout(**_base_layout("MITRE ATT&CK Tactics", height=380))
    fig.update_xaxes(tickangle=-30)
    return fig


def chart_heatmap_hour_day(df: pd.DataFrame) -> go.Figure:
    """Activity heatmap by hour and day of week."""
    if df.empty:
        return go.Figure()

    df = df.copy()
    df["hour"] = df["hour"].fillna(0).astype(int)
    df["day_of_week"] = df["day_of_week"].fillna("Unknown")

    days_order = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
    pivot = df.groupby(["day_of_week", "hour"]).size().unstack(fill_value=0)
    # reorder rows
    pivot = pivot.reindex([d for d in days_order if d in pivot.index])

    fig = go.Figure(go.Heatmap(
        z=pivot.values,
        x=[str(h) for h in pivot.columns],
        y=pivot.index.tolist(),
        colorscale="Reds",
        hovertemplate="Day: %{y}<br>Hour: %{x}<br>Events: %{z}<extra></extra>",
    ))
    fig.update_layout(**_base_layout("Activity Heatmap (Day × Hour)", height=350))
    fig.update_xaxes(title_text="Hour of Day")
    return fig


def chart_ip_reputation(ip_rep_df: pd.DataFrame, top_n: int = 20) -> go.Figure:
    """Bubble chart: IP risk score vs event count."""
    if ip_rep_df.empty:
        return go.Figure()

    df = ip_rep_df.head(top_n).copy()
    df["label"] = df["src_ip"]

    fig = go.Figure(go.Scatter(
        x=df["event_count"],
        y=df["risk_score"],
        mode="markers+text",
        text=df["label"],
        textposition="top center",
        marker=dict(
            size=df["event_count"].clip(5, 50).tolist(),
            color=df["risk_score"],
            colorscale="Reds",
            showscale=True,
            colorbar=dict(title="Risk Score"),
        ),
        hovertemplate=(
            "IP: %{text}<br>Events: %{x}<br>"
            "Risk Score: %{y:.1f}<extra></extra>"
        ),
    ))
    fig.update_layout(**_base_layout("IP Risk Scores", height=450))
    fig.update_xaxes(title_text="Event Count")
    fig.update_yaxes(title_text="Risk Score (0–100)")
    return fig


def chart_timeseries_anomaly(ts_data: dict) -> go.Figure:
    """Time series with anomaly markers and rolling bounds."""
    bins = ts_data.get("bins", pd.DataFrame())
    anomalous = ts_data.get("anomalous_bins", pd.DataFrame())

    if bins.empty:
        return go.Figure()

    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=bins["time_bucket"], y=bins["event_count"],
        mode="lines",
        name="Event Volume",
        line=dict(color="#4488FF", width=2),
    ))

    if "rolling_mean" in bins.columns and "upper_bound" in bins.columns:
        fig.add_trace(go.Scatter(
            x=bins["time_bucket"], y=bins["upper_bound"],
            mode="lines",
            name="Anomaly Threshold",
            line=dict(color="#FF8800", width=1, dash="dash"),
        ))
        fig.add_trace(go.Scatter(
            x=bins["time_bucket"], y=bins["rolling_mean"],
            mode="lines",
            name="Rolling Mean",
            line=dict(color="#44AA44", width=1, dash="dot"),
        ))

    if not anomalous.empty:
        fig.add_trace(go.Scatter(
            x=anomalous["time_bucket"], y=anomalous["event_count"],
            mode="markers",
            name="Anomaly",
            marker=dict(color="#FF4444", size=12, symbol="x"),
        ))

    fig.update_layout(**_base_layout("Volume Anomaly Detection", height=380))
    fig.update_xaxes(title_text="Time")
    fig.update_yaxes(title_text="Event Count")
    return fig


def chart_anomaly_scatter(df: pd.DataFrame) -> go.Figure:
    """Scatter plot of IF anomaly scores."""
    if df.empty or "if_score" not in df.columns:
        return go.Figure()

    df = df.copy()
    df["color"] = df.get("if_anomaly", False).map({True: "#FF4444", False: "#4488FF"})

    fig = go.Figure(go.Scatter(
        x=list(range(len(df))),
        y=df["if_score"],
        mode="markers",
        marker=dict(
            color=df["color"],
            size=5,
            opacity=0.6,
        ),
        hovertemplate="Event %{x}<br>IF Score: %{y:.4f}<extra></extra>",
        name="Anomaly Score",
    ))
    fig.update_layout(**_base_layout("Isolation Forest Anomaly Scores", height=380))
    fig.update_xaxes(title_text="Event Index")
    fig.update_yaxes(title_text="Anomaly Score (lower = more anomalous)")
    return fig


def chart_http_status_distribution(df: pd.DataFrame) -> go.Figure:
    """HTTP status code distribution."""
    if df.empty or "status" not in df.columns:
        return go.Figure()

    df_web = df[df["status"].notna()].copy()
    if df_web.empty:
        return go.Figure()

    df_web["status_group"] = pd.to_numeric(df_web["status"], errors="coerce").apply(
        lambda s: f"{int(s//100)}xx" if pd.notna(s) else "Unknown"
    )
    counts = df_web["status_group"].value_counts().sort_index()
    color_map = {"2xx": "#44AA44", "3xx": "#4488FF", "4xx": "#FFCC00", "5xx": "#FF4444"}

    fig = go.Figure(go.Bar(
        x=counts.index,
        y=counts.values,
        marker=dict(color=[color_map.get(s, "#888") for s in counts.index]),
        hovertemplate="%{x}: %{y} requests<extra></extra>",
    ))
    fig.update_layout(**_base_layout("HTTP Status Distribution", height=350))
    return fig


def chart_login_success_vs_failure(df: pd.DataFrame) -> go.Figure:
    """Compare successful vs failed logins over time."""
    if df.empty:
        return go.Figure()

    success_pat = r'\bSUCCESS\b|\bSUCCESSFUL\b|Accepted password|Accepted publickey|session opened|Successful'
    fail_pat    = r'\bFAILED\b|\bFAILURE\b|Failed|Invalid user|authentication failure'

    df = df.copy()
    df["event_type"] = "Other"
    df.loc[df["message"].str.contains(success_pat, case=False, na=False), "event_type"] = "Success"
    df.loc[df["message"].str.contains(fail_pat, case=False, na=False), "event_type"]   = "Failure"

    if not df["timestamp"].notna().any():
        return go.Figure()

    fig = go.Figure()
    for etype, color in [("Success", "#44AA44"), ("Failure", "#FF4444"), ("Other", "#7F8C8D")]:
        sub = df[df["event_type"] == etype].set_index("timestamp").resample("1h").size()
        fig.add_trace(go.Scatter(
            x=sub.index, y=sub.values,
            name=etype, mode="lines",
            line=dict(color=color, width=2),
            stackgroup="one",
        ))

    fig.update_layout(**_base_layout("Login Success vs Failure Over Time", height=380))
    return fig
