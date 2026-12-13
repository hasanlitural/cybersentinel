"""
CyberSentinel — Alert Manager
Handles alert enrichment, deduplication, severity ranking, and storage.
"""

import hashlib
import logging
from datetime import datetime, timezone
from typing import Optional

import pandas as pd

from config.settings import SEVERITY_LEVELS

logger = logging.getLogger(__name__)


def _alert_fingerprint(alert: dict) -> str:
    """Generate a deduplication fingerprint for an alert."""
    key = f"{alert.get('rule_id')}:{alert.get('src_ip')}:{alert.get('username')}"
    return hashlib.sha256(key.encode()).hexdigest()


def deduplicate_alerts(alerts_df: pd.DataFrame,
                       window_minutes: int = 60) -> pd.DataFrame:
    """
    Deduplicate alerts with the same rule + IP + user within a time window.
    Keeps the most recent occurrence and adds a 'count' column.
    """
    if alerts_df.empty:
        return alerts_df

    alerts_df = alerts_df.copy()
    alerts_df["_fp"] = alerts_df.apply(_alert_fingerprint, axis=1)
    alerts_df["count"] = 1

    # Split activity after a quiet interval. Unknown times cannot establish proximity.
    if window_minutes <= 0:
        raise ValueError("Window must be positive")
    alerts_df = alerts_df.sort_values("timestamp")
    gaps = alerts_df.groupby("_fp")["timestamp"].diff()
    alerts_df["_window"] = (gaps.isna() | gaps.gt(pd.Timedelta(minutes=window_minutes))).groupby(alerts_df["_fp"]).cumsum()
    deduped = (
        alerts_df.sort_values("timestamp", ascending=False)
        .groupby(["_fp", "_window"], as_index=False)
        .agg({
            **{col: "first" for col in alerts_df.columns if col not in ("_fp", "_window", "count")},
            "count": "sum",
        })
    )
    deduped = deduped.drop(columns=["_fp", "_window"])
    return deduped.sort_values("severity_score", ascending=False).reset_index(drop=True)


def enrich_alerts(alerts_df: pd.DataFrame) -> pd.DataFrame:
    """
    Add enrichment columns: color, icon, age, priority label.
    """
    if alerts_df.empty:
        return alerts_df

    df = alerts_df.copy()

    df["severity_color"] = df["severity"].map(
        lambda s: SEVERITY_LEVELS.get(s, {}).get("color", "#888888")
    )
    df["severity_icon"] = df["severity"].map(
        lambda s: SEVERITY_LEVELS.get(s, {}).get("icon", "⚪")
    )

    now = datetime.now(timezone.utc)
    df["age_minutes"] = df["timestamp"].apply(
        lambda t: round((now - t).total_seconds() / 60) if pd.notna(t) else None
    )

    # Priority label
    def _priority(row):
        score = row.get("severity_score", 1)
        if score >= 10:
            return "P1 — Immediate Response"
        elif score >= 7:
            return "P2 — Urgent"
        elif score >= 5:
            return "P3 — Investigate"
        else:
            return "P4 — Monitor"

    df["priority"] = df.apply(_priority, axis=1)
    return df


def summarise_alerts(alerts_df: pd.DataFrame) -> dict:
    """Return high-level alert statistics."""
    if alerts_df.empty:
        return {
            "total": 0,
            "by_severity": {},
            "by_category": {},
            "top_src_ips": [],
            "top_rules": [],
            "critical_count": 0,
            "high_count": 0,
        }

    return {
        "total": len(alerts_df),
        "by_severity": alerts_df["severity"].value_counts().to_dict(),
        "by_category": alerts_df["category"].value_counts().to_dict(),
        "top_src_ips": (
            alerts_df["src_ip"].dropna().value_counts().head(10).to_dict()
        ),
        "top_rules": (
            alerts_df["rule_name"].value_counts().head(10).to_dict()
        ),
        "critical_count": int((alerts_df["severity"] == "CRITICAL").sum()),
        "high_count": int((alerts_df["severity"] == "HIGH").sum()),
    }


def filter_alerts(alerts_df: pd.DataFrame,
                  severity: Optional[list] = None,
                  category: Optional[list] = None,
                  src_ip: Optional[str] = None,
                  rule_id: Optional[str] = None) -> pd.DataFrame:
    """Filter alerts by one or more criteria."""
    if alerts_df.empty:
        return alerts_df

    df = alerts_df.copy()
    if severity:
        df = df[df["severity"].isin(severity)]
    if category:
        df = df[df["category"].isin(category)]
    if src_ip:
        df = df[df["src_ip"] == src_ip]
    if rule_id:
        df = df[df["rule_id"] == rule_id]
    return df
