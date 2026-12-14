"""
CyberSentinel — ML-Based Anomaly Detection

Uses:
- Isolation Forest  (global outlier detection)
- Local Outlier Factor (density-based)
- Z-Score statistical analysis
- Time-series volume anomaly detection
"""

import logging
import warnings
from typing import Optional

import numpy as np
import pandas as pd
from scipy import stats

warnings.filterwarnings("ignore", category=UserWarning)
logger = logging.getLogger(__name__)

# Lazy sklearn imports to keep startup fast
def _get_sklearn():
    from sklearn.ensemble import IsolationForest
    from sklearn.neighbors import LocalOutlierFactor
    from sklearn.preprocessing import StandardScaler
    return IsolationForest, LocalOutlierFactor, StandardScaler


# ─── Feature Engineering ──────────────────────────────────────────────────────

def build_features(df: pd.DataFrame) -> Optional[pd.DataFrame]:
    """
    Build numerical feature matrix from log DataFrame.
    Returns None if insufficient data.
    """
    if df.empty or len(df) < 10:
        return None

    features = pd.DataFrame(index=df.index)

    # Time features
    features["hour"] = df["hour"].fillna(12).astype(float)
    features["is_after_hours"] = df["is_after_hours"].fillna(False).astype(float)

    # Day of week (0=Monday)
    if "day_of_week" in df.columns:
        dow_map = {
            "Monday": 0, "Tuesday": 1, "Wednesday": 2, "Thursday": 3,
            "Friday": 4, "Saturday": 5, "Sunday": 6,
        }
        features["day_of_week"] = df["day_of_week"].map(dow_map).fillna(2).astype(float)

    # Source IP frequency (how often does this IP appear?)
    if "src_ip" in df.columns and df["src_ip"].notna().any():
        ip_freq = df["src_ip"].value_counts()
        features["src_ip_freq"] = df["src_ip"].map(ip_freq).fillna(1).astype(float)
    else:
        features["src_ip_freq"] = 1.0

    # Username frequency
    if "username" in df.columns and df["username"].notna().any():
        user_freq = df["username"].value_counts()
        features["username_freq"] = df["username"].map(user_freq).fillna(1).astype(float)
    else:
        features["username_freq"] = 1.0

    # HTTP status code features
    if "status" in df.columns:
        features["http_status"] = pd.to_numeric(df["status"], errors="coerce").fillna(200).astype(float)
        features["is_error"] = (features["http_status"] >= 400).astype(float)
    else:
        features["http_status"] = 200.0
        features["is_error"] = 0.0

    # Bytes transferred
    if "bytes" in df.columns:
        features["bytes"] = pd.to_numeric(df["bytes"], errors="coerce").fillna(0).astype(float)
    else:
        features["bytes"] = 0.0

    # Message length
    if "message" in df.columns:
        features["msg_len"] = df["message"].fillna("").str.len().astype(float)
    else:
        features["msg_len"] = 0.0

    # Drop rows with all-zero features (non-informative)
    return features.fillna(0.0)


# ─── Isolation Forest ─────────────────────────────────────────────────────────

def isolation_forest_detect(df: pd.DataFrame,
                             contamination: float = 0.05) -> pd.DataFrame:
    """
    Run Isolation Forest anomaly detection.
    Adds 'if_score' (raw) and 'if_anomaly' (bool) columns.
    """
    result = df.copy()
    result["if_score"] = 0.0
    result["if_anomaly"] = False

    features = build_features(df)
    if features is None or len(features) < 20:
        logger.warning("Insufficient data for Isolation Forest (need ≥ 20 rows)")
        return result

    try:
        IsolationForest, _, StandardScaler = _get_sklearn()
        scaler = StandardScaler()
        X = scaler.fit_transform(features.values)

        clf = IsolationForest(
            contamination=min(contamination, 0.5),
            random_state=42,
            n_estimators=100,
        )
        preds = clf.fit_predict(X)
        scores = clf.score_samples(X)

        result["if_score"] = scores
        result["if_anomaly"] = preds == -1
        logger.info(
            f"Isolation Forest: {result['if_anomaly'].sum()} anomalies in {len(df)} events"
        )
    except Exception as e:
        logger.error(f"Isolation Forest failed ({type(e).__name__})")

    return result


# ─── Local Outlier Factor ─────────────────────────────────────────────────────

def lof_detect(df: pd.DataFrame, contamination: float = 0.05) -> pd.DataFrame:
    """
    Run Local Outlier Factor detection.
    Adds 'lof_score' and 'lof_anomaly' columns.
    """
    result = df.copy()
    result["lof_score"] = 0.0
    result["lof_anomaly"] = False

    features = build_features(df)
    if features is None or len(features) < 20:
        return result

    try:
        _, LocalOutlierFactor, StandardScaler = _get_sklearn()
        scaler = StandardScaler()
        X = scaler.fit_transform(features.values)

        n_neighbors = min(20, len(X) - 1)
        lof = LocalOutlierFactor(
            n_neighbors=n_neighbors,
            contamination=min(contamination, 0.5),
        )
        preds = lof.fit_predict(X)
        scores = lof.negative_outlier_factor_

        result["lof_score"] = scores
        result["lof_anomaly"] = preds == -1
        logger.info(
            f"LOF: {result['lof_anomaly'].sum()} anomalies in {len(df)} events"
        )
    except Exception as e:
        logger.error(f"LOF failed ({type(e).__name__})")

    return result


# ─── Z-Score Statistical Anomaly ─────────────────────────────────────────────

def zscore_detect(df: pd.DataFrame, threshold: float = 3.0) -> pd.DataFrame:
    """
    Z-score analysis on request volumes per IP per hour.
    Adds 'zscore' and 'zscore_anomaly' columns.
    """
    result = df.copy()
    result["zscore"] = 0.0
    result["zscore_anomaly"] = False

    if df.empty or "src_ip" not in df.columns:
        return result

    try:
        # Count events per IP per hour
        df_copy = df.copy()
        df_copy["hour_bucket"] = df["timestamp"].dt.floor("h") if df["timestamp"].notna().any() else "unknown"
        volume = df_copy.groupby(["src_ip", "hour_bucket"]).size().reset_index(name="count")

        if len(volume) < 3:
            return result

        volume["zscore"] = np.abs(stats.zscore(volume["count"].values))
        volume["zscore_anomaly"] = volume["zscore"] > threshold

        # Map back to original df
        df_copy["_idx"] = df_copy.index
        merged = df_copy[["src_ip", "hour_bucket", "_idx"]].merge(
            volume[["src_ip", "hour_bucket", "zscore", "zscore_anomaly"]],
            on=["src_ip", "hour_bucket"], how="left"
        )
        merged = merged.set_index("_idx")
        result["zscore"] = merged["zscore"].reindex(result.index).fillna(0.0)
        result["zscore_anomaly"] = merged["zscore_anomaly"].reindex(result.index).fillna(False)

        logger.info(
            f"Z-Score: {result['zscore_anomaly'].sum()} anomalies in {len(df)} events"
        )
    except Exception as e:
        logger.error(f"Z-Score detection failed ({type(e).__name__})")

    return result


# ─── Time-Series Volume Anomaly ───────────────────────────────────────────────

def timeseries_anomaly(df: pd.DataFrame,
                       window: str = "1h",
                       std_factor: float = 2.5) -> dict:
    """
    Detect anomalous time bins using rolling mean + std.
    Returns dict with 'bins' DataFrame and 'anomalous_bins'.
    """
    if df.empty or not df["timestamp"].notna().any():
        return {"bins": pd.DataFrame(), "anomalous_bins": pd.DataFrame()}

    try:
        ts = df.set_index("timestamp").resample(window).size()
        ts = ts.reset_index()
        ts.columns = ["time_bucket", "event_count"]

        if len(ts) < 5:
            ts["is_anomaly"] = False
            ts["rolling_mean"] = ts["event_count"].mean()
            ts["rolling_std"] = ts["event_count"].std()
            return {"bins": ts, "anomalous_bins": ts[ts["is_anomaly"]]}

        rolling_mean = ts["event_count"].rolling(5, min_periods=1).mean()
        rolling_std = ts["event_count"].rolling(5, min_periods=1).std().fillna(0)

        ts["rolling_mean"] = rolling_mean
        ts["rolling_std"] = rolling_std
        ts["upper_bound"] = rolling_mean + std_factor * rolling_std
        ts["is_anomaly"] = ts["event_count"] > ts["upper_bound"]

        return {
            "bins": ts,
            "anomalous_bins": ts[ts["is_anomaly"]],
        }
    except Exception as e:
        logger.error(f"Timeseries anomaly failed ({type(e).__name__})")
        return {"bins": pd.DataFrame(), "anomalous_bins": pd.DataFrame()}


# ─── IP Reputation Scoring ───────────────────────────────────────────────────

def ip_reputation_score(df: pd.DataFrame) -> pd.DataFrame:
    """
    Compute a risk score per source IP based on:
    - Event frequency
    - Error rate
    - After-hours activity
    - Unique usernames tried
    - Anomaly flag frequency

    Returns a DataFrame ranked by risk score.
    """
    if df.empty or "src_ip" not in df.columns:
        return pd.DataFrame()

    agg = {}

    ip_df = df[df["src_ip"].notna()].copy()
    if ip_df.empty:
        return pd.DataFrame()

    # Basic counts
    agg_base = ip_df.groupby("src_ip").agg(
        event_count=("message", "count"),
    ).reset_index()

    # Error rate
    if "status" in ip_df.columns:
        err = ip_df.copy()
        err["is_error"] = pd.to_numeric(err["status"], errors="coerce").ge(400).fillna(False)
        err_rate = err.groupby("src_ip")["is_error"].mean().reset_index()
        err_rate.columns = ["src_ip", "error_rate"]
        agg_base = agg_base.merge(err_rate, on="src_ip", how="left")
    else:
        agg_base["error_rate"] = 0.0

    # After-hours ratio
    if "is_after_hours" in ip_df.columns:
        ah = ip_df.groupby("src_ip")["is_after_hours"].mean().reset_index()
        ah.columns = ["src_ip", "after_hours_ratio"]
        agg_base = agg_base.merge(ah, on="src_ip", how="left")
    else:
        agg_base["after_hours_ratio"] = 0.0

    # Unique usernames
    if "username" in ip_df.columns:
        unames = ip_df.groupby("src_ip")["username"].nunique().reset_index()
        unames.columns = ["src_ip", "unique_usernames"]
        agg_base = agg_base.merge(unames, on="src_ip", how="left")
    else:
        agg_base["unique_usernames"] = 0

    # ML anomaly flags
    for col in ("if_anomaly", "lof_anomaly", "zscore_anomaly"):
        if col in ip_df.columns:
            fl = ip_df.groupby("src_ip")[col].mean().reset_index()
            fl.columns = ["src_ip", col + "_rate"]
            agg_base = agg_base.merge(fl, on="src_ip", how="left")
        else:
            agg_base[col + "_rate"] = 0.0

    agg_base = agg_base.fillna(0.0)

    # Composite risk score (0–100)
    max_events = agg_base["event_count"].max() or 1
    agg_base["risk_score"] = (
        (agg_base["event_count"] / max_events)        * 25 +
        agg_base["error_rate"]                         * 25 +
        agg_base["after_hours_ratio"]                  * 15 +
        (agg_base["unique_usernames"] / 10).clip(0, 1) * 20 +
        agg_base.get("if_anomaly_rate", pd.Series(0, index=agg_base.index)) * 15
    ).clip(0, 100)

    return agg_base.sort_values("risk_score", ascending=False).reset_index(drop=True)


# ─── Combined ML Pipeline ────────────────────────────────────────────────────

def run_ml_analysis(df: pd.DataFrame,
                    contamination: float = 0.05) -> dict:
    """
    Run full ML anomaly detection pipeline.
    Returns dict with enriched df and summary statistics.
    """
    if df.empty:
        return {
            "df": df,
            "ip_reputation": pd.DataFrame(),
            "timeseries": {"bins": pd.DataFrame(), "anomalous_bins": pd.DataFrame()},
            "summary": {},
        }

    # Run detectors
    enriched = isolation_forest_detect(df, contamination)
    enriched = lof_detect(enriched, contamination)
    enriched = zscore_detect(enriched)

    # Combined anomaly flag
    enriched["any_anomaly"] = (
        enriched.get("if_anomaly", False) |
        enriched.get("lof_anomaly", False) |
        enriched.get("zscore_anomaly", False)
    )

    # Time series
    ts_result = timeseries_anomaly(enriched)

    # IP reputation
    ip_rep = ip_reputation_score(enriched)

    summary = {
        "total_events": len(enriched),
        "if_anomalies": int(enriched.get("if_anomaly", pd.Series(False)).sum()),
        "lof_anomalies": int(enriched.get("lof_anomaly", pd.Series(False)).sum()),
        "zscore_anomalies": int(enriched.get("zscore_anomaly", pd.Series(False)).sum()),
        "total_anomalies": int(enriched["any_anomaly"].sum()),
        "anomaly_rate": float(enriched["any_anomaly"].mean()),
        "high_risk_ips": int((ip_rep["risk_score"] >= 70).sum()) if not ip_rep.empty else 0,
        "ts_anomalous_bins": int(len(ts_result.get("anomalous_bins", []))),
    }

    return {
        "df": enriched,
        "ip_reputation": ip_rep,
        "timeseries": ts_result,
        "summary": summary,
    }
