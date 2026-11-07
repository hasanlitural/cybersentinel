"""
CyberSentinel — Utility Helpers
"""

import re
import hashlib
from datetime import datetime, timezone
from typing import Optional

import pandas as pd
import streamlit as st


def format_bytes(size: float) -> str:
    """Human-readable byte size."""
    for unit in ["B", "KB", "MB", "GB"]:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def severity_badge(severity: str) -> str:
    """Return HTML badge for severity."""
    colors = {
        "CRITICAL": ("🔴", "#FF4444"),
        "HIGH":     ("🟠", "#FF8800"),
        "MEDIUM":   ("🟡", "#FFCC00"),
        "LOW":      ("🟢", "#44AA44"),
        "INFO":     ("🔵", "#4488FF"),
    }
    icon, _ = colors.get(severity, ("⚪", "#888"))
    return f"{icon} {severity}"


def clean_df_for_display(df: pd.DataFrame, 
                          max_col_len: int = 80,
                          exclude_cols: list = None) -> pd.DataFrame:
    """Prepare a DataFrame for Streamlit display."""
    if df.empty:
        return df

    display = df.copy()
    if exclude_cols:
        display = display.drop(columns=[c for c in exclude_cols if c in display.columns])

    # Truncate long string columns
    for col in display.select_dtypes(include="object").columns:
        display[col] = display[col].astype(str).str[:max_col_len]

    return display


def safe_read_file(uploaded_file) -> Optional[str]:
    """Read Streamlit uploaded file content safely."""
    try:
        content = uploaded_file.read()
        try:
            return content.decode("utf-8")
        except UnicodeDecodeError:
            return content.decode("latin-1", errors="replace")
    except Exception as e:
        st.error(f"Failed to read file: {e}")
        return None


def calculate_risk_level(critical: int, high: int, medium: int, low: int) -> tuple:
    """Calculate overall risk level from alert counts."""
    if critical > 0:
        return "CRITICAL", "#FF4444", "🔴"
    elif high > 3:
        return "HIGH", "#FF8800", "🟠"
    elif high > 0 or medium > 10:
        return "MEDIUM", "#FFCC00", "🟡"
    elif medium > 0 or low > 0:
        return "LOW", "#44AA44", "🟢"
    else:
        return "CLEAR", "#4488FF", "✅"


def paginate_dataframe(df: pd.DataFrame, page_size: int = 25,
                       key: str = "page") -> pd.DataFrame:
    """Simple DataFrame paginator for Streamlit."""
    total = len(df)
    total_pages = max(1, (total + page_size - 1) // page_size)

    col1, col2, col3 = st.columns([2, 3, 2])
    with col2:
        page = st.number_input(
            f"Page (1–{total_pages})", min_value=1, max_value=total_pages,
            value=1, key=key, label_visibility="collapsed"
        )
    start = (page - 1) * page_size
    return df.iloc[start:start + page_size]


def ip_to_int(ip: str) -> int:
    """Convert dotted IP to integer for sorting."""
    try:
        parts = ip.split(".")
        return sum(int(p) << (8 * (3 - i)) for i, p in enumerate(parts))
    except Exception:
        return 0
