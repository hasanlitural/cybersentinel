"""
CyberSentinel — Multi-format Log Parser

Supports: auth.log, syslog, Apache/Nginx access logs,
          Windows Event JSON/CSV, generic JSON, CSV, firewall logs
"""

import re
import json
import csv
import io
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from dateutil import parser as dt_parser

import pandas as pd

from config.local import FilePolicyError, read_limited

logger = logging.getLogger(__name__)

# ─── Regex patterns ───────────────────────────────────────────────────────────

# Generic timestamp variants
_TS_PATTERNS = [
    # 2024-01-15T10:23:45Z  /  2024-01-15 10:23:45
    (r'(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)', '%Y-%m-%dT%H:%M:%S'),
    (r'(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)', '%Y-%m-%d %H:%M:%S'),
    (r'(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\.\d+)',      '%Y-%m-%d %H:%M:%S.%f'),
    (r'(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\.\d+)',      '%Y-%m-%dT%H:%M:%S.%f'),
    # Jan 15 10:23:45
    (r'([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})',       '%b %d %H:%M:%S'),
    # 15/Jan/2024:10:23:45 +0000 (Apache/Nginx with tz)
    (r'(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+\-]\d{4})', '%d/%b/%Y:%H:%M:%S %z'),
    # 15/Jan/2024:10:23:45
    (r'(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2})',       '%d/%b/%Y:%H:%M:%S'),
    # 15/01/2024 10:23:45
    (r'(\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2})',               '%d/%m/%Y %H:%M:%S'),
]

# Simple / Custom Auth format:
# YYYY-MM-DD HH:MM:SS IP_ADDRESS SUCCESS|FAILED USERNAME [extra details]
_SIMPLE_AUTH_RE = re.compile(
    r'^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+'
    r'(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3})\s+'
    r'(?P<status>SUCCESS|FAILED|SUCCESSFUL|FAILURE)\s+'
    r'(?P<username>[a-zA-Z0-9_\.\-]+)'
    r'(?:\s+(?P<extra>.*))?$',
    re.IGNORECASE
)

# Alternative simple format: YYYY-MM-DD HH:MM:SS SUCCESS|FAILED IP USER
_SIMPLE_AUTH_RE2 = re.compile(
    r'^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+'
    r'(?P<status>SUCCESS|FAILED|SUCCESSFUL|FAILURE)\s+'
    r'(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3})\s+'
    r'(?P<username>[a-zA-Z0-9_\.\-]+)'
    r'(?:\s+(?P<extra>.*))?$',
    re.IGNORECASE
)

# Auth log  (Linux standard)
_AUTH_RE = re.compile(
    r'^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<hostname>\S+)\s+(?P<service>\S+?)(?:\[(?P<pid>\d+)\])?:\s+'
    r'(?P<message>.+)$'
)

# Apache / Nginx combined log format
_APACHE_RE = re.compile(
    r'^(?P<src_ip>\S+)\s+-\s+(?P<user>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<uri>\S+)\s+(?P<protocol>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referrer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)

# Firewall / iptables
_FW_RE = re.compile(
    r'^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<hostname>\S+)\s+kernel:\s+\[.*?\]\s+(?P<action>\w+).*?'
    r'SRC=(?P<src_ip>\S+)\s+DST=(?P<dst_ip>\S+).*?'
    r'PROTO=(?P<protocol>\S+)'
    r'(?:.*?SPT=(?P<src_port>\d+))?'
    r'(?:.*?DPT=(?P<dst_port>\d+))?'
)

# IP extraction
_IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')


def _parse_timestamp(ts_str: str) -> Optional[datetime]:
    """Try multiple timestamp formats; returns a tz-aware datetime or None."""
    if not ts_str:
        return None
    ts_str = str(ts_str).strip()
    clean_ts = ts_str.rstrip('Z')
    for _pat, fmt in _TS_PATTERNS:
        try:
            dt = datetime.strptime(clean_ts, fmt)
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now().year)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    try:
        dt = dt_parser.parse(ts_str)
        if dt.year == 1900:
            dt = dt.replace(year=datetime.now().year)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _extract_timestamp(text: str) -> Optional[datetime]:
    """Search for a timestamp pattern within text and parse it."""
    if not text:
        return None
    # 1. ISO / YYYY-MM-DD HH:MM:SS
    m = re.search(r'\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b', text)
    if m:
        dt = _parse_timestamp(m.group(0))
        if dt:
            return dt
    # 2. Syslog: Mon DD HH:MM:SS
    m = re.search(r'\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b', text)
    if m:
        dt = _parse_timestamp(m.group(0))
        if dt:
            return dt
    # 3. Apache: DD/Mon/YYYY:HH:MM:SS (optional timezone)
    m = re.search(r'\b\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+\-]\d{4})?\b', text)
    if m:
        dt = _parse_timestamp(m.group(0))
        if dt:
            return dt
    # 4. DD/MM/YYYY HH:MM:SS
    m = re.search(r'\b\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2}\b', text)
    if m:
        dt = _parse_timestamp(m.group(0))
        if dt:
            return dt
    return None


def _extract_ip(text: str) -> Optional[str]:
    m = _IP_RE.search(text)
    return m.group() if m else None


def _extract_username(message: str) -> Optional[str]:
    if not message:
        return None
    patterns = [
        # Explicit user/account keywords
        r'for (?:invalid user |user )?([a-zA-Z0-9_\.\-]+) from',
        r'(?:user|account)=["\']?([a-zA-Z0-9_\.\-]+)["\']?',
        r'(?:USER|ACCOUNT)=["\']?([a-zA-Z0-9_\.\-]+)["\']?',
        r'(?:user|account)\s+["\']?([a-zA-Z0-9_\.\-]+)["\']?',
        r'login.*?user[: ]+["\']?([a-zA-Z0-9_\.\-]+)["\']?',
        # SUCCESS / FAILED / FAILURE followed by username
        r'\b(?:SUCCESS|FAILED|SUCCESSFUL|FAILURE)\s+["\']?([a-zA-Z0-9_\.\-]+)["\']?',
        # "Authentication for <user>"
        r'authentication (?:failure|failed|success|successful) (?:for )?["\']?([a-zA-Z0-9_\.\-]+)["\']?',
    ]
    for p in patterns:
        m = re.search(p, message, re.IGNORECASE)
        if m:
            val = m.group(1).strip("'\"")
            if val.lower() not in ("from", "to", "for", "by", "with", "at", "in", "on", "unknown"):
                return val
    return None


# ─── Per-format parsers ───────────────────────────────────────────────────────

def _parse_auth_log(lines: list[str]) -> list[dict]:
    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue

        # 1. Try Simple Auth Format: YYYY-MM-DD HH:MM:SS IP SUCCESS|FAILED USER [extra]
        m_simple = _SIMPLE_AUTH_RE.match(line) or _SIMPLE_AUTH_RE2.match(line)
        if m_simple:
            d = m_simple.groupdict()
            status = d["status"].upper()
            user = d["username"]
            ip = d["src_ip"]
            extra = d.get("extra")
            extra_str = f" ({extra.strip()})" if extra and extra.strip() else ""
            msg = f"Authentication {status} for user '{user}' from {ip}{extra_str}"
            rows.append({
                "timestamp": _parse_timestamp(d["timestamp"]),
                "hostname": None,
                "service": "auth",
                "pid": None,
                "message": msg,
                "src_ip": ip,
                "username": user,
                "log_type": "auth",
                "raw": line,
            })
            continue

        # 2. Try Standard Linux syslog auth format
        m = _AUTH_RE.match(line)
        if m:
            d = m.groupdict()
            msg = d["message"]
            rows.append({
                "timestamp": _parse_timestamp(d["timestamp"]),
                "hostname": d["hostname"],
                "service": d["service"],
                "pid": d.get("pid"),
                "message": msg,
                "src_ip": _extract_ip(msg) or _extract_ip(line),
                "username": _extract_username(msg) or _extract_username(line),
                "log_type": "auth",
                "raw": line,
            })
            continue

        # 3. Fallback: robustly extract fields from unstructured line
        ts = _extract_timestamp(line)
        ip = _extract_ip(line)
        user = _extract_username(line)
        rows.append({
            "timestamp": ts,
            "hostname": None,
            "service": "auth",
            "pid": None,
            "message": line,
            "src_ip": ip,
            "username": user,
            "log_type": "auth",
            "raw": line,
        })
    return rows


def _parse_syslog(lines: list[str]) -> list[dict]:
    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue

        m = _AUTH_RE.match(line)
        if m:
            d = m.groupdict()
            rows.append({
                "timestamp": _parse_timestamp(d["timestamp"]),
                "hostname": d["hostname"],
                "service": d["service"],
                "pid": d.get("pid"),
                "message": d["message"],
                "src_ip": _extract_ip(d["message"]) or _extract_ip(line),
                "username": _extract_username(d["message"]) or _extract_username(line),
                "log_type": "syslog",
                "raw": line,
            })
            continue

        m_simple = _SIMPLE_AUTH_RE.match(line) or _SIMPLE_AUTH_RE2.match(line)
        if m_simple:
            d = m_simple.groupdict()
            status = d["status"].upper()
            user = d["username"]
            ip = d["src_ip"]
            extra = d.get("extra")
            extra_str = f" ({extra.strip()})" if extra and extra.strip() else ""
            msg = f"Authentication {status} for user '{user}' from {ip}{extra_str}"
            rows.append({
                "timestamp": _parse_timestamp(d["timestamp"]),
                "hostname": None,
                "service": "auth",
                "pid": None,
                "message": msg,
                "src_ip": ip,
                "username": user,
                "log_type": "syslog",
                "raw": line,
            })
            continue

        ts = _extract_timestamp(line)
        ip = _extract_ip(line)
        user = _extract_username(line)
        rows.append({
            "timestamp": ts,
            "hostname": None,
            "service": None,
            "pid": None,
            "message": line,
            "src_ip": ip,
            "username": user,
            "log_type": "syslog",
            "raw": line,
        })
    return rows


def _parse_apache(lines: list[str]) -> list[dict]:
    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        m = _APACHE_RE.match(line)
        if not m:
            rows.append({
                "timestamp": None, "src_ip": None, "username": None,
                "method": None, "uri": line[:200], "status": None,
                "bytes": None, "user_agent": None, "referrer": None,
                "message": line, "log_type": "apache", "raw": line,
            })
            continue
        d = m.groupdict()
        try:
            status = int(d["status"])
        except (TypeError, ValueError):
            status = None
        try:
            byte_count = int(d["bytes"]) if d["bytes"] != "-" else 0
        except (TypeError, ValueError):
            byte_count = 0

        rows.append({
            "timestamp": _parse_timestamp(d["timestamp"]),
            "src_ip": d["src_ip"],
            "username": d["user"] if d["user"] != "-" else None,
            "method": d["method"],
            "uri": d["uri"],
            "protocol": d.get("protocol"),
            "status": status,
            "bytes": byte_count,
            "referrer": d.get("referrer"),
            "user_agent": d.get("user_agent"),
            "message": f'{d["method"]} {d["uri"]} → {d["status"]}',
            "log_type": "apache",
            "raw": line,
        })
    return rows


def _parse_firewall(lines: list[str]) -> list[dict]:
    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        m = _FW_RE.match(line)
        if m:
            d = m.groupdict()
            rows.append({
                "timestamp": _parse_timestamp(d["timestamp"]),
                "hostname": d["hostname"],
                "action": d["action"],
                "src_ip": d["src_ip"],
                "dst_ip": d.get("dst_ip"),
                "protocol": d.get("protocol"),
                "src_port": d.get("src_port"),
                "dst_port": d.get("dst_port"),
                "message": f'Firewall {d["action"]}: {d["src_ip"]} → {d.get("dst_ip")}',
                "log_type": "firewall",
                "raw": line,
            })
        else:
            rows.append({
                "timestamp": None, "src_ip": _extract_ip(line),
                "message": line, "log_type": "firewall", "raw": line,
            })
    return rows


def _parse_json_log(content: str) -> list[dict]:
    rows = []
    try:
        data = json.loads(content)
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            # Try common wrapper keys
            for key in ("events", "logs", "records", "data", "entries"):
                if key in data and isinstance(data[key], list):
                    items = data[key]
                    break
            else:
                items = [data]
        else:
            items = []

        if len(items) > 250000:
            raise FilePolicyError("Split inputs above 250,000 events")
        for item in items:
            if not isinstance(item, dict):
                continue
            # Normalise common field names
            ts_val = (item.get("timestamp") or item.get("time") or
                      item.get("EventTime") or item.get("datetime") or
                      item.get("TimeGenerated") or "")
            msg = (item.get("message") or item.get("Message") or
                   item.get("EventDescription") or str(item))
            event_id = item.get("EventID") or item.get("event_id")
            if event_id and f"Event {event_id}" not in str(msg):
                msg = f"Event {event_id}: {msg}"
            extra_details = []
            for field in ("TargetUserName", "MemberName", "GroupName", "FailureReason", "Command", "ProcessName"):
                if item.get(field):
                    extra_details.append(f"{field}={item.get(field)}")
            if extra_details:
                msg = f"{msg} ({', '.join(extra_details)})"
            ip = (item.get("src_ip") or item.get("IpAddress") or
                  item.get("SourceAddress") or item.get("ip") or
                  _extract_ip(str(item)))
            user = (item.get("username") or item.get("UserName") or
                    item.get("user") or item.get("Account") or
                    _extract_username(str(item)))
            rows.append({
                "timestamp": _parse_timestamp(str(ts_val)) if ts_val else None,
                "src_ip": ip if isinstance(ip, str) else None,
                "username": user if isinstance(user, str) else None,
                "message": str(msg)[:500],
                "log_type": "json",
                "raw": json.dumps(item)[:500],
                **{k: v for k, v in item.items()
                   if k not in ("timestamp", "time", "message", "Message", "src_ip", "username", "log_type", "raw")
                   and not isinstance(v, (dict, list))},
            })
    except json.JSONDecodeError:
        # Newline-delimited JSON
        for line in content.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    ts_val = (item.get("timestamp") or item.get("time") or "")
                    msg = item.get("message") or item.get("Message") or str(item)
                    rows.append({
                        "timestamp": _parse_timestamp(str(ts_val)) if ts_val else None,
                        "src_ip": _extract_ip(str(item)),
                        "username": _extract_username(str(item)),
                        "message": str(msg)[:500],
                        "log_type": "json",
                        "raw": line[:500],
                    })
            except json.JSONDecodeError:
                continue
    return rows


def _parse_csv_log(content: str) -> list[dict]:
    rows = []
    try:
        reader = csv.DictReader(io.StringIO(content))
        if reader.fieldnames and len(reader.fieldnames) > 512:
            raise FilePolicyError("CSV has more than 512 fields")
        for row in reader:
            # Detect timestamp column
            ts_val = ""
            for col in ("timestamp", "time", "datetime", "date", "TimeGenerated", "EventTime"):
                if col in row and row[col]:
                    ts_val = row[col]
                    break

            msg_val = ""
            for col in ("message", "Message", "description", "event", "EventDescription"):
                if col in row and row[col]:
                    msg_val = row[col]
                    break
            if not msg_val:
                msg_val = str(dict(row))

            ip_val = None
            for col in ("src_ip", "source_ip", "IpAddress", "ip", "SourceIP", "RemoteIP"):
                if col in row and row[col]:
                    ip_val = row[col]
                    break
            if not ip_val:
                ip_val = _extract_ip(str(dict(row)))

            user_val = None
            for col in ("username", "user", "UserName", "account", "Account"):
                if col in row and row[col]:
                    user_val = row[col]
                    break

            rows.append({
                "timestamp": _parse_timestamp(ts_val) if ts_val else None,
                "src_ip": ip_val,
                "username": user_val,
                "message": str(msg_val)[:500],
                "log_type": "csv",
                "raw": str(dict(row))[:500],
                **{k: v for k, v in row.items()
                   if k and k not in ("timestamp", "message", "src_ip", "username", "log_type", "raw")},
            })
    except csv.Error as exc:
        raise FilePolicyError("Invalid or oversized CSV field") from exc
    return rows


# ─── Auto-detect format ───────────────────────────────────────────────────────

def detect_log_format(content: str, filename: str = "") -> str:
    """Heuristic log format detection."""
    fname = filename.lower()

    # Filename hints
    if any(x in fname for x in ("auth", "secure", "faillog", "login", "logon", "user_auth")):
        return "auth"
    if any(x in fname for x in ("syslog", "messages", "kern")):
        return "syslog"
    if any(x in fname for x in ("access", "apache", "nginx", "httpd")):
        return "apache"
    if any(x in fname for x in ("firewall", "iptables", "pf.log")):
        return "firewall"
    if fname.endswith(".json"):
        return "json"
    if fname.endswith(".csv"):
        return "csv"

    # Content hints
    first_lines = "\n".join(content[:8192].splitlines()[:20])
    if _SIMPLE_AUTH_RE.search(first_lines) or _SIMPLE_AUTH_RE2.search(first_lines):
        return "auth"
    if re.search(r'\d{4}-\d{2}-\d{2}', first_lines) and re.search(r'\b(?:SUCCESS|FAILED|FAILURE)\b', first_lines, re.I):
        return "auth"
    if any(_APACHE_RE.match(line) for line in first_lines.splitlines()):
        return "apache"
    if "kernel:" in first_lines and "SRC=" in first_lines and "DST=" in first_lines:
        return "firewall"
    if first_lines.strip().startswith('{') or first_lines.strip().startswith('['):
        return "json"
    if ',' in first_lines and '\n' in first_lines:
        # crude CSV check
        lines = first_lines.splitlines()
        if len(lines) > 1:
            comma_counts = [l.count(',') for l in lines if l]
            if comma_counts and max(comma_counts) > 1:
                return "csv"
    if re.search(r'[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}', first_lines):
        if any(x in first_lines for x in ("sshd", "sudo", "pam", "login", "su:")):
            return "auth"
        return "syslog"

    if re.search(r'\b(?:sshd|sudo|pam|login|auth|password|accepted|failed)\b', first_lines, re.I):
        return "auth"

    return "syslog"  # default


# ─── Main public API ──────────────────────────────────────────────────────────

def parse_log(content: str, log_format: str = "auto",
              filename: str = "") -> pd.DataFrame:
    """
    Parse log content into a normalised DataFrame.

    Parameters
    ----------
    content     : Raw log text (or JSON/CSV string)
    log_format  : One of auth/syslog/apache/firewall/json/csv/auto
    filename    : Optional filename hint for auto-detection

    Returns
    -------
    pandas.DataFrame with normalised columns
    """
    if log_format == "auto":
        log_format = detect_log_format(content, filename)

    lines = content.splitlines()
    if len(lines) > 250000:
        raise FilePolicyError("Split inputs above 250,000 lines")

    parsers = {
        "auth":     lambda: _parse_auth_log(lines),
        "syslog":   lambda: _parse_syslog(lines),
        "apache":   lambda: _parse_apache(lines),
        "firewall": lambda: _parse_firewall(lines),
        "json":     lambda: _parse_json_log(content),
        "csv":      lambda: _parse_csv_log(content),
    }

    parse_fn = parsers.get(log_format, parsers["syslog"])
    rows = parse_fn()

    if not rows:
        return pd.DataFrame()

    # pandas materializes the union of all fields for every record.
    columns: set[str] = set()
    for row in rows:
        columns.update(row)
        if len(columns) > 512 or len(columns) * len(rows) > 8_000_000:
            raise FilePolicyError("Too many fields for batch analysis. Split the log or use the desktop.")
    df = pd.DataFrame(rows)

    # Ensure required columns exist
    for col in ["timestamp", "src_ip", "username", "message",
                "log_type", "raw"]:
        if col not in df.columns:
            df[col] = None

    # Coerce timestamp to datetime
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)

    # Add derived columns
    df["hour"] = df["timestamp"].dt.hour
    df["date"] = df["timestamp"].dt.date
    df["day_of_week"] = df["timestamp"].dt.day_name()
    df["is_after_hours"] = df["hour"].apply(
        lambda h: (h >= 22 or h < 6) if pd.notna(h) else False
    )

    return df


def parse_log_file(filepath: str, log_format: str = "auto") -> pd.DataFrame:
    """Read a log file from disk and parse it."""
    path = Path(filepath)
    data = read_limited(path, 64 * 1024 * 1024)
    if data.count(b"\n") > 250000 or data.count(b"\r") > 250000:
        raise FilePolicyError("Split inputs above 250,000 lines")
    content = data.decode("utf-8", errors="replace")
    if log_format == "auto":
        log_format = detect_log_format(content, path.name)
    if log_format == "json":
        if len(data) > 8 * 1024 * 1024:
            raise FilePolicyError("Split JSON inputs above 8 MiB")
    elif any(len(line) > 65536 for line in io.StringIO(content, newline=None)):
        raise FilePolicyError("Split records above 65,536 characters")
    return parse_log(content, log_format, path.name)
