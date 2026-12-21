"""Streaming behavioral indicators. No imported code, expressions or patterns.
License
-------
The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research,
development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce
MITRE's copyright designation and this license in any such copy.

"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

Disclaimers
-----------
MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and behaviors documented as part
of its adversary model and framework of techniques. Using the information contained within ATT&CK to address or cover
full categories of techniques will not guarantee full defensive coverage as there may be undisclosed techniques or
variations on existing techniques not documented by ATT&CK.

ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE
ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS,
AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT
THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR
FITNESS FOR A PARTICULAR PURPOSE.
"""

from __future__ import annotations

import re
from base64 import b32encode
from collections import OrderedDict
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any
from urllib.parse import unquote_plus
from uuid import UUID

from . import sigma

Record = dict[str, Any]
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
MAX_GROUPS = 4096

# Selected Enterprise ATT&CK v17.1 techniques. One relevant tactic per technique.
TECHNIQUES = {
    "T1053.005": (
        "Execution",
        "Scheduled Task",
        "Inspect the task owner, trigger, action and authorization for this Windows task.",
    ),
    "T1110": (
        "Credential Access",
        "Brute Force",
        "Testing credentials repeatedly to gain access.",
    ),
    "T1110.003": (
        "Credential Access",
        "Password Spraying",
        "Trying a small password set across many accounts.",
    ),
    "T1078": (
        "Initial Access",
        "Valid Accounts",
        "Using existing credentials without authorization.",
    ),
    "T1548.003": (
        "Privilege Escalation",
        "Sudo and Sudo Caching",
        "Misusing sudo permissions or cached credentials.",
    ),
    "T1046": (
        "Discovery",
        "Network Service Discovery",
        "Identifying available services on remote systems.",
    ),
    "T1595": (
        "Reconnaissance",
        "Active Scanning",
        "Probing infrastructure for targeting information.",
    ),
    "T1190": (
        "Initial Access",
        "Exploit Public-Facing Application",
        "Abusing a flaw in an exposed service.",
    ),
    "T1059": (
        "Execution",
        "Command and Scripting Interpreter",
        "Using interpreters to run commands or scripts.",
    ),
    "T1222.002": (
        "Defense Evasion",
        "Linux and Mac File and Directory Permissions Modification",
        "Changing access permissions to bypass restrictions.",
    ),
    "T1136": (
        "Persistence",
        "Create Account",
        "Creating a new account to retain access.",
    ),
    "T1098": (
        "Persistence",
        "Account Manipulation",
        "Changing account rights to maintain access.",
    ),
    "T1021": (
        "Lateral Movement",
        "Remote Services",
        "Using remote access services to reach other hosts.",
    ),
    "T1071.004": (
        "Command and Control",
        "DNS",
        "Using name resolution traffic as a communication channel.",
    ),
}


def _rule(
    code: str,
    name: str,
    category: str,
    severity: str,
    description: str,
    technique: str = "",
    threshold: int = 1,
    seconds: int = 300,
) -> Record:
    return {
        "id": code,
        "name": name,
        "category": category,
        "severity": severity,
        "description": description,
        "technique": technique,
        "threshold": threshold,
        "seconds": seconds,
        "enabled": True,
        "version": 1,
    }


DEFAULTS = [
    _rule(
        "AUTH-001",
        "Repeated authentication failures",
        "Authentication",
        "HIGH",
        "Failed logins from one source IP.",
        "T1110",
        5,
    ),
    _rule(
        "AUTH-002",
        "Direct root login",
        "Authentication",
        "MEDIUM",
        "Authentication attempt as root.",
    ),
    _rule(
        "AUTH-003",
        "Account lockout",
        "Authentication",
        "MEDIUM",
        "Windows event 4740 or explicit account lockout message.",
    ),
    _rule(
        "AUTH-004",
        "Success after failures",
        "Authentication",
        "HIGH",
        "Failed logins followed by success for the same source IP, user and target host when recorded.",
        "T1078",
        3,
    ),
    _rule(
        "AUTH-005",
        "Night login",
        "Authentication",
        "LOW",
        "Successful login between 22:00 and 06:00 UTC.",
    ),
    _rule(
        "AUTH-006",
        "Possible password spray",
        "Authentication",
        "MEDIUM",
        "Distinct accounts with failures from one IP. Password reuse is unknown.",
        "T1110.003",
        4,
        600,
    ),
    _rule(
        "AUTH-007",
        "Remote logins across hosts",
        "Authentication",
        "MEDIUM",
        "Distinct destination hosts accessed by one user from one IP.",
        "T1021",
        3,
        600,
    ),
    _rule(
        "PRIV-001",
        "Repeated sudo failures",
        "Administration",
        "MEDIUM",
        "Failed sudo requests from one account on a host.",
        "T1548.003",
        3,
    ),
    _rule(
        "WIN-001",
        "Account created",
        "Administration",
        "LOW",
        "Windows event 4720 indicates account creation.",
        "T1136",
    ),
    _rule(
        "WIN-002",
        "Group membership change",
        "Administration",
        "MEDIUM",
        "Windows event 4728, 4732 or 4756 indicates group addition.",
        "T1098",
    ),
    _rule(
        "SYS-001",
        "Shell activity indicator",
        "Process",
        "MEDIUM",
        "Interactive shell or encoded PowerShell marker in a system log.",
        "T1059",
    ),
    _rule(
        "SYS-002",
        "Broad file permissions",
        "Process",
        "MEDIUM",
        "Logged chmod command with world-write or set-ID mode.",
        "T1222.002",
    ),
    _rule(
        "NET-001",
        "Denied port fan-out",
        "Network",
        "MEDIUM",
        "Distinct denied destination ports for one source and destination.",
        "T1046",
        10,
        60,
    ),
    _rule(
        "NET-002",
        "Watchlist destination port",
        "Network",
        "LOW",
        "Destination port 4444, 1337, 31337, 9001 or 8888. Service purpose unknown.",
    ),
    _rule(
        "NET-003",
        "Long DNS labels",
        "Network",
        "LOW",
        "Distinct queries with labels of at least 48 characters from one IP.",
        "T1071.004",
        5,
    ),
    _rule(
        "NET-004",
        "Repeated large responses",
        "Network",
        "MEDIUM",
        "Web responses of at least 10 MiB to one IP. Review for unintended data transfer.",
        "",
        3,
    ),
    _rule(
        "WEB-001",
        "SQL-like request",
        "Web",
        "MEDIUM",
        "SQL clause in request target.",
        "T1190",
    ),
    _rule(
        "WEB-002",
        "Parent path reference",
        "Web",
        "MEDIUM",
        "Parent directory segment in request target.",
        "T1190",
    ),
    _rule(
        "WEB-003",
        "Scanner user agent",
        "Web",
        "LOW",
        "Request identifies a known scanner in the user agent.",
        "T1595",
    ),
    _rule(
        "WEB-004",
        "HTTP error burst",
        "Web",
        "LOW",
        "HTTP 4xx or 5xx responses to one IP.",
        "",
        20,
    ),
    _rule(
        "WEB-005",
        "Command-like request",
        "Web",
        "MEDIUM",
        "Shell command marker in request target.",
        "T1190",
    ),
    _rule(
        "WEB-006",
        "Script-like request",
        "Web",
        "MEDIUM",
        "Script element or handler in request target.",
        "T1190",
    ),
]

_BUILTINS = {r["id"]: r for r in DEFAULTS}
_REQUIRED = set(DEFAULTS[0]) - {"version"}
_ADVICE = {
    "Authentication": "Verify the source, identity, expected working hours and subsequent access with the account owner.",
    "Administration": "Check the target account and initiator against approved change records.",
    "Process": "Review process ancestry, permissions and audit records before containment.",
    "Network": "Check service ownership, allowed traffic and transfer volume at both endpoints.",
    "Web": "Check response status, application audit logs and authorized testing schedules.",
}


def import_sigma(data: dict) -> Record:
    if data.get("logsource") == {}:
        return sigma_keyword(data)
    required = {"title", "id", "level", "description", "logsource", "detection"}
    if not required <= data.keys() or data.keys() - required - {"tags"}:
        raise ValueError("Missing or unsupported Sigma metadata.")
    tags = data.get("tags", [])
    if (
        not isinstance(tags, list)
        or len(tags) > 1
        or any(
            not isinstance(t, str)
            or not t.startswith("attack.t")
            or t[7:].upper() not in TECHNIQUES
            for t in tags
        )
    ):
        raise ValueError("Use at most one locally mapped ATT&CK technique.")
    category = (
        "Windows Sysmon"
        if data["logsource"] == {"product": "windows", "service": "sysmon"}
        else "Windows Security"
    )
    rule = _sigma_identity(data, category)
    rule["technique"] = tags[0][7:].upper() if tags else ""
    rule["sigma"] = {k: data[k] for k in ("logsource", "detection")}
    validate([rule])
    return rule


def sigma_keyword(data: dict) -> Record:
    """Convert only one global Sigma keyword. Never drop a scoped predicate."""
    required = {"title", "id", "description", "level", "logsource", "detection"}
    if data.keys() != required or data["logsource"] != {}:
        raise ValueError("Only a single unscoped Sigma keyword in JSON is supported.")
    match = data["detection"]
    if (
        not isinstance(match, dict)
        or match.keys() != {"keywords", "condition"}
        or match["condition"] != "keywords"
        or not isinstance(match["keywords"], list)
        or len(match["keywords"]) != 1
    ):
        raise ValueError("Expected one keyword and the condition keywords.")
    word = match["keywords"][0]
    if not isinstance(word, str) or any(c in word for c in "*?\\"):
        raise ValueError("Wildcards and escapes are unsupported.")
    rule = _sigma_identity(data, "Sigma keyword")
    rule["contains"] = word
    validate([rule])
    return rule


def _sigma_identity(data, category):
    if not isinstance(data["id"], str) or str(UUID(data["id"])) != data["id"]:
        raise ValueError("Expected a canonical lowercase UUID.")
    code = "SIG-" + b32encode(UUID(data["id"]).bytes).decode().rstrip("=")
    if data["level"] not in ("informational", "low", "medium", "high", "critical"):
        raise ValueError("Unsupported Sigma level.")
    severity = "INFO" if data["level"] == "informational" else data["level"].upper()
    return _rule(code, data["title"], category, severity, data["description"])


def validate(rules: object) -> None:
    """Reject unsupported conditions, ambiguous IDs and unbounded rule inputs."""
    if not isinstance(rules, list) or len(rules) > 64:
        raise ValueError("Provide a list of at most 64 rules")
    seen: set[str] = set()
    for pos, rule in enumerate(rules, 1):
        if (
            not isinstance(rule, dict)
            or not _REQUIRED <= rule.keys()
            or rule.keys() - _REQUIRED - {"version", "ignore_ips", "contains", "sigma"}
        ):
            raise ValueError(f"Rule {pos}: missing or unknown fields")
        for key, limit in (
            ("id", 32),
            ("name", 96),
            ("category", 64),
            ("description", 512),
            ("contains", 128),
        ):
            if key not in rule:
                continue
            val = rule[key]
            if (
                not isinstance(val, str)
                or not val.strip()
                or not val.isprintable()
                or len(val) > limit
            ):
                raise ValueError(
                    f"Rule {pos}: invalid {key} (1–{limit} printable characters)"
                )
        code = rule["id"]
        if code in seen or not re.fullmatch("[A-Z][A-Z0-9_-]*", code):
            raise ValueError(f"Rule {pos}: expected a unique uppercase identifier")
        seen.add(code)
        if rule["severity"] not in SEVERITIES or not isinstance(rule["enabled"], bool):
            raise ValueError(f"{code}: invalid severity or enabled flag")
        for key, limit in (
            ("threshold", 100),
            ("seconds", 86400),
            ("version", 2147483647),
        ):
            num = rule.get(key, 1)
            if type(num) is not int or not 1 <= num <= limit:
                raise ValueError(f"{code}: {key} must be an integer in 1–{limit}")
        if code in _BUILTINS:
            if (
                "contains" in rule
                or "sigma" in rule
                or any(
                    rule[key] != _BUILTINS[code][key]
                    for key in ("name", "description", "category", "technique")
                )
            ):
                raise ValueError(
                    f"{code}: built-in detection semantics cannot be replaced"
                )
        elif (
            ("contains" in rule) == ("sigma" in rule)
            or not isinstance(rule["technique"], str)
            or (rule["technique"] and rule["technique"] not in TECHNIQUES)
        ):
            raise ValueError(
                f"{code}: custom rules need one literal or scoped selection and a known or empty technique"
            )
        if "sigma" in rule:
            sigma.validate(rule["sigma"])
            if rule["threshold"] != 1:
                raise ValueError("Scoped Sigma rules match individual events.")
        ignored = rule.get("ignore_ips", [])
        if not isinstance(ignored, list) or len(ignored) > 256:
            raise ValueError(f"{code}: expected up to 256 ignored addresses")
        for ip in ignored:
            if not isinstance(ip, str) or len(ip) > 45 or "%" in ip:
                raise ValueError(f"{code}: invalid address")
            ip_address(ip)


_WEB = {
    "WEB-001": (
        "union select",
        "union all select",
        "drop table",
        "insert into",
        "xp_cmdshell",
    ),
    "WEB-002": ("../", "..\\"),
    "WEB-005": ("shell_exec(", "passthru(", ";ls", "|cmd", ";id;"),
    "WEB-006": ("<script", "javascript:", "onerror=", "onload="),
}
_SCANNERS = re.compile(
    r"\b(?:nmap|sqlmap|nikto|nuclei|gobuster|masscan|zgrab|nessus|openvas|dirbuster|wfuzz|burpsuite|ffuf)\b"
)
_WINDOWS = {
    "4740": "AUTH-003",
    "4720": "WIN-001",
    "4728": "WIN-002",
    "4732": "WIN-002",
    "4756": "WIN-002",
}


def _matches(e: Record, timestamp: datetime | None) -> Iterator[str]:
    category, outcome = e.get("category"), e.get("outcome")
    if (
        category == "auth"
        and str(e.get("action")).lower() in {"login", "logon", "authentication"}
        and e.get("process") != "sudo"
    ):
        if outcome == "failure":
            yield "AUTH-001"
            yield "AUTH-006"
        if outcome in ("failure", "success"):
            yield "AUTH-004"
            if e.get("user") == "root":
                yield "AUTH-002"
        if outcome == "success":
            # WorkstationName on Windows logon events identifies the initiator.
            metadata = e.get("extra") or {}
            if e.get("event_id") != "4624" or any(
                k.lower() in {"computer", "host", "hostname", "machinename"}
                for k in metadata
            ):
                yield "AUTH-007"
            if timestamp and not 6 <= timestamp.hour < 22:
                yield "AUTH-005"
    if category in ("windows", "auth", "syslog", "process"):
        message = str(e.get("message") or e.get("raw") or "").lower()
        event_code = str(e.get("event_id"))
        if event_code in _WINDOWS:
            yield _WINDOWS[event_code]
        elif "account locked" in message or "user locked out" in message:
            yield "AUTH-003"
        if (
            e.get("process") == "sudo"
            and e.get("action") != "failure summary"
            and ("authentication failure" in message or "incorrect password" in message)
        ):
            yield "PRIV-001"
        if any(
            s in message
            for s in ("bash -i", "/bin/sh -i", "powershell -enc", "/dev/tcp/")
        ):
            yield "SYS-001"
        if any(s in message for s in ("chmod 777", "chmod 4755", "chmod +s")):
            yield "SYS-002"
    if category == "firewall":
        if str(e.get("action")).upper() in ("DROP", "REJECT", "DENY", "BLOCK"):
            yield "NET-001"
        if e.get("dport") in (4444, 1337, 31337, 9001, 8888):
            yield "NET-002"
    if category == "dns" and any(
        len(label) >= 48 for label in (e.get("query") or "").split(".")
    ):
        yield "NET-003"
    if category == "web":
        uri = unquote_plus(unquote_plus(e.get("uri") or "")).lower()
        for code, markers in _WEB.items():
            if any(s in uri for s in markers):
                yield code
        if _SCANNERS.search((e.get("user_agent") or "").lower()):
            yield "WEB-003"
        if 400 <= (e.get("status") or 0) <= 599:
            yield "WEB-004"
        if (e.get("bytes") or 0) >= 10 * 1024 * 1024 and 200 <= (
            e.get("status") or 0
        ) < 300:
            yield "NET-004"


@dataclass
class _Window:
    last_seen: float
    # Only the most recent threshold distinct members matter for future triggers.
    hits: OrderedDict[str | int, tuple[float, int]] = field(default_factory=OrderedDict)
    last_alert: float | None = None

    def observe(
        self, rule: Record, now: float, member: str | int, row: int, success: bool
    ) -> list[int]:
        if now < self.last_seen:
            return []
        self.last_seen = now
        cutoff = now - rule["seconds"]
        while self.hits and next(iter(self.hits.values()))[0] < cutoff:
            self.hits.popitem(last=False)
        sequence = rule["id"] == "AUTH-004"
        if not (sequence and success):
            self.hits[member] = (now, row)
            self.hits.move_to_end(member)
            if len(self.hits) > rule["threshold"]:
                self.hits.popitem(last=False)
            if sequence:
                return []
        evidence = [value[1] for value in self.hits.values()]
        if sequence:
            self.hits.clear()
        if len(evidence) < rule["threshold"] or (
            self.last_alert is not None and self.last_alert >= cutoff
        ):
            return []
        self.last_alert = now
        if sequence:
            evidence.append(row)
        return evidence


def _utc(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        time = datetime.fromisoformat(value)
        return time.astimezone(UTC) if time.tzinfo else None
    except (ValueError, OverflowError):
        return None


def _group(code: str, event: Record) -> tuple[tuple[str, ...], str | int]:
    """Return the correlation identity and member counted once per window."""
    ip = event.get("ip") or ""
    account = event.get("user") or ""
    host = event.get("host") or ""
    row = event["id"]
    if code == "AUTH-004":
        return ((ip, account, host) if ip and account else ()), row
    if code == "AUTH-006":
        return ((ip,) if ip and account else ()), account
    if code == "AUTH-007":
        return ((ip, account) if ip and account and host else ()), host
    if code == "PRIV-001":
        return ((host, account) if host and account else ()), row
    if code == "NET-001":
        dest, port = event.get("dst"), event.get("dport")
        return ((ip, dest) if ip and dest and port is not None else ()), port or 0
    if code == "NET-003":
        return ((ip,) if ip else ()), event["query"].lower()
    if ip:
        return (ip,), row
    if code in {"AUTH-001", "WEB-004", "NET-004"}:
        return (), row
    return ((host, account) if host and account else ()), row


class Engine:
    """One instance per session, fed in event order. No external services."""

    def __init__(self, rules: list[Record]) -> None:
        validate(rules)
        self.rules = {r["id"]: r.copy() for r in rules if r["enabled"]}
        self.ignored = {
            code: {str(ip_address(addr)) for addr in r.get("ignore_ips", [])}
            for code, r in self.rules.items()
        }
        self.literals = {
            code: r["contains"].casefold()
            for code, r in self.rules.items()
            if "contains" in r
        }
        self.scoped = {
            code: r["sigma"] for code, r in self.rules.items() if "sigma" in r
        }
        self.windows: OrderedDict[tuple[str, ...], _Window] = OrderedDict()

    def feed(self, event: Record) -> list[Record]:
        timestamp = _utc(event.get("time"))
        matches = list(_matches(event, timestamp))
        matches.extend(
            code for code, scope in self.scoped.items() if sigma.matches(scope, event)
        )
        if self.literals:
            raw = (event.get("raw") or "").casefold()
            matches.extend(
                code for code, needle in self.literals.items() if needle in raw
            )
        findings = []
        for code in matches:
            rule = self.rules.get(code)
            if not rule or event.get("ip") in self.ignored[code]:
                continue
            evidence = [event["id"]]
            reason = rule["description"]
            if rule["threshold"] > 1 or (
                code in _BUILTINS and _BUILTINS[code]["threshold"] > 1
            ):
                group, member = _group(code, event)
                if (
                    not timestamp
                    or not group
                    or any(len(part) > 256 for part in group)
                    or (isinstance(member, str) and len(member) > 256)
                ):
                    continue
                key = (code, *group)
                now = timestamp.timestamp()
                window = self.windows.get(key)
                if window is None:
                    if len(self.windows) >= MAX_GROUPS:
                        self.windows.popitem(last=False)
                    window = self.windows[key] = _Window(now)
                self.windows.move_to_end(key)
                evidence = window.observe(
                    rule, now, member, event["id"], event.get("outcome") == "success"
                )
                if not evidence:
                    continue
                reason += f" Threshold {rule['threshold']} in {rule['seconds']} s."
            if code in self.scoped:
                reason += f" {rule['category']} Event ID {event['event_id']} matched the scoped selection."
            if code in self.literals:
                reason += f" Matched literal: {rule['contains']!r}."
            strength = (
                30 if code in self.literals else (70 if len(evidence) > 1 else 40)
            )
            findings.append(
                {
                    "rule": code,
                    "name": rule["name"],
                    "category": rule["category"],
                    "severity": rule["severity"],
                    "technique": rule["technique"],
                    "reason": reason,
                    "advice": _ADVICE.get(
                        rule["category"],
                        "Verify the source and compare the matched text with local policy.",
                    ),
                    "evidence": evidence,
                    "confidence": strength,
                    "version": rule.get("version", 1),
                }
            )
        return findings
