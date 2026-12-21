"""Bounded, offline file readers for the desktop. No data-driven code loading."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import stat
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from pathlib import Path
from threading import Event as StopEvent
from threading import Timer
from typing import Any, TextIO

from . import evtx

Event = dict[str, Any]
MAX_RECORD = 65536
MAX_DOCUMENT = 8 * 1024 * 1024
_MONTHS = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
]
_FIELDS = [
    "time",
    "original_time",
    "host",
    "user",
    "ip",
    "dst",
    "port",
    "dport",
    "protocol",
    "category",
    "action",
    "outcome",
    "severity",
    "process",
    "event_id",
    "status",
    "bytes",
    "method",
    "uri",
    "user_agent",
    "query",
    "error",
]
_ISO = r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?"
_SYSLOG = re.compile(
    rf"^(?:<\d{{1,3}}>)?(?P<stamp>[A-Za-z]{{3}} +\d{{1,2}} \d\d:\d\d:\d\d|{_ISO})"
    r" +(?P<host>\S+) +(?P<process>[^: \[]+)(?:\[(?P<pid>\d+)\])?: *(?P<message>.*)"
)
_SIMPLE = re.compile(rf"^({_ISO})\s+(\S+)\s+(\S+)\s+(\S+)")
_OUTCOMES = {
    "failed": "failure",
    "failure": "failure",
    "success": "success",
    "successful": "success",
}
_ACCESS_PREFIX = r"^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<stamp>[^\]]+)\] "
_ACCESS = re.compile(
    _ACCESS_PREFIX + r'"(?P<method>\S+) (?P<uri>\S+) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)(?: "[^"]*" "(?P<user_agent>[^"]*)")?'
)
# Rejected requests can lack a request line. Require a complete envelope
# and retain the raw text without inferring a method, URI or user agent.
_REJECTED_ACCESS = re.compile(
    _ACCESS_PREFIX + r'"[^"]*" (?P<status>400) (?P<bytes>[0-9]+|-)(?: "[^"]*"){0,3}'
)
_SSH = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<auth_method>\S+) for (?:invalid user )?"
    r"(?P<user>.+) from (?P<ip>\S+)(?: port (?P<port>\d+))?"
)


def _timestamp(stamp: str, event: Event) -> str:
    # Avoid platform-specific English month handling in strptime.
    if stamp[:3] in _MONTHS:
        month, day, clock = stamp.split()
        year = datetime.now(UTC).year
        event["inferred_year"] = year
        stamp = f"{year}-{_MONTHS.index(month) + 1:02}-{int(day):02}T{clock}"
    elif re.match(r"\d\d/[A-Za-z]{3}/", stamp):
        day, month, rest = stamp.split("/", 2)
        year_str, clock = rest.split(":", 1)
        stamp = (
            f"{year_str}-{_MONTHS.index(month) + 1:02}-{day}T{clock.replace(' ', '')}"
        )
    elif re.match(r"\d{4}/", stamp):
        stamp = stamp.replace("/", "-")
    if not re.fullmatch(_ISO, stamp):
        raise ValueError("Expected a full timestamp")
    dt = datetime.fromisoformat(stamp)
    if dt.tzinfo is None:
        event["assumed_zone"] = "UTC"
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat(timespec="microseconds")


def _event(raw: str, parser: str, **fields: Any) -> Event:
    event: Event = dict.fromkeys(_FIELDS)
    event.update(raw=raw, parser=parser, message=raw)
    event.update(fields)
    errors = []
    stamp = event["original_time"]
    if stamp:
        try:
            event["time"] = _timestamp(stamp, event)
        except (ValueError, OverflowError):
            errors.append("Invalid timestamp")
    for name in ("ip", "dst"):
        address = event[name]
        if address in ("-", ""):
            event[name] = None
        elif address:
            try:
                if len(address) > 45 or "%" in address:
                    raise ValueError("Oversized or scoped address")
                event[name] = str(ip_address(address))
            except ValueError:
                errors.append(f"Invalid {name}")
                event[name] = None
    for name, limit in (
        ("port", 65535),
        ("dport", 65535),
        ("status", 999),
        ("bytes", 2**63 - 1),
    ):
        value = event[name]
        if value in (None, "", "-"):
            event[name] = None
        elif len(value) <= 19 and value.isdecimal() and int(value) <= limit:
            event[name] = int(value)
        else:
            errors.append(f"Invalid {name}")
            event[name] = None
    if errors:
        event["error"] = "; ".join(errors)
    return event


def _web(line: str) -> Event | None:
    access = _ACCESS.match(line) or _REJECTED_ACCESS.fullmatch(line)
    if access:
        fields = access.groupdict()
        if fields["user"] == "-":
            fields["user"] = None
        return _event(
            line,
            "apache",
            original_time=fields.pop("stamp"),
            category="web",
            action=fields.get("method"),
            **fields,
        )
    envelope = re.match(
        r"^(?:(?P<host>\S+) nginx\[(?P<pid>\d+)\]: )?"
        r"(?P<stamp>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(?P<level>\w+)\]",
        line,
    )
    if envelope:
        fields = envelope.groupdict()
        if fields["host"]:
            fields["process"] = "nginx"
        clients = re.findall(r", client: ([^,\s]+)", line)
        event = _event(
            line,
            "web_error",
            category="web",
            severity=fields.pop("level"),
            original_time=fields.pop("stamp"),
            ip=clients[0] if len(clients) == 1 else None,
            **fields,
        )
        if len(clients) > 1:
            event["error"] = "Ambiguous web client"
        return event

    prefix = _SYSLOG.match(line)
    context = {}
    if prefix and prefix["process"].partition("/")[0] in {"httpd", "apache2"}:
        context = prefix.groupdict()
        stamp = context.pop("stamp")
        payload = context["message"]
    else:
        apache = re.match(r"^\[\w{3} (\w{3}) +(\d{1,2}) ([\d:.]+) (\d{4})\] ", line)
        if not apache:
            return None
        month, day, clock, year = apache.groups()
        stamp = f"{int(day):02}/{month}/{year}:{clock}"
        payload = line[apache.end() :]
    level = re.match(r"^\[(?:\w*:)?(\w+)\] ", payload)
    if not level:
        return None
    # Only the leading server metadata may identify the peer.
    client = re.match(
        r"(?:\[pid \d+(?::tid \d+)?\] )?\[(?:client|remote) "
        r"(?:\[([0-9a-fA-F:.]+)\](?::\d+)?|([^\] ]+))\]",
        payload[level.end() :],
    )
    address = (client[1] or client[2]) if client else None
    if address and address.count(":") == 1 and address.rpartition(":")[2].isdecimal():
        address = address.partition(":")[0]
    event = _event(
        line,
        "web_error",
        category="web",
        severity=level[1],
        original_time=stamp,
        ip=address,
        **context,
    )
    if not context:
        event["original_time"] = line[1 : line.index("]")]
    return event


def _firewall(message: str) -> Event | None:
    if "SRC=" not in message or "DST=" not in message:
        return None
    values = dict(re.findall(r"\b(SRC|DST|PROTO|SPT|DPT|LEN)=(\S+)", message))
    if not {"SRC", "DST"} <= values.keys():
        return None
    action = re.search(r"\b(ACCEPT|DROP|REJECT|BLOCK|ALLOW|DENY)\b", message)
    return {
        "category": "firewall",
        "action": action[1] if action else None,
        "ip": values["SRC"],
        "dst": values["DST"],
        "protocol": values.get("PROTO"),
        "port": values.get("SPT"),
        "dport": values.get("DPT"),
        "bytes": values.get("LEN"),
    }


def _dns(message: str) -> Event | None:
    query = re.search(r"\bquery\[(\w+)\] (\S+) from (\S+)", message)
    if query:
        kind, domain, client = query.groups()
    else:
        bind = re.search(
            r"\bclient (?:@\S+ )?([^# ]+)#\d+ (?:\([^)]*\): )?query: (\S+) IN (\w+)",
            message,
        )
        if not bind:
            return None
        client, domain, kind = bind.groups()
    return {
        "category": "dns",
        "action": "query",
        "query": domain,
        "query_type": kind,
        "ip": client,
    }


_SSHD = ("sshd", "sshd-session", "sshd-auth")


def _disconnect(message: str) -> Event | None:
    match = re.match(
        r"^(?:error: )?(?:Connection (?:closed|reset) by|Received disconnect from|Disconnected from) "
        r"(?P<peer>[0-9A-Fa-f:.]+)(?: |$)",
        message,
    )
    if not match:
        return None
    peer = match["peer"]
    if (
        "Received disconnect from" in message
        and peer.endswith(":")
        and not peer.endswith("::")
    ):
        peer = peer[:-1]
    return {"category": "network", "action": "disconnect", "ip": peer}


def _mail_failure(message: str) -> Event | None:
    """Recognize Dovecot connection and authentication backend records."""
    login = re.match(
        r"^(?:imap|pop3|managesieve)-login: (?:Info: )?"
        r"(?:Aborted login|Disconnected(?:: Inactivity)?) \(auth failed(?:, [^)]{1,120})?\): ",
        message,
    )
    if login:
        details = message[login.end() :]
        peers = re.findall(r"(?:^|, *)rip=([^, ]+)", details)
        if len(peers) != 1:
            return {"category": "auth", "error": "Missing or ambiguous mail peer"}
        peer = peers[0]
        principal = re.match(r"user=<([^<>]{1,254})>,", details)
        user = principal[1] if principal else None
    else:
        backend = re.match(
            r"^(?:dovecot: )?auth(?:-worker)?(?:\([\w-]{1,32}\))?: (?:Info: )?"
            r"(?:conn unix:auth-worker \([\w=, ]{1,80}\): auth-worker<\d{1,12}>: )?"
            r"(?:pam|passwd-file|sql|ldap)\(([^,()]{1,254}),([0-9a-fA-F.:]{2,45})"
            r"(?:,<[^<>]{1,128}>)?\): (?:unknown user|Password mismatch|pam_authenticate\(\) failed: Authentication failure)(?:$| )",
            message,
        )
        if not backend:
            return None
        user, peer = backend.groups()
    return {
        "category": "auth",
        "action": "authentication",
        "outcome": "failure",
        "user": user,
        "ip": peer,
    }


def _auth(message: str) -> Event | None:
    # OpenSSH may append free text after the protocol. If both portions
    # contain a complete peer, leave the address unresolved.
    login = _SSH.match(message)
    if login and (details := re.search(r" port [0-9]+ ssh[12]:", message)):
        if re.search(r"\bfrom \S+ port [0-9]+", message[details.end() :]):
            return {"category": "auth", "error": "Ambiguous SSH peer"}
        login = _SSH.match(message[: details.end()])
    if login:
        fields = login.groupdict()
        result = fields.pop("result")
        return dict(
            category="auth",
            action="login",
            outcome="success" if result == "Accepted" else "failure",
            **fields,
        )
    invalid = re.match(r"^Invalid user (\S+) from (\S+)", message)
    if invalid:
        return {
            "category": "auth",
            "action": "invalid user",
            "user": invalid[1],
            "ip": invalid[2],
        }
    session = re.search(r"\bsession (opened|closed) for user ([^ (]+)", message)
    if session:
        return {
            "category": "auth",
            "action": f"session {session[1]}",
            "user": session[2],
        }
    # Disconnect reasons and PAM rollups describe earlier activity. Keep
    # the evidence without treating the line as a new sign-in attempt.
    if message.startswith("Disconnecting: "):
        return {"category": "network", "action": "disconnect"}
    if "authentication failure" in message:
        summary = re.match(r"^PAM [0-9]+ more authentication failures?\b", message)
        # The final user field is free text. Never parse its contents as
        # additional remote address fields. Retain the original line.
        before, _, target = message.partition(" user=")
        remote = re.search(r"(?:^|\s)ruser=(.*?)(?=\s+rhost=|$)", before)
        peers = re.findall(r"(?:^|\s)rhost=(\S*)", before)
        peer = peers[-1] if peers else None
        result: Event = {
            "category": "auth",
            "action": "failure summary" if summary else "authentication",
            "outcome": None if summary else "failure",
            "ip": peer,
            "user": (remote[1] if remote else None) or target or None,
            "target_user": target or None,
        }
        if peer and len(peer) <= 253 and re.search("[A-Za-z]", peer):
            labels = peer.removesuffix(".").split(".")
            if len(labels) > 1 and all(
                re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                for label in labels
            ):
                result.update(ip=None, source_host=peer)
        return result
    return None


# Pure message matchers return only the fields that the payload supports.
_MATCHERS = {"Firewall": _firewall, "DNS": _dns, "Auth": _auth}
MODES = ["Auto", "Text", "Syslog", "Web", *_MATCHERS, "CSV", "JSON", "JSON Lines"]


def _text(line: str, mode: str) -> Event:
    if mode == "Text":
        return _event(line, "text", category="text")
    if mode in ("Auto", "Web"):
        web = _web(line)
        if web:
            return web
    if mode in ("Auto", "Auth"):
        simple = _SIMPLE.match(line)
        if simple:
            stamp, ip, state, user = simple.groups()
            if ip.lower() in _OUTCOMES:
                state, ip = ip, state
            if state.lower() in _OUTCOMES:
                return _event(
                    line,
                    "auth",
                    category="auth",
                    action="login",
                    original_time=stamp,
                    ip=ip,
                    user=user,
                    outcome=_OUTCOMES[state.lower()],
                )
    context = {}
    prefix = _SYSLOG.match(line)
    if prefix:
        context = prefix.groupdict()
        context["original_time"] = context.pop("stamp")
    message = context.get("message", line)
    if mode in ("Auto", "Auth") and context.get("process") == "dovecot":
        failure = _mail_failure(message)
        if failure:
            return _event(line, "auth", **context, **failure)
    if (
        mode in ("Auto", "Auth")
        and context.get("process") in _SSHD
        and (disconnected := _disconnect(message))
    ):
        return _event(line, "auth", **context, **disconnected)
    for name, match in _MATCHERS.items():
        if mode in ("Auto", name) and (fields := match(message)):
            return _event(line, name.lower(), **context, **fields)
    if prefix and mode in ("Auto", "Syslog", "Auth"):
        if context["process"] == "sudo" and "COMMAND=" in message:
            user = message.partition(" : ")[0] if " : " in message else None
            target = re.search(r"\bUSER=(\S+)", message.partition("COMMAND=")[0])
            return _event(
                line,
                "auth",
                category="auth",
                action="sudo",
                user=user,
                target_user=target[1] if target else None,
                **context,
            )
        return _event(line, "syslog", category="syslog", **context)
    if mode == "Auto":
        iso = re.match(_ISO, line)
        return _event(
            line, "text", category="text", original_time=iso[0] if iso else None
        )
    return _event(line, mode.lower(), error=f"Unrecognized {mode} record")


# Aliases are case-insensitive. Source properties never override provenance.
_ALIASES = {
    "original_time": "timestamp time @timestamp eventtime datetime timegenerated timecreated date",
    "user": "targetusername username user account",
    "host": "hostname host computer machinename workstationname",
    "ip": "src_ip ipaddress ip sourceaddress source_ip sourceip remoteip",
    "dst": "dst_ip dst destinationip destination_ip destinationaddress",
    "port": "src_port port sourceport source_port ipport",
    "dport": "dst_port dport destinationport destination_port",
    "process": "processname process service newprocessname",
    "message": "message eventdescription description event",
    "event_id": "eventid event_id",
    "category": "category eventcategory",
    "severity": "severity level",
    "action": "action",
    "outcome": "outcome result",
    "protocol": "protocol proto",
    "method": "method",
    "uri": "uri url",
    "query": "query",
    "user_agent": "user_agent useragent",
    "bytes": "bytes",
    "auth_method": "authpackage authenticationpackagename",
}


def windows_record(raw: str) -> Event:
    """Map rendered XML while reserving security IDs for the auditing provider."""
    from defusedxml import ElementTree

    if len(raw) > MAX_RECORD:
        raise ValueError("Oversized EVTX record")
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    try:
        root = ElementTree.fromstring(raw, forbid_dtd=True)
    except ElementTree.ParseError as exc:
        raise ValueError("Malformed EVTX XML") from exc
    system = root.find(ns + "System")
    if root.tag != ns + "Event" or system is None:
        raise ValueError("Expected Windows event system metadata")
    provider = system.find(ns + "Provider")
    time = system.find(ns + "TimeCreated")
    code = system.findtext(ns + "EventID") or ""
    if not re.fullmatch(r"[0-9]{1,5}", code) or int(code) > 65535:
        raise ValueError("Invalid Windows event ID")
    source = provider.get("Name") if provider is not None else None
    channel = system.findtext(ns + "Channel")
    fields = {}
    for data in root.findall(ns + "EventData/" + ns + "Data"):
        key = data.get("Name")
        if key:
            if key in fields:
                raise ValueError("Duplicate named EVTX field")
            fields[key] = data.text
    host = system.findtext(ns + "Computer")
    extra = {
        "EventID": code,
        "Channel": channel,
        "Provider": source,
        "Computer": host,
        "EventData": fields,
    }
    audited = source == "Microsoft-Windows-Security-Auditing" and channel == "Security"
    sysmon = (
        source == "Microsoft-Windows-Sysmon"
        and channel == "Microsoft-Windows-Sysmon/Operational"
    )
    login = audited and code in ("4624", "4625")
    return _event(
        raw,
        "evtx",
        extra=extra,
        host=host,
        original_time=time.get("SystemTime") if time is not None else None,
        event_id=code if audited or (sysmon and code == "1") else None,
        category="auth" if login else "windows",
        user=fields.get("TargetUserName"),
        ip=fields.get("IpAddress"),
        port=fields.get("IpPort"),
        action="login" if login else None,
        outcome=("success" if code == "4624" else "failure") if login else None,
    )


def _journal(raw: str, item: dict) -> Event:
    """Read journalctl JSON without using the host clock or running journalctl."""
    stamp = item["__REALTIME_TIMESTAMP"]
    message = item.get("MESSAGE")
    if not isinstance(message, str):
        return _event(
            raw, "json", extra=item, error="Expected a single journal text message"
        )
    if not isinstance(stamp, str) or not re.fullmatch(r"[0-9]{1,18}", stamp):
        return _event(raw, "json", extra=item, error="Invalid journal timestamp")
    try:
        instant = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=int(stamp))
    except OverflowError:
        return _event(raw, "json", extra=item, error="Invalid journal timestamp")
    fields: Event = {"category": "journal", "message": message}
    for name, key in (("host", "_HOSTNAME"), ("process", "_COMM")):
        if isinstance(item.get(key), str):
            fields[name] = item[key]
    # A sender-supplied SYSLOG_IDENTIFIER alone must not select the SSH parser.
    if fields.get("process") in _SSHD:
        fields.update(_auth(message) or _disconnect(message) or {})
    event = _event(raw, "json", extra=item, **fields)
    event.update(original_time=stamp, time=instant.isoformat(timespec="microseconds"))
    return event


def _structured(raw: str, parser: str, item: Any) -> Event:
    if not isinstance(item, dict) or not item:
        return _event(raw, parser, error="Expected a non-empty object")
    values = {key.lower(): value for key, value in item.items()}
    if len(values) != len(item):
        return _event(raw, parser, error="Ambiguous field names")
    if parser == "json" and "__REALTIME_TIMESTAMP" in item:
        return _journal(raw, item)
    fields: Event = {}
    for target, aliases in _ALIASES.items():
        for alias in aliases.split():
            if alias in values:
                value = values[alias]
                if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                    fields[target] = str(value)
                break
    status = str(values.get("status", ""))
    if status.isdecimal():
        fields["status"] = status
    result = fields.get("outcome", status).lower()
    if result in _OUTCOMES:
        fields["outcome"] = _OUTCOMES[result]
    code = fields.get("event_id")
    if code in ("4624", "4625"):
        fields.update(
            category="auth",
            action="login",
            outcome="success" if code == "4624" else "failure",
        )
    if "category" in fields:
        fields["category"] = fields["category"].lower()
    elif code:
        fields["category"] = "windows"
    elif fields.get("action", "").lower() in ("login", "logon", "authentication"):
        fields["category"] = "auth"
    elif "uri" in fields:
        fields["category"] = "web"
    else:
        fields["category"] = parser
    if fields["category"] in ("auth", "authentication"):
        fields["category"] = "auth"
        if fields.get("action", "").lower() in ("login", "logon"):
            fields["action"] = "login"
    return _event(raw, parser, extra=item, **fields)


def _unique(pairs: list[tuple[str, Any]]) -> dict:
    result = dict(pairs)
    if any("\0" in key for key in result):
        raise ValueError("NUL in JSON key")
    if len(result) != len(pairs):
        raise ValueError("Duplicate key")
    return result


def _validate(data: Any) -> None:
    # Reject nonfinite numbers, lone surrogates and embedded NUL before storage.
    json.dumps(data, allow_nan=False, ensure_ascii=False).encode("utf-8")
    pending = [(data, 0)]
    while pending:
        obj, depth = pending.pop()
        if depth > 32:
            raise ValueError("Excessive JSON depth")
        if isinstance(obj, str) and "\0" in obj:
            raise ValueError("NUL in JSON string")
        if isinstance(obj, (dict, list)):
            if len(obj) > 100_000:
                raise ValueError("Too many JSON items")
            pending.extend(
                (item, depth + 1)
                for item in (obj.values() if isinstance(obj, dict) else obj)
            )


def _load(raw: str) -> Any:
    data = json.loads(raw, object_pairs_hook=_unique)
    _validate(data)
    return data


def parse_line(raw: str, mode: str = "Auto") -> Event:
    """Parse one record independently. CSV requires a header and read_events."""
    if mode not in MODES or mode == "CSV":
        raise ValueError("Select a single-line mode")
    raw = raw.rstrip("\r\n")
    if len(raw) > MAX_RECORD:
        raise ValueError("Record exceeds 65,536 characters")
    if "\0" in raw:
        raise ValueError("Binary data is unsupported")
    if mode in ("JSON", "JSON Lines") or (
        mode == "Auto" and raw.lstrip().startswith("{")
    ):
        try:
            return _structured(raw, "json", _load(raw))
        except (ValueError, RecursionError):
            return _event(raw, "json", error="Invalid or unsupported JSON record")
    return _text(raw, mode)


@contextmanager
def _open(path: Path) -> Iterator[TextIO]:
    if str(path).startswith(("//", "\\\\")) or path.is_symlink() or not path.is_file():
        raise ValueError("Select a regular local log file")

    def regular_file(name: str, flags: int) -> int:
        # Recheck the opened descriptor below. Refuse last-component races
        # with links or named pipes where the host offers these flags.
        return os.open(
            name, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )

    with open(path, "rb", opener=regular_file) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Expected regular file")
        data = stream.peek(4)
        encoding = (
            "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        )
        with io.TextIOWrapper(stream, encoding=encoding, newline="") as text:
            yield text


def _check_journal(stream: TextIO) -> None:
    if (
        not sys.platform.startswith("linux")
        or not Path("/usr/bin/journalctl").is_file()
    ):
        raise ValueError(
            "Use Linux with journalctl or export the journal to JSON Lines."
        )
    if os.fstat(stream.fileno()).st_size > 256 * 1024 * 1024:
        raise ValueError("Select a journal up to 256 MiB.")
    if os.pread(stream.fileno(), 8, 0) != b"LPKSHHRH":
        raise ValueError("Invalid journal signature.")


def _native_journal(stream: TextIO) -> Iterator[Event]:
    """Use a fixed decoder on an open regular file, never the machine journal."""
    _check_journal(stream)
    # The text preview wrapper may have buffered the header. The child reads
    # directly from the descriptor, not the wrapper.
    os.lseek(stream.fileno(), 0, os.SEEK_SET)
    command = [
        "/usr/bin/journalctl",
        "--file=-",
        "--no-pager",
        "--quiet",
        "--all",
        "--output=json",
    ]
    with subprocess.Popen(
        command,
        stdin=stream.fileno(),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"LC_ALL": "C"},
    ) as reader:
        assert reader.stdout is not None
        watchdog = Timer(120, reader.kill)
        watchdog.start()
        total = 0
        try:
            while raw := reader.stdout.readline(MAX_RECORD * 4 + 2):
                total += len(raw)
                if total > 256 * 1024 * 1024 or not raw.endswith(b"\n"):
                    raise ValueError(
                        "Rendered journal exceeds the record or session limit."
                    )
                event = parse_line(raw.decode("utf-8"), "JSON Lines")
                if "__REALTIME_TIMESTAMP" not in (event.get("extra") or {}):
                    raise ValueError("Unexpected journal output.")
                yield event
            if reader.wait() != 0 or not total:
                raise ValueError("No readable journal records or decoder timeout.")
        finally:
            watchdog.cancel()
            if reader.poll() is None:
                reader.kill()


def preview(path: Path) -> str:
    """Return a bounded preview, without writing, executing or rendering content."""
    if Path(path).suffix.lower() == ".evtx":
        evtx.check(Path(path))
        return "Windows EVTX archive. Events will be read locally during analysis."
    with _open(Path(path)) as stream:
        if Path(path).suffix.lower() == ".journal":
            _check_journal(stream)
            return "Linux systemd journal. Local journalctl will render this file only."
        data = stream.read(4096)
        if "\0" in data:
            raise ValueError("Binary data is unsupported")
        return data


def _lines(stream: TextIO) -> Iterator[str]:
    while raw := stream.readline(MAX_RECORD + 3):
        raw = raw.rstrip("\r\n")
        if len(raw) > MAX_RECORD:
            raise ValueError(
                "Record exceeds 65,536 characters. Use JSON mode for arrays."
            )
        if "\0" in raw:
            raise ValueError("Binary data is unsupported")
        if raw.strip():
            yield raw


def _csv(stream: TextIO) -> Iterator[Event]:
    lines = _lines(stream)
    try:
        headers = next(csv.reader([next(lines)], strict=True))
    except (csv.Error, StopIteration) as exc:
        raise ValueError("Missing or invalid CSV header") from exc
    if (
        len(headers) > 256
        or any(not h.strip() or len(h) > 128 for h in headers)
        or len({name.lower() for name in headers}) != len(headers)
    ):
        raise ValueError("Use 1–256 named, unique CSV columns")
    for raw in lines:
        try:
            values = next(csv.reader([raw], strict=True))
            if len(values) != len(headers):
                raise ValueError("Mismatched columns")
            yield _structured(raw, "csv", dict(zip(headers, values)))
        except (ValueError, csv.Error):
            yield _event(raw, "csv", error="Invalid CSV record")


def _array(raw: str) -> Iterator[Event]:
    """Extract array records verbatim, validating separators and trailing data."""
    decoder = json.JSONDecoder(object_pairs_hook=_unique)
    token = re.compile(r"[^ \n\t\r]")
    pos = 1
    while match := token.search(raw, pos):
        start = match.start()
        if raw[start] == "]" and pos == 1 and not token.search(raw, start + 1):
            return
        item, end = decoder.raw_decode(raw, start)
        if end - start > MAX_RECORD:
            raise ValueError("JSON record too large")
        _validate(item)
        yield _structured(raw[start:end], "json", item)
        separator = token.search(raw, end)
        if not separator:
            break
        pos = separator.end()
        if separator[0] == "]" and not token.search(raw, pos):
            return
        if separator[0] != ",":
            break
    raise ValueError("Incomplete or malformed JSON array")


def _document(stream: TextIO) -> Iterator[Event]:
    if os.fstat(stream.fileno()).st_size > MAX_DOCUMENT:
        raise ValueError("Use JSON Lines for documents above 8 MiB")
    raw = stream.read(MAX_DOCUMENT + 1)
    if len(raw) > MAX_DOCUMENT:
        raise ValueError("JSON document too large")
    try:
        if raw.lstrip().startswith("["):
            yield from _array(raw.lstrip())
            return
        doc = _load(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError(
            "Invalid JSON document. For one object per line, select JSON Lines."
        ) from exc
    if isinstance(doc, dict):
        for name in ("events", "logs", "records", "data", "entries"):
            if isinstance(doc.get(name), list):
                doc = doc[name]
                break
    if not isinstance(doc, list):
        if len(raw) > MAX_RECORD:
            raise ValueError("JSON record too large")
        yield _structured(raw, "json", doc)
        return
    for item in doc:
        rendered = json.dumps(item, ensure_ascii=False)
        if len(rendered) > MAX_RECORD:
            raise ValueError("JSON record too large")
        yield _structured(rendered, "json", item) | {"raw_reencoded": True}


def _detect(path: Path, start: str) -> str:
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        return "JSON Lines"
    if path.suffix.lower() == ".csv":
        return "CSV"
    if re.match(r"^\[\s*(?:\{|\]|$)", start):
        return "JSON"
    first = start.partition("\n")[0].strip()
    if first.startswith("{") and first.endswith("}") and len(start.splitlines()) > 1:
        return "JSON Lines"
    if first.startswith("{") or path.suffix.lower() == ".json":
        return "JSON"
    if re.match(
        r'^"?(?:timestamp|ip|time|username|message|eventid|src_ip)"?,',
        first,
        re.IGNORECASE,
    ):
        return "CSV"
    return "Auto"


def read_events(path: Path, mode: str = "Auto") -> Iterator[Event]:
    """Yield records in source order. Retain repetitions as potential evidence."""
    if mode not in MODES:
        raise ValueError("Unknown log format")
    path = Path(path)
    if mode == "Auto" and path.suffix.lower() == ".evtx":
        seen = False
        for record in evtx.records(path, MAX_RECORD):
            seen = True
            yield windows_record(record)
        if not seen:
            raise ValueError("No records found")
        return
    with _open(path) as stream:
        if path.suffix.lower() == ".journal":
            if mode != "Auto":
                raise ValueError("Select Auto for a binary journal.")
            yield from _native_journal(stream)
            return
        if mode == "Auto":
            mode = _detect(path, stream.read(4096).lstrip())
            stream.seek(0)
        if mode == "CSV":
            records = _csv(stream)
        elif mode == "JSON":
            records = _document(stream)
        else:
            records = (parse_line(line, mode) for line in _lines(stream))
        seen = False
        for event in records:
            seen = True
            yield event
        if not seen:
            raise ValueError("No records found")


def match_indicator(path: Path, address: str, stop: StopEvent) -> str | None:
    """Compare a selected address locally with an authorized plain-text feed."""
    if len(address) > 45 or "%" in address:
        raise ValueError("Invalid selected address.")
    target = ip_address(address)
    best = None
    count = 0
    with _open(path) as stream:
        if os.fstat(stream.fileno()).st_size > MAX_DOCUMENT:
            raise ValueError("Select an indicator list up to 8 MiB.")
        for index, raw in enumerate(_lines(stream), 1):
            if stop.is_set():
                raise InterruptedError
            if index > 100000 or len(raw) > 1024:
                raise ValueError("Use at most 100,000 lines of up to 1,024 characters.")
            value = raw.partition("#")[0].strip()
            if not value:
                continue
            try:
                if len(value) > 49 or "%" in value:
                    raise ValueError
                network = ip_network(value, strict=True)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid IP address or network at entry {index}."
                ) from exc
            count += 1
            if target in network and (
                best is None or network.prefixlen > best.prefixlen
            ):
                best = network
    if not count:
        raise ValueError("No IP indicators found.")
    return str(best) if best else None
