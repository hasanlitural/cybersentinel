"""Offline desktop indicator evaluation. Run python -m benchmarks.scenarios."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from time import perf_counter

from sentinel.detect import DEFAULTS, Engine
from sentinel.ingest import parse_line


@dataclass(frozen=True)
class Case:
    rule: str
    name: str
    review: bool
    rows: list[dict]


def scenarios() -> list[Case]:
    """Labels encode fictional analyst dispositions, independent of engine output."""
    cases = []

    def pair(rule: str, name: str, suspect: list[dict], control: list[dict]):
        cases.append(Case(rule, name, True, suspect))
        cases.append(Case(rule, name + " control", False, control))

    failed = {"EventID": 4625}
    success = {"EventID": 4624}
    night = success | {"time": "2025-07-04T01:00:00+00:00"}
    pair("AUTH-001", "unrecognized attempts", [failed] * 7, [failed] * 2)
    pair("AUTH-002", "unapproved root access", [success | {"user": "root"}], [success])
    pair("AUTH-003", "unexpected lockout", [{"EventID": 4740}], [{"EventID": 4767}])
    pair("AUTH-004", "entry after retries", [failed] * 3 + [success], [failed, success])
    pair("AUTH-005", "unscheduled night access", [night], [success])
    accounts = [failed | {"user": f"staff{i}"} for i in range(4)]
    pair("AUTH-006", "failures across accounts", accounts, [failed] * 4)
    hosts = [success | {"computer": f"lab{i}"} for i in range(4)]
    pair("AUTH-007", "unapproved fleet access", hosts, [success] * 4)
    sudo = {
        "category": "syslog",
        "process": "sudo",
        "message": "authentication failure",
    }
    pair("PRIV-001", "unknown administrative retries", [sudo] * 4, [sudo])
    pair("WIN-001", "unapproved provisioning", [{"EventID": 4720}], [{"EventID": 4738}])
    pair("WIN-002", "unapproved membership", [{"EventID": 4732}], [{"EventID": 4733}])
    for rule, name, marker in [
        ("SYS-001", "shell activity", "powershell -enc"),
        ("SYS-002", "unexpected permissions", "chmod 777"),
    ]:
        pair(
            rule,
            name,
            [{"category": "process", "message": marker}],
            [{"category": "process", "message": "inventory completed"}],
        )
    firewall = {"category": "firewall", "dst": "198.51.100.4", "action": "DENY"}
    ports = [firewall | {"dport": 5000 + i} for i in range(12)]
    pair("NET-001", "unexpected denied services", ports, [ports[0]] * 12)
    pair(
        "NET-002",
        "unapproved destination",
        [firewall | {"dport": 8888}],
        [firewall | {"dport": 443}],
    )
    queries = [{"category": "dns", "query": f"{i:052}.example"} for i in range(6)]
    pair(
        "NET-003",
        "unexplained long labels",
        queries,
        [{"category": "dns", "query": "cdn.example"}] * 6,
    )
    request = {"uri": "/index", "status": 200}
    large = request | {"bytes": 15_000_000}
    pair("NET-004", "unusual download volume", [large] * 4, [request] * 4)
    # Inert fragments in fictional historical records. No requests are made.
    for rule, name, marker in [
        ("WEB-001", "SQL text", "union select"),
        ("WEB-002", "parent reference", "../"),
        ("WEB-005", "command text", "shell_exec("),
        ("WEB-006", "script text", "<script"),
    ]:
        pair(
            rule,
            name,
            [request | {"uri": "/search?q=" + marker}],
            [request | {"uri": "/search?q=help"}],
        )
    scanner = request | {"user_agent": "Nessus"}
    pair(
        "WEB-003",
        "unknown scanner",
        [scanner],
        [request | {"user_agent": "ExampleViewer"}],
    )
    error = request | {"status": 404}
    pair("WEB-004", "suspicious missing pages", [error] * 25, [error] * 3)
    cases.extend(
        [
            Case("AUTH-001", "stale scheduled credential", False, [failed] * 7),
            Case("AUTH-005", "approved night shift", False, [night]),
            Case("AUTH-007", "approved fleet rollout", False, hosts),
            Case("WIN-001", "approved onboarding", False, [{"EventID": 4720}]),
            Case("NET-004", "scheduled archive mirror", False, [large] * 4),
            Case("WEB-003", "approved compliance check", False, [scanner]),
            Case("AUTH-001", "aborted unauthorized attempts", True, [failed] * 2),
            Case("AUTH-004", "compromised after one failure", True, [failed, success]),
            Case("AUTH-007", "unknown access to two hosts", True, hosts[:2]),
            Case("NET-001", "partial denied service sample", True, ports[:3]),
            Case("NET-004", "unapproved single export", True, [large]),
            Case("WEB-004", "short suspicious error sequence", True, [error] * 3),
        ]
    )
    return cases


def findings(case: Case) -> list[dict]:
    engine = Engine(DEFAULTS)
    start = datetime(2025, 7, 4, 10, tzinfo=UTC)
    output = []
    for i, row in enumerate(case.rows, 1):
        raw = json.dumps(
            {
                "time": (start + timedelta(seconds=i)).isoformat(),
                "ip": "192.0.2.44",
                "user": "sample",
                "computer": "lab",
            }
            | row
        )
        event = parse_line(raw)
        if event.get("error") or event["parser"] != "json":
            raise ValueError(f"Invalid fixture: {case.name}")
        output.extend(engine.feed(event | {"id": i}))
    return output


def evaluate() -> dict:
    cases = scenarios()
    counts = {"tp": 0, "tn": 0, "fp": 0, "fn": 0}
    mistakes = []
    for case in cases:
        detected = any(hit["rule"] == case.rule for hit in findings(case))
        key = ("t" if case.review == detected else "f") + ("p" if detected else "n")
        counts[key] += 1
        if detected != case.review:
            mistakes.append([key, case.rule, case.name])
    tp, tn, fp, fn = counts.values()
    return counts | {
        "records": sum(len(c.rows) for c in cases),
        "scenarios": len(cases),
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn),
        "f1": 2 * tp / (2 * tp + fp + fn),
        "false_positive_rate": fp / (fp + tn),
        "mismatches": mistakes,
    }


if __name__ == "__main__":
    start = perf_counter()
    report = evaluate()
    print(json.dumps(report | {"seconds": perf_counter() - start}, indent=2))
