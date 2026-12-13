"""Run from the repository root with python -m benchmarks.detection."""

import json
import sys
import time
import tracemalloc
from datetime import UTC, datetime, timedelta

from sentinel.detect import DEFAULTS, Engine
from sentinel.ingest import parse_line

# Isolated scenario labels reflect the simulated actor's intent, never inferred
# from a threshold. S = successful authentication, F = failed authentication.
# name, flagged for review, sequence, seconds between events, account count
SCENARIOS = (
    ("normal access", False, "S", 1, 1),
    ("password typo", False, "FS", 8, 1),
    ("unattended stale credential", False, "F" * 8, 30, 1),
    ("shared terminal", False, "FSSFSS", 15, 3),
    ("stop after two errors", False, "FF", 30, 1),
    ("working day", False, "S" * 10, 1800, 1),
    ("repeated unauthorized attempts", True, "F" * 10, 10, 1),
    ("unauthorized login after failures", True, "FFFS", 9, 1),
    ("unauthorized attempts across accounts", True, "FFFF", 30, 4),
    ("sparse unauthorized attempts", True, "FFFFFF", 1800, 1),
    ("short unauthorized sequence", True, "FF", 30, 1),
    ("sustained unauthorized attempts", True, "F" * 60, 60, 1),
)
TARGETS = {"AUTH-001", "AUTH-004", "AUTH-006"}


def evaluate():
    start = datetime(2024, 2, 1, 9, tzinfo=UTC)
    results = {"tp": 0, "tn": 0, "fp": 0, "fn": 0}
    misses = []
    for name, expected, sequence, gap, users in SCENARIOS:
        engine = Engine(DEFAULTS)
        hits = set()
        for i, outcome in enumerate(sequence):
            line = json.dumps(
                {
                    "TimeGenerated": (start + timedelta(seconds=i * gap)).isoformat(),
                    "EventID": 4624 if outcome == "S" else 4625,
                    "UserName": f"account{i % users}",
                    "IpAddress": "192.0.2.5",
                    "Computer": "lab",
                }
            )
            hits.update(
                a["rule"] for a in engine.feed(parse_line(line) | {"id": i + 1})
            )
        detected = bool(hits & TARGETS)
        if detected != expected:
            misses.append(name)
        results[
            ("t" if detected == expected else "f") + ("p" if detected else "n")
        ] += 1
    tp, tn, fp, fn = results.values()
    return results | {
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn),
        "f1": 2 * tp / (2 * tp + fp + fn),
        "false_positive_rate": fp / (fp + tn),
        "mismatches": misses,
    }


def performance(count: int):
    """Measure the detector alone on a mixed, bounded set of source identities."""
    engine = Engine(DEFAULTS)
    start = datetime(2024, 2, 1, 9, tzinfo=UTC)
    events = [
        {
            "category": "auth",
            "action": "login",
            "host": "lab",
            "ip": f"192.0.2.{i}",
            "user": f"account{i}",
            "outcome": "success" if i % 3 else "failure",
        }
        for i in range(1, 201)
    ]
    tracemalloc.start()
    begin = time.perf_counter()
    findings = 0
    for i in range(count):
        event = events[i % len(events)] | {
            "id": i,
            "time": (start + timedelta(milliseconds=i)).isoformat(),
        }
        findings += len(engine.feed(event))
    seconds = time.perf_counter() - begin
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return {
        "events": count,
        "findings": findings,
        "seconds": round(seconds, 3),
        "events_per_second": round(count / seconds),
        "peak_traced_bytes": peak,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
    print(performance(int(sys.argv[1]) if len(sys.argv) > 1 else 100000))
