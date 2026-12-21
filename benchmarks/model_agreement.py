"""Measure review queue overlap on Loghub OpenSSH. See docs/models.md."""

import csv
import sys
from collections import Counter
from pathlib import Path

from benchmarks.loghub import LABELS, RAW, SINGLE_FAILURE, verified
from sentinel.ingest import parse_line
from sentinel.models import analyze


def compare(records: list[str], labels: list[dict[str, str]]) -> Counter:
    """Fit per block, then join external template labels by verified position."""
    if len(records) != 2000 or len(labels) != len(records):
        raise ValueError("Expected 2,000 paired rows")
    total = Counter()
    for start in range(0, len(records), 500):
        block = records[start : start + 500]
        rows = [dict(parse_line(raw), id=start + i) for i, raw in enumerate(block)]
        if any(row.get("error") for row in rows):
            raise ValueError("Unexpected parse error")
        hits = analyze(rows, 0.05)
        forest = {r["id"] for r in hits if "Isolation Forest" in r["flag"]}
        local = {r["id"] for r in hits if "LOF" in r["flag"]}
        failures = set()
        for i, raw in enumerate(block, start):
            label = labels[i]
            if int(label["LineId"]) != i + 1 or not raw.strip().endswith(
                label["Content"].strip()
            ):
                raise ValueError(f"Unexpected template alignment at line {i + 1}")
            if label["EventId"] in SINGLE_FAILURE:
                failures.add(i)
        total.update(
            rows=len(rows),
            forest=len(forest),
            lof=len(local),
            both=len(forest & local),
            either=len(forest | local),
            single_failures=len(failures),
            flagged_failures=len((forest | local) & failures),
        )
    return total


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    print(
        compare(
            verified(folder / "OpenSSH_2k.log", RAW),
            list(
                csv.DictReader(
                    verified(folder / "OpenSSH_2k.log_structured.csv", LABELS)
                )
            ),
        )
    )
