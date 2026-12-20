"""Offline research comparison against Loghub OpenSSH template annotations.

See docs/scenarios.md for the research license and citation. No dataset is
included or downloaded. Only aggregate counts leave this function.
"""

import csv
import hashlib
import sys
from collections import Counter
from pathlib import Path

from sentinel.ingest import parse_line

RAW = "1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f"
LABELS = "c0996a11545f4b94b435993760afa441a9e373f7bfc9e787afdb8e62f65acb4f"
SINGLE_FAILURE = {"E8", "E9", "E10", "E19", "E20"}
SUMMARY = {"E14", "E15", "E16", "E17"}


def verified(path: Path, digest: str) -> list[str]:
    with path.open("rb") as stream:
        data = stream.read(2**20)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Unexpected Loghub fixture")
    return data.decode("utf-8").splitlines()


def evaluate(folder: Path) -> Counter:
    records = verified(folder / "OpenSSH_2k.log", RAW)
    labels = csv.DictReader(verified(folder / "OpenSSH_2k.log_structured.csv", LABELS))
    result = Counter()
    for n, (record, label) in enumerate(zip(records, labels, strict=True), 1):
        if n != int(label["LineId"]) or not record.strip().endswith(
            label["Content"].strip()
        ):
            raise ValueError(f"Record and annotation differ at line {n}")
        template = label["EventId"]
        event = parse_line(record)
        if event.get("error"):
            result["errors"] += 1
        matched = (
            not event.get("error")
            and event.get("category") == "auth"
            and event.get("outcome") == "failure"
        )
        expected = template in SINGLE_FAILURE
        verdict = ("t" if matched == expected else "f") + ("p" if matched else "n")
        result[verdict] += 1
        if matched != expected:
            result[verdict + ":" + template] += 1
        if template in SUMMARY:
            result["summaries"] += 1
        if expected and matched and event.get("ip"):
            result["tp_with_ip"] += 1
    return result


if __name__ == "__main__":
    print(evaluate(Path(sys.argv[1])))
