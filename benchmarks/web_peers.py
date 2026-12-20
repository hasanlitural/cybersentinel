"""Evaluate numeric web error peers, never treating filter matches as incident labels."""

import hashlib
import json
import sys
from collections import Counter
from ipaddress import ip_address
from pathlib import Path

from sentinel.ingest import parse_line

FILES = {
    name: digest
    for digest, name in (
        row.split()
        for row in Path(__file__)
        .with_suffix(".sha256")
        .read_text(encoding="ascii")
        .splitlines()
    )
}


def evaluate(path: Path) -> Counter:
    with path.open("rb") as source:
        data = source.read(1024 * 1024)
    if hashlib.sha256(data).hexdigest() != FILES.get(path.name):
        raise ValueError("Expected a pinned Fail2ban 1.1.0 web fixture")
    lines = data.decode().splitlines()
    counts = Counter()
    for i, line in enumerate(lines):
        if not line.startswith("# failJSON:"):
            continue
        label = json.loads(line.partition(":")[2])
        try:
            expected = str(ip_address(label.get("host") if label["match"] else None))
        except ValueError:
            counts["excluded"] += 1
            continue
        event = parse_line(lines[i + 1])
        if event["error"] or not event["ip"] or event["category"] != "web":
            counts["unresolved"] += 1
        elif event["ip"] == expected:
            counts["correct"] += 1
        else:
            counts["wrong"] += 1
    return counts


if __name__ == "__main__":
    for name in sys.argv[1:]:
        print(Path(name).name, evaluate(Path(name)))
