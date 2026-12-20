"""Evaluate source IP extraction on a separately obtained upstream fixture."""

import hashlib
import json
import sys
from collections import Counter
from ipaddress import ip_address
from pathlib import Path

from sentinel.ingest import parse_line

DIGEST = "2a69ff68ee106a0a9123781a83f929ef0bb6cacd57c9eb08fca82924aa949d4d"


def evaluate(path: Path, held_out: bool) -> Counter:
    with path.open("rb") as stream:
        data = stream.read(1024 * 1024)
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("Expected the pinned Fail2ban SSH fixture")
    rows = data.decode().splitlines()
    result = Counter()
    for index, line in enumerate(rows):
        if not line.startswith("# failJSON:"):
            continue
        try:
            label = json.loads(line.split(":", 1)[1])
            address = ip_address(label["host"])
        except (KeyError, ValueError):
            result["excluded"] += 1
            continue
        if (
            label.get("match") is not True
            or index + 1 >= len(rows)
            or not rows[index + 1].strip()
            or rows[index + 1].startswith("#")
        ):
            result["excluded"] += 1
            continue
        # Keep all examples from the same address in the same partition.
        if (hashlib.sha256(address.packed).digest()[0] < 85) != held_out:
            continue
        event = parse_line(rows[index + 1])
        if event.get("error"):
            result["error"] += 1
        elif not event.get("ip"):
            result["missing"] += 1
        elif event["ip"] == str(address):
            result["correct"] += 1
        else:
            result["different"] += 1
    return result


if __name__ == "__main__":
    print(evaluate(Path(sys.argv[1]), "--held-out" in sys.argv))
