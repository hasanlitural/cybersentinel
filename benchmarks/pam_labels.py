"""Measure PAM failure recognition against immutable third-party filter labels."""

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

from sentinel.ingest import parse_line

DIGEST = "cf121991bf6df6bd14b8015c21db024593058cef404bbee5facfee6ebe1cef72"


def evaluate(path: Path) -> Counter:
    with path.open("rb") as source:
        data = source.read(1024 * 1024)
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("Expected Fail2ban 1.1.0 pam-generic fixture")
    lines = data.decode().splitlines()
    counts = Counter()
    for index, annotation in enumerate(lines):
        if not annotation.startswith("# failJSON:"):
            continue
        label = json.loads(annotation.partition(":")[2])
        event = parse_line(lines[index + 1])
        predicted = (
            not event.get("error")
            and event.get("category") == "auth"
            and event.get("outcome") == "failure"
            and bool(event.get("ip"))
        )
        counts[
            ("t" if predicted == label["match"] else "f") + ("p" if predicted else "n")
        ] += 1
        if label["match"] and event.get("ip") == label["host"]:
            counts["exact_source"] += 1
    return counts


if __name__ == "__main__":
    print(evaluate(Path(sys.argv[1])))
