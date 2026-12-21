"""Compare frozen Dovecot filter annotations with desktop failure evidence."""

import hashlib
import json
import sys
from collections import Counter
from ipaddress import ip_address
from pathlib import Path

from sentinel.ingest import parse_line

DIGEST = "eefaeb757c1bd584f436e25332e1c8f89cf4017d067930ca00a9c96ccfabc1a8"


def evaluate(path):
    with path.open("rb") as stream:
        data = stream.read(1024 * 1024)
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("Unexpected Dovecot fixture")
    lines = data.decode().splitlines()
    groups = {"development": Counter(), "later": Counter()}
    for i, line in enumerate(lines):
        if not line.startswith("# failJSON:"):
            continue
        result = groups["development" if i < len(lines) // 2 else "later"]
        try:
            label = json.loads(line.split(":", 1)[1])
            expected = label["match"]
            peer = str(ip_address(label["host"])) if expected else None
            raw = lines[i + 1]
            if not raw or raw.startswith("#") or type(expected) is not bool:
                raise ValueError
        except (IndexError, KeyError, ValueError):
            result["excluded"] += 1
            continue
        event = parse_line(raw)
        flag = bool(
            not event["error"]
            and event["category"] == "auth"
            and event["outcome"] == "failure"
        )
        result[("t" if flag == expected else "f") + ("p" if flag else "n")] += 1
        if flag and expected:
            result[
                "correct_peer"
                if event.get("ip") == peer
                else "incorrect_or_unknown_peer"
            ] += 1
    return groups


if __name__ == "__main__":
    print(evaluate(Path(sys.argv[1])))
