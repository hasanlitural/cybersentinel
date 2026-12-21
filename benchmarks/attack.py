"""Verify the local mapping against the pinned MITRE Enterprise STIX bundle."""

import hashlib
import json
import sys
from pathlib import Path

from sentinel.detect import TECHNIQUES

DIGEST = "0d1c347a4d584cf7e11ef46556c33b7689341443bf86299188d46c307274323b"


def verify(path: Path) -> int:
    with path.open("rb") as source:
        data = source.read(45_000_000)
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("Expected the reviewed Enterprise ATT&CK v17.1 bundle")
    seen = set()
    for obj in json.loads(data)["objects"]:
        if (
            obj["type"] != "attack-pattern"
            or obj.get("revoked")
            or obj.get("x_mitre_deprecated")
        ):
            continue
        identifier = obj["external_references"][0].get("external_id")
        if identifier not in TECHNIQUES:
            continue
        tactic, name, _ = TECHNIQUES[identifier]
        phases = {phase["phase_name"] for phase in obj["kill_chain_phases"]}
        if name != obj["name"] or tactic.lower().replace(" ", "-") not in phases:
            raise ValueError(f"Mapping differs for {identifier}")
        seen.add(identifier)
    if seen != TECHNIQUES.keys():
        raise ValueError("Missing or retired ATT&CK mapping")
    return len(seen)


if __name__ == "__main__":
    print(verify(Path(sys.argv[1])))
