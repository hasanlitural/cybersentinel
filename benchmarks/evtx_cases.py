"""Score independently described EVTX exercises. See docs/scenarios.md."""

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel import service
from sentinel.rule_ui import read_rules
from sentinel.store import Store

MANIFEST = Path(__file__).with_suffix(".tsv")


def cases(folder: Path):
    for row in MANIFEST.read_text(encoding="utf8").splitlines():
        name, label, digest, _, _ = row.split("\t")
        path = folder / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size != 69632:
            raise ValueError("Expected one of the pinned local archives")
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("Archive mismatch")
        yield path, label


def compare(folder: Path, reference: dict):
    rule = read_rules(MANIFEST.parents[1] / "docs/scheduled-task.yml", [])[0]
    process = read_rules(MANIFEST.parents[1] / "docs/task-process.yml", [])[0]
    summary = Counter()
    for path, label in cases(folder):
        with TemporaryDirectory() as temp:
            store = Store(Path(temp))
            store.revise([rule, process])
            sid = service.analyze(store, [path], "EVTX fixture", contamination=0)
            result = store.report(sid, ["detections"])
            meta = result["session"]
            hits = result["detections"]
            expected = reference[path.name]
            if (
                meta["events"] != expected["rows"]
                or meta["errors"]
                or meta["truncated"]
                or sum(h["rule"] == rule["id"] for h in hits) != expected["matches"]
                or sum(h["rule"] == process["id"] for h in hits) != expected["process"]
                or any(h["technique"] != "T1053.005" for h in hits)
            ):
                raise ValueError(f"Native event counts differ for {path.name}")
            summary["security", label, bool(expected["matches"])] += 1
            summary["combined", label, bool(hits)] += 1
            print(path.name, label, meta["events"], len(hits))
    return summary


if __name__ == "__main__":
    print(
        compare(Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text("utf-8-sig")))
    )
