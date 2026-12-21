"""Compare the installed desktop rule path with pySigma in a separate test environment."""

import json
import sqlite3
import sys
from importlib.metadata import version
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

RULE = Path("docs/scheduled-task.yml")
NAMES = (None, "TRAINING", "train", "retrain", "Other")
ROWS = list(product((4698, 4702, 4699, 1), NAMES))


def reference():
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection

    assert version("pysigma") == "2.5.0"
    assert version("pysigma-backend-sqlite") == "2.3.0"
    with sqlite3.connect(":memory:") as db:
        db.execute("CREATE TABLE logs(id INTEGER, EventID INTEGER, TaskName TEXT)")
        db.executemany(
            "INSERT INTO logs VALUES(?,?,?)",
            [(i, *row) for i, row in enumerate(ROWS, 1)],
        )
        db.execute("PRAGMA query_only=ON")
        for doc in rules():
            (query,) = sqliteBackend().convert(SigmaCollection.from_yaml(doc))
            print(json.dumps(sorted(row[0] for row in db.execute(query))))


def rules():
    doc = RULE.read_text()
    yield doc
    yield doc.replace(
        "condition: selection",
        "filter:\n    TaskName|startswith: train\n  condition: selection and not filter",
    )


def compare():
    from sentinel import detect, service
    from sentinel.rule_ui import read_rules
    from sentinel.store import Store

    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        log = root / "audit.jsonl"
        data = []
        for code, name in ROWS:
            event = {
                "SourceName": "Microsoft-Windows-Security-Auditing",
                "Channel": "Security",
                "EventID": code,
            }
            if name is not None:
                event["TaskName"] = name
            data.append(json.dumps(event))
        log.write_text("\n".join(data))
        store = Store(root)
        for doc in rules():
            path = root / "rule.yml"
            path.write_text(doc)
            store.revise(read_rules(path, detect.DEFAULTS))
            sid = service.analyze(store, [log], "comparison", contamination=0)
            actual = sorted(
                h["evidence"][0]
                for h in store.report(sid, ["detections"])["detections"]
            )
            expected = json.loads(input())
            print("rows", len(data), "reference", expected, "desktop", actual)
            assert actual == expected


if __name__ == "__main__":
    if sys.argv[1:] == ["--reference"]:
        reference()
    else:
        compare()
