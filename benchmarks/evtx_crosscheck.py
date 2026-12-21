"""Optional independent EVTX decoder for the pinned offline exercise panel."""

import sys
from collections import Counter
from pathlib import Path

from Evtx.Evtx import Evtx

from benchmarks.evtx_cases import MANIFEST, cases
from sentinel.detect import Engine
from sentinel.ingest import windows_record
from sentinel.rule_ui import read_rules


def evaluate(folder):
    rules = [
        read_rules(MANIFEST.parents[1] / "docs" / name, [])[0]
        for name in ("scheduled-task.yml", "task-process.yml")
    ]
    totals = Counter()
    for path, label in cases(folder):
        engine = Engine(rules)
        found = False
        with Evtx(str(path)) as log:
            for index, record in enumerate(log.records(), 1):
                event = windows_record(record.xml())
                event.update(id=index, source=path.name)
                if engine.feed(event):
                    found = True
        totals[label, found] += 1
    return totals


if __name__ == "__main__":
    print(evaluate(Path(sys.argv[1])))
