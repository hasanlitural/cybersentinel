"""Check every mapped technique with parsed synthetic evidence."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from benchmarks.scenarios import scenarios
from sentinel import detect, service
from sentinel.desktop import Window
from sentinel.rule_ui import read_rules


def test_technique_to_original_records(tmp_path, qtbot):
    window = Window(tmp_path)
    qtbot.addWidget(window)
    window.show()
    rules = read_rules(Path("docs/scheduled-task.yml"), detect.DEFAULTS)
    window.store.revise(rules)
    records = []
    for i, case in enumerate(scenarios()[:44:2], 1):
        for j, row in enumerate(case.rows):
            records.append(
                json.dumps(
                    {
                        "time": (
                            datetime(2025, 7, 4, 10, tzinfo=UTC) + timedelta(seconds=j)
                        ).isoformat(),
                        "ip": f"192.0.2.{i}",
                        "user": "sample",
                        "computer": "lab",
                    }
                    | row
                )
            )
    records.extend(Path("docs/task-events.jsonl").read_text().splitlines())
    log = tmp_path / "panel.jsonl"
    log.write_text("\n".join(records))
    sid = service.analyze(window.store, [log], "Techniques", contamination=0)
    report = window.store.report(sid, ["detections"])
    assert {r["id"] for r in rules if r["technique"]} <= {
        h["rule"] for h in report["detections"]
    }
    window.restore(sid)
    mapping = window.views["techniques"]
    findings = window.views["detections"]
    events = window.views["events"]
    for technique in detect.TECHNIQUES:
        window.go("techniques")
        qtbot.waitUntil(lambda: len(mapping.model.rows) == len(detect.TECHNIQUES))
        index = next(
            i
            for i, row in enumerate(mapping.model.rows)
            if row["technique"] == technique
        )
        mapping.grid.selectRow(index)
        expected = mapping.selected()["detections"]
        assert expected > 0
        mapping.actions["Detections"].click()
        qtbot.waitUntil(
            lambda tech=technique, count=expected: (
                len(findings.model.rows) == count
                and all(h["technique"] == tech for h in findings.model.rows)
            )
        )
        ids = set(findings.selected()["evidence"])
        findings.actions["View evidence"].click()
        qtbot.waitUntil(lambda keys=ids: {r["id"] for r in events.model.rows} == keys)
        for row in events.model.rows:
            assert row["raw"] == records[row["id"] - 1]
