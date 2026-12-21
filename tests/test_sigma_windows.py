import json
from pathlib import Path

import pytest

from sentinel import backup, detect, ingest, service
from sentinel.rule_ui import RuleDialog, read_rules, write_rules
from sentinel.store import Store

RULE = Path("docs/scheduled-task.yml")
AUDIT = {
    "SourceName": "Microsoft-Windows-Security-Auditing",
    "Channel": "Security",
    "EventID": 4698,
    "TaskName": "Training",
}


def test_scoped_roundtrip(qtbot, tmp_path):
    rules = read_rules(RULE, detect.DEFAULTS)
    dialog = RuleDialog(rules, len(rules) - 1, None)
    qtbot.addWidget(dialog)
    rules = dialog._candidate()
    path = tmp_path / "rules.json"
    write_rules(path, rules)
    store = Store(tmp_path)
    store.revise(read_rules(path))
    log = tmp_path / "tasks.jsonl"
    log.write_text(
        "\n".join(
            json.dumps(AUDIT | delta)
            for delta in (
                {},
                {"Channel": "System"},
                {"EventID": 4702},
                {"SourceName": "other"},
                {"EventID": 100},
                {"Provider": "other"},
            )
        )
    )
    sid = service.analyze(store, [log], "review", contamination=0)
    hits = store.report(sid, ["detections"])["detections"]
    assert [h["evidence"] for h in hits] == [[1], [3]]
    assert all(h["technique"] == "T1053.005" for h in hits)
    snap = tmp_path / "test.swbackup"
    backup.write(store, snap)
    backup.restore(tmp_path, "Recovered", snap)
    assert Store(tmp_path, "Recovered").versions()[0][1] == rules


def test_scoped_filter(tmp_path):
    path = tmp_path / "test.yml"
    path.write_text(
        RULE.read_text().replace(
            "condition: selection",
            "filter:\n    TaskName|startswith: train\n  condition: selection and not filter",
        )
    )
    engine = detect.Engine(read_rules(path, []))
    for name, expected in (("Training", False), ("new", True)):
        event = ingest.parse_line(json.dumps(AUDIT | {"TaskName": name}))
        assert bool(engine.feed(dict(event, id=1))) == expected


@pytest.mark.parametrize(
    "bad",
    [
        "title: duplicate",
        "---\nx: y",
        "extra: &a [*a]",
        "extra: !!str x",
        "extra: " + "[" * 24 + "x" + "]" * 24,
        "extra: *x",
    ],
)
def test_yaml_rejects_unsafe_or_ambiguous_documents(tmp_path, bad):
    path = tmp_path / "bad.yml"
    path.write_text(RULE.read_text() + bad)
    with pytest.raises(ValueError):
        read_rules(path, [])


@pytest.mark.parametrize(
    "old,new",
    [
        ("security", "system"),
        ("EventID", "EventID|re"),
        ("4698", "'*'"),
        ("selection\ntags", "selection or other\ntags"),
        ("attack.t1053.005", "attack.t0000"),
    ],
)
def test_unrepresentable_scope_rejected(tmp_path, old, new):
    path = tmp_path / "unsupported.yml"
    path.write_text(RULE.read_text().replace(old, new))
    with pytest.raises(ValueError):
        read_rules(path, [])


def test_desktop_import_selects_evidence(qtbot, tmp_path, monkeypatch):
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox

    from sentinel.desktop import Window

    w = Window(tmp_path)
    qtbot.addWidget(w)
    w.show()
    w.go("rules")
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_: (str(RULE), ""))

    def approve():
        box = QApplication.activeModalWidget()
        assert "4698" in box.detailedText()
        box.button(QMessageBox.Yes).click()

    QTimer.singleShot(20, approve)
    w.rules._import()
    assert w.store.versions()[0][1][-1]["technique"] == "T1053.005"
    w.ml.setValue(0)
    log = tmp_path / "task.jsonl"
    log.write_text(json.dumps(AUDIT))
    w.start_import([log], "Scheduled task")
    qtbot.waitUntil(lambda: w.busy is None and w.key == "overview", timeout=10000)
    w.go("techniques")
    qtbot.waitUntil(
        lambda: any(
            r["technique"] == "T1053.005" and r["detections"] == 1
            for r in w.views["techniques"].model.rows
        )
    )
    w.go("detections")
    hits = w.views["detections"]
    qtbot.waitUntil(lambda: len(hits.model.rows) == 1)
    hits.actions["View evidence"].click()
    qtbot.waitUntil(lambda: len(w.views["events"].model.rows) == 1)
    assert w.views["events"].model.rows[0]["event_id"] == "4698"
