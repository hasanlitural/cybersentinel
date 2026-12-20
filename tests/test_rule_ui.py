from pathlib import Path

import pytest
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QDialogButtonBox, QMessageBox

from sentinel import detect
from sentinel.rule_ui import (
    MAX_IMPORT,
    RuleDialog,
    RuleManager,
    read_rules,
    write_rules,
)


@pytest.fixture
def manager(qtbot):
    view = RuleManager()
    qtbot.addWidget(view)
    view.resize(760, 490)
    view.show()
    return view


def test_search_category_and_restore(qtbot, manager):
    manager.search.setText("auth-001")
    assert manager.model.rowCount() == 1
    assert "Threshold" in manager.description.toPlainText()
    manager.search.clear()
    manager.category.setCurrentText("Authentication")
    for row in range(manager.model.rowCount()):
        manager.table.selectRow(row)
        assert manager.description.toPlainText().startswith("Authentication")
    manager.search.setText("no.such.rule")
    assert not manager.edit.isEnabled()
    manager.search.clear()
    manager.set_versions([("Current", []), ("Original", detect.DEFAULTS)])
    assert manager.model.rowCount() == 0
    manager.history.setCurrentIndex(1)
    assert not manager.new_rule.isEnabled()
    assert not manager.edit.isEnabled()
    assert manager.restore.isEnabled()

    def confirm():
        modal = QApplication.activeModalWidget()
        modal.button(QMessageBox.StandardButton.Yes).click()

    with qtbot.waitSignal(manager.save) as saved:
        QTimer.singleShot(0, confirm)
        manager.restore.click()
    assert saved.args == [detect.DEFAULTS]


def test_edit_increments_version_without_mutating_original(qtbot, manager):
    manager.search.setText("auth-001")

    def edit():
        modal = QApplication.activeModalWidget()
        modal.enabled.setChecked(False)
        modal.severity.setCurrentText("LOW")
        modal.threshold.setValue(2)
        modal.seconds.setValue(90)
        modal.ignored.setText("192.0.2.1, ::1")
        modal.findChild(QDialogButtonBox).button(
            QDialogButtonBox.StandardButton.Save
        ).click()

    with qtbot.waitSignal(manager.save) as saved:
        QTimer.singleShot(0, edit)
        manager.edit.click()
    before = next(r for r in detect.DEFAULTS if r["id"] == "AUTH-001")
    after = next(r for r in saved.args[0] if r["id"] == "AUTH-001")
    assert before["enabled"]
    assert after == dict(
        before,
        enabled=False,
        severity="LOW",
        threshold=2,
        seconds=90,
        ignore_ips=["192.0.2.1", "::1"],
        version=before.get("version", 1) + 1,
    )


def test_validate_and_try_unsaved_literal(manager):
    dialog = RuleDialog(manager.rules, None, manager)
    dialog._accept()
    assert dialog.error.text()
    assert not dialog.result_rules
    for key, value in {
        "id": "LOCAL-02",
        "name": "Queue error",
        "category": "Local",
        "description": "Queue was full",
        "contains": "[FULL]",
    }.items():
        dialog.fields[key].setText(value)
    dialog.samples.setPlainText("ordinary text\nQueue [full]")
    dialog._test()
    assert "Matches: 1" in dialog.output.toPlainText()
    assert "Lines [2]" in dialog.output.toPlainText()
    dialog.samples.setPlainText("x\n" * 101)
    dialog._test()
    assert not dialog.output.toPlainText()
    assert dialog.error.text()
    dialog.reject()
    assert manager.rules == detect.DEFAULTS


def test_rule_round_trip(tmp_path: Path):
    path = tmp_path / "rules.json"
    write_rules(path, detect.DEFAULTS)
    assert read_rules(path) == detect.DEFAULTS
    with pytest.raises(ValueError):
        write_rules(path, [{"regex": "arbitrary condition"}])
    assert read_rules(path) == detect.DEFAULTS


@pytest.mark.parametrize(
    "bad", [b'[{"id":1,"id":2}]', b'{"script":"x"}', b"[" * 20000, b"\x80"]
)
def test_invalid_import(tmp_path: Path, bad: bytes):
    path = tmp_path / "rules.json"
    path.write_bytes(bad)
    with pytest.raises(ValueError):
        read_rules(path)


def test_oversize_import(tmp_path: Path):
    path = tmp_path / "rules.json"
    path.write_bytes(b"[]" + b" " * MAX_IMPORT)
    with pytest.raises(ValueError):
        read_rules(path)


def test_no_revision_for_an_unchanged_rule(manager):
    dialog = RuleDialog(manager.rules, 0, manager)
    dialog._accept()
    assert not dialog.result_rules
    assert "No changes" in dialog.error.text()


def test_try_builtin_with_allowlist(manager):
    ix = next(i for i, rule in enumerate(manager.rules) if rule["id"] == "AUTH-001")
    dialog = RuleDialog(manager.rules, ix, manager)
    dialog.threshold.setValue(2)
    dialog.samples.setPlainText(
        "2025-02-02T12:00:00Z 192.0.2.1 failed user\n2025-02-02T12:00:01Z 192.0.2.1 failed user"
    )
    dialog._test()
    assert "Lines [1, 2]" in dialog.output.toPlainText()
    dialog.ignored.setText("192.0.2.1")
    dialog._test()
    assert "Matches: 0" in dialog.output.toPlainText()


def test_keyword_import_preserves_active_rules_and_rejects_duplicates():
    path = Path("docs/sigma-keyword.json")
    combined = read_rules(path, detect.DEFAULTS)
    assert combined[:-1] == detect.DEFAULTS
    keyword = combined[-1]
    assert keyword["severity"] == "LOW"
    engine = detect.Engine([keyword])
    assert engine.feed({"id": 1, "raw": "FAILED PASSWORD FOR test"})[0]["evidence"] == [
        1
    ]
    assert not engine.feed({"id": 2, "raw": "successful login"})
    with pytest.raises(ValueError):
        read_rules(path, combined)


@pytest.mark.parametrize(
    "change",
    [
        {"logsource": {"product": "windows"}},
        {"level": "urgent"},
        {"detection": {"keywords": ["word*"], "condition": "keywords"}},
        {"detection": {"keywords": ["x", "y"], "condition": "keywords"}},
        {"detection": {"keywords": ["x"], "condition": "not keywords"}},
        {"detection": {"keywords": ["x"], "condition": "keywords", "filter": {}}},
        {"detection": None},
        {"id": "other"},
        {"fields": ["name"]},
    ],
)
def test_reject_lossy_sigma_import(tmp_path, change):
    import json

    data = json.loads(Path("docs/sigma-keyword.json").read_text())
    path = tmp_path / "input.json"
    path.write_text(json.dumps(data | change))
    with pytest.raises(ValueError):
        read_rules(path, detect.DEFAULTS)
