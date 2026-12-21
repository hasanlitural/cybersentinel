import json
from pathlib import Path

import pytest
from PySide6.QtCore import QMimeData, QPoint, QPointF, Qt, QTimer, QUrl
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox

from sentinel.desktop import NAV, Window
from sentinel.dialogs import Import, Incident, Report

DEMO = Path("docs/demo.log.sample").absolute()


@pytest.fixture
def window(qtbot, tmp_path):
    w = Window(tmp_path)
    qtbot.addWidget(w)
    w.show()
    return w


def check_modal(kind, change):
    def fill():
        modal = QApplication.activeModalWidget()
        assert isinstance(modal, kind)
        change(modal)
        modal.accept()

    QTimer.singleShot(30, fill)


def test_investigate(qtbot, window, tmp_path, monkeypatch):
    w = window
    monkeypatch.setattr(QFileDialog, "getOpenFileNames", lambda *_: ([str(DEMO)], ""))
    check_modal(Import, lambda d: d.name.setText("Sample"))
    w.import_btn.click()
    qtbot.waitUntil(
        lambda: w.overview.isVisible() and bool(w.overview.model.rows), timeout=20000
    )
    assert w.meta["events"] == 40 and w.meta["detections"] == 2
    assert w.meta["anomalies"] == 3
    w.overview.metrics["detections"].click()
    hits = w.views["detections"]
    qtbot.waitUntil(lambda: len(hits.model.rows) == 2)
    hits.actions["View evidence"].click()
    events = w.views["events"]
    qtbot.waitUntil(lambda: len(events.model.rows) == 5)
    assert [r["id"] for r in events.model.rows] == [33, 34, 35, 36, 37]
    assert "raw" in events.details.toPlainText()
    w.go("detections")
    check_modal(Incident, lambda d: d.note.setPlainText("Investigate sign-in"))
    hits.actions["Create incident"].click()
    case = w.views["incidents"]
    qtbot.waitUntil(lambda: bool(case.model.rows))
    assert case.selected()["status"] == "New"
    check_modal(Incident, lambda d: d.state.setCurrentText("Resolved"))
    case.actions["Update incident"].click()
    qtbot.waitUntil(lambda: case.selected().get("status") == "Resolved")
    for key, count in [("ips", 1), ("techniques", 13), ("anomalies", 3)]:
        w.go(key)
        qtbot.waitUntil(
            lambda key=key, count=count: len(w.views[key].model.rows) >= count
        )
    out = tmp_path / "case.json"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *_: (str(out), ""))

    def select(form):
        form.kind.setCurrentText("JSON")
        form.redact.setChecked(False)

    check_modal(Report, select)
    w.export_report()
    qtbot.waitUntil(lambda: w.key == "exports" and bool(w.views["exports"].model.rows))
    assert (
        json.loads(out.read_text())["incidents"][0]["timeline"][0]["note"]
        == "Investigate sign-in"
    )
    w.switch("Second")
    assert not w.meta and not w.views["events"].model.rows
    w.switch("Default")
    assert w.meta["name"] == "Sample"


@pytest.mark.parametrize("name", ["Light", "Dark", "AMOLED"])
def test_layout(qtbot, window, name):
    w = window
    w.colors.setCurrentText(name)
    w.motion.setChecked(True)
    w.toggle.click()
    assert w.rail.width() == 64
    w.command()
    w.jump.setText("report")
    w.first_view()
    assert w.key == "exports"
    for width, height in [(1024, 720), (1366, 768)]:
        w.resize(width, height)
        for key in NAV:
            w.go(key)
            assert w.stack.currentWidget().isVisible()
        assert w.width() <= width
    assert w.views["events"].grid.accessibleName()
    assert not w.grab().isNull()


def test_drop_and_cancel(qtbot, window):
    w = window
    w.ml.setValue(0)
    data = QMimeData()
    data.setUrls([QUrl.fromLocalFile(str(DEMO))])
    args = (Qt.CopyAction, data, Qt.LeftButton, Qt.NoModifier)
    enter = QDragEnterEvent(QPoint(10, 10), *args)
    w.dragEnterEvent(enter)
    assert enter.isAccepted()
    check_modal(Import, lambda _: None)
    w.dropEvent(QDropEvent(QPointF(10, 10), *args))
    qtbot.waitUntil(lambda: bool(w.meta))
    w.start_import([DEMO] * 20, "Cancelled")
    w.stop_btn.click()
    qtbot.waitUntil(lambda: w.busy is None)
    assert w.status.text() == "Cancelled" and len(w.store.history()) == 1
    w.start_import([DEMO], "Watch", interval=1)
    qtbot.waitUntil(lambda: "Monitoring" in w.status.text())
    w.stop_btn.click()
    qtbot.waitUntil(lambda: w.busy is None)
    assert w.meta["state"] == "Stopped" and w.meta["events"] == 40


def test_error_and_recovery(qtbot, window, tmp_path):
    w = window
    check_modal(QMessageBox, lambda box: None)
    w.preview([tmp_path / "missing"])
    assert "Error" in w.status.text()
    w.ml.setValue(0)
    w.start_import([DEMO], "Retry")
    qtbot.waitUntil(lambda: bool(w.meta))
    w.go("events")
    view = w.views["events"]
    view.search.setText("example-ops")
    view.trigger("Save search")
    view.search.clear()
    view.trigger("Recall")
    assert view.search.text() == "example-ops"
    qtbot.waitUntil(lambda: len(view.model.rows) == 14, timeout=2500)


def test_close_while_processing(qtbot, window):
    window.ml.setValue(0)
    window.start_import([DEMO] * 25, "Pending")
    window.close()
    qtbot.waitUntil(lambda: not window.isVisible())
    assert not window.store.history()


def test_sidebar_animation_and_persistence(window, qtbot, tmp_path):
    window.collapse()
    qtbot.waitUntil(lambda: window.rail.width() == 64)
    window.colors.setCurrentText("AMOLED")
    window.compact.click()
    window.ml.setValue(0)
    window.close()
    other = Window(tmp_path)
    qtbot.addWidget(other)
    assert other.colors.currentText() == "AMOLED"
    assert other.compact.isChecked()
    assert other.ml.value() == 0 and other.rail.width() == 64


def test_large_text_keeps_rule_actions_accessible(window, qtbot):
    window.rules.setStyleSheet("QPushButton, QComboBox { font-size: 22pt; }")
    window.resize(1024, 720)
    window.go("rules")
    viewport = window.stack.currentWidget()
    qtbot.waitUntil(lambda: viewport.horizontalScrollBar().maximum() > 0)
    assert window.width() <= 1024
    viewport.ensureWidgetVisible(window.rules.new_rule)
    end = window.rules.new_rule.mapTo(
        viewport.viewport(), window.rules.new_rule.rect().center()
    )
    assert viewport.viewport().rect().contains(end)
    window.go("events")
    window.find()
    assert window.views["events"].search.hasFocus()


def test_keyboard_time_filter(qtbot, window):
    window.ml.setValue(0)
    window.start_import([DEMO], "Accessible timeline")
    overview = window.overview
    qtbot.waitUntil(lambda: overview.isVisible() and overview.period.count() == 24)
    assert "Hourly" in overview.chart.accessibleName()
    overview.period.setFocus()
    overview.period.setCurrentIndex(7)
    qtbot.keyClick(overview.period, Qt.Key_Down)
    view = window.views["events"]
    qtbot.waitUntil(lambda: view.isVisible() and bool(view.model.rows))
    assert all(e["time"].startswith("2025-10-14T08") for e in view.model.rows)


def test_accessible_context_follows_workspace_and_sidebar(window, qtbot):
    from PySide6.QtGui import QAccessible

    def spoken(widget):
        return QAccessible.queryAccessibleInterface(widget).text(QAccessible.Text.Name)

    assert "Default" in spoken(window.workspace)
    assert "Collapse" in spoken(window.toggle)
    window.motion.setChecked(True)
    window.toggle.setFocus()
    qtbot.keyClick(window.toggle, Qt.Key_Space)
    assert window.rail.width() == 64 and "Expand" in spoken(window.toggle)
    qtbot.keyClick(window.toggle, Qt.Key_Space)
    assert window.rail.width() == 210 and "Collapse" in spoken(window.toggle)
    name = "Investigation with a long name"
    window.switch(name)
    assert name in spoken(window.workspace)


def test_folder_monitor_confirmation_and_stop(window, qtbot, tmp_path, monkeypatch):
    folder = tmp_path / "sample logs"
    folder.mkdir()
    (folder / "source.log").write_text("synthetic event\n")
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *_: str(folder))
    window.go("live")
    check_modal(Import, lambda dialog: dialog.interval.setValue(1))
    window.choose_folder()
    qtbot.waitUntil(lambda: "Monitoring" in window.status.text())
    window.stop_btn.click()
    qtbot.waitUntil(lambda: window.busy is None)
    assert window.meta["sources"] == ["source.log"]
    assert window.meta["events"] == 1


def test_offline_indicator_result(qtbot, window, tmp_path, monkeypatch):
    path = tmp_path / "list.txt"
    path.write_text("192.0.2.0/24\n")
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_: (str(path), ""))
    messages = []

    def capture(box):
        messages.append(box.text())
        return QMessageBox.Ok

    monkeypatch.setattr(QMessageBox, "exec", capture)
    window.action("ips", "Check list…", {"ip": "192.0.2.7"})
    qtbot.waitUntil(lambda: bool(messages))
    assert "Matched 192.0.2.0/24" in messages[0]
    assert "192.0.2.7" in messages[0]
    assert all("192.0.2.7" not in text for text in window.notices)


def test_runtime_information_is_selectable_and_private(window, tmp_path):
    import ssl
    import sys

    from PySide6.QtCore import qVersion
    from PySide6.QtGui import QAccessible

    window.go("settings")
    text = window.runtime.text()
    assert "Siftwarden 1.0 Beta 7" in text
    assert ssl.OPENSSL_VERSION in text and qVersion() in text
    assert sys.version.split()[0] in text and str(tmp_path) not in text
    assert window.runtime.textInteractionFlags() & Qt.TextSelectableByKeyboard
    assert window.runtime.focusPolicy() & Qt.TabFocus
    assert "Runtime" in QAccessible.queryAccessibleInterface(window.runtime).text(
        QAccessible.Text.Name
    )
    assert "LGPL" in text


def test_stopping_behind_announces_partial_without_source(
    qtbot, window, tmp_path, monkeypatch
):
    from PySide6.QtGui import QAccessible

    source = tmp_path / "private-source.log"
    source.write_bytes(b"sample\n" * 501)
    announced = []
    monkeypatch.setattr(
        QAccessible,
        "updateAccessibility",
        lambda event: announced.append(event.message()),
    )
    window.start_import([source], "private identity", interval=60)
    qtbot.waitUntil(lambda: "Monitoring" in window.status.text(), timeout=10000)
    window.stop_btn.click()
    qtbot.waitUntil(lambda: window.busy is None, timeout=10000)
    assert window.meta["state"] == "Partial"
    assert "unread" in window.status.text()
    assert len(announced) == 1 and "Partial" in announced[0]
    assert "private" not in announced[0] and str(tmp_path) not in announced[0]


def test_history_retains_warning_after_reopen(qtbot, tmp_path):
    from sentinel.store import Store

    store = Store(tmp_path)
    with store.connect() as db:
        for item in (
            {"name": "Legacy", "state": "Partial"},
            {"name": "Drained", "state": "Stopped"},
            {"name": "Gap", "state": "Partial", "monitor_warning": "5 unread bytes"},
        ):
            db.execute("INSERT INTO sessions(meta) VALUES(?)", (json.dumps(item),))
    # Reopen through the history model without restoring a synthetic incomplete case.
    from sentinel.widgets import Explorer

    view = Explorer("history")
    qtbot.addWidget(view)
    view.show()
    rows = Store(tmp_path).history()
    view.setrows(len(rows), rows)
    col = view.model.fields.index("state")
    view.grid.setCurrentIndex(view.model.index(0, col))
    view.grid.setFocus()
    assert view.grid.currentIndex().data(Qt.DisplayRole) == "Partial"
    assert "5 unread bytes" in view.grid.currentIndex().data(Qt.AccessibleTextRole)
    assert view.details.toPlainText().startswith("Partial")
    assert "5 unread bytes" in view.details.accessibleDescription()
    for state in ("Stopped", "Partial"):
        qtbot.keyClick(view.grid, Qt.Key_Down)
        assert view.grid.currentIndex().data(Qt.AccessibleTextRole) == state
        assert "unread" not in view.details.toPlainText()
        assert "unread" not in view.details.accessibleDescription()


def test_keyboard_reaches_evidence_without_changing_selection(qtbot, window):
    w = window
    w.ml.setValue(0)
    w.start_import([DEMO], "Training")
    qtbot.waitUntil(lambda: w.key == "overview" and w.busy is None, timeout=20000)
    w.go("detections")
    view = w.views["detections"]
    qtbot.waitUntil(lambda: len(view.model.rows) == 2)
    w.activateWindow()
    view.grid.setFocus()
    qtbot.waitUntil(view.grid.hasFocus)
    qtbot.keyClick(view.grid, Qt.Key_Down)
    assert view.grid.currentIndex().row() == 1
    expected = view.selected()["evidence"]
    qtbot.keyClick(view.grid, Qt.Key_Tab)
    assert view.details.hasFocus()
    qtbot.keyClick(view.details, Qt.Key_Backtab)
    assert view.grid.hasFocus()
    assert view.grid.currentIndex().row() == 1
    qtbot.keyClick(view.grid, Qt.Key_Tab)
    qtbot.keyClick(view.details, Qt.Key_Tab)
    target = view.actions["View evidence"]
    assert target.hasFocus()
    qtbot.keyClick(target, Qt.Key_Space)
    events = w.views["events"]
    qtbot.waitUntil(lambda: w.key == "events" and bool(events.model.rows))
    assert [row["id"] for row in events.model.rows] == expected


def test_keyboard_leaves_multiline_note_and_rule_table(qtbot, window):
    window.go("rules")
    assert not window.rules.table.tabKeyNavigation()
    assert window.rules.description.tabChangesFocus()
    dialog = Incident(window, {})
    qtbot.addWidget(dialog)
    dialog.show()
    dialog.activateWindow()
    dialog.note.setFocus()
    qtbot.waitUntil(dialog.note.hasFocus)
    qtbot.keyClicks(dialog.note, "Keep evidence")
    qtbot.keyClick(dialog.note, Qt.Key_Tab)
    assert not dialog.note.hasFocus()
    assert dialog.note.toPlainText() == "Keep evidence"


@pytest.mark.parametrize("theme", ["Dark", "Light", "AMOLED"])
def test_reduce_motion_after_transition(window, qtbot, theme):
    window.colors.setCurrentText(theme)
    assert not window.windowIcon().isNull()
    assert window.brand.text() == "Siftwarden"
    window.collapse()
    qtbot.waitUntil(lambda: window.rail.width() == 64, timeout=2000)
    window.motion.setChecked(True)
    window.collapse()
    assert window.rail.width() == 210
    qtbot.wait(25)
    window.collapse()
    assert window.rail.width() == 64
    assert window.toggle.accessibleName().startswith("Expand")
    window.command()
    assert window.rail.width() == 210
    qtbot.waitUntil(window.jump.hasFocus)


@pytest.mark.parametrize("theme", ["Dark", "Light", "AMOLED"])
def test_keyboard_investigation(qtbot, window, theme):
    w = window
    w.colors.setCurrentText(theme)
    w.activateWindow()
    w.start_import([DEMO], "Keyboard", "Auto")
    qtbot.waitUntil(
        lambda: w.busy is None and w.meta.get("events") == 40, timeout=20000
    )
    qtbot.keyClick(w, Qt.Key_K, Qt.ControlModifier)
    qtbot.waitUntil(w.jump.hasFocus)
    qtbot.keyClicks(w.jump, "Threat detection")
    qtbot.keyClick(w.jump, Qt.Key_Return)
    hits = w.views["detections"]
    qtbot.waitUntil(lambda: len(hits.model.rows) == 2)
    qtbot.keyClick(w.nav, Qt.Key_L, Qt.ControlModifier)
    assert hits.grid.hasFocus()
    qtbot.keyClick(hits.grid, Qt.Key_Return)
    events = w.views["events"]
    qtbot.waitUntil(lambda: len(events.model.rows) == 5)
    assert events.grid.hasFocus()
    assert [r["id"] for r in events.model.rows] == [33, 34, 35, 36, 37]
    w.go("rules")
    qtbot.keyClick(w, Qt.Key_F, Qt.ControlModifier)
    assert w.rules.search.hasFocus()
    qtbot.keyClick(w.rules.search, Qt.Key_L, Qt.ControlModifier)
    assert w.rules.table.hasFocus()


def test_previous_evidence_is_not_actionable_during_drill(qtbot, window, monkeypatch):
    w = window
    w.start_import([DEMO], "Prior evidence", "Auto")
    qtbot.waitUntil(
        lambda: w.busy is None and w.meta.get("events") == 40, timeout=20000
    )
    events = w.views["events"]
    w.drill("events", {"ids": [33]})
    qtbot.waitUntil(lambda: events.selected().get("id") == 33)
    w.go("detections")
    pending = []
    monkeypatch.setattr(w, "read", lambda work, done: pending.append((work, done)))
    w.drill("events", {"ids": [34]})
    assert not events.selected() and not events.actions["Create incident"].isEnabled()
    assert not events.details.toPlainText()
    work, done = pending.pop()
    done(work())
    assert events.selected()["id"] == 34
    assert events.actions["Create incident"].isEnabled()
