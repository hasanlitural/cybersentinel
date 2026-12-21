"""Run the Beta 6 desktop acceptance exercise with a disposable profile."""

import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAccessible
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from benchmarks.desktop import until
from sentinel.desktop import NAV, Window
from sentinel.dialogs import Import
from sentinel.theme import THEMES


def luminance(color):
    values = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [
        x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in values
    ]
    return sum(a * b for a, b in zip(linear, (0.2126, 0.7152, 0.0722), strict=True))


def run(destination):
    app = QApplication([])
    app.setStyle("Fusion")
    destination.mkdir(exist_ok=True)
    for name, palette in THEMES.items():
        contrast = []
        for foreground in palette[4:6]:
            for background in palette[:3]:
                low, high = sorted(map(luminance, (foreground, background)))
                contrast.append((high + 0.05) / (low + 0.05))
        assert min(contrast) >= 4.5
        for width, height in ((1024, 720), (1366, 768)):
            exercise(app, destination, name, width, height, min(contrast))


def exercise(app, destination, name, width, height, minimum):
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        w = Window(root)
        w.resize(width, height)
        w.show()
        w.colors.setCurrentText(name)
        QTest.qWait(75)

        def capture(label):
            assert app.activeModalWidget() is None
            assert w.grab().save(str(destination / f"{name}-{width}-{label}.png"))

        for key, title in NAV.items():
            w.go(key)
            app.processEvents()
            assert w.heading.text() == title
        w.go("overview")
        capture("empty")
        w.collapse()
        QTest.qWait(45)
        w.collapse()
        until(lambda: w.rail.width() == 210)
        w.motion.setChecked(True)
        w.collapse()
        assert w.rail.width() == 64
        w.command()
        assert w.rail.width() == 210
        dialog = Import(w, [Path("docs/demo.log.sample")], live=True)
        dialog.show()
        dialog.ordered.setFocus()
        QTest.keyClick(dialog.ordered, Qt.Key_Space)
        assert dialog.ordered.isChecked()
        assert QAccessible.queryAccessibleInterface(dialog.ordered).text(
            QAccessible.Text.Name
        )
        dialog.reject()
        assert not w.store.history()
        w.start_import([Path("docs/demo.log.sample")], "Training", "Auto")
        until(lambda: w.busy is None and w.meta.get("events") == 40)
        for key, title in NAV.items():
            w.go(key)
            app.processEvents()
            assert w.heading.text() == title
        w.go("detections")
        hits = w.views["detections"]
        until(lambda: len(hits.model.rows) == 2)
        action = hits.actions["View evidence"]
        action.setFocus()
        QTest.keyClick(action, Qt.Key_Space)
        events = w.views["events"]
        until(lambda: len(events.model.rows) == 5)
        assert [row["id"] for row in events.model.rows] == [33, 34, 35, 36, 37]
        capture("evidence")
        w.store.incident(
            w.meta["id"],
            "Review",
            "New",
            "HIGH",
            "Verify ownership",
            {"evidence": [33, 34, 35, 36, 37]},
        )
        out = root / "case.json"
        w.write_report(out, ["incidents", "events"], False)
        until(lambda: w.busy is None and out.exists())
        report = json.loads(out.read_text())
        assert len(report["events"]) == 40 and len(report["incidents"]) == 1

        def close_error():
            box = app.activeModalWidget()
            if box:
                box.grab().save(str(destination / f"{name}-{width}-failure.png"))
                box.accept()

        timer = QTimer()
        timer.timeout.connect(close_error)
        timer.start(100)
        w.write_report(root / "invalid.txt", ["events"], False)
        until(
            lambda: (
                app.activeModalWidget() is None
                and w.busy is None
                and "ValueError" in w.status.text()
            )
        )
        timer.stop()
        assert (destination / f"{name}-{width}-failure.png").is_file()
        assert not (root / "invalid.txt").exists()
        w.write_report(root / "summary.json", ["events"], True)
        until(lambda: w.busy is None and (root / "summary.json").exists())
        assert list(json.loads((root / "summary.json").read_text())) == ["summary"]
        w.go("help")
        assert "Ctrl+L" in w.views["help"].toPlainText()
        w.go("rules")
        w.rules.search.setText("AUTH-001")
        assert w.rules.model.rowCount() == 1
        w.rules.search.clear()
        for key, action in [
            ("anomalies", "View evidence"),
            ("ips", "Related events"),
            ("incidents", "View evidence"),
            ("techniques", "Detections"),
            ("history", "Open session"),
        ]:
            w.go(key)
            page = w.views[key]
            until(lambda page=page: bool(page.model.rows))
            if key == "techniques":
                page.grid.selectRow(
                    next(i for i, r in enumerate(page.model.rows) if r["detections"])
                )
            item = page.selected()
            page.actions[action].click()
            if key == "history":
                until(lambda: w.key == "overview" and w.overview.isVisible())
                assert w.meta["id"] == item["id"]
            elif key == "techniques":
                until(lambda: w.key == "detections" and bool(hits.model.rows))
                assert all(r["technique"] == item["technique"] for r in hits.model.rows)
            else:
                until(lambda: w.key == "events" and bool(events.model.rows))
                if key == "ips":
                    assert all(r["ip"] == item["ip"] for r in events.model.rows)
                else:
                    assert [r["id"] for r in events.model.rows] == (
                        item.get("evidence") or [item["id"]]
                    )
        w.go("storage")
        w.switch("Blank")
        assert not w.meta and not events.ids and not events.filters
        assert not any(
            page.model.rows
            for page in w.views.values()
            if hasattr(page, "grid") and hasattr(page, "criteria")
        )
        w.switch("Default")
        until(lambda: w.meta.get("events") == 40 and w.overview.isVisible())
        w.close()
        print(name, width, len(NAV), round(minimum, 2), flush=True)


if __name__ == "__main__":
    run(Path(sys.argv[1]))
