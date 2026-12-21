"""Exercise two installed versions in a fresh disposable Windows profile."""

import json
import os
import sqlite3
import sys
from pathlib import Path

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from sentinel import __version__, backup, desktop, service, store


def review(stage):
    base = Path(os.environ["LOCALAPPDATA"])
    root = base / "Siftwarden"
    snapshot = base / "snapshot.swbackup"
    evidence = base / "expected.json"
    sections = ["incidents", "detections", "events"]
    assert __version__ == ("1.0.0b7" if stage == "upgrade" else "1.0.0b6")
    assert Path(store.__file__).is_relative_to(Path(sys.executable).parent)
    if stage == "seed":
        assert not any(p.exists() for p in (root, snapshot, evidence))
        case = store.Store(root, "Équipe")
        sid = service.analyze(
            case,
            [Path("docs/demo.log.sample").absolute()],
            "Old sample",
            contamination=0,
        )
        case.incident(
            sid, "Investigation", "New", "HIGH", "note Ω", {"evidence": [33, 34]}
        )
        case.save("search-events", "old query")
        prefs = QSettings(str(root / "window.ini"), QSettings.IniFormat)
        prefs.setValue("workspace", "Équipe")
        prefs.setValue("theme", "Light")
        prefs.sync()
        backup.write(case, snapshot)
        report = case.report(sid, sections)
        assert len(report["events"]) == 40 and len(report["detections"]) == 2
        evidence.write_text(json.dumps(report), encoding="utf-8")
    else:
        source = root / "case-Équipe.sqlite"
        original = (source.read_bytes(), snapshot.read_bytes())
        app = QApplication([])
        w = desktop.Window(desktop.workspace_root(str(root)))
        w.show()
        app.processEvents()
        assert w.store.name == "Équipe" and w.colors.currentText() == "Light"
        assert w.store.preference("search-events", "") == "old query"
        w.close()
        if stage == "upgrade":
            assert sqlite3.sqlite_version == "3.55.0"
            backup.restore(root, "Reopened", snapshot)
        for name in ("Équipe", "Reopened"):
            case = store.Store(root, name)
            assert backup.check(case)
            assert case.report(1, sections) == json.loads(evidence.read_text("utf-8"))
        assert (source.read_bytes(), snapshot.read_bytes()) == original
    print(stage, __version__, sqlite3.sqlite_version, "verified")


if __name__ == "__main__":
    review(sys.argv[1])
