import json
from pathlib import Path
from threading import Event

import pytest
from PySide6.QtWidgets import QDialog

from sentinel import dialogs, models, service
from sentinel.desktop import Window
from sentinel.store import Store


def sources(root):
    rows = Path("docs/demo.log.sample").read_text().splitlines()
    failures = root / "gateway.log"
    failures.write_text("\n".join(rows[34:37]))
    success = root / "login.jsonl"
    success.write_text(
        json.dumps(
            {
                "timestamp": "2025-10-14T11:03:00Z",
                "host": "synthetic-gateway.example",
                "user": "example-ops",
                "ip": "203.0.113.78",
                "action": "login",
                "outcome": "success",
            }
        )
    )
    return [success, failures]


def test_ordered_files_desktop(qtbot, tmp_path, monkeypatch):
    w = Window(tmp_path)
    qtbot.addWidget(w)
    w.show()

    def select(form):
        form.ordered.setChecked(True)
        form.uniform.setChecked(True)
        return QDialog.Accepted

    monkeypatch.setattr(dialogs.Import, "exec", select)
    w.preview(sources(tmp_path))
    qtbot.waitUntil(lambda: w.busy is None and w.key == "overview", timeout=10000)
    assert w.meta["correlation_order"] == "UTC"
    assert w.meta["sampling"] == "Uniform"
    hits = w.store.report(w.meta["id"], ["detections"])["detections"]
    hit = next(h for h in hits if h["rule"] == "AUTH-004")
    assert hit["evidence"] == [2, 3, 4, 1]
    assert hit["evidence_sources"] == ["gateway.log", "login.jsonl"]
    assert w.store.page(w.meta["id"], "events")[1][0]["source"] == "login.jsonl"


def test_default_order_and_cancelled_replay(tmp_path):
    paths = sources(tmp_path)
    store = Store(tmp_path)
    sid = service.analyze(store, paths, "Default", contamination=0)
    assert not store.report(sid, ["detections"])["detections"]
    stop = Event()
    with pytest.raises(InterruptedError):
        service.analyze(
            store,
            paths,
            "Stop",
            ordered=True,
            stop=stop,
            progress=lambda m: stop.set() if m.startswith("Correlating") else None,
        )
    assert len(store.history()) == 1


def test_uniform_sample_reaches_later_rows(tmp_path, monkeypatch):
    log = tmp_path / "many.log"
    log.write_text("".join(f"synthetic {i}\n" for i in range(10000)))
    chosen = []

    def capture(rows, tail):
        chosen.append([row["id"] for row in rows])
        return []

    monkeypatch.setattr(models, "analyze", capture)
    store = Store(tmp_path)
    for mode in (False, True, True):
        service.analyze(store, [log], "sample", uniform=mode)
    assert chosen[0] == list(range(1, 5001))
    assert chosen[1] == chosen[2] == sorted(set(chosen[1]))
    assert len(chosen[1]) == 5000 and chosen[1][-1] > 9900


def test_late_write_at_stop_stays_partial(tmp_path):
    log = tmp_path / "sample.log"
    log.write_text("first\n")
    stop = Event()

    def update(message):
        if message.startswith("Monitoring"):
            with log.open("a") as out:
                out.write("late\n")
            stop.set()

    store = Store(tmp_path)
    service.analyze(store, [log], "Live", interval=1, stop=stop, progress=update)
    session = store.history()[0]
    assert session["state"] == "Partial" and session["events"] == 1
    assert "changed" in session["monitor_warning"]
