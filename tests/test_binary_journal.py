"""Native Linux journal behavior, including the generated CI archive."""

import os
from pathlib import Path

import pytest

from sentinel import ingest, service
from sentinel.store import Store


def test_bad_journal_never_falls_through_to_text(tmp_path):
    path = tmp_path / "sample.journal"
    path.write_text("not a journal")
    with pytest.raises(ValueError, match="journal"):
        ingest.preview(path)
    with pytest.raises(ValueError, match="journal"):
        list(ingest.read_events(path))


def test_corrupt_journal_rolls_back(tmp_path):
    path = tmp_path / "bad.journal"
    path.write_bytes(b"LPKSHHRH" + bytes(512))
    store = Store(tmp_path)
    with pytest.raises(ValueError, match="journal"):
        service.analyze(store, [path], "Invalid")
    assert not store.history()


@pytest.mark.skipif(
    not os.getenv("SIFTWARDEN_JOURNAL"), reason="requires generated systemd fixture"
)
def test_systemd_fixture(tmp_path, qtbot):
    from sentinel.desktop import Window

    path = Path(os.environ["SIFTWARDEN_JOURNAL"])
    assert "journal" in ingest.preview(path)
    w = Window(tmp_path)
    qtbot.addWidget(w)
    w.show()
    w.start_import([path], "Archive", "Auto")
    qtbot.waitUntil(lambda: w.busy is None, timeout=15000)
    report = w.store.report(w.meta["id"], ["events", "detections"])
    assert report["session"]["errors"] == 0
    rows = report["events"]
    assert len(rows) == 6
    assert [e["original_time"] for e in rows] == [
        str(1735689600000000 + i * 1000000) for i in range(6)
    ]
    assert all(
        e["host"] == "training" and e["extra"]["__CURSOR"] and e["source"] == path.name
        for e in rows
    )
    # The fixture supplies SYSLOG_IDENTIFIER, which cannot authenticate sshd.
    assert not report["detections"]
