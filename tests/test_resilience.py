"""Exercise live-file boundaries and actual SQLite storage failures."""

import os
import sqlite3
from contextlib import contextmanager
from threading import Event

import pytest

from sentinel.service import Tail, analyze
from sentinel.store import Store


class Step(Event):
    """Each wait marks one completed poll. Drive rotations without sleeping."""

    def __init__(self, callback):
        super().__init__()
        self.callback = callback
        self.tick = 0

    def wait(self, timeout=None):
        self.tick += 1
        self.callback(self)
        if self.tick > 10:
            pytest.fail("Monitoring failed to exit")
        return self.is_set()


def test_rotation_gap_recovers(tmp_path):
    s = Store(tmp_path)
    src = tmp_path / "live"
    src.write_bytes(b"first\n")

    def rotate(clock):
        if clock.tick == 1:
            src.rename(tmp_path / "old")
        elif clock.tick == 2:
            src.write_bytes(b"second\n")
        else:
            clock.set()

    messages = []
    sid = analyze(
        s, [src], "Rotate", interval=1, stop=Step(rotate), progress=messages.append
    )
    assert any("Waiting" in text for text in messages)
    assert [r["raw"] for r in s.page(sid, "events")[1]] == ["first", "second"]
    assert s.history()[0]["state"] == "Stopped"


def test_missing_source_retries_bounded(tmp_path):
    s = Store(tmp_path)
    src = tmp_path / "live"
    src.write_bytes(b"first\n")
    stop = Step(lambda _: src.unlink(missing_ok=True))
    with pytest.raises(FileNotFoundError):
        analyze(s, [src], "Disappeared", interval=1, stop=stop)
    assert stop.tick == 4
    assert s.history()[0]["state"] == "Partial"


def test_failed_live_batch_preserves_only_previous_checkpoint(tmp_path):
    s = Store(tmp_path)
    src = tmp_path / "live"
    src.write_bytes(b"first\n")

    def append(_):
        with src.open("ab") as f:
            f.write(b"second\ninvalid\0\n")

    with pytest.raises(ValueError, match="UTF-8"):
        analyze(s, [src], "Interrupted", interval=1, stop=Step(append))
    saved = s.history()[0]
    assert saved["state"] == "Partial"
    assert saved["events"] == s.page(saved["id"], "events")[0] == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX file flags and FIFO")
@pytest.mark.parametrize("link", [True, False])
def test_file_replaced_at_open(tmp_path, monkeypatch, link):
    src = tmp_path / "live"
    src.write_bytes(b"original\n")
    target = tmp_path / "secret"
    target.write_bytes(b"sensitive\n")
    original = os.open

    def replace(path, flags):
        assert flags & os.O_NONBLOCK and flags & os.O_NOFOLLOW
        src.unlink()
        if link:
            src.symlink_to(target)
        else:
            os.mkfifo(src)
        return original(path, flags)

    monkeypatch.setattr(os, "open", replace)
    with pytest.raises((OSError, ValueError)):
        list(Tail(src).poll())


def test_disk_full_rolls_back_new_session(tmp_path, monkeypatch):
    s = Store(tmp_path)
    src = tmp_path / "input"
    src.write_bytes(b"original\n")
    sid = analyze(s, [src], "Original", contamination=0)
    base = s.connect

    @contextmanager
    def constrained():
        with base() as db:
            pages = db.execute("PRAGMA page_count").fetchone()[0]
            assert db.execute("PRAGMA max_page_count=1").fetchone()[0] == pages
            yield db

    monkeypatch.setattr(s, "connect", constrained)
    src.write_bytes(b"x" * 32768 + b"\n")
    with pytest.raises(sqlite3.OperationalError) as exc:
        analyze(s, [src], "Overflow", contamination=0)
    assert exc.value.sqlite_errorcode == sqlite3.SQLITE_FULL
    assert [item["id"] for item in s.history()] == [sid]
    assert s.page(sid, "events")[1][0]["raw"] == "original"
    with base() as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
