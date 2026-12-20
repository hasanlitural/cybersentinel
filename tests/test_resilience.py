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


def test_multi_file_monitor_continues_during_rotation(tmp_path):
    case = Store(tmp_path)
    a, b = tmp_path / "a.log", tmp_path / "b.log"
    a.write_bytes(b"first\n")
    b.write_bytes(b"second\n")

    def rotate(clock):
        if clock.tick == 1:
            a.rename(tmp_path / "old")
            with b.open("ab") as stream:
                stream.write(b"third\n")
        elif clock.tick == 2:
            a.write_bytes(b"fourth\n")
        else:
            clock.set()

    sid = analyze(case, [a, b], "Concurrent", interval=1, stop=Step(rotate))
    assert [(row["source"], row["raw"]) for row in case.page(sid, "events")[1]] == [
        ("a.log", "first"),
        ("b.log", "second"),
        ("b.log", "third"),
        ("a.log", "fourth"),
    ]


def test_directory_discovery_is_bounded_and_shallow(tmp_path):
    case = Store(tmp_path)
    folder = tmp_path / "input"
    folder.mkdir()
    (folder / "nested").mkdir()
    (folder / "nested" / "hidden.log").write_bytes(b"hidden\n")
    (folder / "hidden.txt").write_bytes(b"hidden\n")
    (folder / "start.log").write_bytes(b"one\n")

    def add_file(clock):
        if clock.tick == 1:
            (folder / "new.log").write_bytes(b"two\n")
        else:
            clock.set()

    sid = analyze(
        case, [folder], "Folder", interval=1, directory=True, stop=Step(add_file)
    )
    assert [r["raw"] for r in case.page(sid, "events")[1]] == ["one", "two"]
    assert case.history()[0]["sources"] == ["start.log", "new.log"]
    for i in range(31):
        (folder / f"{i}.log").touch()
    with pytest.raises(ValueError, match="32"):
        analyze(
            case,
            [folder],
            "Too many",
            directory=True,
            interval=1,
            stop=Step(lambda c: c.set()),
        )


def test_live_duplicate_basename_fails_closed(tmp_path):
    case = Store(tmp_path)
    src = tmp_path / "x.log"
    src.touch()
    with pytest.raises(ValueError, match="distinct"):
        analyze(case, [src, src], "Alias", interval=1, stop=Step(lambda c: c.set()))


def test_directory_scope_requires_opt_in(tmp_path):
    case = Store(tmp_path)
    folder = tmp_path / "logs"
    folder.mkdir()
    with pytest.raises(ValueError, match="regular"):
        analyze(case, [folder], "Denied", interval=1, stop=Step(lambda c: c.set()))
    original = folder / "input.log"
    original.write_bytes(b"training\n")
    os.link(original, folder / "alias.log")
    with pytest.raises(ValueError, match="regular"):
        analyze(
            case,
            [folder],
            "Linked",
            directory=True,
            interval=1,
            stop=Step(lambda c: c.set()),
        )
    assert not case.history()


@pytest.mark.parametrize("action", ["stop", "rotate", "drain"])
def test_known_unread_data_does_not_look_complete(tmp_path, action):
    case = Store(tmp_path)
    path = tmp_path / "queue.log"
    path.write_bytes(b"record\n" * 501)
    messages = []

    def advance(clock):
        if action == "stop" or clock.tick == 2:
            clock.set()
        elif action == "rotate":
            path.rename(tmp_path / "old")
            path.write_bytes(b"replacement\n")

    analyze(
        case, [path], "Queue", interval=1, stop=Step(advance), progress=messages.append
    )
    saved = Store(tmp_path).history()[0]
    assert saved["events"] == (500 if action == "stop" else 501)
    assert saved["state"] == ("Stopped" if action == "drain" else "Partial")
    assert "unread" in messages[0].lower()
    if action == "rotate":
        assert "rotation" in saved["monitor_warning"].lower()
    elif action == "stop":
        assert "unread" in saved["monitor_warning"].lower()
    else:
        assert not saved.get("monitor_warning")


def test_partial_tail_clears_only_after_newline(tmp_path):
    case = Store(tmp_path)
    path = tmp_path / "partial.log"
    path.write_bytes(b"first\nunfinished")
    messages = []

    def advance(clock):
        if clock.tick == 1:
            with path.open("ab") as stream:
                stream.write(b"\n")
        else:
            clock.set()

    analyze(
        case, [path], "Line", interval=1, stop=Step(advance), progress=messages.append
    )
    assert "unread" in messages[0] and "unread" not in messages[1]
    assert case.history()[0]["state"] == "Stopped"
    assert case.history()[0]["events"] == 2
