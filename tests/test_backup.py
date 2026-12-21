import os
from hashlib import sha256
from pathlib import Path

import pytest

from sentinel import backup, detect
from sentinel.service import analyze
from sentinel.store import Store, add, encode


@pytest.fixture
def source(tmp_path: Path) -> Store:
    case = Store(tmp_path)
    case.revise(detect.DEFAULTS[:1])
    case.save("search-events", "operator's text")
    sid = analyze(case, [Path("docs/demo.log.sample")], "Demo", contamination=0)
    case.incident(sid, "Review", "New", "LOW", "Follow up", {"evidence": [1]})
    with case.connect() as db:
        add(
            db,
            sid,
            "exports",
            {
                "time": "2025-01-01",
                "file": "example.json",
                "format": "json",
                "sections": ["events"],
                "disclosure": "full",
            },
        )
    return case


def test_restore_all_data(source, tmp_path):
    path = tmp_path / "Восстановить.csbackup"
    backup.write(source, path)
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0
    backup.restore(tmp_path, "New case", path)
    clone = Store(tmp_path, "New case")
    assert backup.check(clone) == backup.check(source)
    assert clone.history() == source.history()
    assert clone.versions() == source.versions()
    assert clone.preference("search-events", "") == "operator's text"
    for kind in ("events", "detections", "incidents", "ips", "exports"):
        assert clone.page(1, kind) == source.page(1, kind)
    clone.delete(1)
    assert source.history()


def test_no_overwrite_or_path_escape(source, tmp_path):
    path = tmp_path / "copy"
    backup.write(source, path)
    with pytest.raises(ValueError):
        backup.restore(tmp_path, "Default", path)
    with pytest.raises(ValueError):
        backup.restore(tmp_path, "../outside", path)
    before = path.read_bytes()
    source.delete(1)
    with pytest.raises(ValueError):
        backup.write(source, path)
    assert path.read_bytes() == before


@pytest.mark.parametrize("damage", ["truncated", "trailing", "hash", "schema", "rule"])
def test_corruption_rejected_atomically(source, tmp_path, damage):
    path = tmp_path / "backup"
    backup.write(source, path)
    raw = path.read_bytes()
    if damage == "truncated":
        broken = raw[:-10]
    elif damage == "trailing":
        broken = raw + b"x"
    elif damage == "hash":
        broken = raw.replace(b"Demo", b"Edit")
    else:
        # Even a recomputed digest must not allow DDL or unvalidated rule data.
        row = (
            ["sqlite_schema", "CREATE TRIGGER x"]
            if damage == "schema"
            else ["revisions", 2, "v2", '[{"script":"x"}]']
        )
        content = raw[:-65] + encode(row).encode() + b"\n"
        broken = content + sha256(content).hexdigest().encode() + b"\n"
    path.write_bytes(broken)
    with pytest.raises(ValueError):
        backup.restore(tmp_path, "Recovered", path)
    assert not (tmp_path / "case-Recovered.sqlite").exists()
    assert source.history()


def test_integrity_orphan(source):
    with source.connect() as db:
        db.execute("PRAGMA foreign_keys=OFF")
        add(db, 999, "events", {})
    with pytest.raises(ValueError, match="Orphaned"):
        backup.check(source)


def test_prune_old_completed_sessions(source):
    with source.connect() as db:
        for state, created in [
            ("Complete", "2001-01-01T00:00:00+00:00"),
            ("Stopped", "2001-01-01T00:00:00+00:00"),
            ("Monitoring", "2001-01-01T00:00:00+00:00"),
            ("Complete", "invalid"),
        ]:
            sid = db.execute(
                "INSERT INTO sessions(meta) VALUES(?)",
                (encode({"created": created, "state": state}),),
            ).lastrowid
            add(db, sid, "events", {"raw": "entry"})
    for invalid in (True, 0, -1, 50000):
        with pytest.raises(ValueError):
            backup.prune(source, invalid)
    assert backup.prune(source, 30) == 2
    assert backup.prune(source, 30) == 0
    assert [item["id"] for item in source.history()] == [5, 4, 1]
    assert source.page(2, "events")[0] == 0
    assert source.page(4, "events")[0] == 1
    assert source.preference("search-events", "")
    assert backup.check(source).startswith("SQLite integrity")


def test_tampered_workspace_schema(source, tmp_path):
    with source.connect() as db:
        db.execute(
            "CREATE TRIGGER unexpected BEFORE INSERT ON sessions BEGIN SELECT 1; END"
        )
    with pytest.raises(ValueError, match="schema"):
        backup.check(source)
    path = tmp_path / "copy"
    with pytest.raises(ValueError, match="schema"):
        backup.write(source, path)
    assert not path.exists()


def test_existing_store_rejects_replaced_database(source):
    other = Store(source.path.parent, "Different")
    source.path.replace(source.path.with_suffix(".original"))
    other.path.replace(source.path)
    with pytest.raises(ValueError, match="changed"):
        source.save("search-events", "wrong workspace")


def test_linked_database_cannot_be_modified(source):
    alias = source.path.parent / "case-Alias.sqlite"
    os.link(source.path, alias)
    with pytest.raises(ValueError, match="Linked"):
        Store(source.path.parent, "Alias")
    with pytest.raises(ValueError, match="Linked"):
        source.save("search-events", "wrong workspace")
    alias.unlink()
    assert source.preference("search-events", "") == "operator's text"


def test_pre_rename_backup(source, tmp_path):
    path = tmp_path / "legacy.csbackup"
    backup.write(source, path)
    header, payload = path.read_bytes().split(b"\n", 1)
    assert header == b"Siftwarden workspace 1"
    body = b"CyberSentinel workspace 1\n" + payload.rsplit(b"\n", 2)[0] + b"\n"
    path.write_bytes(body + sha256(body).hexdigest().encode() + b"\n")
    backup.restore(tmp_path, "Legacy", path)
    assert Store(tmp_path, "Legacy").history() == source.history()


def test_replaced_snapshot_cannot_restore_unselected_case(
    tmp_path, source, monkeypatch
):
    path = tmp_path / "first.swbackup"
    other = tmp_path / "other.swbackup"
    backup.write(source, path)
    backup.write(Store(tmp_path, "Other"), other)
    original = Path.open
    raw_open = os.open

    def change(name):
        if Path(name) == path and other.exists():
            os.replace(other, path)

    def changed(self, *args, **kwargs):
        change(self)
        return original(self, *args, **kwargs)

    def replaced(name, *args, **kwargs):
        change(name)
        return raw_open(name, *args, **kwargs)

    monkeypatch.setattr(Path, "open", changed)
    monkeypatch.setattr(os, "open", replaced)
    with pytest.raises(ValueError, match="changed"):
        backup.restore(tmp_path, "New", path)
    assert not (tmp_path / "case-New.sqlite").exists()
