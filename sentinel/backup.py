"""Logical workspace snapshots. No database files or SQL are imported."""

from __future__ import annotations

import json
import os
import stat
from hashlib import sha256
from pathlib import Path
from sqlite3 import Connection
from tempfile import TemporaryDirectory

from . import detect
from .store import LEVELS, STATES, Store, encode

_KINDS = ("events", "detections", "anomalies", "ips", "incidents", "exports")
_LEGACY_HEADER = b"CyberSentinel workspace 1\n"
_HEADER = b"Siftwarden workspace 1\n"
_MAX_ROW = 32 * 1024 * 1024
_MAX_BACKUP = 8 * 1024**3
# Only these statements can populate the fresh workspace. Sequence IDs are
# preserved so incident references and revisions survive deletion gaps.
_TABLES = {
    "sessions": (
        "SELECT id,meta FROM sessions ORDER BY id",
        "INSERT INTO sessions(id,meta) VALUES(?,?)",
    ),
    "records": (
        "SELECT seq,session,kind,data FROM records ORDER BY seq",
        "INSERT INTO records(seq,session,kind,data) VALUES(?,?,?,?)",
    ),
    "revisions": (
        "SELECT id,stamp,rules FROM revisions ORDER BY id",
        "INSERT INTO revisions(id,stamp,rules) VALUES(?,?,?)",
    ),
    "preferences": (
        "SELECT key,value FROM preferences ORDER BY key",
        "INSERT INTO preferences(key,value) VALUES(?,?)",
    ),
}


def _local(path: Path) -> None:
    if str(path).startswith(("//", chr(92) * 2)) or path.is_symlink():
        raise ValueError("Choose an unlinked local path.")


def _integrity(db: Connection) -> None:
    if db.execute("PRAGMA user_version").fetchone() != (1,):
        raise ValueError("Unsupported workspace schema.")
    # Compare the active schema with this build's actual migration output.
    schema = "SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name"
    with TemporaryDirectory() as tmp, Store(Path(tmp)).connect() as reference:
        if db.execute(schema).fetchall() != reference.execute(schema).fetchall():
            raise ValueError("Unexpected workspace schema. Do not use this workspace.")
    if db.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",):
        raise ValueError(
            "Storage integrity check failed. Recover from a trusted backup."
        )
    if db.execute("PRAGMA foreign_key_check").fetchone():
        raise ValueError("Orphaned records. Recover from a trusted backup.")


def check(store: Store) -> str:
    """Test SQLite storage and referential integrity on one consistent snapshot."""
    with store.connect() as db:
        db.execute("BEGIN")
        _integrity(db)
        sessions = db.execute("SELECT count(*) FROM sessions").fetchone()[0]
        records = db.execute("SELECT count(*) FROM records").fetchone()[0]
        return f"SQLite integrity and references OK · {sessions:,} sessions · {records:,} records"


def prune(store: Store, days: int) -> int:
    """Delete expired closed sessions and associated records after explicit confirmation."""
    if type(days) is not int or not 1 <= days <= 36500:
        raise ValueError("Choose a retention period of 1–36,500 days.")
    with store.connect() as db:
        return db.execute(
            """DELETE FROM sessions
            WHERE json_extract(meta,'$.state') IN ('Stopped','Complete')
            AND json_type(meta,'$.created')='text'
            AND julianday(json_extract(meta,'$.created')) < julianday('now') - ?""",
            (days,),
        ).rowcount


def write(store: Store, path: Path) -> None:
    """Publish a complete snapshot to a new file without replacing an existing path."""
    _local(path)
    if (
        path.exists()
        or path.name.lower().startswith("case-")
        and ".sqlite" in path.name.lower()
    ):
        raise ValueError(
            "Choose a new backup filename outside the workspace database names."
        )
    with TemporaryDirectory(dir=path.parent) as directory:
        staging = Path(directory) / "snapshot"
        with staging.open("xb") as output, store.connect() as db:
            staging.chmod(0o600)
            db.execute("BEGIN")
            _integrity(db)
            output.write(_HEADER)
            digest = sha256(_HEADER)
            for table, (query, _) in _TABLES.items():
                for row in db.execute(query):
                    if table == "preferences" and not row[0].startswith("search-"):
                        continue
                    line = (encode([table, *row]) + "\n").encode("utf-8")
                    if (
                        len(line) > _MAX_ROW
                        or output.tell() + len(line) + 65 > _MAX_BACKUP
                    ):
                        raise ValueError(
                            "Backup exceeds 32 MiB per row or 8 GiB total."
                        )
                    output.write(line)
                    digest.update(line)
            output.write(digest.hexdigest().encode("ascii") + b"\n")
            output.flush()
            os.fsync(output.fileno())
        os.link(staging, path)


def _insert(db: Connection, line: bytes) -> None:
    values = json.loads(line.decode("utf-8"))
    if (
        not isinstance(values, list)
        or not values
        or not isinstance(values[0], str)
        or values[0] not in _TABLES
    ):
        raise ValueError("Unsupported backup record.")
    table, *row = values
    statement = _TABLES[table][1]
    if len(row) != statement.count("?") or not isinstance(row[-1], str):
        raise ValueError("Invalid backup row.")
    data = json.loads(row[-1])
    encode(data).encode("utf-8")  # reject nonfinite numbers and invalid Unicode
    if table != "preferences" and (
        type(row[0]) is not int or not 0 < row[0] < 2**63 - 1
    ):
        raise ValueError("Invalid record identifier.")
    if table == "sessions":
        if (
            not isinstance(data, dict)
            or not isinstance(data.get("name"), str)
            or not isinstance(data.get("created"), str)
        ):
            raise ValueError("Invalid session metadata.")
    elif table == "records":
        if (
            type(row[1]) is not int
            or row[2] not in _KINDS
            or not isinstance(data, dict)
        ):
            raise ValueError("Invalid session record.")
        if row[2] == "incidents" and (
            data.get("status") not in STATES
            or data.get("severity") not in LEVELS
            or not isinstance(data.get("timeline"), list)
        ):
            raise ValueError("Invalid incident record.")
    elif table == "revisions":
        if not isinstance(row[1], str):
            raise ValueError("Invalid revision stamp.")
        detect.validate(data)
    elif (
        not isinstance(row[0], str)
        or not row[0].startswith("search-")
        or not isinstance(data, str)
    ):
        raise ValueError("Invalid saved search.")
    db.execute(statement, row)


def restore(root: Path, name: str, path: Path) -> None:
    """Restore trusted snapshots into a new workspace, with no overwrite or merge."""
    _local(root)
    _local(path)
    expected = path.lstat()
    if (
        not stat.S_ISREG(expected.st_mode)
        or expected.st_size > _MAX_BACKUP
        or getattr(expected, "st_file_attributes", 0)
        & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError("Select a regular backup file up to 8 GiB.")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with TemporaryDirectory(dir=root) as directory:
        fresh = Store(Path(directory), name)
        target = root / fresh.path.name
        if target.exists() or target.is_symlink():
            raise ValueError("Restore requires a new workspace name.")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        with os.fdopen(os.open(path, flags), "rb") as source, fresh.connect() as db:
            actual = os.fstat(source.fileno())
            if (
                not stat.S_ISREG(actual.st_mode)
                or not os.path.samestat(expected, actual)
                or actual.st_size != expected.st_size
                or actual.st_mtime_ns != expected.st_mtime_ns
            ):
                raise ValueError("Backup changed while opening. Select the file again.")
            header = source.readline(len(_LEGACY_HEADER) + 1)
            if header not in (_HEADER, _LEGACY_HEADER):
                raise ValueError("Unrecognized workspace backup or version.")
            digest = sha256(header)
            while True:
                line = source.readline(_MAX_ROW + 1)
                if len(line) > _MAX_ROW or source.tell() > _MAX_BACKUP:
                    raise ValueError("Backup row or file too large.")
                if not line.startswith(b"["):
                    trailer = digest.hexdigest().encode("ascii") + b"\n"
                    if line != trailer or source.read(1):
                        raise ValueError(
                            "Incomplete or damaged backup. Check the original."
                        )
                    break
                digest.update(line)
                try:
                    _insert(db, line)
                except (UnicodeError, RecursionError, ValueError, OverflowError) as exc:
                    raise ValueError("Invalid data in workspace backup.") from exc
            _integrity(db)
        os.link(fresh.path, target)
