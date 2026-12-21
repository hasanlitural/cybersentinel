"""Local workspace. Connections live for one operation on the calling thread."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path

PAGE = 100
STATES = ("New", "Investigating", "Confirmed", "False positive", "Resolved", "Archived")
LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def encode(row: object) -> str:
    return json.dumps(row, allow_nan=False, ensure_ascii=False, separators=(",", ":"))


def add(db: sqlite3.Connection, sid: int, kind: str, row: dict) -> None:
    add_encoded(db, sid, kind, encode(row))


def add_encoded(db: sqlite3.Connection, sid: int, kind: str, data: str) -> None:
    db.execute(
        "INSERT INTO records(session,kind,data) VALUES(?,?,?)", (sid, kind, data)
    )


class Store:
    def __init__(self, root: Path, name: str = "Default"):
        if not re.fullmatch(r"[\w-][\w -]{0,47}", name) or name.endswith(" "):
            raise ValueError(
                "Use 1–48 letters, numbers, spaces, hyphens or underscores"
            )
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.name = name
        self.path = root / f"case-{name}.sqlite"
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            self._identity = self.path.lstat()
        else:
            try:
                self._identity = os.fstat(fd)
            finally:
                os.close(fd)
        with self.connect() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > 1:
                raise ValueError("Newer workspace schema. Upgrade Siftwarden first.")
            if version == 0:
                db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE sessions(id INTEGER PRIMARY KEY AUTOINCREMENT,meta TEXT NOT NULL);
                CREATE TABLE records(seq INTEGER PRIMARY KEY,session INTEGER REFERENCES sessions ON DELETE CASCADE,kind TEXT NOT NULL,data TEXT NOT NULL);
                CREATE INDEX by_kind ON records(session,kind,seq);
                CREATE INDEX by_address ON records(session,kind,json_extract(data,'$.ip'));
                CREATE INDEX by_event ON records(session,kind,json_extract(data,'$.id'));
                CREATE TABLE revisions(id INTEGER PRIMARY KEY,stamp TEXT,rules TEXT);
                CREATE TABLE preferences(key TEXT PRIMARY KEY,value TEXT);
                PRAGMA user_version=1;
                COMMIT;
                """)
        self._check_path()
        self.path.chmod(0o600)

    def _check_path(self) -> None:
        info = self.path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Linked or non-regular workspaces are unsupported")
        if not os.path.samestat(self._identity, info):
            raise ValueError("Workspace changed on disk. Reopen it before continuing.")

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        self._check_path()
        uri = self.path.absolute().as_uri() + "?mode=rw"
        with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db, db:
            self._check_path()
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA secure_delete=ON")
            yield db

    def preference(self, key: str, default):
        with self.connect() as db:
            row = db.execute(
                "SELECT value FROM preferences WHERE key=?", (key,)
            ).fetchone()
            return json.loads(row[0]) if row else default

    def save(self, key: str, value: object) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT OR REPLACE INTO preferences VALUES(?,?)", (key, encode(value))
            )

    def history(self) -> list[dict]:
        with self.connect() as db:
            return [
                dict(json.loads(data), id=i)
                for i, data in db.execute(
                    "SELECT id,meta FROM sessions ORDER BY id DESC LIMIT 500"
                )
            ]

    def delete(self, sid: int) -> None:
        with self.connect() as db:
            db.execute("DELETE FROM sessions WHERE id=?", (sid,))

    def versions(self) -> list[tuple[str, list[dict]]]:
        from .detect import DEFAULTS

        with self.connect() as db:
            return [
                (f"{n} · {ts}", json.loads(data))
                for n, ts, data in db.execute(
                    "SELECT * FROM revisions ORDER BY id DESC LIMIT 30"
                )
            ] + [("Built-in", DEFAULTS)]

    def revise(self, rules: list[dict]) -> None:
        from .detect import validate

        validate(rules)
        with self.connect() as db:
            db.execute(
                "INSERT INTO revisions(stamp,rules) VALUES(?,?)", (now(), encode(rules))
            )

    def page(
        self,
        sid: int,
        kind: str,
        query: str = "",
        field: str = "",
        desc: bool = False,
        page: int = 0,
        filters: dict | None = None,
        ids: tuple[int, ...] = (),
        limit: int = PAGE,
    ) -> tuple[int, list[dict]]:
        sql = " FROM records WHERE session=? AND kind=?"
        args: list = [sid, kind]
        if query:
            sql += " AND instr(lower(data),lower(?))>0"
            args.append(query)
        for key, value in (filters or {}).items():
            if value:
                if key == "active":
                    sql += " AND json_extract(data,'$.status') IN ('New','Investigating','Confirmed')"
                elif key == "hour":
                    sql += " AND substr(json_extract(data,'$.time'),1,13)=?"
                    args.append(value)
                elif key == "date":
                    sql += " AND substr(json_extract(data,'$.time'),1,10)=?"
                    args.append(value)
                else:
                    sql += " AND json_extract(data,?)=?"
                    args.extend(["$." + key, value])
        if ids:
            sql += (
                " AND json_extract(data,'$.id') IN (" + ",".join("?" for _ in ids) + ")"
            )
            args.extend(ids)
        with self.connect() as db:
            total = db.execute("SELECT count(*)" + sql, args).fetchone()[0]
            if field:
                sql += " ORDER BY json_extract(data,?)"
                args.append("$." + field)
            else:
                sql += " ORDER BY seq"
            sql += (" DESC" if desc else " ASC") + ",seq LIMIT ? OFFSET ?"
            rows = db.execute("SELECT seq,data" + sql, [*args, limit, page * limit])
            return total, [dict(json.loads(data), _seq=n) for n, data in rows]

    def incident(
        self,
        sid: int,
        title: str,
        status: str,
        severity: str,
        note: str,
        link: dict,
        seq: int | None = None,
    ) -> None:
        if (
            status not in STATES
            or severity not in LEVELS
            or not title.strip()
            or len(title) > 160
            or len(note) > 4096
        ):
            raise ValueError(
                "Check incident title, state, severity and note length (4096 maximum)"
            )
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if seq is not None:
                old = db.execute(
                    "SELECT data FROM records WHERE session=? AND kind='incidents' AND seq=?",
                    (sid, seq),
                ).fetchone()
                if not old:
                    raise ValueError("Incident no longer exists")
                item = json.loads(old[0])
            else:
                item = {"timeline": [], **link}
            if len(item["timeline"]) >= 500:
                raise ValueError(
                    "Timeline full. Export this incident before starting another."
                )
            item.update(title=title, status=status, severity=severity, time=now())
            item["timeline"].append(
                {
                    "time": item["time"],
                    "status": status,
                    "severity": severity,
                    "note": note,
                    "title": title,
                }
            )
            if seq is None:
                add(db, sid, "incidents", item)
            else:
                db.execute("UPDATE records SET data=? WHERE seq=?", (encode(item), seq))

    def overview(self, sid: int) -> dict:
        with self.connect() as db:

            def groups(kind: str, key: str) -> dict:
                rows = db.execute(
                    """SELECT json_extract(data,?) AS label,count(*) AS n FROM records
                    WHERE session=? AND kind=? GROUP BY label ORDER BY n DESC LIMIT 10""",
                    ("$." + key, sid, kind),
                )
                return {k: n for k, n in rows if k}

            # Project only chart fields once. Keep aggregation in SQLite so
            # high-cardinality logs cannot grow an unbounded Python counter.
            # OFFSET 0 prevents query flattening on SQLite versions before
            # and after 3.35 without requiring the MATERIALIZED keyword.
            charts: dict[str, dict] = {
                "days": {},
                "hours": {},
                "sources": {},
                "outcomes": {},
            }
            rows = db.execute(
                """WITH events AS (
                    SELECT substr(json_extract(data,'$.time'),1,13) AS hour,
                           json_extract(data,'$.source') AS source,
                           json_extract(data,'$.outcome') AS outcome
                    FROM records WHERE session=? AND kind='events' LIMIT -1 OFFSET 0
                ), days AS (
                    SELECT substr(hour,1,10) AS day, count(*) AS n FROM events
                    WHERE hour IS NOT NULL GROUP BY day ORDER BY day DESC LIMIT 60
                ), sources AS (
                    SELECT source, count(*) AS n FROM events
                    GROUP BY source ORDER BY n DESC, source DESC LIMIT 10
                ), outcomes AS (
                    SELECT outcome, count(*) AS n FROM events
                    GROUP BY outcome ORDER BY n DESC, outcome DESC LIMIT 10
                ), hours AS (
                    SELECT hour, count(*) AS n FROM events
                    WHERE hour IS NOT NULL AND (SELECT count(*) FROM days)=1
                    GROUP BY hour ORDER BY hour
                )
                SELECT 'days', day, n FROM days
                UNION ALL SELECT 'hours', hour, n FROM hours
                UNION ALL SELECT 'sources', source, n FROM sources
                UNION ALL SELECT 'outcomes', outcome, n FROM outcomes""",
                (sid,),
            )
            for chart, label, count in rows:
                if label or chart in ("days", "hours"):
                    charts[chart][label] = count
            active = db.execute(
                """SELECT count(*) FROM records WHERE session=? AND kind='incidents'
                AND json_extract(data,'$.status') IN ('New','Investigating','Confirmed')""",
                (sid,),
            ).fetchone()[0]
            return {
                **charts,
                "active": active,
                "severity": groups("detections", "severity"),
                "categories": groups("detections", "category"),
                "addresses": groups("detections", "ip"),
                "recent": self.page(sid, "detections", desc=True, limit=6)[1],
            }

    def report(self, sid: int, sections: list[str]) -> dict:
        from .export import SECTIONS

        with self.connect() as db:
            meta = json.loads(
                db.execute("SELECT meta FROM sessions WHERE id=?", (sid,)).fetchone()[0]
            )
            result = {"session": meta}
            meta["truncated"] = []
            for kind in sections:
                if kind not in SECTIONS:
                    raise ValueError("Unknown report section")
                items: list[dict] = []
                size = 0
                for (raw,) in db.execute(
                    "SELECT data FROM records WHERE session=? AND kind=? ORDER BY seq LIMIT 10001",
                    (sid, kind),
                ):
                    size += len(raw)
                    if size > 4_000_000 or len(items) >= 10000:
                        meta["truncated"].append(kind)
                        break
                    items.append(json.loads(raw))
                result[kind] = items
            return result
