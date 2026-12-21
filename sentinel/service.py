"""Bounded offline analysis and polling. No Qt event loop required."""

import json
import os
import stat
from collections.abc import Callable, Iterator
from hashlib import sha256
from pathlib import Path
from random import Random
from sqlite3 import Connection
from threading import Event

from . import detect, ingest, models
from .store import Store, add, add_encoded, encode, now

ROTATION_RETRIES = 3
MAX_EVENTS = 250_000
MAX_BYTES = 256 * 1024 * 1024


class Tail:
    """Only consume complete lines. Use a short previous suffix to detect copy-truncate."""

    def __init__(self, path: Path, separate=()):
        self.separate = separate
        self.path = path
        self.offset = 0
        self.identity = None
        self.unread = 0
        self.lost_on_rotation = False
        self.last = b""

    def poll(self, limit: int = 500) -> Iterator[dict]:
        try:
            before = self.path.lstat()
        except FileNotFoundError as exc:
            if self.identity is not None:
                raise
            raise ValueError("Monitoring requires a regular local file") from exc
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or getattr(before, "st_file_attributes", 0)
            & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError("Monitoring requires a regular local file")

        # Only follow a numbered rotation if it is the very same input.
        # Avoid consuming the tail twice if the archive was selected separately.
        if (
            self.unread
            and self.identity != (before.st_dev, before.st_ino)
            and self.path.name.endswith(".log")
        ):
            archive = self.path.with_name(self.path.name + ".1")
            try:
                old = archive.lstat()
            except FileNotFoundError:
                old = None
            if (
                old
                and self.identity == (old.st_dev, old.st_ino)
                and archive not in self.separate
            ):
                prior = self.offset
                yield from self._read(archive, old, limit, rotated=True)
                if self.offset > prior:
                    return
        yield from self._read(self.path, before, limit)

    def _read(self, source, before, limit, *, rotated=False):
        def opener(path: str, flags: int) -> int:
            return os.open(
                path,
                flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
            )

        with open(source, "rb", opener=opener) as f:
            info = os.fstat(f.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or getattr(before, "st_file_attributes", 0)
                & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or not os.path.samestat(before, info)
            ):
                raise ValueError(
                    "Source changed during open. Verify the file and restart monitoring."
                )
            key = (info.st_dev, info.st_ino)
            f.seek(self.offset - len(self.last))
            if (
                self.identity != key
                or info.st_size < self.offset
                or f.read(len(self.last)) != self.last
            ):
                if rotated:
                    return
                if self.unread:
                    self.lost_on_rotation = True
                self.offset = 0
                self.last = b""
                self.identity = key
            f.seek(self.offset)
            self.unread = max(0, info.st_size - self.offset)
            for _ in range(limit):
                line = f.readline(65539)
                if len(line) > 65538:
                    raise ValueError("Live record exceeds 64 KiB")
                if not line.endswith(b"\n"):
                    break
                self.offset = f.tell()
                self.unread = max(0, info.st_size - self.offset)
                self.last = line[-64:]
                text = line.decode("utf-8-sig").rstrip("\r\n")
                if "\0" in text:
                    raise ValueError("Choose a UTF-8 text log")
                if text:
                    yield ingest.parse_line(text)


def _addresses(db: Connection, sid: int, stop: Event) -> None:
    rows = db.execute(
        """WITH e AS (
      SELECT json_extract(data,'$.ip') address,count(*) n,
      sum(json_extract(data,'$.outcome')='failure' AND json_extract(data,'$.category')='auth') failures,
      sum(json_extract(data,'$.outcome')='success' AND json_extract(data,'$.category')='auth') successes,
      min(json_extract(data,'$.time')) first,max(json_extract(data,'$.time')) last
      FROM records WHERE session=? AND kind='events' AND json_extract(data,'$.ip') IS NOT NULL GROUP BY address
    ), d AS (SELECT json_extract(data,'$.ip') address,count(*) hits FROM records WHERE session=? AND kind='detections' GROUP BY address)
    SELECT e.*,coalesce(d.hits,0) FROM e LEFT JOIN d USING(address) ORDER BY hits DESC,n DESC""",
        (sid, sid),
    )
    for ip, n, failed, success, first, last, hits in rows:
        if stop.is_set():
            raise InterruptedError
        add(
            db,
            sid,
            "ips",
            dict(
                ip=ip,
                events=n,
                failures=failed or 0,
                successes=success or 0,
                first=first,
                last=last,
                detections=hits,
                **models.risk(ip, n, failed or 0, hits),
            ),
        )


def _directory_logs(folder: Path, identity: os.stat_result) -> list[Path]:
    current = folder.lstat()
    if (
        not stat.S_ISDIR(current.st_mode)
        or getattr(current, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or not os.path.samestat(identity, current)
    ):
        raise ValueError("Monitoring folder changed or is linked.")
    paths = []
    with os.scandir(folder) as entries:
        for index, entry in enumerate(entries):
            if index >= 1024:
                raise ValueError("Choose a folder with at most 1024 entries.")
            if entry.name.startswith(".") or not entry.name.endswith(".log"):
                continue
            if entry.is_file(follow_symlinks=False):
                paths.append(Path(entry.path))
            if len(paths) > 32:
                raise ValueError("Monitor at most 32 files.")
    return sorted(paths)


def _monitor(db, paths, folder, meta, accept, checkpoint, progress, stop, interval):
    identity = folder.lstat() if folder else None
    tails: dict[Path, Tail] = {}
    missing: dict[Path, int] = {}
    while not stop.is_set():
        current = _directory_logs(folder, identity) if folder else paths
        for path in current:
            if path in tails:
                continue
            if len(tails) >= 32:
                raise ValueError("Monitor at most 32 files per session.")
            tails[path] = Tail(path, paths)
            meta["sources"] = [source.name for source in tails]
        for path, tail in tails.items():
            previous = meta["events"]
            try:
                for row in tail.poll(max(1, 500 // len(tails))):
                    accept(row, path.name)
                    if stop.is_set():
                        break
            except FileNotFoundError:
                if (
                    tail.identity is None
                    or missing.get(path, 0) >= ROTATION_RETRIES
                    or previous != meta["events"]
                ):
                    raise
                missing[path] = missing.get(path, 0) + 1
                progress(
                    f"Waiting for rotated file · retry {missing[path]}/{ROTATION_RETRIES}"
                )
                continue
            missing.pop(path, None)
            if stop.is_set():
                break
        unread = sum(tail.unread for tail in tails.values())
        if any(tail.lost_on_rotation for tail in tails.values()):
            meta["monitor_warning"] = (
                "Rotation with unread data. Check archived inputs."
            )
        elif unread:
            meta["monitor_warning"] = (
                f"{unread:,} unread bytes at last poll, including partial lines."
            )
        elif missing:
            meta["monitor_warning"] = "A monitored file was missing at the last poll."
        else:
            meta.pop("monitor_warning", None)
        if db.in_transaction:
            checkpoint()
            db.commit()
        warning = meta.get("monitor_warning", "")
        progress(
            f"Monitoring · {len(tails)} files · {meta['events']:,} events · {meta['detections']:,} detections · {now()}"
            + (f" · {warning}" if warning else "")
        )
        stop.wait(interval)
    # A stop can land after a poll or before the last source was visited.
    if not meta.get("monitor_warning"):
        try:
            complete = True
            if folder:
                complete = set(_directory_logs(folder, identity)) == set(tails)
            for path, tail in tails.items():
                info = path.lstat()
                if (
                    tail.identity != (info.st_dev, info.st_ino)
                    or tail.offset != info.st_size
                    or not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1
                ):
                    complete = False
        except (OSError, ValueError):
            complete = False
        if complete:
            meta["state"] = "Stopped"
        else:
            meta["monitor_warning"] = (
                "Inputs changed before stop. Review the saved records and original files."
            )


def analyze(
    store: Store,
    paths: list[Path],
    name: str,
    mode: str = "Auto",
    contamination: float = 0.05,
    stop: Event | None = None,
    progress: Callable[[str], None] = lambda _: None,
    interval: int = 0,
    *,
    directory: bool = False,
    ordered: bool = False,
    uniform: bool = False,
) -> int:
    if interval and uniform:
        raise ValueError("Model sampling requires a completed import.")
    if ordered and len({p.name for p in paths}) != len(paths):
        raise ValueError("Choose distinct filenames for UTC correlation.")
    if not paths or len(paths) > 32 or not name.strip() or len(name) > 120:
        raise ValueError("Name this session and select 1–32 files")
    if any(str(p).startswith(("//", chr(92) * 2)) for p in paths):
        raise ValueError("Choose regular local files")
    if directory and (not interval or len(paths) != 1 or not paths[0].is_dir()):
        raise ValueError("Choose one local folder for monitoring")
    folder = paths[0] if directory else None
    if interval and (
        not 1 <= interval <= 300 or len({p.name for p in paths}) != len(paths)
    ):
        raise ValueError("Monitor distinct filenames every 1–300 seconds")
    if not folder and any(not p.is_file() for p in paths):
        raise ValueError("Choose regular local files")
    if not interval and sum(p.stat().st_size for p in paths) > MAX_BYTES:
        raise ValueError("Select at most 256 MiB per session")
    stop = stop or Event()
    revision, rules = store.versions()[0]
    engine = detect.Engine(rules)
    meta = {
        "name": name,
        "created": now(),
        "sources": [] if folder else [p.name for p in paths],
        "mode": mode,
        "correlation_order": "UTC" if ordered else "Input",
        "sampling": ("Uniform" if uniform else "Prefix")
        if contamination and not interval
        else "Off",
        "events": 0,
        "detections": 0,
        "errors": 0,
        "duplicates": 0,
        "anomalies": 0,
        "revision": revision,
        "model": "Off",
        # A durable checkpoint cannot guarantee the watcher is still running.
        "state": "Partial" if interval else "Complete",
    }
    sample: list[dict] = []
    reservoir: list[int] = []
    rng = Random(42) if uniform else None
    budget = 0
    with store.connect() as db:
        db.execute(
            "CREATE TEMP TABLE seen(hash BLOB PRIMARY KEY,original INTEGER) WITHOUT ROWID"
        )
        sid = db.execute(
            "INSERT INTO sessions(meta) VALUES(?)", (encode(meta),)
        ).lastrowid

        last_seq = 0
        last_time = None

        def correlate():
            nonlocal last_seq, last_time, engine
            # Sort narrow references. Late events invalidate stateful thresholds.
            query = """SELECT seq,json_extract(data,'$.time') AS stamp FROM records
                WHERE session=? AND kind='events' AND seq>?
                AND json_extract(data,'$.error') IS NULL
                ORDER BY stamp IS NULL,stamp,seq"""
            cursor = db.execute(query, (sid, last_seq))
            first = cursor.fetchone()
            if first is None:
                return
            if last_time is not None and (first[1] is None, first[1]) < last_time:
                engine = detect.Engine(rules)
                db.execute(
                    "DELETE FROM records WHERE session=? AND kind='detections'", (sid,)
                )
                meta["detections"] = 0
                cursor = db.execute(query, (sid, 0))
                first = cursor.fetchone()
            while first is not None:
                if not interval and stop.is_set():
                    raise InterruptedError
                seq, stamp = first
                evaluate(
                    json.loads(
                        db.execute(
                            "SELECT data FROM records WHERE seq=?", (seq,)
                        ).fetchone()[0]
                    )
                )
                last_seq = max(last_seq, seq)
                last_time = (stamp is None, stamp)
                first = cursor.fetchone()

        def checkpoint():
            if interval and ordered:
                correlate()
            db.execute("UPDATE sessions SET meta=? WHERE id=?", (encode(meta), sid))

        def accept(row: dict, source: str) -> None:
            nonlocal budget
            meta["events"] += 1
            i = meta["events"]
            if i > MAX_EVENTS or meta["detections"] >= MAX_EVENTS:
                raise ValueError(
                    "Session limit reached. Split input below 250,000 events and findings."
                )
            row.update(source=source, id=i)
            digest = sha256(encode([source, row["raw"]]).encode()).digest()
            original = db.execute(
                "SELECT original FROM seen WHERE hash=?", (digest,)
            ).fetchone()
            if original:
                meta["duplicates"] += 1
                row["duplicate_of"] = original[0]
            else:
                db.execute("INSERT INTO seen VALUES(?,?)", (digest, i))
            serialized = encode(row)
            budget += len(serialized.encode())
            if budget > MAX_BYTES * 3:
                raise ValueError("Normalized evidence exceeds 768 MiB")
            add_encoded(db, sid, "events", serialized)
            if row["error"]:
                meta["errors"] += 1
                return
            # Retain repeats; identical lines can represent different actions.
            if contamination and not interval:
                if rng is not None:
                    # Retain only event IDs until the final population is known.
                    valid = i - meta["errors"]
                    if len(reservoir) < models.MAX_EVENTS:
                        reservoir.append(i)
                    else:
                        slot = rng.randrange(valid)
                        if slot < models.MAX_EVENTS:
                            reservoir[slot] = i
                elif len(sample) < models.MAX_EVENTS and budget <= 16 * 1024 * 1024:
                    sample.append(row)
            if not ordered:
                evaluate(row)

        def evaluate(row: dict) -> None:
            source = row["source"]
            for hit in engine.feed(row):
                if meta["detections"] >= MAX_EVENTS:
                    raise ValueError("Session finding limit reached.")
                if len(meta["sources"]) > 1 and len(hit["evidence"]) > 1:
                    hit["evidence_sources"] = list(
                        dict.fromkeys(
                            db.execute(
                                "SELECT json_extract(data,'$.source') FROM records WHERE session=? AND kind='events' AND json_extract(data,'$.id')=?",
                                (sid, key),
                            ).fetchone()[0]
                            for key in hit["evidence"]
                        )
                    )
                hit.update(
                    time=row["time"],
                    ip=row["ip"],
                    user=row["user"],
                    host=row["host"],
                    source=source,
                )
                add(db, sid, "detections", hit)
                meta["detections"] += 1

        if interval:
            _monitor(
                db, paths, folder, meta, accept, checkpoint, progress, stop, interval
            )
        else:
            for index, path in enumerate(paths, 1):
                progress(f"File {index} of {len(paths)} · {path.name}")
                for row in ingest.read_events(path, mode):
                    if stop.is_set():
                        raise InterruptedError
                    accept(row, path.name)
                    if meta["events"] % 1000 == 0:
                        progress(
                            f"{meta['events']:,} events · {meta['detections']:,} detections"
                        )
            if not meta["events"]:
                raise ValueError("No events found. Check the format or file contents.")
            if ordered:
                progress("Correlating by UTC time")
                correlate()
            if contamination:
                if uniform:
                    retained = 0
                    for key in sorted(reservoir):
                        if stop.is_set():
                            raise InterruptedError
                        raw = db.execute(
                            "SELECT data FROM records WHERE session=? AND kind='events' AND json_extract(data,'$.id')=?",
                            (sid, key),
                        ).fetchone()[0]
                        size = len(raw.encode("utf8"))
                        if retained + size <= 16 * 1024 * 1024:
                            sample.append(json.loads(raw))
                            retained += size
                        else:
                            meta["sample_byte_limit"] = True
                meta["sampled"] = len(sample)
                progress("Comparing Isolation Forest and LOF")
                try:
                    anomalies = models.analyze(sample, contamination)
                except (ImportError, ValueError, ArithmeticError, RuntimeError) as exc:
                    meta["model"] = f"Unavailable ({type(exc).__name__}) · rules only"
                else:
                    meta["model"] = (
                        f"IF + LOF · {len(sample):,} sampled · {contamination:.0%} tail"
                        if len(sample) >= 20
                        else "Insufficient data (<20)"
                    )
                    if uniform:
                        meta["model"] += " · seeded reservoir"
                        if meta.get("sample_byte_limit"):
                            meta["model"] += " · byte limit"
                    for item in anomalies:
                        add(db, sid, "anomalies", item)
                    meta["anomalies"] = len(anomalies)
        progress("Indexing observed addresses")
        _addresses(db, sid, Event() if interval else stop)
        if not interval and stop.is_set():
            raise InterruptedError
        checkpoint()
        return sid
