"""Overload two watched files then measure how long their committed queues take to drain."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep

from sentinel.service import analyze
from sentinel.store import Store


def measure(seconds=150, burst=400):
    with TemporaryDirectory() as tmp, ThreadPoolExecutor(1) as workers:
        store = Store(Path(tmp))
        files = [Path(tmp) / name for name in ("east.log", "west.log")]
        for path in files:
            path.touch()
        stop = Event()
        started = monotonic()
        job = workers.submit(analyze, store, files, "Backlog", interval=1, stop=stop)
        expected = seconds * burst * len(files)
        try:
            for tick in range(seconds):
                if job.done():
                    job.result()
                    raise RuntimeError("Early stop")
                for path in files:
                    with path.open("a", encoding="utf-8") as output:
                        for i in range(tick * burst, (tick + 1) * burst):
                            print(
                                f"2026-01-01T00:00:00Z host app: {path.name}/{i}",
                                file=output,
                            )
                sleep(1)
            finished = monotonic()
            pending = expected - store.history()[0]["events"]
            while store.history()[0]["events"] < expected:
                if job.done():
                    job.result()
                    raise RuntimeError("Reader terminated while draining")
                if monotonic() - finished > 300:
                    raise TimeoutError("Backlog did not drain")
                sleep(0.5)
        finally:
            stop.set()
        sid = job.result(timeout=30)
        drained = monotonic()
        reopened = Store(Path(tmp))
        counts = {p.name: 0 for p in files}
        with reopened.connect() as db:
            for source, raw in db.execute(
                "SELECT json_extract(data,'$.source'),json_extract(data,'$.raw') "
                "FROM records WHERE session=? AND kind='events' ORDER BY seq",
                (sid,),
            ):
                if raw != f"2026-01-01T00:00:00Z host app: {source}/{counts[source]}":
                    raise ValueError("Event out of order")
                counts[source] += 1
            if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise RuntimeError("Database integrity check failed")
        if (
            set(counts.values()) != {seconds * burst}
            or reopened.history()[0]["state"] != "Stopped"
        ):
            raise RuntimeError("Incomplete session")
        print(
            counts,
            "pending",
            pending,
            "drain_seconds",
            round(drained - finished, 2),
            "total_seconds",
            round(drained - started, 2),
        )


if __name__ == "__main__":
    measure()
