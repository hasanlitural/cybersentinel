"""Exercise a live input with a concurrent synthetic producer for four minutes."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep

from sentinel.service import analyze
from sentinel.store import Store


def monitor(rounds: int = 12, batch: int = 50) -> None:
    with TemporaryDirectory() as root, ThreadPoolExecutor(max_workers=1) as pool:
        store = Store(Path(root))
        log = Path(root) / "live.log"
        log.touch()
        stop = Event()
        expected = []
        start = monotonic()
        reader = pool.submit(
            analyze, store, [log], "Concurrent synthetic log", stop=stop, interval=1
        )
        try:
            for cycle in range(rounds):
                if cycle:
                    log.replace(log.with_suffix(".old"))
                    log.touch()
                for _ in range(18):
                    if reader.done():
                        reader.result()
                        raise RuntimeError("Reader stopped before the producer")
                    with log.open("a", encoding="utf-8") as stream:
                        for _ in range(batch):
                            line = (
                                f"2026-01-01T12:00:00Z host app: record {len(expected)}"
                            )
                            expected.append(line)
                            print(line, file=stream)
                    sleep(1)
                # Allow the reader to drain before rotating. No lossless claim
                # for writers that remove unread data between polls.
                sleep(2)
        finally:
            stop.set()
        sid = reader.result(timeout=30)
        with store.connect() as db:
            rows = db.execute(
                "SELECT json_extract(data,'$.raw') FROM records "
                "WHERE kind='events' ORDER BY rowid"
            )
            observed = [row[0] for row in rows]
        if observed != expected:
            raise RuntimeError(f"Sequence mismatch ({len(observed)}/{len(expected)})")
        print(sid, len(observed), rounds - 1, round(monotonic() - start, 2))


if __name__ == "__main__":
    monitor()
