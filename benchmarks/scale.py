"""Run against the installed desktop libraries or with python -m benchmarks.scale."""

import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import perf_counter

from sentinel import service
from sentinel.store import Store


def benchmark(path):
    store = Store(path)
    source = path / "training.jsonl"
    with source.open("w", encoding="ascii") as stream:
        for i in range(250000):
            j = i % 50000
            ip = f"10.{j // 65536}.{j // 256 % 256}.{j % 256}"
            print(f'{{"ip":"{ip}","bytes":{i}}}', file=stream)
    stop = Event()
    try:
        service.analyze(
            store,
            [source],
            "cancel",
            contamination=0,
            stop=stop,
            progress=lambda msg: stop.set() if "1,000 events" in msg else None,
        )
    except InterruptedError:
        assert not store.history()
    else:
        raise AssertionError("Expected cancellation")
    start = perf_counter()
    sid = service.analyze(store, [source], "scale", contamination=0)
    parsed = perf_counter()
    summary = store.overview(sid)
    count, rows = store.page(sid, "ips")
    opened = perf_counter()
    assert store.page(sid, "events")[0] == summary["sources"][source.name] == 250000
    assert count == 50000 and rows and all(r["events"] == 5 for r in rows)
    with store.connect() as db:
        assert (
            db.execute(
                "SELECT sum(json_extract(data,'$.events')) FROM records WHERE kind='ips'"
            ).fetchone()[0]
            == 250000
        )
    print(
        f"scale: events=250000 ips=50000 import_seconds={parsed - start:.3f} overview_and_page_seconds={opened - parsed:.3f}"
    )
    if sys.platform == "linux":
        import resource

        print("max_rss_KiB", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        benchmark(Path(folder))
