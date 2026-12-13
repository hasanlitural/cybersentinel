"""Measure a single Linux desktop service run. See docs/performance.md."""

import argparse
import json
import resource
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter, process_time

from sentinel import export, ingest, service
from sentinel.store import PAGE, Store

ROOT = Path(__file__).resolve().parents[1]


def inputs(root: Path, size: int) -> list[Path]:
    samples = ROOT / "data" / "sample_logs"
    if size == 201:
        return [samples / "auth.log.sample"]
    if size == 555:
        return sorted(samples.glob("*.sample"))
    start = datetime(2025, 10, 14, 8, tzinfo=UTC)
    path = root / "synthetic.log"
    with path.open("w", encoding="utf-8") as out:
        for i in range(size):
            stamp = (start + timedelta(seconds=i)).isoformat()
            result = "Failed password" if i % 10 == 0 else "Accepted publickey"
            out.write(
                f"{stamp} lab-{i % 17} sshd[{i + 1}]: {result} for example-{i % 53} from 192.0.2.{1 + i % 200} port {10000 + i} ssh2\n"
            )
    return [path]


def latency_ms(operation: Callable[[], object]) -> float:
    samples = []
    for _ in range(5):
        start = perf_counter()
        operation()
        samples.append((perf_counter() - start) * 1000)
    return round(median(samples), 2)


def benchmark(root: Path, size: int) -> dict:
    paths = inputs(root, size)
    store = Store(root)
    start = perf_counter()
    count = sum(1 for path in paths for _ in ingest.read_events(path))
    parse = perf_counter() - start
    stages = {}

    def mark(message: str) -> None:
        if message in (
            "Comparing Isolation Forest and LOF",
            "Indexing observed addresses",
        ):
            stages[message] = perf_counter()

    cpu = process_time()
    start = perf_counter()
    sid = service.analyze(store, paths, "Performance", progress=mark)
    wall = perf_counter() - start
    cpu = process_time() - cpu
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    session = store.history()[0]
    total, page = store.page(sid, "events")
    if not (
        count == size == total == session["events"]
        and len(page) == PAGE
        and session["errors"] == 0
        and session["model"].startswith("IF + LOF")
    ):
        raise RuntimeError(f"Unexpected session: {session}")
    page_ms = latency_ms(lambda: store.page(sid, "events"))
    search_ms = latency_ms(lambda: store.page(sid, "events", "sshd"))
    overview_ms = latency_ms(lambda: store.overview(sid))
    path = root / "report.json"
    start = perf_counter()
    export.write(path, store.report(sid, list(export.SECTIONS)))
    export_ms = (perf_counter() - start) * 1000
    result = json.loads(path.read_text(encoding="utf-8"))
    if result["session"]["events"] != total or not result["events"]:
        raise RuntimeError("Report failed validation")
    return {
        "events": total,
        "detections": session["detections"],
        "model": session["model"],
        "parser_ms": round(parse * 1000, 2),
        "wall_s": round(wall, 3),
        "cpu_s": round(cpu, 3),
        "events_per_second": round(size / wall),
        "model_stage_s": round(
            stages["Indexing observed addresses"]
            - stages["Comparing Isolation Forest and LOF"],
            3,
        ),
        "peak_mib": round(peak / 1024, 1),
        "database_mib": round(store.path.stat().st_size / 2**20, 2),
        "page_ms": page_ms,
        "search_ms": search_ms,
        "overview_ms": overview_ms,
        "export_ms": round(export_ms, 2),
        "exported_rows": len(result["events"]),
        "truncated": result["summary"]["truncated_sections"],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("size", type=int, choices=(201, 555, 10000, 50000))
    with TemporaryDirectory() as folder:
        print(json.dumps(benchmark(Path(folder), parser.parse_args().size)))
