"""Measure the cost and coverage of bounded samples, without changing defaults."""

from random import Random
from time import perf_counter
from tracemalloc import get_traced_memory, start, stop

from sentinel.models import MAX_EVENTS, analyze


def stream():
    rng = Random(23)
    for i in range(10000):
        yield {
            "id": i,
            "time": f"2026-01-01T{8 + i % 9:02}:00:00+00:00",
            "bytes": rng.randint(100, 5000) if i < 9980 else 1000000 + i,
            "status": 200,
            "raw": "x" * rng.randint(10, 90),
        }


def sample(strategy):
    rng = Random(42)
    rows = []
    for index, event in enumerate(stream()):
        if index < MAX_EVENTS:
            rows.append(event)
        elif strategy == "reservoir":
            slot = rng.randrange(index + 1)
            if slot < MAX_EVENTS:
                rows[slot] = event
        elif strategy == "stride":
            # Known stream size only. Replace the odd half with later even rows.
            if index % 2 == 0:
                rows[index - MAX_EVENTS + 1] = event
        elif strategy != "prefix":
            raise ValueError(strategy)
    return sorted(rows, key=lambda row: row["id"])


if __name__ == "__main__":
    for strategy in ("prefix", "reservoir", "stride"):
        start()
        before = perf_counter()
        rows = sample(strategy)
        elapsed = perf_counter() - before
        peak = get_traced_memory()[1]
        stop()
        hits = analyze(rows, 0.05)
        late = [hit for hit in hits if hit["id"] >= 9980]
        print(
            strategy,
            round(elapsed * 1000, 1),
            peak,
            sum(row["id"] >= 9980 for row in rows),
            sum("Isolation Forest" in hit["flag"] for hit in late),
            sum("LOF" in hit["flag"] for hit in late),
            len(hits) - len(late),
        )
