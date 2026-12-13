from pathlib import Path
from threading import Event

import pandas as pd
import pytest

from core.alert_manager import deduplicate_alerts
from sentinel.service import Tail, analyze
from sentinel.store import Store

AUTH = Path("data/sample_logs/auth.log.sample")


def test_legacy_window():
    rows = pd.DataFrame(
        {
            "timestamp": pd.to_datetime(
                ["2025-01-01 14:00", "2025-01-01 14:05", "2025-01-01 16:00"], utc=True
            ),
            "severity_score": [2] * 3,
            "rule_id": ["x"] * 3,
        }
    )
    assert sorted(deduplicate_alerts(rows, 10)["count"]) == [1, 2]


def test_history_evidence_and_incident(tmp_path):
    s = Store(tmp_path)
    sid = analyze(s, [AUTH], "O'Brien", contamination=0)
    assert s.history()[0]["events"] == 201
    assert s.page(sid, "events", query="' or 1=1 --")[0] == 0
    assert len(s.page(sid, "events", page=2)[1]) == 1
    found = s.page(sid, "detections")[1][0]
    ids = found["evidence"]
    assert s.page(sid, "events", ids=tuple(ids))[0] == len(ids)
    assert s.page(sid, "ips")[1][0]["scope"]
    assert s.overview(sid)["severity"]
    s.incident(sid, "Investigate", "New", "HIGH", "example", {"evidence": ids})
    item = s.page(sid, "incidents")[1][0]
    s.incident(sid, "Closed", "Resolved", "LOW", "done", {}, item["_seq"])
    assert s.overview(sid)["active"] == 0
    assert (
        len(Store(tmp_path).report(sid, ["incidents"])["incidents"][0]["timeline"]) == 2
    )
    s.delete(sid)
    assert not s.history() and not s.page(sid, "events")[0]


def test_cancel_and_invalid(tmp_path):
    s = Store(tmp_path)
    stop = Event()
    with pytest.raises(InterruptedError):
        analyze(
            s,
            [AUTH, AUTH],
            "cancel",
            stop=stop,
            progress=lambda msg: stop.set() if "2 of" in msg else None,
        )
    assert not s.history()
    with pytest.raises(ValueError):
        Store(tmp_path, "../unsafe")
    p = tmp_path / "empty"
    p.touch()
    with pytest.raises(ValueError):
        analyze(s, [p], "empty")
    assert not s.history()


def test_tail(tmp_path):
    f = tmp_path / "live"
    f.write_bytes(b"a\nb")
    tail = Tail(f)
    assert [r["raw"] for r in tail.poll()] == ["a"]
    with f.open("ab") as fp:
        fp.write(b"c\n")
    assert [r["raw"] for r in tail.poll()] == ["bc"]
    assert list(tail.poll()) == []
    f.write_bytes(b"next\n")
    assert [r["raw"] for r in tail.poll()] == ["next"]
    f.rename(tmp_path / "old")
    f.write_bytes(b"last\n")
    assert [r["raw"] for r in tail.poll()] == ["last"]
    stop = Event()
    store = Store(tmp_path)
    analyze(store, [f], "live", interval=1, stop=stop, progress=lambda _: stop.set())
    assert store.history()[0]["state"] == "Stopped"
