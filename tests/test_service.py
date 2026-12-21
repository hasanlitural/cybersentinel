from pathlib import Path
from threading import Event

import pandas as pd
import pytest

from core.alert_manager import deduplicate_alerts
from sentinel.service import Tail, analyze
from sentinel.store import Store, add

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


def test_hour_drilldown_and_active_incidents(tmp_path):
    s = Store(tmp_path)
    sid = analyze(s, [Path("docs/demo.log.sample")], "Single day", contamination=0)
    hours = s.overview(sid)["hours"]
    assert len(hours) > 1 and sum(hours.values()) == 40
    for hour, count in hours.items():
        assert s.page(sid, "events", filters={"hour": hour})[0] == count
    for state in ["New", "Archived", "Resolved"]:
        s.incident(sid, "Test", state, "MEDIUM", "note", {})
    assert s.page(sid, "incidents", filters={"active": True})[0] == 1


def test_unavailable_model_preserves_rules(tmp_path, monkeypatch):
    from sentinel import models

    def unavailable(*_):
        raise ImportError("No model")

    monkeypatch.setattr(models, "analyze", unavailable)
    s = Store(tmp_path)
    sid = analyze(s, [Path("docs/demo.log.sample")], "Rules only")
    assert s.history()[0]["model"].startswith("Unavailable")
    assert s.page(sid, "detections")[0] == 2


def test_streaming_limits_and_duplicate_markers(tmp_path, monkeypatch):
    from sentinel import service

    s = Store(tmp_path)
    src = tmp_path / "example.log"
    src.write_bytes(b"abc\nabc\n")
    sid = analyze(s, [src], "Two", contamination=0)
    assert s.page(sid, "events")[1][1]["duplicate_of"] == 1
    assert s.history()[0]["duplicates"] == 1
    monkeypatch.setattr(service, "MAX_EVENTS", 1)
    with pytest.raises(ValueError, match="Session limit"):
        analyze(s, [src], "Overflow")
    assert len(s.history()) == 1
    with pytest.raises(ValueError, match="1.32 files"):
        analyze(s, [], "Empty")


def test_live_invalid_input(tmp_path):
    f = tmp_path / "source"
    tail = Tail(f)
    with pytest.raises(ValueError, match="regular local file"):
        list(tail.poll())
    f.write_bytes(b"x" * 65540)
    with pytest.raises(ValueError, match="64 KiB"):
        list(tail.poll())
    f.write_bytes(b"binary\0record\n")
    with pytest.raises(ValueError, match="UTF-8"):
        list(tail.poll())


def test_web_peer_exercise_preserves_unattributed_evidence(tmp_path):
    path = Path("docs/web-peers.log.sample")
    store = Store(tmp_path)
    sid = analyze(store, [path], "Peer exercise")
    count, events = store.page(sid, "events")
    assert count == 3 and store.history()[0]["errors"] == 1
    assert events[-1]["raw"] == path.read_text(encoding="utf-8").splitlines()[-1]
    assert events[-1]["error"] == "Ambiguous web client"
    assert {row["ip"] for row in store.page(sid, "ips")[1]} == {
        "192.0.2.3",
        "2001:db8::2",
    }


def test_overview_bounds_dates_groups_and_undated_events(tmp_path):
    from datetime import date, timedelta

    store = Store(tmp_path)
    days = [(date(2025, 1, 1) + timedelta(days=i)).isoformat() for i in range(61)]
    with store.connect() as db:
        sid = db.execute("INSERT INTO sessions(meta) VALUES('{}')").lastrowid
        for i, day in enumerate(days):
            add(
                db,
                sid,
                "events",
                {
                    "source": f"source-{i:02d}",
                    "outcome": "ok",
                    "time": day + "T12:00:00Z",
                },
            )
        add(db, sid, "events", {"time": None, "source": "source-01", "outcome": "fail"})
        add(db, sid, "events", {"time": days[0], "source": "source-02"})
        add(db, sid, "detections", {"source": "unrelated"})
    charts = store.overview(sid)
    assert list(charts["days"]) == days[:0:-1]
    assert not charts["hours"]
    assert charts["outcomes"] == {"ok": 61, "fail": 1}
    assert list(charts["sources"].items()) == [
        ("source-02", 2),
        ("source-01", 2),
        *((f"source-{i}", 1) for i in range(60, 52, -1)),
    ]


def test_overview_no_dates(tmp_path):
    store = Store(tmp_path)
    with store.connect() as db:
        sid = db.execute("INSERT INTO sessions(meta) VALUES('{}')").lastrowid
        add(db, sid, "events", {"source": "sample"})
    charts = store.overview(sid)
    assert charts["days"] == charts["hours"] == charts["outcomes"] == {}
    assert charts["sources"] == {"sample": 1}


def test_normalized_record_encoded_once(tmp_path, monkeypatch):
    from sentinel import service, store

    encode = store.encode
    calls = []

    def track(value):
        if isinstance(value, dict) and "raw" in value:
            calls.append(value["id"])
        return encode(value)

    monkeypatch.setattr(service, "encode", track)
    monkeypatch.setattr(store, "encode", track)
    path = tmp_path / "batch.log"
    path.write_text("record one\nrecord two\n")
    analyze(Store(tmp_path), [path], "Batch", contamination=0)
    assert calls == [1, 2]
