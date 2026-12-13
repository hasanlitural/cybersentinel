"""Offline desktop models on small, fully synthetic observation sets."""

import json
from copy import deepcopy

import pytest

from sentinel.models import _features, analyze, risk


def _traffic() -> list[dict]:
    events = [
        {
            "id": i,
            "ip": "192.0.2.2",
            "bytes": 100 + i % 7,
            "status": 200,
            "time": f"2026-01-01T10:{i % 60:02d}:00Z",
        }
        for i in range(99)
    ]
    events.append(
        {
            "id": 99,
            "ip": "2001:db8::1",
            "bytes": 2**32,
            "status": 403,
            "time": "2026-01-02T03:00:00Z",
        }
    )
    return events


def test_both_models_rank_the_planted_outlier_reproducibly():
    events = _traffic()
    original = deepcopy(events)
    first = analyze(events, 0.01)
    assert first == analyze(events, 0.01)
    assert events == original
    assert [row["id"] for row in first] == [99]
    result = first[0]
    assert result["flag"] == "Isolation Forest + LOF"
    assert result["forest"] > 0 and result["lof"] > 1
    assert result["features"]["ip_count"] == 1
    assert result["features"]["user_count"] is None
    assert result["features"]["http_error"] == 1
    assert result["ip"] == "2001:db8::1"
    json.dumps(first, allow_nan=False)


def test_contamination_and_evidence_association():
    events = _traffic()
    times = [e["time"] for e in events]
    events.insert(3, {"id": 201, "bytes": 2**50, "error": "bad timestamp"})
    events.insert(5, {"id": 301})
    selected = analyze(events, 0.20)
    assert 1 < len(selected) <= 40
    assert selected[-1]["id"] == 99
    assert all(row["id"] < 100 for row in selected)
    assert all(row["time"] == times[row["id"]] for row in selected)


def test_missing_invalid_and_equivalent_fields():
    a, b, bad = _features(
        [
            {"time": "2026-01-01T03:00:00Z", "ip": "::ffff:192.0.2.1", "user": "a"},
            {"time": "2026-01-01T01:00:00-02:00", "ip": "192.0.2.1", "user": "a"},
            {"time": "invalid", "ip": "x", "status": 600, "bytes": -1, "user": []},
        ]
    )
    assert a == b
    assert a["ip_count"] == a["user_count"] == 2
    assert all(value is None for value in bad.values())


def test_duplicate_neighborhoods_stay_finite():
    events = [{"id": i, "raw": "abc"} for i in range(99)]
    events.append({"id": 99, "raw": "abcd"})
    result = analyze(events, 0.01)
    assert len(result) == 1 and result[0]["id"] == 99
    assert result[0]["lof"] == pytest.approx(1.0)
    assert result[0]["flag"] == "Isolation Forest"


def test_no_inference_on_insufficient_or_constant_features():
    assert analyze([], 0.05) == []
    assert analyze(_traffic()[:19], 0.05) == []
    assert analyze([{"id": i} for i in range(30)], 0.05) == []
    assert analyze([{"id": i, "raw": "x"} for i in range(30)], 0.05) == []
    with pytest.raises(ValueError, match="5000"):
        analyze([{}] * 5001, 0.05)


@pytest.mark.parametrize("rate", [-1, 0, 0.21, float("nan"), "0.05", True])
def test_invalid_parameters(rate):
    with pytest.raises(ValueError, match="contamination"):
        analyze([], rate)


@pytest.mark.parametrize(
    ("ip", "scope"),
    [
        ("192.168.1.1", "Private"),
        ("::ffff:10.0.0.1", "Private"),
        ("fd00::1", "Private"),
        ("::1", "Loopback"),
        ("::", "Unspecified"),
        ("fe80::1", "Link-local"),
        ("224.0.0.1", "Multicast"),
        ("240.0.0.1", "Reserved"),
        ("100.64.0.1", "Special-use"),
        ("192.0.2.1", "Special-use"),
        ("2606:4700:4700::1111", "Public"),
        ("8.8.8.8", "Public"),
    ],
)
def test_scope_does_not_impact_priority(ip, scope):
    details = risk(ip, 15, 5, 2)
    assert details["scope"] == scope
    assert details["score"] == 40
    assert details["reason"] == "5/15 failures (+10), 2 detections (+30)"


def test_risk_bounds_and_validation():
    ip = "2001:db8::1"
    assert risk(ip, 10000, 0, 0)["score"] == 0
    assert risk(ip, 10000, 10000, 10)["score"] == 100
    assert risk(ip, 1, 1, 0)["score"] < risk(ip, 100, 100, 0)["score"]
    for address in ("invalid", "192.0.2.999", "fe80::1%zone"):
        assert risk(address, 1, 0, 0)["score"] is None
    with pytest.raises(ValueError):
        risk(ip, -1, 0, 0)
    with pytest.raises(ValueError):
        risk(ip, 2, 3, 0)


def test_cyclic_times_do_not_introduce_noise():
    midnight, noon = _features(
        [
            {"time": "2026-01-01T00:00:00Z"},
            {"time": "2026-01-01T12:00:00Z"},
        ]
    )
    assert midnight["utc_sin"] == noon["utc_sin"] == 0
    assert midnight["utc_cos"] == -noon["utc_cos"] == 1


def test_naive_timestamps_do_not_inherit_local_timezone():
    row = _features([{"time": "2026-01-01T00:00:00"}])[0]
    assert row["utc_cos"] is None and row["utc_sin"] is None
