import pytest

from benchmarks import model_agreement


def test_model_queues_use_separate_blocks_and_keep_labels_out(monkeypatch):
    records = ["training record"] * 2000
    labels = [
        {
            "LineId": str(i + 1),
            "Content": raw,
            "EventId": "E8" if i % 500 == 1 else "E1",
        }
        for i, raw in enumerate(records)
    ]
    calls = []

    def score(rows, contamination):
        assert contamination == 0.05
        assert len(rows) == 500
        assert all("EventId" not in row and "LineId" not in row for row in rows)
        calls.append(rows[0]["id"])
        return [
            {"id": rows[i]["id"], "flag": flag}
            for i, flag in enumerate(
                ("Isolation Forest", "Isolation Forest + LOF", "LOF")
            )
        ]

    monkeypatch.setattr(model_agreement, "analyze", score)
    assert model_agreement.compare(records, labels) == {
        "rows": 2000,
        "forest": 8,
        "lof": 8,
        "both": 4,
        "either": 12,
        "single_failures": 4,
        "flagged_failures": 4,
    }
    assert calls == [0, 500, 1000, 1500]
    labels[10]["Content"] = "different"
    with pytest.raises(ValueError, match="alignment"):
        model_agreement.compare(records, labels)
    with pytest.raises(ValueError, match="paired"):
        model_agreement.compare(records, labels[:-1])
