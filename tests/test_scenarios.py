from benchmarks.scenarios import evaluate, findings, scenarios
from sentinel.detect import DEFAULTS


def test_rule_pairs_and_evidence():
    cases = scenarios()
    targets = [r["id"] for r in DEFAULTS]
    paired = cases[: 2 * len(targets)]
    assert sorted(c.rule for c in paired[::2]) == sorted(targets)
    for case, control in zip(paired[::2], paired[1::2], strict=True):
        assert case.review and not control.review and case.rule == control.rule
        matched = [hit for hit in findings(case) if hit["rule"] == case.rule]
        assert matched, case.name
        for hit in matched:
            assert hit["evidence"] and set(hit["evidence"]) <= set(
                range(1, len(case.rows) + 1)
            )
        assert not findings(control), control.name


def test_disposition_is_independent_of_signal():
    cases = {case.name: case for case in scenarios()}
    approved = cases["approved night shift"]
    unapproved = cases["unscheduled night access"]
    assert approved.review != unapproved.review
    assert findings(approved) == findings(unapproved)
    summary = evaluate()
    assert summary["tp"] + summary["fn"] == sum(c.review for c in cases.values())
    assert summary["tn"] + summary["fp"] == sum(not c.review for c in cases.values())
    assert ["fp", "AUTH-005", "approved night shift"] in summary["mismatches"]
    assert ["fn", "NET-004", "unapproved single export"] in summary["mismatches"]
