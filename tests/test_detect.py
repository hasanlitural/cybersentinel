"""Security and correlation regression tests on synthetic observations."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from sentinel import detect
from sentinel.ingest import parse_line, read_events


def auth(row, sec, **kwargs):
    start = datetime(2024, 2, 1, 9, tzinfo=UTC)
    return {
        "id": row,
        "category": "auth",
        "action": "login",
        "ip": "192.0.2.1",
        "user": "guest",
        "host": "dc",
        "time": (start + timedelta(seconds=sec)).isoformat(),
        "outcome": "failure",
    } | kwargs


def one(code, **settings):
    return next(r for r in detect.DEFAULTS if r["id"] == code) | settings


def custom(**settings):
    return (
        one(
            "AUTH-001",
            id="LOCAL1",
            name="Check",
            category="Local",
            description="Lab marker",
            contains="probe.*",
            technique="",
            threshold=1,
        )
        | settings
    )


def test_original_data_and_traceability():
    expected = {
        "auth.log.sample": {"AUTH-001", "AUTH-002", "AUTH-004", "AUTH-005", "AUTH-006"},
        "windows_events.json.sample": {"WIN-001", "WIN-002", "AUTH-003"},
        "syslog.sample": {"SYS-001", "SYS-002"},
        "apache_access.log.sample": {"WEB-001", "WEB-002", "WEB-003", "WEB-006"},
    }
    for file, required in expected.items():
        engine = detect.Engine(detect.DEFAULTS)
        observed = set()
        for row, event in enumerate(read_events(Path("data/sample_logs") / file), 1):
            for finding in engine.feed(event | {"id": row}):
                observed.add(finding["rule"])
                assert finding["evidence"][-1] == row
                assert (
                    not finding["technique"]
                    or finding["technique"] in detect.TECHNIQUES
                )
        assert observed >= required


def test_same_identity_sequence_ignores_late_events_and_resets():
    engine = detect.Engine([one("AUTH-004", threshold=2, seconds=10)])
    assert not engine.feed(auth(1, 2))
    assert not engine.feed(auth(2, 1))
    assert not engine.feed(auth(3, 3, outcome="success"))
    assert not engine.feed(auth(4, 4))
    assert not engine.feed(auth(5, 6))
    for field in ["ip", "host", "user"]:
        assert not engine.feed(auth(6, 7, outcome="success", **{field: None}))
    assert engine.feed(auth(7, 14, outcome="success"))[0]["evidence"] == [4, 5, 7]
    assert not engine.feed(auth(8, 20, outcome="success"))


def test_window_distinctness_expiry_and_suppression():
    engine = detect.Engine([one("AUTH-006", threshold=2, seconds=5)])
    rows = ["a", "a", "b", "c", "d", "e", "f", "g", "h"]
    alerts = [f for i, u in enumerate(rows) for f in engine.feed(auth(i, i, user=u))]
    assert [f["evidence"] for f in alerts] == [[1, 2], [7, 8]]
    assert not engine.feed(auth(9, 60, user="i"))
    assert not engine.feed(auth(10, 66, user="j"))


@pytest.mark.parametrize(
    ("code", "event"),
    [
        (
            "NET-001",
            {"category": "firewall", "action": "DROP", "dport": 22, "dst": "192.0.2.2"},
        ),
        ("NET-003", {"category": "dns", "query": "x" * 49 + ".example"}),
        ("AUTH-007", {"outcome": "success"}),
    ],
)
def test_repeats_are_not_fan_out(code, event):
    engine = detect.Engine([one(code, threshold=2)])
    for n in range(3):
        assert not engine.feed(auth(n, n, **event))
    hit = engine.feed(
        auth(
            4,
            4,
            **(event | {"host": "dc2", "dport": 23, "query": "y" * 50 + ".example"}),
        )
    )
    assert hit[0]["evidence"] == [2, 4]


def test_bounded_lru(monkeypatch):
    monkeypatch.setattr(detect, "MAX_GROUPS", 3)
    engine = detect.Engine([one("AUTH-001", threshold=2)])
    for n in [1, 2, 3, 4, 1]:
        assert not engine.feed(auth(n, n, ip=f"192.0.2.{n}"))
    assert len(engine.windows) == 3


def test_firewall_drop_is_not_an_account_lockout():
    record = parse_line(
        "Nov  1 00:00:00 host kernel: BLOCKED SRC=192.0.2.1 DST=192.0.2.2 DPT=53"
    )
    assert not detect.Engine(detect.DEFAULTS).feed(record | {"id": 1})


@pytest.mark.parametrize(
    "patch",
    [
        {"id": "wrong!"},
        {"enabled": "False"},
        {"ignore_ips": ["*"]},
        {"ignore_ips": [1]},
        {"contains": ""},
        {"contains": "\x00"},
        {"description": "a" * 513},
        {"regex": "evil"},
        {"technique": []},
        {"severity": "urgent"},
        {"threshold": True},
        {"threshold": 101},
        {"seconds": 0},
        {"seconds": 86401},
        {"version": 0},
    ],
)
def test_bad_custom_rule(patch):
    with pytest.raises(ValueError):
        detect.Engine([custom(**patch)])


def test_builtin_and_duplicate_protection():
    for rules in (
        [one("AUTH-001", description="altered")],
        [one("AUTH-004", contains="x")],
        [custom(), custom()],
        [custom()] * 65,
        [{}],
        None,
    ):
        with pytest.raises(ValueError):
            detect.validate(rules)


def test_literal_allowlist_and_disablement():
    engine = detect.Engine([custom(ignore_ips=["2001:db8::1"])])
    event = {"id": 42, "raw": "PROBE.* fail"}
    assert engine.feed(event)[0]["evidence"] == [42]
    assert not engine.feed(event | {"ip": "2001:db8::1"})
    assert not engine.feed(event | {"raw": "probe something"})
    assert not detect.Engine([custom(enabled=False)]).feed(event)


@given(st.lists(st.integers(0, 1000), max_size=50))
def test_sliding_count_matches_reference(seconds):
    engine = detect.Engine([one("AUTH-001", threshold=3, seconds=60)])
    observed = []
    expected = []
    seconds = sorted(seconds)
    for i, t in enumerate(seconds):
        observed.extend(f["evidence"] for f in engine.feed(auth(i, t)))
        if (
            i >= 2
            and t - seconds[i - 2] <= 60
            and (not expected or t - seconds[expected[-1][-1]] > 60)
        ):
            expected.append([i - 2, i - 1, i])
    assert observed == expected


def test_malformed_times_no_correlation():
    engine = detect.Engine([one("AUTH-001", threshold=2)])
    for bad in [None, "bad", "2024-01-01T00:00:00"]:
        assert not engine.feed(auth(1, 1, time=bad))
    assert not engine.feed(auth(2, 2))


@pytest.mark.parametrize(
    ("code", "event"),
    [
        ("WEB-004", {"category": "web", "status": 403}),
        ("WEB-005", {"category": "web", "uri": "/path?q=%257Ccmd"}),
        ("NET-002", {"category": "firewall", "dport": 31337}),
        ("NET-004", {"category": "web", "bytes": 10 * 1024**2, "status": 200}),
        ("PRIV-001", {"process": "sudo", "message": "incorrect password"}),
    ],
)
def test_additional_default_indicators(code, event):
    rule = one(code)
    engine = detect.Engine([rule])
    rows = list(range(rule["threshold"]))
    results = [hit for i in rows for hit in engine.feed(auth(i, i, **event))]
    assert [hit["evidence"] for hit in results] == [rows]


def test_authentication_aliases_and_identity_boundary():
    engine = detect.Engine([one("AUTH-001", threshold=2)])
    assert not engine.feed(auth(1, 1, action="Logon"))
    assert engine.feed(auth(2, 2, action="Authentication"))
    engine = detect.Engine([one("AUTH-007", threshold=2)])
    for i in range(2):
        host = f"workstation-{i}"
        assert not engine.feed(
            auth(
                i,
                i,
                event_id="4624",
                outcome="success",
                host=host,
                extra={"WorkstationName": host},
            )
        )


def test_threshold_one_does_not_invent_required_fields():
    assert not detect.Engine([one("NET-001", threshold=1)]).feed(
        auth(1, 1, category="firewall", action="DROP")
    )
    assert not detect.Engine([one("AUTH-006", threshold=1)]).feed(auth(1, 1, user=None))


@pytest.mark.parametrize(
    ("message", "action"),
    [
        ("PAM 1 more authentication failure; rhost=192.0.2.1", "failure summary"),
        ("PAM 7 more authentication failures; rhost=192.0.2.1", "failure summary"),
        ("Disconnecting: Too many authentication failures for trainee", "disconnect"),
    ],
)
def test_failure_summaries_do_not_increment_attempt_count(message, action):
    engine = detect.Engine([one("AUTH-001", threshold=2)])
    prefix = "Jan  1 08:00:00 host sshd[3]: "
    login = parse_line(
        prefix + "Failed password for trainee from 192.0.2.1 port 2 ssh2"
    )
    assert not engine.feed(login | {"id": 1})
    summary = parse_line(prefix + message)
    assert not engine.feed(summary | {"id": 2})
    assert summary["action"] == action and summary["outcome"] != "failure"
    assert summary["raw"] == prefix + message
    assert engine.feed(login | {"id": 3})[0]["evidence"] == [1, 3]


def test_pam_rollup_is_not_a_new_sudo_request():
    engine = detect.Engine([one("PRIV-001", threshold=2)])
    prefix = "Jan  1 08:00:00 host sudo[8]: "
    request = parse_line(
        prefix + "pam_unix(sudo:auth): authentication failure; ruser=trainer user=root"
    )
    summary = parse_line(
        prefix + "PAM 2 more authentication failures; ruser=trainer user=root"
    )
    assert not engine.feed(request | {"id": 1})
    assert not engine.feed(summary | {"id": 2})
    assert engine.feed(request | {"id": 3})[0]["evidence"] == [1, 3]
