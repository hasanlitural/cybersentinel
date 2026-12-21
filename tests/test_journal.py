"""Synthetic journalctl -o json exports. Labels fixed before reader changes."""

import json

import pytest

from sentinel.detect import DEFAULTS, Engine
from sentinel.ingest import parse_line, read_events


def entry(index=0, **extra):
    return json.dumps(
        {
            "__REALTIME_TIMESTAMP": str(1704067200123456 + index * 1000000),
            "_COMM": "sshd",
            "_HOSTNAME": "lab",
            "MESSAGE": "Failed password for training from 192.0.2.13 port 52500 ssh2",
            **extra,
        }
    )


def test_microseconds_source_and_identity():
    raw = entry()
    event = parse_line(raw)
    assert event["time"] == "2024-01-01T00:00:00.123456+00:00"
    assert event["raw"] == raw and event["extra"] == json.loads(raw)
    assert event["original_time"] == "1704067200123456"
    assert event["host"] == "lab" and event["process"] == "sshd"
    assert event["outcome"] == "failure" and event["user"] == "training"


@pytest.mark.parametrize("stamp", ["-1", "1.2", True, "9" * 20, [], None])
def test_malformed_journal_clock(stamp):
    assert parse_line(entry(__REALTIME_TIMESTAMP=stamp))["error"]


@pytest.mark.parametrize("message", [[0, 255], None, {"nested": "unsupported"}])
def test_binary_or_duplicate_journal_message(message):
    assert parse_line(entry(MESSAGE=message))["error"]


@pytest.mark.parametrize(
    ("count", "process", "expected"),
    [
        (7, "sshd", True),
        (6, "sshd-session", True),
        (4, "sshd", False),
        (8, "logger", False),
    ],
)
def test_journal_authentication_sequences(tmp_path, count, process, expected):
    path = tmp_path / "journal.jsonl"
    path.write_text(
        "\n".join(
            entry(i, _COMM=process, SYSLOG_IDENTIFIER="sshd") for i in range(count)
        ),
        encoding="utf-8",
    )
    engine = Engine(DEFAULTS)
    hits = [
        hit
        for i, row in enumerate(read_events(path), 1)
        for hit in engine.feed(row | {"id": i})
    ]
    assert any(hit["rule"] == "AUTH-001" for hit in hits) is expected
