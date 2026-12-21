"""Desktop reader acceptance and adversarial input regression checks."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sentinel import ingest


@pytest.mark.parametrize(
    "filename,total,first_parser",
    [
        ("auth.log.sample", 201, "auth"),
        ("apache_access.log.sample", 177, "apache"),
        ("syslog.sample", 125, "syslog"),
        ("windows_events.json.sample", 52, "json"),
    ],
)
def test_original_samples(filename, total, first_parser):
    path = Path(__file__).parents[1] / "data" / "sample_logs" / filename
    events = list(ingest.read_events(path))
    assert len(events) == total
    assert events[0]["parser"] == first_parser
    assert all(e["time"] and not e["error"] for e in events)


@pytest.mark.parametrize("body", ["FAILED 2001:db8::1", "2001:db8::1 FAILURE"])
def test_login(body):
    event = ingest.parse_line(f"2025-01-01T01:15:00+02:00 {body} alice")
    assert event["user"] == "alice"
    assert event["ip"] == "2001:db8::1"
    assert event["outcome"] == "failure"
    assert event["time"] == "2024-12-31T23:15:00.000000+00:00"
    assert event["original_time"] == "2025-01-01T01:15:00+02:00"


def test_ssh():
    raw = "Jan  1 10:20:30 srv sshd[9]: Failed password for invalid user john from 192.0.2.4 port 2222"
    event = ingest.parse_line(raw)
    assert event["inferred_year"] == datetime.now(UTC).year
    assert event["assumed_zone"] == "UTC"
    assert (event["user"], event["host"], event["process"], event["port"]) == (
        "john",
        "srv",
        "sshd",
        2222,
    )
    assert ingest.parse_line(raw, "Text")["time"] is None
    assert ingest.parse_line(raw, "Web")["error"]


def test_syslog_firewall():
    event = ingest.parse_line(
        "Aug  5 09:00:00 srv kernel: [UFW BLOCK] SRC=2001:DB8::1 DST=::1 PROTO=TCP DPT=443"
    )
    assert (
        event["category"],
        event["ip"],
        event["dst"],
        event["action"],
        event["dport"],
    ) == ("firewall", "2001:db8::1", "::1", "BLOCK", 443)
    assert event["port"] is None


@pytest.mark.parametrize(
    "raw",
    [
        "Jan  1 10:20:30 srv dnsmasq[1]: query[A] example.org from 127.0.0.1",
        "client @0x12 127.0.0.1#4 (example.org): query: example.org IN A",
    ],
)
def test_dns(raw):
    event = ingest.parse_line(raw)
    assert (event["ip"], event["query"], event["query_type"]) == (
        "127.0.0.1",
        "example.org",
        "A",
    )


@pytest.mark.parametrize(
    "raw",
    [
        "2025/01/08 04:15:12 [error] failed, client: 192.0.2.1, server: demo",
        "[Wed Jan 08 04:15:12.001 2025] [core:error] [client 192.0.2.1:222] failed",
    ],
)
def test_web_error(tmp_path, raw):
    path = tmp_path / "error.log"
    path.write_text(raw, encoding="utf-8")
    event = next(ingest.read_events(path))
    assert event["time"].startswith("2025-01-08T04:15:12.")
    assert event["ip"] == "192.0.2.1"
    assert event["severity"] == "error"


def test_jsonl_recovery(tmp_path):
    path = tmp_path / "logs.jsonl"
    raw = '{"EventID":4625,"TargetUserName":"A","IpAddress":"::1","raw":"bad","parser":"bad","extra":false}'
    path.write_text("{oops\n" + raw + "\n" + raw, encoding="utf-8")
    bad, first, second = ingest.read_events(path)
    assert bad["error"] and first == second
    assert first["raw"] == raw
    assert first["extra"] == json.loads(raw)
    assert (
        first["event_id"],
        first["category"],
        first["action"],
        first["outcome"],
        first["parser"],
    ) == ("4625", "auth", "login", "failure", "json")


def test_csv(tmp_path):
    path = tmp_path / "example.csv"
    path.write_text(
        'Time,Message,User,IP,dport\n2024-07-22T00:00:00Z,"a,b",,::1,443\nshort\nno,foo,,123.456.1.1,78901',
        encoding="utf-16",
    )
    first, bad, last = ingest.read_events(path)
    assert first["user"] == "" and first["host"] is None
    assert first["message"] == "a,b"
    assert first["dport"] == 443
    assert bad["error"] and bad["raw"] == "short"
    assert last["error"] == "Invalid timestamp; Invalid ip; Invalid dport"
    assert last["time"] is last["ip"] is last["dport"] is None
    assert ingest.preview(path).startswith("Time,")


@pytest.mark.parametrize(
    "raw", [b"", b"\x00\x01", b"\xffabc", b"x" * 65537, b"[{", b"[]", b" \n\r\n"]
)
def test_invalid_files(tmp_path, raw):
    path = tmp_path / "test"
    path.write_bytes(raw)
    with pytest.raises(ValueError):
        list(ingest.read_events(path))


@pytest.mark.parametrize(
    "raw",
    [
        r'{"a":"\ud800"}',
        '{"ip":1,"ip":2}',
        '{"ip":1,"IP":2}',
        '{"a":NaN}',
        '{"a":1e1000}',
        '{"nested":' + "[" * 64 + "1" + "]" * 64 + "}",
    ],
)
def test_invalid_json(raw):
    event = ingest.parse_line(raw)
    assert event["error"] and event["raw"] == raw


def test_streaming_limits(tmp_path):
    path = tmp_path / "partial.log"
    path.write_text("first\n" + "x" * (ingest.MAX_RECORD + 1), encoding="utf-8")
    source = ingest.read_events(path)
    assert next(source)["raw"] == "first"
    with pytest.raises(ValueError, match="Record exceeds"):
        next(source)
    assert len(ingest.preview(path)) == 4096
    with pytest.raises(ValueError, match="regular local"):
        list(ingest.read_events(tmp_path))


def test_sudo_actor():
    actor = ingest.parse_line(
        "Jan  1 00:00:00 srv sudo[8]: pam_unix(sudo:auth): authentication failure; ruser=alice user=root"
    )
    assert actor["user"] == "alice"
    assert actor["target_user"] == "root"
    command = ingest.parse_line(
        "Jan  1 00:00:00 srv sudo[8]: bob : TTY=1 ; USER=root ; COMMAND=/usr/bin/true"
    )
    assert command["user"] == "bob" and command["target_user"] == "root"


def test_invalid_apache_day():
    event = ingest.parse_line("[Sat Jan " + "1" * 5000 + " 04:00:00 2024] [error] bad")
    assert event["time"] is None


def test_bounded_csv_columns(tmp_path):
    p = tmp_path / "sample.csv"
    p.write_text("x" * 4000 + ",y\nfoo,bar", encoding="utf-8")
    with pytest.raises(ValueError, match="columns"):
        list(ingest.read_events(p))


def test_structured_login():
    event = ingest.parse_line(
        '{"category":"Authentication","action":"Logon","status":"Failed"}'
    )
    assert (event["action"], event["outcome"], event["category"]) == (
        "login",
        "failure",
        "auth",
    )


def test_array_evidence(tmp_path):
    path = tmp_path / "events.json"
    original = '{"Message": "hello, [world]"  , "IpAddress":"::1", "n":1.0e+2}'
    path.write_text(f"[\n {original} ,\n{original}\n]", encoding="utf-8-sig")
    assert [e["raw"] for e in ingest.read_events(path)] == [original, original]


@pytest.mark.parametrize(
    "raw", ["[{} x]", "[{},]", "[{}] {}", '[{"a":1,"a":2}]', '[{"a":"\\u0000"}]']
)
def test_bad_arrays(tmp_path, raw):
    path = tmp_path / "invalid.json"
    path.write_text(raw, encoding="utf-8")
    with pytest.raises(ValueError):
        list(ingest.read_events(path))


def test_wrapped_export(tmp_path):
    path = tmp_path / "wrapper.json"
    path.write_text('{"events":[{"EventID":4624}]}', encoding="utf-8")
    event = next(ingest.read_events(path))
    assert event["raw_reencoded"]
    assert event["outcome"] == "success"


def test_structured_untrusted_fields():
    from hypothesis import given
    from hypothesis import strategies as st

    @given(
        st.dictionaries(
            st.sampled_from(
                [
                    "time",
                    "ip",
                    "parser",
                    "raw",
                    "status",
                    "user",
                    "outcome",
                    "dst",
                    "host",
                    "dport",
                    "category",
                    "bytes",
                    "action",
                    "id",
                    "event_id",
                ]
            ),
            st.one_of(
                st.text(alphabet="éßX@ .0[]{}\x00\t\n\r", max_size=80),
                st.floats(),
                st.integers(),
                st.none(),
            ),
        )
    )
    def check(values):
        line = json.dumps(values)
        event = ingest.parse_line(line)
        assert event["raw"] == line and event["parser"] == "json"
        assert "id" not in event
        json.dumps(event, allow_nan=False).encode("utf-8")

    check()


def test_empty_address_retained_only_in_source():
    event = ingest.parse_line('{"ip":""}')
    assert event["ip"] is None and event["extra"]["ip"] == ""


def test_disallow_symbolic_link(tmp_path):
    target = tmp_path / "target"
    target.write_text("first\n", encoding="utf-8")
    link = tmp_path / "indirect"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("Local OS disallows creating a symlink")
    with pytest.raises(ValueError, match="regular local"):
        ingest.preview(link)


def test_json_document_limit(tmp_path):
    path = tmp_path / "big.json"
    with path.open("wb") as f:
        f.truncate(ingest.MAX_DOCUMENT + 1)
    with pytest.raises(ValueError, match="8 MiB"):
        list(ingest.read_events(path))


def test_training_offsets_preserve_local_dates_at_one_instant():
    sample = Path(__file__).parents[1] / "docs" / "offsets.jsonl"
    rows = list(ingest.read_events(sample))
    assert [row["original_time"] for row in rows] == [
        "2026-02-01T00:15:00+04:00",
        "2026-01-31T15:15:00-05:00",
    ]
    assert {row["time"] for row in rows} == {"2026-01-31T20:15:00.000000+00:00"}
    assert [row["raw"] for row in rows] == sample.read_text().splitlines()


def test_ssh_uses_terminal_peer_after_ambiguous_user():
    user = "trainer from 192.0.2.99 port 2222 ssh2"
    row = ingest.parse_line(
        f"Failed password for invalid user {user} from 198.51.100.3 port 31000 ssh2"
    )
    assert (row["user"], row["ip"], row["port"]) == (user, "198.51.100.3", 31000)


@pytest.mark.parametrize(
    "description",
    [
        "Connection closed by 203.0.113.8 port 42 [preauth]",
        "Connection reset by 203.0.113.8 port 43",
        "Received disconnect from 203.0.113.8: 11: closed",
        "Disconnected from 203.0.113.8 port 123",
    ],
)
def test_disconnect_is_not_login_failure(description):
    row = ingest.parse_line(f"Jan  1 10:20:30 lab sshd[9]: {description}")
    assert row["ip"] == "203.0.113.8"
    assert row["outcome"] is None
    assert row["action"] == "disconnect"
    assert (
        ingest.parse_line(f"Jan  1 10:20:30 lab logger[9]: {description}")["ip"] is None
    )


def test_ssh_trailing_detail_cannot_replace_peer():
    row = ingest.parse_line(
        "Failed password for trainer from 192.0.2.5 port 222 ssh1: ruser from 198.51.100.4"
    )
    assert row["ip"] == "192.0.2.5"
    ambiguous = ingest.parse_line(
        "Failed password for a from 192.0.2.5 port 222 ssh2: from 198.51.100.4 port 555 ssh2"
    )
    assert ambiguous["error"] and ambiguous["ip"] is None


@pytest.mark.parametrize(
    ("fields", "peer"),
    [
        ("ruser=training rhost=192.0.2.2 user=alice rhost=198.51.100.5", "192.0.2.2"),
        ("ruser=training rhost=192.0.2.2 rhost=198.51.100.5", "198.51.100.5"),
    ],
)
def test_pam_peer_is_not_replaced_by_account_text(fields, peer):
    event = ingest.parse_line(
        f"Jan  1 00:00:00 host sshd[5]: pam_unix(sshd:auth): authentication failure; {fields}"
    )
    assert not event["error"] and event["ip"] == peer
    assert "rhost=" in event["raw"]


def test_pam_hostname_is_evidence_without_an_ip():
    event = ingest.parse_line(
        "Jan  1 00:00:00 host sshd[5]: pam_unix(sshd:auth): authentication failure; "
        "ruser= rhost=client.example user=training"
    )
    assert not event["error"] and event["ip"] is None
    assert event["source_host"] == "client.example"
    assert event["host"] == "host" and event["outcome"] == "failure"
    assert event["user"] == "training"


def test_conflicting_nginx_client_fields_require_review():
    raw = (
        "2025/01/08 04:15:12 [error] failed, client: 192.0.2.1, "
        "server: lab, client: 198.51.100.8, server: proxy"
    )
    event = ingest.parse_line(raw)
    assert event["ip"] is None and "Ambiguous" in event["error"]
    assert event["raw"] == raw


@pytest.mark.parametrize(
    ("raw", "peer"),
    [
        (
            "[Wed Jan 08 04:15:12.001 2025] [core:error] [client [2001:db8::2]:443] failed",
            "2001:db8::2",
        ),
        (
            "Jan  8 04:15:12 lab httpd/site[7]: [core:error] [pid 5] [remote 192.0.2.2:900] denied",
            "192.0.2.2",
        ),
        (
            "lab nginx[42]: 2025/01/08 04:15:12 [error] failed, client: 192.0.2.3, server: lab",
            "192.0.2.3",
        ),
    ],
)
def test_web_error_envelopes(raw, peer):
    event = ingest.parse_line(raw)
    assert event["ip"] == peer and not event["error"]
    assert event["category"] == "web" and event["raw"] == raw
    if raw.startswith(("Jan", "lab")):
        assert event["host"] == "lab" and event["time"]


def test_apache_client_text_in_request_is_not_a_peer():
    raw = "[Wed Jan 08 04:15:12 2025] [core:error] failed request [client 192.0.2.3]"
    assert ingest.parse_line(raw)["ip"] is None


@pytest.mark.parametrize("request_text", ["", "-", "incomplete", r"\x01\x02", "GET /"])
@pytest.mark.parametrize("mode", ["Auto", "Web"])
def test_rejected_web_request_preserves_envelope(request_text, mode):
    from sentinel.detect import _matches

    raw = f'2001:db8::1 - - [01/Jan/2026:12:00:00 +0200] "{request_text}" 400 12 "-" "-" "-"'
    event = ingest.parse_line(raw, mode)
    assert event["raw"] == raw and not event["error"]
    assert event["category"] == "web" and event["ip"] == "2001:db8::1"
    assert event["time"] == "2026-01-01T10:00:00.000000+00:00"
    assert event["status"] == 400 and event["bytes"] == 12
    assert all(event.get(k) is None for k in ("uri", "method", "action", "protocol"))
    assert list(_matches(event, None)) == ["WEB-004"]


@pytest.mark.parametrize(
    "tail", ['"" 400 2bad', '"" 400', '"partial 400 3', '"" 400 3 "bad', '"" 200 1']
)
def test_untrusted_incomplete_access_envelope(tail):
    line = "192.0.2.1 - - [01/Jan/2026:12:00:00 +0000] " + tail
    assert ingest.parse_line(line, "Web")["error"]
