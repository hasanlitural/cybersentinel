"""Offline Windows record semantics and a disposable runner integration test."""

import os
from pathlib import Path

import pytest

from sentinel import ingest

RECORD = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><Provider Name="Microsoft-Windows-Security-Auditing"/>
<EventID>4625</EventID><Channel>Security</Channel><Computer>target</Computer>
<TimeCreated SystemTime="2026-01-02T03:04:05.1234567Z"/></System>
<EventData><Data Name="TargetUserName">training</Data>
<Data Name="IpAddress">192.0.2.15</Data><Data Name="IpPort">234</Data>
<Data Name="WorkstationName">source</Data></EventData></Event>"""


def test_evtx_identity_and_time():
    event = ingest.windows_record(RECORD)
    assert event["parser"] == "evtx" and event["raw"] == RECORD
    assert event["user"] == "training" and event["outcome"] == "failure"
    assert event["host"] == "target" and event["ip"] == "192.0.2.15"
    assert event["port"] == 234 and event["event_id"] == "4625"
    assert event["time"] == "2026-01-02T03:04:05.123456+00:00"
    assert event["original_time"].endswith("1234567Z")


def test_other_provider_does_not_trigger_security_semantics():
    event = ingest.windows_record(RECORD.replace("Security-Auditing", "Example"))
    assert event["outcome"] is None and event["event_id"] is None
    assert event["extra"]["EventID"] == "4625"


@pytest.mark.parametrize(
    "bad",
    [
        RECORD.replace("IpPort", "IpAddress"),
        RECORD.replace("EventID>4625", "EventID>not-numeric"),
        "<Event/>",
        "<!DOCTYPE Event>" + RECORD,
        "x" * 65537,
    ],
)
def test_reject_bad_rendered_xml(bad):
    with pytest.raises(ValueError):
        ingest.windows_record(bad)


def test_evtx_signature_and_offline_path(tmp_path):
    path = tmp_path / "bad.evtx"
    path.write_bytes(b"invalid")
    with pytest.raises(ValueError, match="EVTX"):
        list(ingest.read_events(path))
    with pytest.raises(ValueError, match="EVTX"):
        ingest.preview(path)


if os.name == "nt" and (
    os.environ.get("CYBERSENTINEL_TEST_EVTX") or os.environ.get("GITHUB_ACTIONS")
):

    def test_windows_native_reader():
        path = Path(os.environ["CYBERSENTINEL_TEST_EVTX"])
        assert "EVTX" in ingest.preview(path)
        records = list(ingest.read_events(path))
        assert records and all(row["parser"] == "evtx" for row in records)
        assert any("CyberSentinel synthetic event" in row["raw"] for row in records)


@pytest.mark.parametrize("mode", ["complete", "cancel", "oversize", "read_error"])
def test_event_api_closes_handles_on_all_paths(tmp_path, monkeypatch, mode):
    import ctypes
    from unittest.mock import Mock

    from sentinel import evtx

    api = Mock()
    api.EvtQuery.return_value = 123
    errors = {"oversize": 122, "read_error": 5}
    monkeypatch.setattr(evtx, "check", lambda _: None)
    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **kw: api, raising=False)
    monkeypatch.setattr(
        ctypes, "get_last_error", lambda: errors.get(mode, 259), raising=False
    )
    monkeypatch.setattr(
        ctypes, "WinError", lambda n: OSError(n, "native error"), raising=False
    )

    def advance(query, size, handle, timeout, flags, count):
        assert query == 123 and size == 1 and timeout == 5000
        if mode == "read_error" or api.EvtNext.call_count > 1:
            return False
        ctypes.cast(handle, ctypes.POINTER(ctypes.c_void_p))[0] = 456
        return True

    def render(context, handle, flags, size, buf, used, count):
        assert handle.value == 456 and flags == 1
        if mode == "oversize":
            return False
        buf.value = RECORD
        return True

    api.EvtNext.side_effect = advance
    api.EvtRender.side_effect = render
    rows = evtx.records(tmp_path / "test.evtx", 65536)
    if mode == "cancel":
        assert next(rows) == RECORD
        rows.close()
    elif mode == "complete":
        assert list(rows) == [RECORD]
    else:
        with pytest.raises(ValueError if mode == "oversize" else OSError):
            list(rows)
    assert api.EvtClose.call_args.args == (123,)
    if mode == "read_error":
        assert api.EvtClose.call_count == 1
    else:
        assert api.EvtClose.call_count == 2
        assert api.EvtClose.call_args_list[0].args[0].value == 456
