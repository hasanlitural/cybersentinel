from threading import Event

import pytest

from sentinel import ingest


def test_longest_indicator_match_and_versions(tmp_path):
    path = tmp_path / "offline.txt"
    path.write_text("# Training only\n192.0.2.0/24\n192.0.2.5\n2001:db8::/32\n")
    assert ingest.match_indicator(path, "192.0.2.5", Event()) == "192.0.2.5/32"
    assert ingest.match_indicator(path, "192.0.2.6", Event()) == "192.0.2.0/24"
    assert ingest.match_indicator(path, "2001:db8::1", Event()) == "2001:db8::/32"
    assert ingest.match_indicator(path, "198.51.100.1", Event()) is None


@pytest.mark.parametrize(
    "invalid", ["malformed", "192.0.2.1/24", "::1%eth0", "a" * 1025]
)
def test_invalid_indicator_after_a_match_fails_closed(tmp_path, invalid):
    path = tmp_path / "list"
    path.write_text("192.0.2.5\n" + invalid)
    with pytest.raises(ValueError):
        ingest.match_indicator(path, "192.0.2.5", Event())


def test_indicator_cancel(tmp_path):
    path = tmp_path / "list"
    path.write_text("192.0.2.1")
    stop = Event()
    stop.set()
    with pytest.raises(InterruptedError):
        ingest.match_indicator(path, "192.0.2.1", stop)


def test_long_address_fields_never_reach_ip_parser(monkeypatch, tmp_path):
    def unexpected(*args, **kwargs):
        pytest.fail("Oversized address reached the IP parser")

    monkeypatch.setattr(ingest, "ip_address", unexpected)
    event = ingest.parse_line('{"ip":"' + "a" * 46 + '"}')
    assert event["error"] and event["ip"] is None
    with pytest.raises(ValueError, match="address"):
        ingest.match_indicator(tmp_path / "unused", "a" * 46, Event())


def test_long_network_never_reaches_network_parser(monkeypatch, tmp_path):
    def unexpected(*args, **kwargs):
        pytest.fail("Oversized network reached the network parser")

    monkeypatch.setattr(ingest, "ip_network", unexpected)
    path = tmp_path / "feed"
    path.write_text("a" * 50)
    with pytest.raises(ValueError, match="network"):
        ingest.match_indicator(path, "192.0.2.1", Event())
