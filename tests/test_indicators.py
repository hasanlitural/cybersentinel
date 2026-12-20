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
