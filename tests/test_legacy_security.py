import os
from pathlib import Path

import pytest

from config import settings
from core.log_parser import parse_log, parse_log_file
from core.threat_engine import detect_brute_force, detect_web_attacks
from utils.terminal_view import render_table


@pytest.mark.parametrize(
    "key,value",
    [
        ("ANOMALY_CONTAMINATION", "nan"),
        ("ANOMALY_CONTAMINATION", "inf"),
        ("ANOMALY_CONTAMINATION", "0.51"),
        ("PORT_SCAN_THRESHOLD", "-1"),
        ("BRUTE_FORCE_THRESHOLD", "0"),
        ("BRUTE_FORCE_THRESHOLD", "2\n"),
        ("BRUTE_FORCE_WINDOW_SECONDS", "99999999999999"),
    ],
)
def test_invalid_config_is_not_written(tmp_path: Path, monkeypatch, key, value):
    dest = tmp_path / ".env"
    monkeypatch.setattr(settings, "ENV_PATH", dest)
    assert not settings.update_config(key, value)
    assert not dest.exists()


def test_config_override_affects_runtime_and_preserves_other_keys(
    tmp_path: Path, monkeypatch
):
    dest = tmp_path / ".env"
    dest.write_text("APP_TITLE=Local\n", encoding="utf-8")
    monkeypatch.setattr(settings, "ENV_PATH", dest)
    monkeypatch.setattr(settings, "BRUTE_FORCE_THRESHOLD", 8)
    df = parse_log("2026-01-01 08:00:00 192.0.2.1 FAILED example\n" * 3, "auth")
    assert not detect_brute_force(df)
    assert settings.update_config("BRUTE_FORCE_THRESHOLD", "3")
    assert len(detect_brute_force(df)) == 1
    assert (
        dest.read_text(encoding="utf-8") == "APP_TITLE=Local\nBRUTE_FORCE_THRESHOLD=3\n"
    )


def test_terminal_neutralizes_control_sequences(capsys):
    render_table(["COLUMN"], [["abc\x1b[0m\r\n\x9d\u202edef"]])
    output = capsys.readouterr().out
    assert "abc\\x1b[0m\\r\\n\\x9d\\u202edef" in output


def test_legacy_web_indicators_preserved():
    uris = ["uNiON%20SeLeCt", "'aOr'x='", "about", "'" * 3000]
    df = parse_log(
        "\n".join(
            f'192.0.2.1 - - [30/Jun/2025:12:00:00 +0000] "GET /{uri} HTTP/1.1" 200 120'
            for uri in uris
        ),
        "apache",
    )
    assert sum(a["rule_id"] == "WEB-001" for a in detect_web_attacks(df)) == 2


def test_file_limit_and_input_alias(tmp_path):
    from config.local import write_private

    path = tmp_path / "demo.log"
    with path.open("wb") as stream:
        stream.truncate(65 * 1024 * 1024)
    with pytest.raises(ValueError):
        parse_log_file(str(path))
    path.write_text("original")
    with pytest.raises(ValueError):
        write_private(path, "replacement", source=path)
    assert path.read_text() == "original"
    dest = tmp_path / "case.html"
    write_private(dest, "report", source=path)
    if os.name == "posix":
        assert dest.stat().st_mode & 0o077 == 0


@pytest.mark.skipif(
    os.name != "posix", reason="requires local symlinks and FIFO support"
)
def test_special_files_and_symlinks_rejected(tmp_path, monkeypatch):
    from config.local import write_private

    source = tmp_path / "source"
    source.write_text("original")
    link = tmp_path / "link"
    link.symlink_to(source)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for path in (fifo, link):
        with pytest.raises(ValueError):
            parse_log_file(str(path))
        with pytest.raises(ValueError):
            write_private(path, "unsafe")
    monkeypatch.setattr(settings, "ENV_PATH", link)
    assert not settings.update_config("BRUTE_FORCE_THRESHOLD", "7")
    assert source.read_text() == "original"


@pytest.mark.parametrize(
    "fmt,text",
    [
        ("json", '[{"message":"status","log_type":"web","raw":"spoof"}]'),
        ("csv", "message,log_type,raw\nstatus,web,spoof"),
    ],
)
def test_source_fields_cannot_replace_parser_provenance(fmt, text):
    df = parse_log(text, fmt)
    assert df.iloc[0]["log_type"] == fmt and df.iloc[0]["raw"] != "spoof"
