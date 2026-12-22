import csv
import json
import os
from pathlib import Path

import pandas as pd
import pytest
from pypdf import PdfReader

from core.report_generator import generate_html_report
from sentinel.export import write

SCRIPT = '<script>alert("tamper-token")</script>'
DATA = {
    "session": {"name": SCRIPT, "truncated": ["events"], "sources": ["sensitive.log"]},
    "events": [{"id": 1, "user": "alice", "raw": SCRIPT, "time": None}],
    "detections": [
        {"severity": "High", "evidence": [1], "technique": "T1110"},
        {"severity": SCRIPT},
    ],
    "incidents": [{"history": [{"note": "sensitive note"}]}],
    "anomalies": [{"features": {"account": "alice"}}],
    "ips": [{"ip": "192.0.2.1"}],
}


@pytest.mark.parametrize("suffix", ["html", "csv", "json", "pdf"])
def test_aggregate_does_not_include_untrusted_content(tmp_path: Path, suffix: str):
    path = tmp_path / f"summary.{suffix}"
    write(path, DATA, redact=True)
    text = (
        "".join(page.extract_text() for page in PdfReader(path).pages)
        if suffix == "pdf"
        else path.read_text(encoding="utf-8")
    )
    assert "Aggregate counts only" in text
    assert "high_detections" in text
    for private in (
        "sensitive.log",
        "sensitive note",
        "alice",
        "192.0.2.1",
        "tamper-token",
    ):
        assert private not in text


def test_desktop_html_escapes_keys_and_values(tmp_path: Path):
    path = tmp_path / "case.HTML"
    write(path, dict(DATA, incidents=[{SCRIPT: SCRIPT}]))
    text = path.read_text(encoding="utf-8")
    assert SCRIPT not in text
    assert text.count("&lt;script&gt;") == 5
    assert "Content-Security-Policy" in text


def test_cli_html_escapes_evidence_and_attributes():
    data = pd.DataFrame(
        [{"severity": '" onclick="tamper-token', "detail": SCRIPT, "src_ip": SCRIPT}]
    )
    text = generate_html_report(data, data, filename=SCRIPT)
    assert SCRIPT not in text and 'onclick="tamper-token' not in text
    assert "&lt;script&gt;" in text and "showing 1 of 1" in text
    assert "Executive Summary" in generate_html_report(data, data)


def test_json_counts_truncation_and_selected_fields(tmp_path: Path):
    path = tmp_path / "case.json"
    write(path, DATA)
    report = json.loads(path.read_text(encoding="utf-8"))
    summary = report.pop("summary")
    assert summary["truncated_sections"] == ["events"]
    assert summary["high_detections"] == summary["other_detections"] == 1
    assert report == DATA
    write(path, {"session": {}, "events": []})
    output = json.loads(path.read_text(encoding="utf-8"))
    assert "incidents" not in output
    assert output["summary"]["events_rows"] == 0
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0


def test_csv_neutralizes_formula_keys_and_values(tmp_path: Path):
    path = tmp_path / "case.csv"
    formulas = ["=2+2", " +2", "\r\n@f", "\t-SUM(A1)", "\ufeff＝4", "\x00=3"]
    write(path, {"session": {}, "events": [{s: s} for s in formulas]})
    with path.open(encoding="utf-8", newline="") as stream:
        rows = [r for r in csv.reader(stream) if r[0] == "events"]
    assert [row[2:] for row in rows] == [["'" + f, "'" + f] for f in formulas]


def test_pdf_pagination_and_literal_text(tmp_path: Path):
    path = tmp_path / "case.pdf"
    data = {"session": {}, "incidents": [{"note": "界" * 3000 + " END"}]}
    write(path, data)
    pages = PdfReader(path).pages
    assert len(pages) >= 3
    for number, page in enumerate(pages, start=1):
        text = page.extract_text()
        assert text.count("Analysis report") == 1
        assert f"Page {number}" in text
        assert r"\u754c" in text
        if number > 1:
            assert "(continued)" in text
    assert "END" in pages[-1].extract_text()


def test_export_failure_preserves_original(tmp_path: Path):
    path = tmp_path / "old.json"
    path.write_bytes(b"untouched")
    with pytest.raises(ValueError):
        write(path, {"session": {}, "events": [{"field": float("nan")}]})
    assert path.read_bytes() == b"untouched"
    assert list(tmp_path.iterdir()) == [path]
    with pytest.raises(ValueError):
        write(tmp_path / "report.exe", DATA)
    with pytest.raises(ValueError):
        write(path, {"session": {}, "untrusted": []})
    with pytest.raises(ValueError):
        write(path, {"session": {}, "events": [{}] * 10001})


@pytest.mark.skipif(os.name != "posix", reason="requires symlink creation privilege")
def test_symlink_not_followed(tmp_path: Path):
    source = tmp_path / "input.txt"
    source.write_bytes(b"untouched")
    link = tmp_path / "case.csv"
    link.symlink_to(source)
    with pytest.raises(ValueError):
        write(link, DATA)
    assert source.read_bytes() == b"untouched"


@pytest.mark.parametrize("suffix", ["html", "csv", "json", "pdf"])
def test_cancelled_export_keeps_previous_report(tmp_path: Path, suffix: str):
    path = tmp_path / f"report.{suffix}"
    path.write_bytes(b"unchanged")
    responses = iter([False, True])
    with pytest.raises(InterruptedError):
        write(path, DATA, cancel=lambda: next(responses))
    assert list(tmp_path.iterdir()) == [path]
    assert path.read_bytes() == b"unchanged"


def test_synthetic_report_preserves_evidence_links(tmp_path: Path):
    from sentinel.service import analyze
    from sentinel.store import Store

    store = Store(tmp_path)
    demo = Path(__file__).resolve().parents[1] / "docs/demo.log.sample"
    sid = analyze(store, [demo], "Synthetic demo", contamination=0)
    path = tmp_path / "case.json"
    write(path, store.report(sid, ["detections", "ips"]))
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["session"]["events"] == 40
    assert "events" not in data
    assert [row["rule"] for row in data["detections"]] == ["AUTH-001", "AUTH-004"]
    assert data["detections"][1]["evidence"] == [35, 36, 37, 38]
    assert data["ips"][0]["ip"] == "203.0.113.78"


def test_pdf_delimiters_stay_literal_without_links(tmp_path: Path):
    path = tmp_path / "literal.pdf"
    message = "review > Tj ET Q /URI (https://example.invalid/) <"
    write(path, {"session": {}, "incidents": [{"note": message}]})
    page = PdfReader(path).pages[0]
    assert message in page.extract_text()
    assert not page.get("/Annots")
    assert b"example.invalid" not in page.get_contents().get_data()
