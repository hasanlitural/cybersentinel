"""Offline exports. Report structure and output paths are never read from logs."""

import csv
import json
import os
import tempfile
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from html import escape
from io import TextIOWrapper
from pathlib import Path
from typing import IO, Any, TextIO

SECTIONS = ("detections", "incidents", "anomalies", "ips", "events")
SEVERITIES = ("critical", "high", "medium", "low", "info")
LIMITS = (
    "Counts below describe exported rows only. Review detections against original evidence. "
    "Anomalies and local IP scores are indicators, not confirmation of compromise."
)
Row = dict[str, Any]
Cancel = Callable[[], bool] | None


def _check(cancel: Cancel) -> None:
    if cancel is not None and cancel():
        raise InterruptedError("Report export cancelled")


class _Rows:
    """Repeatable cursor in the transaction owned by write_session."""

    def __init__(self, db, sid, section, cancel):
        self.db = db
        self.keys = (sid, section)
        self.cancel = cancel
        self.count = db.execute(
            "SELECT count(*) FROM records WHERE session=? AND kind=?", self.keys
        ).fetchone()[0]

    def __len__(self):
        return self.count

    def __iter__(self):
        for (raw,) in self.db.execute(
            "SELECT data FROM records WHERE session=? AND kind=? ORDER BY seq",
            self.keys,
        ):
            _check(self.cancel)
            yield json.loads(raw)


def write_session(store, sid, sections, path, redact, *, cancel=None):
    """Keep summary and streamed evidence on one SQLite snapshot."""
    if not set(sections) <= set(SECTIONS):
        raise ValueError("Unknown report section")
    if path.resolve() == store.path.resolve():
        raise ValueError("Choose a report destination outside the database")
    with store.connect() as db:
        db.execute("BEGIN")
        session = json.loads(
            db.execute("SELECT meta FROM sessions WHERE id=?", (sid,)).fetchone()[0]
        )
        session["truncated"] = []
        data = {"session": session}
        for kind in sections:
            _check(cancel)
            rows = _Rows(db, sid, kind, cancel)
            if (
                not redact
                and path.suffix.lower() == ".pdf"
                and (
                    len(rows) > 10000
                    or db.execute(
                        "SELECT coalesce(sum(length(data)),0) FROM records WHERE session=? AND kind=?",
                        rows.keys,
                    ).fetchone()[0]
                    > 4000000
                )
            ):
                raise ValueError(
                    "Section too large for PDF. Choose JSON, HTML or CSV for complete evidence."
                )
            data[kind] = rows
        write(path, data, redact, cancel=cancel)


def _json(stream, report, cancel):
    encoder = json.JSONEncoder(ensure_ascii=False, allow_nan=False)
    stream.write("{")
    for i, (name, value) in enumerate(report.items()):
        _check(cancel)
        if i:
            stream.write(",")
        stream.write(encoder.encode(name) + ":")
        if isinstance(value, (_Rows, list)):
            stream.write("[")
            for j, row in enumerate(value):
                _check(cancel)
                if j:
                    stream.write(",")
                stream.write(encoder.encode(row))
            stream.write("]")
        else:
            stream.write(encoder.encode(value))
    stream.write("}")


def _report(data: Row, redact: bool) -> Row:
    """Construct one common view. Nothing free-form crosses the redaction boundary."""
    session = data["session"]
    if data.keys() - {"session", *SECTIONS}:
        raise ValueError("Unknown report section")
    selected = {key: data[key] for key in SECTIONS if key in data}
    truncated = [name for name in selected if name in session.get("truncated", [])]
    summary: Row = {
        "generated_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "disclosure": "Aggregate counts only" if redact else "Sensitive case data",
        "truncated_sections": truncated,
        "limitations": LIMITS,
    }
    for key, rows in selected.items():
        if not isinstance(rows, _Rows) and len(rows) > 10000:
            raise ValueError(f"The {key} section exceeds 10,000 rows")
        summary[f"{key}_rows"] = len(rows)
    if "detections" in selected:
        counts = Counter(str(d.get("severity")).lower() for d in selected["detections"])
        for level in SEVERITIES:
            summary[f"{level}_detections"] = counts.pop(level, 0)
        summary["other_detections"] = sum(counts.values())
    if redact:
        return {"summary": summary}
    return {"summary": summary, "session": session, **selected}


def _records(report: Row, cancel: Cancel) -> Iterator[tuple[str, int, Row]]:
    for section, values in report.items():
        rows = values if isinstance(values, (list, _Rows)) else [values]
        for number, row in enumerate(rows, start=1):
            _check(cancel)
            yield section, number, row


def _display(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def _cell(value: str) -> str:
    """Neutralize spreadsheet formulas, including disguised leading operators."""
    for char in value:
        if char.isspace() or unicodedata.category(char).startswith("C"):
            continue
        if (
            unicodedata.normalize("NFKC", char)
            .lstrip()
            .startswith(("=", "+", "-", "@"))
        ):
            return "'" + value
        break
    return value


def _csv(stream: TextIO, report: Row, cancel: Cancel) -> None:
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
    writer.writerow(("section", "record", "field", "value"))
    for section, number, row in _records(report, cancel):
        for key, value in row.items():
            writer.writerow((section, number, _cell(key), _cell(_display(value))))


_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Siftwarden 1.0 Beta 7 | Analysis report</title>
<style>
body{font:1rem/1.45 system-ui;color:#172932;background:white;max-width:72rem;margin:3% auto;padding:1rem}
h1,h2{font-weight:600;line-height:1.2;break-after:avoid}
h1{font-size:1.6rem}h2{font-size:1.25rem;color:#00635d;border-top:2px solid;padding-top:.5rem}
dl{margin:0;padding:.75rem 0;display:grid;grid-template-columns:minmax(7em,22%) 1fr;gap:.25rem;
border-bottom:1px solid #b8c5ce;overflow-wrap:anywhere;break-inside:avoid}
dt{color:#395362}dd{margin:0;font:0.9rem/1.5 monospace;white-space:pre-wrap;unicode-bidi:plaintext}
</style></head><body><h1>Siftwarden 1.0 Beta 7 &nbsp;/&nbsp; Analysis report</h1>
"""


def _html(stream: TextIO, report: Row, cancel: Cancel) -> None:
    stream.write(_HTML)
    for section, number, row in _records(report, cancel):
        if number == 1:
            stream.write(f"<h2>{section.title()}</h2>")
        stream.write("<dl>")
        stream.writelines(
            f"<dt>{escape(key)}</dt><dd>{escape(_display(value))}</dd>"
            for key, value in row.items()
        )
        stream.write("</dl>\n")
    stream.write("</body></html>")


def _lines(fields: list[str]) -> Iterator[str]:
    for field in fields:
        start = 0
        while start < len(field):
            end = start + 94
            if end < len(field):
                space = field.rfind(" ", start + 48, end)
                if space != -1:
                    end = space + 1
            yield field[start:end]
            start = end


def _pdf(stream: IO[bytes], report: Row, cancel: Cancel) -> None:
    # Use literal text exclusively. Never parse imported strings as markup or URLs.
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

    document = PdfWriter()
    document.add_metadata({"/Title": "Siftwarden 1.0 Beta 7 analysis report"})
    width, height = 595, 842
    fonts = DictionaryObject()
    for alias, name in (
        ("Body", "Courier"),
        ("Label", "Helvetica-Bold"),
        ("Note", "Helvetica"),
    ):
        fonts[NameObject("/" + alias)] = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Font"),
                NameObject("/Subtype"): NameObject("/Type1"),
                NameObject("/BaseFont"): NameObject("/" + name),
            }
        )
    lines: list[str] = []

    def draw(font, size, x, baseline, text):
        # Hexadecimal PDF strings keep every literal delimiter inside the text.
        literal = text.encode("ascii").hex()
        color = "0.08 0.13 0.18" if font == "Body" else "0 0.32 0.32"
        lines.append(
            f"BT /{font} {size} Tf {color} rg {x} {baseline} Td <{literal}> Tj ET"
        )

    def flush():
        if lines:
            page = document.add_blank_page(width, height)
            page[NameObject("/Resources")] = DictionaryObject(
                {NameObject("/Font"): fonts}
            )
            content = DecodedStreamObject()
            content.set_data("\n".join(lines).encode("ascii"))
            page.replace_contents(content.flate_encode())
            lines.clear()

    y = 0.0
    for section, number, row in _records(report, cancel):
        if number == 1:
            y -= 6
        # Courier 9pt, 5.4pt per glyph. Preserve Unicode as visible JSON escapes
        # instead of silently substituting unsupported glyphs in a standard font.
        fields = [
            f"{ascii(key)[1:-1]}: {json.dumps(value, ensure_ascii=True, allow_nan=False)}"
            for key, value in row.items()
        ]
        if section in {"events", "ips", "anomalies"}:
            fields = ["    ".join(fields)]
        label = section.title()
        if section in SECTIONS:
            label += f"  /  {number}"
        # Keep short records together when there is room on a fresh page.
        needed = sum((len(field) + 93) // 94 for field in fields)
        first_line = 68 + 12 * min(25, max(0, needed - 1))
        for i, line in enumerate(_lines(fields)):
            new_page = y < (first_line if i == 0 else 52)
            if new_page:
                _check(cancel)
                flush()
                page_number = len(document.pages) + 1
                if page_number > 1500:
                    raise ValueError(
                        "PDF exceeds 1,500 pages. Select fewer sections or export JSON."
                    )
                draw(
                    "Label",
                    14,
                    40,
                    height - 46,
                    "Siftwarden 1.0 Beta 7   /   Analysis report",
                )
                draw(
                    "Note",
                    9,
                    40,
                    30,
                    "Sensitive data   /   Unicode shown as JSON escapes",
                )
                draw("Note", 9, width - 90, 30, f"Page {page_number}")
                y = height - 74
            if i == 0 or new_page:
                draw("Label", 10, 40, y, label + (" (continued)" if i else ""))
                y -= 14
            draw("Body", 9, 40, y, line)
            y -= 12
        y -= 6
    flush()
    document.write(stream)


def write(
    path: Path, data: Row, redact: bool = False, *, cancel: Cancel = None
) -> None:
    """Replace a user-selected local file only after successful rendering."""
    ext = path.suffix.lower()
    if ext not in {".json", ".html", ".csv", ".pdf"}:
        raise ValueError("Choose a .json, .html, .csv or .pdf file")
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError("Choose a regular file for the report")
    _check(cancel)
    report = _report(data, redact)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as raw:
            temporary = Path(raw.name)
            if ext == ".pdf":
                _pdf(raw.file, report, cancel)
            else:
                with TextIOWrapper(raw.file, encoding="utf-8", newline="") as stream:
                    if ext == ".json":
                        _json(stream, report, cancel)
                    elif ext == ".html":
                        _html(stream, report, cancel)
                    else:
                        _csv(stream, report, cancel)
        _check(cancel)
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
