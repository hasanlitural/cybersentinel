import json

import pytest

from sentinel import export
from sentinel.store import Store


@pytest.fixture
def large(tmp_path):
    store = Store(tmp_path)
    with store.connect() as db:
        db.execute("INSERT INTO sessions(meta) VALUES(?)", ('{"name":"private"}',))
        db.executemany(
            "INSERT INTO records(session,kind,data) VALUES(1,'events',?)",
            ((json.dumps({"id": i, "raw": "x" * 405}),) for i in range(10001)),
        )
    return store


@pytest.mark.parametrize("ext", ["json", "csv", "html"])
def test_last_record_in_large_export(tmp_path, large, ext):
    out = tmp_path / ("result." + ext)
    export.write_session(large, 1, ["events"], out, False)
    content = out.read_text()
    if ext == "json":
        report = json.loads(content)
        assert len(report["events"]) == report["summary"]["events_rows"] == 10001
        assert report["events"][-1]["id"] == 10000
        assert not report["summary"]["truncated_sections"]
    else:
        assert "10000" in content and "10001" in content


def test_complete_redacted_and_failed_export(tmp_path, large):
    out = tmp_path / "report.json"
    export.write_session(large, 1, ["events"], out, True)
    report = json.loads(out.read_text())
    assert list(report) == ["summary"] and report["summary"]["events_rows"] == 10001
    before = out.read_bytes()
    calls = iter([False] * 50 + [True])
    with pytest.raises(InterruptedError):
        export.write_session(
            large, 1, ["events"], out, False, cancel=lambda: next(calls)
        )
    assert out.read_bytes() == before
    with pytest.raises(ValueError, match="PDF"):
        export.write_session(large, 1, ["events"], out.with_suffix(".pdf"), False)
