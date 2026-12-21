import json
from pathlib import Path

from sentinel import backup, service
from sentinel.rule_ui import read_rules
from sentinel.store import Store


def test_task_image_requires_exact_scope_and_path(tmp_path):
    store = Store(tmp_path)
    rule = read_rules(Path("docs/task-process.yml"), [])[0]
    store.revise([rule])
    base = {
        "Provider": "Microsoft-Windows-Sysmon",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 1,
        "Image": r"C:\Windows\System32\SCHTASKS.EXE",
    }
    path = tmp_path / "events.jsonl"
    path.write_text(
        "\n".join(
            json.dumps(base | over)
            for over in [
                {},
                {"Provider": "Other"},
                {"Channel": "Other"},
                {"EventID": 11},
                {"Image": r"C:\Other\MySchTasks.exe"},
                {"Image": r"C:\schtasks.exe.old"},
                {"SourceName": "Other"},
            ]
        )
    )
    sid = service.analyze(store, [path], "Scope")
    result = store.report(sid, ["detections"])["detections"]
    assert [r["evidence"] for r in result] == [[1]]
    assert "Sysmon" in result[0]["reason"]
    snapshot = tmp_path / "case.swbackup"
    backup.write(store, snapshot)
    backup.restore(tmp_path, "Restored", snapshot)
    restored = Store(tmp_path, "Restored")
    assert restored.versions()[0][1] == [rule]
    sid = service.analyze(restored, [path], "Reopened")
    assert restored.report(sid, ["detections"])["detections"] == result
