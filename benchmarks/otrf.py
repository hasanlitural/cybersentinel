"""Offline exercise-level Windows task-change check. No archive extraction."""

import hashlib
import sys
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel import detect, service
from sentinel.rule_ui import read_rules
from sentinel.store import Store

ROOT = Path(__file__).resolve().parents[1]
POSITIVE = {
    "schtask_create.zip",
    "schtask_modification.zip",
    "empire_schtasks_creation_standard_user.zip",
}


def evaluate(folder: Path):
    rules = read_rules(ROOT / "docs/scheduled-task.yml", detect.DEFAULTS)
    target = rules[-1]["id"]
    for line in Path(__file__).with_suffix(".sha256").read_text().splitlines():
        digest, name = line.split()
        with (folder / name).open("rb") as source:
            if hashlib.sha256(source.read(1_048_576)).hexdigest() != digest:
                raise ValueError("Unexpected OTRF archive")
            source.seek(0)
            with zipfile.ZipFile(source) as archive:
                (member,) = archive.infolist()
                if member.file_size > 16 * 1024 * 1024:
                    raise ValueError("Oversized log")
                data = archive.read(member)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_bytes(data)
            store = Store(Path(tmp))
            store.revise(rules)
            sid = service.analyze(store, [path], "Exercise", contamination=0)
            result = store.report(sid, ["detections"])
            if result["session"]["truncated"]:
                raise ValueError("Unexpected truncation")
            hits = [h for h in result["detections"] if h["rule"] == target]
            for hit in hits:
                count, events = store.page(sid, "events", ids=tuple(hit["evidence"]))
                if count != 1 or events[0]["event_id"] not in {"4698", "4702"}:
                    raise ValueError("Invalid task evidence")
            yield (
                name,
                name in POSITIVE,
                len(hits),
                result["session"]["events"],
                result["session"]["errors"],
            )


if __name__ == "__main__":
    for result in evaluate(Path(sys.argv[1])):
        print(*result)
