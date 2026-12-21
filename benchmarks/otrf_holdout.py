"""Count exercise-level matches for two separately scoped Windows rules."""

import hashlib
import sys
import zipfile
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel import service
from sentinel.rule_ui import read_rules
from sentinel.store import Store


def evaluate(folder: Path):
    manifest = Path(__file__).with_suffix(".txt")
    rules = [
        read_rules(manifest.parents[1] / "docs" / name, [])[0]
        for name in ("scheduled-task.yml", "task-process.yml")
    ]
    for line in manifest.read_text().splitlines():
        expected, label, name = line.split()
        archive = folder / Path(name).name
        with archive.open("rb") as source:
            if hashlib.sha256(source.read(5 * 1024 * 1024 + 1)).hexdigest() != expected:
                raise ValueError("Archive mismatch")
            source.seek(0)
            with zipfile.ZipFile(source) as z:
                (item,) = z.infolist()
                if item.file_size > 128 * 1024 * 1024:
                    raise ValueError("Oversized exercise")
                data = z.read(item)
        with TemporaryDirectory() as root:
            path = Path(root) / "events.jsonl"
            path.write_bytes(data)
            store = Store(Path(root))
            store.revise(rules)
            sid = service.analyze(store, [path], "Holdout", contamination=0)
            report = store.report(sid, ["detections"])
            if report["session"]["truncated"]:
                raise ValueError("Incomplete result")
            counts = Counter(hit["rule"] for hit in report["detections"])
            yield (
                archive.name,
                label,
                report["session"]["events"],
                report["session"]["errors"],
                *(counts[rule["id"]] for rule in rules),
            )


if __name__ == "__main__":
    for result in evaluate(Path(sys.argv[1])):
        print(*result, flush=True)
