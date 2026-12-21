"""Terminate a disposable monitor after a committed poll and check its recovery."""

import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic

from sentinel import backup, export, service
from sentinel.store import Store


def writer(folder):
    def interrupt(message):
        if message.startswith("Monitoring"):
            os._exit(37)

    service.analyze(
        Store(folder),
        [folder / "first.log"],
        "Interrupted",
        interval=1,
        progress=interrupt,
    )


def review():
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        first, second = folder / "first.log", folder / "second.log"
        first.write_text("first\n" * 501)
        child = subprocess.run(
            [sys.executable, "-m", "benchmarks.recovery", str(folder)],
            timeout=30,
            check=False,
        )
        assert child.returncode == 37
        store = Store(folder)
        assert backup.check(store)
        saved = store.history()[0]
        assert saved["state"] == "Partial" and saved["events"] == 500
        backup.write(store, folder / "after.swbackup")
        backup.restore(folder, "Recovered", folder / "after.swbackup")
        assert Store(folder, "Recovered").history() == store.history()
        print(
            "Recovered 500 committed records, remaining input marked partial",
            flush=True,
        )

        class Producer(Event):
            polls = 0

            def wait(self, timeout=None):
                self.polls += 1
                if self.polls == 1:
                    first.rename(folder / "first.log.1")
                    first.write_text("replacement\n")
                if self.polls == 403:
                    self.set()
                return self.is_set()

        for f in (first, second):
            with f.open("w") as stream:
                for i in range(100000):
                    print(f.name, i, file=stream)
        start = monotonic()
        sid = service.analyze(
            store, [first, second], "Rotation", interval=1, stop=Producer()
        )
        assert store.history()[0]["state"] == "Stopped"
        seen = {first.name: 0, second.name: 0}
        replacements = 0
        with store.connect() as db:
            for (raw,) in db.execute(
                "SELECT data FROM records WHERE session=? AND kind='events' ORDER BY seq",
                (sid,),
            ):
                event = json.loads(raw)
                name = event["source"]
                if event["raw"] == "replacement":
                    assert name == first.name and seen[name] == 100000
                    replacements += 1
                else:
                    assert event["raw"] == f"{name} {seen[name]}"
                    seen[name] += 1
        assert seen == {first.name: 100000, second.name: 100000} and replacements == 1
        out = folder / "events.json"
        export.write_session(store, sid, ["events"], out, False)
        assert out.read_bytes().count(b'"raw":') == 200001
        print(
            "Verified 200001 records and JSON export",
            out.stat().st_size,
            round(monotonic() - start, 2),
        )


if __name__ == "__main__":
    if len(sys.argv) > 1:
        writer(Path(sys.argv[1]))
    else:
        review()
