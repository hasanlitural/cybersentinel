"""Compare the online inventory with locked wheels and python-embed.yml output."""

import hashlib
import json
import re
from pathlib import Path
from zipfile import ZipFile

from .installed_inventory import SKIPPED, SQLITE, digest


def wheels(paths, *, offline=False):
    folder = Path("packaging" if offline else "packaging/beta7")
    pins = (folder / "windows-py314.lock").read_text().splitlines()[1:]
    pending = {line.split(" --hash=sha256:")[1] for line in pins}
    assert len(pending) == (22 if offline else 24)
    files = {}
    for wheel in paths:
        pending.remove(digest(wheel))
        with ZipFile(wheel) as source:
            for item in source.infolist():
                if item.filename in SKIPPED or not item.filename.lower().endswith(
                    (".dll", ".pyd", ".exe")
                ):
                    continue
                name = "packages/" + item.filename
                assert name not in files
                with source.open(item) as stream:
                    files[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    assert not pending and len(files) == (498 if offline else 508)
    return files


def verify(inventory, log, paths, *, offline=False):
    if not __debug__:
        raise RuntimeError("Run this review with Python assertions enabled.")
    entries = json.loads(inventory.read_text())["components"]
    assert all(c["hashes"][0]["alg"] == "SHA-256" for c in entries)
    actual = {c["name"]: c["hashes"][0]["content"] for c in entries}
    total = 532 if offline else 542
    assert len(entries) == len(actual) == total
    expected = wheels(paths, offline=offline)
    names = re.findall(
        r"PSF-archive ([A-F0-9]{64}) ([a-zA-Z0-9_.-]+) [^\n]* Valid(?:\n|$)",
        log.read_text(),
    )
    assert len(names) == len({name for _, name in names}) == 32
    expected.update({name: value.lower() for value, name in names})
    expected["sqlite3.dll"] = SQLITE
    assert len(expected) == total - 1
    for name, value in expected.items():
        if actual.pop(name) != value:
            raise ValueError(f"Archive mismatch for {name}")
    assert list(actual) == ["unins000.exe"]
    print(
        f"{len(expected)} native files match pinned archives. Inno generated the uninstaller."
    )


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--offline", action="store_true", help="Compare the 22-wheel offline kit"
    )
    parser.add_argument("inventory", type=Path)
    parser.add_argument("log", type=Path)
    parser.add_argument("wheels", nargs="+", type=Path)
    args = parser.parse_args()
    verify(args.inventory, args.log, args.wheels, offline=args.offline)
