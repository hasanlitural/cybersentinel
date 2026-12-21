"""Inventory the installed online edition. Run with its private interpreter."""

import base64
import csv
import hashlib
import json
import sys
from importlib.metadata import PackagePath, distributions
from pathlib import Path

SKIPPED = {"PySide6/vcomp140.dll", "shiboken6/vcomp140.dll"}
SQLITE = "1f6993a4eb45403b6bf7145a1f08193634aea21b69b84ee8ce5ce2861e7ac94d"
OPENMP = "294397f642d824a97de354aa625f993a97f34d729eca1bde56d5a897ae574888"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory(root):
    packages = root / "packages"
    expected = {}
    removed = set()
    for dist in distributions(path=[str(packages)]):
        for name, checksum, _size in csv.reader(dist.read_text("RECORD").splitlines()):
            entry = PackagePath(name)
            if entry.as_posix() in SKIPPED:
                removed.add(entry.as_posix())
                assert not dist.locate_file(entry).exists()
                continue
            if entry.suffix.lower() not in (".exe", ".dll", ".pyd"):
                continue
            algorithm, encoded = checksum.split("=", 1)
            assert algorithm == "sha256"
            value = base64.urlsafe_b64decode(encoded + "==").hex()
            path = dist.locate_file(entry).resolve(strict=True)
            assert path.is_relative_to(packages) and path not in expected
            expected[path] = (dist.metadata["Name"], value)
    assert removed == SKIPPED
    components = []
    for file in sorted(root.rglob("*")):
        if file.suffix.lower() not in (".exe", ".dll", ".pyd"):
            continue
        value = digest(file)
        if file.is_relative_to(packages):
            origin, locked = expected.pop(file)
            assert value == locked, file.name
        elif file.name == "sqlite3.dll":
            origin = "SQLite"
            assert value == SQLITE
        elif file.name == "unins000.exe":
            origin = "Inno Setup"
        else:
            origin = "interpreter directory"
        components.append(
            {
                "type": "file",
                "name": file.relative_to(root).as_posix(),
                "hashes": [{"alg": "SHA-256", "content": value}],
                "properties": [{"name": "siftwarden:origin", "value": origin}],
            }
        )
    assert not expected
    assert [digest(f) for f in root.rglob("vcomp140.dll")] == [OPENMP]
    assert [digest(f) for f in root.rglob("sqlite3.dll")] == [SQLITE]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
    }


if __name__ == "__main__":
    report = inventory(Path(sys.executable).resolve().parent)
    Path("online.cdx.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(len(report["components"]), "installed native files")
