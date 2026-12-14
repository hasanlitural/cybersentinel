"""Freeze on the target OS. Run from the repository root in an isolated venv."""

import shutil
import sys
from importlib.metadata import distribution
from pathlib import Path

from packaging.requirements import Requirement
from PyInstaller.__main__ import run


def collect_notices(dest: Path) -> None:
    shutil.copytree("packaging/notices", dest)
    shutil.copyfile("LICENSE", dest / "CyberSentinel-MIT.txt")
    shutil.copyfile(
        Path(sys.base_prefix)
        / (
            "LICENSE.txt"
            if sys.platform == "win32"
            else f"lib/python{sys.version_info.major}.{sys.version_info.minor}/LICENSE.txt"
        ),
        dest / "Python-LICENSE.txt",
    )
    shutil.copyfile("docs/detection.md", dest / "detection.md")
    dependencies = Path("requirements.txt").read_text().splitlines()
    dependencies.append("pyinstaller")
    inventory = {}
    while dependencies:
        req = Requirement(dependencies.pop())
        if req.marker and not req.marker.evaluate():
            continue
        dist = distribution(req.name)
        if dist.name in inventory:
            continue
        inventory[dist.name] = dist.version
        dependencies.extend(dist.requires or [])
        for path in dist.files or []:
            if not path.parts[0].endswith(".dist-info") or ".." in path.parts:
                continue
            if not any(
                k in str(path).lower() for k in ("license", "notice", "copying")
            ):
                continue
            target = dest / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(dist.locate_file(path), target)
    (dest / "build-inventory.txt").write_text(
        "Runtime and bundler dependencies (superset of frozen modules)\n"
        + sys.version
        + "\n"
        + "".join(f"{k}=={v}\n" for k, v in sorted(inventory.items())),
        encoding="utf-8",
    )


if __name__ == "__main__":
    options = [
        "--onedir",
        "--windowed",
        "--noupx",
        "--name=CyberSentinel",
        "--specpath=build",
        f"--paths={Path.cwd()}",
        f"--add-data={Path('sentinel/icon.png').resolve()}:sentinel",
        "--hidden-import=PySide6.QtSvg",
        "--collect-data=pyqtgraph",
    ]
    if sys.platform == "win32":
        options.extend(
            [
                f"--icon={Path('sentinel/icon.ico').resolve()}",
                f"--version-file={Path('packaging/version.txt').resolve()}",
            ]
        )
    run([*options, "packaging/launcher.py"])
    collect_notices(Path("dist/CyberSentinel/notices"))
