"""Freeze on the target OS. Run from the repository root in an isolated venv."""

import hashlib
import json
import shutil
import sys
import sysconfig
from base64 import urlsafe_b64decode
from importlib.metadata import distribution, distributions
from pathlib import Path

from packaging.requirements import Requirement
from PyInstaller.__main__ import run


def _debian_matches(bundle: Path, dest: Path) -> dict[str, str]:
    """Only copy Debian notices when the OS library and bundled bytes agree."""
    database = Path("/var/lib/dpkg/info")
    arch = sysconfig.get_config_var("MULTIARCH")
    if sys.platform != "linux" or not database.is_dir() or not arch:
        return {}
    library_dir = Path("/usr/lib") / arch
    candidates = {}
    for path in (bundle / "_internal").glob("*.so*"):
        if not path.is_file() or path.is_symlink():
            continue
        installed = library_dir / path.name
        if installed.is_file():
            candidates[str(installed.resolve())] = path.name

    matches = {}
    for listing in sorted(database.glob("*.list")):
        owned = candidates.keys() & listing.read_text(errors="replace").splitlines()
        if not owned:
            continue
        package = listing.stem.split(":")[0]
        notice = Path("/usr/share/doc") / package / "copyright"
        if not notice.is_file():
            continue
        for source in owned:
            with Path(source).open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            with (bundle / "_internal" / candidates[source]).open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                    continue
            target = dest / "debian" / package / "copyright"
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(notice, target)
            matches[digest] = package
    if matches:
        # Debian copyright files often refer to these by absolute system paths.
        shutil.copytree(
            "/usr/share/common-licenses", dest / "debian" / "common-licenses"
        )
    return matches


def native_inventory(bundle: Path, dest: Path, packages: dict[str, str]) -> None:
    """Inventory actual PE/ELF files independently of the dependency superset."""
    owners: dict[str, set[str]] = {}
    for installed in distributions():
        name, version = installed.name, installed.version
        for entry in installed.files or []:
            if entry.hash and entry.hash.mode == "sha256":
                digest = urlsafe_b64decode(entry.hash.value + "==").hex()
                owners.setdefault(digest, set()).add(f"{name}=={version}")
    debian = _debian_matches(bundle, dest)
    records = []
    for path in sorted(bundle.rglob("*")):
        if (
            "notices" in path.relative_to(bundle).parts
            or path.is_symlink()
            or not path.is_file()
        ):
            continue
        with path.open("rb") as stream:
            magic = stream.read(4)
            if magic != b"\x7fELF" and not magic.startswith(b"MZ"):
                continue
            stream.seek(0)
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        for match in owners.get(digest, ()):
            name, version = match.split("==", 1)
            packages[name] = version
        records.append(
            {
                "path": path.relative_to(bundle).as_posix(),
                "sha256": digest,
                "wheel_matches": sorted(owners.get(digest, ())),
                "debian_notice": debian.get(digest),
            }
        )
    if not records:
        raise RuntimeError("No native files found in the frozen application")
    (dest / "native-inventory.json").write_text(
        json.dumps(records, indent=2) + "\n", encoding="utf-8"
    )


def collect_notices(dest: Path, bundle: Path) -> None:
    shutil.copytree("packaging/notices", dest)
    shutil.copyfile("LICENSE", dest / "Siftwarden-MIT.txt")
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
    # PyInstaller may collect optional extensions outside the declared graph.
    native_inventory(bundle, dest, inventory)
    for name in inventory:
        dist = distribution(name)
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
        "--name=Siftwarden",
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
    bundle = Path("dist/Siftwarden")
    if sys.platform == "win32":
        from runtime import cleanup, trim_openmp

        trim_openmp(bundle)
    collect_notices(bundle / "notices", bundle)
    if sys.platform == "win32":
        previous = json.loads(
            Path("packaging/beta2-native.json").read_text(encoding="utf-8")
        )
        retired_pdf = json.loads(
            Path("packaging/retired-pdf.json").read_text(encoding="utf-8")
        )
        Path("build/retire.iss").write_text(
            cleanup(bundle, previous) + cleanup(bundle, retired_pdf), encoding="utf-8"
        )
