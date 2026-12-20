"""Stage only project Python artifacts from a trusted CI build directory."""

import hashlib
import shutil
import tarfile
import zipfile
from pathlib import Path

NATIVE = (".dll", ".exe", ".pyd", ".dylib", ".msi", ".so", ".whl", ".zip", ".tar.gz")


def check(name: str, header: bytes) -> None:
    if name.lower().endswith(NATIVE) or header.startswith(
        (b"MZ", b"\x7fELF", b"PK\x03\x04")
    ):
        raise ValueError(f"Unexpected bundled payload: {name}")


def stage(source: Path, dest: Path) -> None:
    (wheel,) = source.glob("cybersentinel_desktop-*-py3-none-any.whl")
    archive = source / (wheel.name.removesuffix("-py3-none-any.whl") + ".tar.gz")
    if any(path.is_symlink() or not path.is_file() for path in (wheel, archive)):
        raise ValueError("Expected regular project files")
    with zipfile.ZipFile(wheel) as package:
        for entry in package.infolist():
            with package.open(entry) as member:
                check(entry.filename, member.read(4))
    with tarfile.open(archive, "r:gz") as src:
        for item in src:
            if item.isdir():
                continue
            if not item.isfile():
                raise ValueError("Unexpected source link or special file")
            with src.extractfile(item) as member:
                check(item.name, member.read(4))
    dest.mkdir()
    with (dest / "SHA256SUMS").open("x", encoding="ascii", newline="\n") as manifest:
        for path in (wheel, archive):
            copy = shutil.copyfile(path, dest / path.name)
            with copy.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            print(f"{digest}  {path.name}", file=manifest)


if __name__ == "__main__":
    stage(Path("dist"), Path("project-review"))
