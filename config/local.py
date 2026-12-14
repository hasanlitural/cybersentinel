"""Private, bounded file I/O for legacy CLI settings, log inputs and reports."""

import os
import stat
from pathlib import Path
from tempfile import NamedTemporaryFile


class FilePolicyError(ValueError):
    """Safe, user-facing failure involving the input or its destination."""


def _regular(path: Path) -> None:
    if (
        str(path).startswith(("//", chr(92) * 2))
        or path.is_symlink()
        or (path.exists() and not path.is_file())
    ):
        raise FilePolicyError("Choose a regular local file, without links")


def read_limited(path: Path, maximum: int) -> bytes:
    _regular(path)

    def opener(name: str, flags: int) -> int:
        return os.open(
            name, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )

    with open(path, "rb", opener=opener) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise FilePolicyError("Expected a regular local file")
        if info.st_size <= maximum:
            data = stream.read(maximum + 1)
            if len(data) <= maximum:
                return data
    raise FilePolicyError(f"Input exceeds the {maximum:,} byte limit")


def write_private(path: Path, text: str, *, source: Path | None = None) -> None:
    """Finish writing a private sibling before replacing an existing destination."""
    _regular(path)
    if source is not None and path.exists() and source.samefile(path):
        raise FilePolicyError("Choose an export path different from the input log")
    path.parent.mkdir(exist_ok=True, parents=True, mode=0o700)
    temp = None
    try:
        with NamedTemporaryFile(dir=path.parent, delete=False) as output:
            temp = Path(output.name)
            output.write(text.encode("utf-8"))
        os.replace(temp, path)
        temp = None
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
