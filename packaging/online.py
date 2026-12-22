"""Compile only the pinned PyPI download list for Inno Setup."""

import re
from pathlib import Path


def downloads(urls, pins):
    if len(urls) != 22 or len(set(urls)) != 24:
        raise ValueError("Unexpected dependency count")
    for i, (url, line) in enumerate(zip(urls, pins, strict=True)):
        spec, digest = line.split(" --hash=sha256:")
        name, version = spec.split("==")
        if (
            not re.fullmatch(
                r"https://files\.pythonhosted\.org/packages/[a-zA-Z0-9_./+-]+\.whl", url
            )
            or not re.fullmatch("[a-f0-9]{64}", digest)
            or not url.split("/")[-1].startswith(
                name.replace("-", "_") + "-" + version + "-"
            )
        ):
            raise ValueError("Unexpected dependency")
        yield f"DownloadPage.Add('{url}', 'vendor{i}.whl', '{digest}');"


if __name__ == "__main__":
    inputs = Path("packaging/windows-py314")
    lines = downloads(
        inputs.with_suffix(".urls").read_text().splitlines(),
        inputs.with_suffix(".lock").read_text().splitlines()[1:],
    )
    Path("build/wheels.iss").write_text("\n".join(lines), encoding="ascii")
