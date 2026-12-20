"""Release safeguards on project-only artifacts."""

import io
import runpy
import tarfile
import zipfile
from pathlib import Path

import pytest


def stage(root):
    module = runpy.run_path(str(Path("packaging/project_artifacts.py")))
    module["stage"](root, root / "out")


@pytest.mark.parametrize("native", ["wheel", "sdist", None])
def test_review_artifacts_exclude_frozen_runtime(tmp_path, native):
    (tmp_path / "CyberSentinel-Setup.exe").write_bytes(b"MZ")
    (tmp_path / "CyberSentinel-linux-x86_64.tar.gz").write_bytes(b"bundle")
    wheel = tmp_path / "cybersentinel_desktop-1-py3-none-any.whl"
    archive = tmp_path / "cybersentinel_desktop-1.tar.gz"
    with zipfile.ZipFile(wheel, "w") as z:
        z.writestr("sentinel/main.py", b"MZ" if native == "wheel" else b"pass")
    with tarfile.open(archive, "w:gz") as tar:
        info = tarfile.TarInfo(
            "app/module.dll" if native == "sdist" else "app/setup.cfg"
        )
        info.size = 2
        tar.addfile(info, io.BytesIO(b"ok"))
    if native:
        with pytest.raises(ValueError, match="payload"):
            stage(tmp_path)
        assert not (tmp_path / "out").exists()
    else:
        stage(tmp_path)
        assert {p.name for p in (tmp_path / "out").iterdir()} == {
            wheel.name,
            archive.name,
            "SHA256SUMS",
        }
