"""Check the Windows resource contract even on builders without a PE loader."""

import re
from pathlib import Path

from sentinel import __version__


def test_windows_installer_matches_executable_version():
    packaging = Path(__file__).resolve().parents[1] / "packaging"
    setup = (packaging / "windows.iss").read_text(encoding="utf-8")
    version = (packaging / "version.txt").read_text(encoding="utf-8")
    fields = dict(
        re.findall(r"^(AppVersion|VersionInfoVersion)=(.+)$", setup, re.MULTILINE)
    )
    assert fields["AppVersion"] == __version__
    numeric = fields["VersionInfoVersion"]
    assert re.fullmatch(r"\d+\.\d+\.\d+\.\d+", numeric)
    assert f"StringStruct('FileVersion', '{numeric}')" in version
    assert f"StringStruct('ProductVersion', '{fields['AppVersion']}')" in version
    for key in ("filevers", "prodvers"):
        assert f"{key}=({numeric.replace('.', ',')})" in version
