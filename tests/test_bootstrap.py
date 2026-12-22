from pathlib import Path
from urllib.parse import urlsplit

import pytest


@pytest.mark.parametrize(
    ("directory", "count"), [("packaging/beta7", 24), ("packaging", 22)]
)
def test_online_installer_inputs(directory, count):
    lock = Path(directory, "windows-py314.lock").read_text().splitlines()[1:]
    urls = Path(directory, "windows-py314.urls").read_text().splitlines()
    assert len(lock) == len(urls) == len(set(urls)) == count
    for line, url in zip(lock, urls, strict=True):
        parsed = urlsplit(url)
        assert (parsed.scheme, parsed.netloc) == ("https", "files.pythonhosted.org")
        name, version = line.split()[0].split("==")
        assert Path(parsed.path).name.startswith(
            name.replace("-", "_") + "-" + version + "-"
        )
    setup = Path("packaging/online.iss").read_text()
    assert "PrivilegesRequired=lowest" in setup
    assert "OutputBaseFilename=Siftwarden-Setup" in setup
    assert "dist\\Siftwarden\\*" not in setup
    assert "DownloadPage.Download" in setup
    assert "pythonw.exe" in setup


def test_publisher_runtime_replacements():
    setup = Path("packaging/online.iss").read_text()
    assert "https://www.sqlite.org/2026/sqlite-dll-win-x64-3550000.zip" in setup
    assert "7a33322371a02704554eace07eeb93d05f424533bd58ca4208c982d944e5e046" in setup
    extractor = Path("packaging/Unpack.cs").read_text()
    assert "PySide6/vcomp140.dll" in extractor
    assert "shiboken6/vcomp140.dll" in extractor
    assert "sqlite3.dll" in extractor
