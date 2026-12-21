from pathlib import Path
from urllib.parse import urlsplit


def test_online_installer_inputs():
    lock = Path("packaging/windows-py314.lock").read_text().splitlines()[1:]
    urls = Path("packaging/windows-py314.urls").read_text().splitlines()
    assert len(lock) == len(urls) == len(set(urls)) == 24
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
