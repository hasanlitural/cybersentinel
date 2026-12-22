from pathlib import Path

ROOT = Path("packaging")


def test_self_contained_setup():
    code = (ROOT / "offline.iss").read_text()
    assert "DisableDirPage=no" in code
    assert "OutputBaseFilename=Siftwarden-Setup" in code
    assert "PrivilegesRequired=lowest" in code
    assert "stage\\*" in code
    assert "pythonw.exe" in code
    for token in (
        "http:",
        "https:",
        "DownloadPage",
        "external",
        "[InstallDelete]",
        "[UninstallDelete]",
    ):
        assert token.casefold() not in code.casefold()
    assert "PrepareToInstall" in code and '#include "destination.iss"' in code
    assert "NextButtonClick" in (ROOT / "destination.iss").read_text()


def test_build_only_network():
    builder = (ROOT / "make-offline.iss").read_text()
    online = (ROOT / "online.iss").read_text()
    for name in ("python.zip", "sqlite.zip"):
        line = next(row for row in online.splitlines() if name in row)
        assert line in builder
    assert "wheels.iss" in builder
    assert builder.index("DownloadPage.Download") < builder.index("Unpack.exe', '',")
    assert builder.index("Unpack.exe', '',") < builder.index("ISCC.exe',")
    assert "Uninstallable=no" in builder
    assert "GetSHA256OfFile" in builder
