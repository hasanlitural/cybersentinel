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


def test_media_keeps_terms_and_avoids_reparse_points():
    builder = (ROOT / "make-offline.iss").read_text()
    setup = (ROOT / "offline.iss").read_text()
    for name in ("GPL-3", "LGPL-3", "windows-py314.lock", "windows-py314.urls"):
        assert f"ExtractTemporaryFile('{name}')" in builder
        assert f'Source: "{name}"; DestDir: "{{app}}\\notices"' in setup
    validation = (ROOT / "destination.iss").read_text()
    assert "Attr and $400" in validation
    assert "not WizardSilent" in validation


def test_workflow_never_uploads_private_kit():
    import yaml

    steps = yaml.safe_load(Path(".github/workflows/offline.yml").read_text())["jobs"][
        "setup"
    ]["steps"]
    uploads = [
        s["with"]["path"] for s in steps if "upload-artifact@" in s.get("uses", "")
    ]
    assert len(uploads) == 2
    assert uploads.pop(0) == "${{ runner.temp }}/installed.cdx.json"
    assert uploads[0].splitlines() == [
        "builder/Siftwarden-Build-Offline.exe",
        "builder/SHA256SUMS",
    ]


def test_no_unused_image_runtime():
    for path in ("requirements.txt", "packaging/windows-py314.lock"):
        deps = Path(path).read_text().lower()
        assert "pillow" not in deps and "reportlab" not in deps
        assert "pypdf" in deps


def test_compile_active_download_manifest():
    from runpy import run_path

    import pytest

    compile_lines = run_path(str(ROOT / "online.py"))["downloads"]
    urls = (ROOT / "windows-py314.urls").read_text().splitlines()
    pins = (ROOT / "windows-py314.lock").read_text().splitlines()[1:]
    lines = list(compile_lines(urls, pins))
    assert len(lines) == 22
    for i, line in enumerate(lines):
        assert f"vendor{i}.whl" in line and pins[i].split(":")[-1] in line
    with pytest.raises(ValueError, match="count"):
        list(compile_lines(urls[:-1] + [urls[0]], pins))
