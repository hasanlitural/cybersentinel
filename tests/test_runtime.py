"""Installer regression tests independent of the Windows runner."""

import runpy
from pathlib import Path

import pytest

runtime = runpy.run_path(str(Path(__file__).parents[1] / "packaging/runtime.py"))


def test_reject_old_or_mixed_runtime():
    check = runtime["check_versions"]
    correct = {
        "_internal/sklearn/.libs/vcomp140.dll": "14.52.37029.0",
        "sqlite3.dll": "3.55.0",
        "python314.dll": "3.14.11",
        "libssl-3.dll": "3.5.10",
        "libcrypto-3.dll": "3.5.10",
        "Qt6Core.dll": "6.12.1.0",
    }
    check(correct)
    for bad in [
        {"_internal/shiboken6/VCOMP140.DLL": "14.24.28127.4"},
        {"_internal/sklearn/.libs/vcomp140.dll": "14.24.28127.4"},
        {"sqlite3.dll": "3.50.4.0"},
        {"python312.dll": "3.12.10"},
        {"libssl-3-x64.dll": "3.5.9"},
        {"libcrypto-3.dll": "3.0.16"},
        {"Qt6Core.dll": "6.11.3"},
    ]:
        with pytest.raises(ValueError):
            check(correct | bad)
    with pytest.raises(ValueError):
        check({})


def test_retired_files_are_exact_and_hash_guarded(tmp_path):
    generate = runtime["cleanup"]
    previous = {
        "_internal/python312.dll": "a" * 64,
        "_internal/keep.dll": "b" * 64,
        "_internal/oldpkg/sub/old.dll": "c" * 64,
    }
    (tmp_path / "_internal").mkdir()
    (tmp_path / "_internal/keep.dll").touch()
    output = generate(tmp_path, previous)
    lines = output.splitlines()
    assert "python312.dll" in output and "keep.dll" not in output
    assert "Check: LegacyMatch" in output and "a" * 64 in output
    assert 'Type: dirifempty; Name: "{app}\\_internal\\oldpkg\\sub"' in lines
    assert 'Type: dirifempty; Name: "{app}\\_internal\\oldpkg"' in lines
    assert 'Type: dirifempty; Name: "{app}\\_internal"' not in lines
    assert lines.index(
        'Type: dirifempty; Name: "{app}\\_internal\\oldpkg\\sub"'
    ) < lines.index('Type: dirifempty; Name: "{app}\\_internal\\oldpkg"')
    for name in [
        "../x.dll",
        "_internal/*",
        "_internal/../x.dll",
        "_internal/note.txt",
        "_internal/foo'.dll",
    ]:
        with pytest.raises(ValueError):
            generate(tmp_path, {name: "a" * 64})


def test_changed_openmp_staging_file_is_preserved(tmp_path, monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "pefile", object())
    path = tmp_path / "_internal/shiboken6/VCOMP140.DLL"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"replacement")
    with pytest.raises(ValueError, match="changed Shiboken"):
        runtime["trim_openmp"](tmp_path)
    assert path.read_bytes() == b"replacement"


def test_retire_only_known_pdf_binaries(tmp_path):
    import json

    (tmp_path / "_internal/charset_normalizer").mkdir(parents=True)
    manifest = json.loads(Path("packaging/retired-pdf.json").read_text())
    assert len(manifest) == 8
    generated = runtime["cleanup"](tmp_path, manifest)
    assert generated.count("Check: LegacyMatch(") == len(manifest)
    for name, digest in manifest.items():
        assert name.startswith(("_internal/PIL/", "_internal/charset_normalizer/"))
        assert name.endswith(".cp314-win_amd64.pyd")
        assert name.replace("/", "\\") in generated and digest in generated
    lines = generated.splitlines()
    pil_dir = 'Type: dirifempty; Name: "{app}\\_internal\\PIL"'
    assert pil_dir in lines
    assert lines.index(pil_dir) > max(
        i for i, line in enumerate(lines) if line.startswith("Type: files;")
    )
    assert 'Type: dirifempty; Name: "{app}\\_internal\\charset_normalizer"' not in lines
