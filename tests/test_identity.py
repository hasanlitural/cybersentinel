import tomllib
from pathlib import Path

import pytest

from sentinel import DISPLAY_NAME, __version__
from sentinel.desktop import workspace_root


def test_package_identity():
    project = tomllib.loads(Path("pyproject.toml").read_text("utf8"))["project"]
    assert (
        project["urls"]["Repository"] == "https://github.com/hasanlitural/cybersentinel"
    )
    assert project["version"] == __version__ == "1.0.0b4"
    assert DISPLAY_NAME == "Siftwarden 1.0 Beta 4"
    for group, suffix in (("scripts", "-cli"), ("gui-scripts", "")):
        commands = project[group]
        assert commands["siftwarden" + suffix] == commands["cybersentinel" + suffix]


@pytest.mark.parametrize("item", ["window.ini", "case-Default.sqlite"])
def test_workspace_selection_preserves_both(tmp_path, item):
    new = tmp_path / "Siftwarden"
    old = tmp_path / "CyberSentinel"
    assert workspace_root(str(new)) == new
    old.mkdir()
    (old / item).write_bytes(b"original")
    assert workspace_root(str(new)) == old
    assert not new.exists()
    new.mkdir()
    assert workspace_root(str(new)) == old
    (new / item).write_bytes(b"second")
    assert workspace_root(str(new)) == new
    assert (old / item).read_bytes() == b"original"
    assert (new / item).read_bytes() == b"second"


def test_invalid_workspace_location(tmp_path):
    with pytest.raises(ValueError):
        workspace_root("")
    (tmp_path / "CyberSentinel").touch()
    with pytest.raises(ValueError):
        workspace_root(str(tmp_path / "Siftwarden"))
