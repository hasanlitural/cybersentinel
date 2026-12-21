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
    assert project["version"] == __version__ == "1.0.0b7"
    assert DISPLAY_NAME == "Siftwarden 1.0 Beta 7"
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


def test_legacy_settings_cannot_redirect_writes(tmp_path):
    old = tmp_path / "CyberSentinel"
    old.mkdir()
    original = tmp_path / "unrelated.ini"
    original.write_bytes(b"private")
    (old / "window.ini").hardlink_to(original)
    with pytest.raises(ValueError, match="settings"):
        workspace_root(str(tmp_path / "Siftwarden"))
    assert original.read_bytes() == b"private"


def test_open_pre_rename_investigation(tmp_path, qtbot):
    from PySide6.QtCore import QSettings

    from sentinel.desktop import Window
    from sentinel.service import analyze
    from sentinel.store import Store

    old = tmp_path / "CyberSentinel"
    current = tmp_path / "Siftwarden"
    store = Store(old, "Lab")
    analyze(store, [Path("docs/demo.log.sample")], "Earlier beta", contamination=0)
    prefs = QSettings(str(old / "window.ini"), QSettings.IniFormat)
    prefs.setValue("workspace", "Lab")
    prefs.setValue("theme", "Light")
    prefs.sync()
    original = store.path.read_bytes()
    window = Window(workspace_root(str(current)))
    qtbot.addWidget(window)
    window.show()
    assert window.windowTitle() == DISPLAY_NAME
    assert window.store.path == store.path
    assert window.store.history()[0]["events"] == 40
    assert window.colors.currentText() == "Light"
    window.close()
    assert store.path.read_bytes() == original
    assert not current.exists()
