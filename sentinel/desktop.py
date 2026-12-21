"""Native application shell. Services have no dependency on this module."""

from __future__ import annotations

import sqlite3
import ssl
import stat
import sys
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtCore import (
    QPropertyAnimation,
    QSettings,
    QSize,
    QStandardPaths,
    Qt,
    QThreadPool,
    QTimer,
    qVersion,
)
from PySide6.QtGui import (
    QAccessible,
    QAccessibleAnnouncementEvent,
    QIcon,
    QKeySequence,
    QShortcut,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from . import (
    DISPLAY_NAME,
    __version__,
    backup,
    detect,
    dialogs,
    export,
    ingest,
    service,
    theme,
)
from .jobs import Job
from .overview import Overview
from .rule_ui import RuleManager
from .store import PAGE, Store, add, now
from .widgets import COLUMNS, Explorer, button, combo, label, line, row, viewer

NAV = {
    "overview": "Overview",
    "import": "Log analyzer",
    "events": "Event explorer",
    "detections": "Threat detection",
    "anomalies": "Anomalies",
    "ips": "IP intelligence",
    "techniques": "MITRE ATT&CK",
    "incidents": "Incidents",
    "live": "Live monitoring",
    "rules": "Detection rules",
    "exports": "Reports",
    "history": "Session history",
    "storage": "Workspaces",
    "settings": "Settings",
    "help": "Analyst guide",
}
ICON = Path(__file__).with_name("icon.png")
HELP = """INVESTIGATE A LOCAL LOG

1   Import files (Ctrl+O) or drop them on this window. Review the preview and choose a parser. Files run in selection order by default. Choose UTC ordering to correlate across files. Use authorized, chronological input. Raw evidence remains on disk.

2   Select an activity bar to see events from that UTC day. Use Ctrl+K to find a view, Ctrl+F to search records or rules and Ctrl+L to focus results. On a selected row, press Enter for its first action. Search includes all JSON fields. Click column headers to sort. Right-click a row to copy details.

3   In Threat detection, open a finding to inspect its evidence IDs. Confidence describes heuristic strength. ATT&CK mappings are partial hypotheses. Verify with the original source.

4   Anomaly scores describe the sample only. Larger numbers are more unusual within each model. IF and LOF have different scales. IP scores are local observations. Neither is a verdict.

5   Create an incident from a selected event, address or finding. Add notes and status changes to its timeline. Only an analyst can confirm an incident.

6   Export selected sections from Reports. Redaction removes all individual records. Protect exported files and backups as carefully as the originals.

WORKSPACES

Use Workspaces to create or switch local databases. Session history opens or deletes earlier analysis. The latest 500 sessions are listed. Delete data manually or prune by age. There is no database encryption or network enrichment.

SHORTCUTS

Ctrl+O   Import      Ctrl+K   Navigation      Ctrl+F   Find
Ctrl+B   Toggle sidebar      Ctrl+E   Export      Esc   Cancel job
"""


def local_rows(records, criteria):
    query, field, desc, page, filters, _ = criteria
    records = [
        r
        for r in records
        if query.casefold() in str(r).casefold()
        and all(r.get(k) == v for k, v in filters.items())
    ]
    if field:
        records.sort(key=lambda r: r.get(field), reverse=desc)
    return len(records), records[page * PAGE : (page + 1) * PAGE]


class Window(QMainWindow):
    def __init__(self, root: Path):
        super().__init__()
        self.root = root
        self.prefs = QSettings(str(root / "window.ini"), QSettings.IniFormat)
        try:
            self.store = Store(root, self.prefs.value("workspace", "Default"))
        except ValueError:
            self.store = Store(root, "Default")
        self.jobs = QThreadPool(self)
        self.query_pool = QThreadPool(self)
        self.query_pool.setMaxThreadCount(1)
        self.jobs.setMaxThreadCount(2)
        self.busy = None
        self.closing = False
        self.serial = 0
        self.notices = []
        self.meta = {}
        self.history = []
        self.setWindowTitle(DISPLAY_NAME)
        self.setWindowIcon(QIcon(str(ICON)))
        self.setAcceptDrops(True)
        self.resize(1280, 820)
        if self.prefs.contains("geometry"):
            self.restoreGeometry(self.prefs.value("geometry"))
        root_widget = QWidget()
        self.setCentralWidget(root_widget)
        outer = QHBoxLayout(root_widget)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        self.rail = QFrame(objectName="rail")
        self.rail.setFixedWidth(210)
        rail = QVBoxLayout(self.rail)
        rail.setContentsMargins(9, 12, 9, 10)
        self.brand = label("Siftwarden", "brand")
        logo = label("")
        logo.setPixmap(self.windowIcon().pixmap(34, 34))
        rail.addLayout(row(logo, self.brand, None))
        self.jump = line("Find view    Ctrl+K")
        self.jump.textChanged.connect(self.filter_nav)
        self.jump.returnPressed.connect(self.first_view)
        rail.addWidget(self.jump)
        self.nav = QListWidget(objectName="nav")
        self.nav.setAccessibleName("Analysis navigation")
        self.nav.setIconSize(QSize(18, 18))
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.nav.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        for key, title in NAV.items():
            item = QListWidgetItem(title)
            item.setToolTip(title)
            item.setData(Qt.AccessibleTextRole, title)
            self.nav.addItem(item)
        rail.addWidget(self.nav, 1)
        self.toggle = button(
            "Collapse    Ctrl+B", self.collapse, tip="Collapse sidebar (Ctrl+B)"
        )
        rail.addWidget(self.toggle)
        outer.addWidget(self.rail)
        body = QVBoxLayout()
        body.setContentsMargins(20, 15, 20, 12)
        body.setSpacing(12)
        outer.addLayout(body, 1)
        self.workspace = button(
            self.store.name[:20],
            lambda: self.go("storage"),
            tip=f"Manage workspace · {self.store.name}",
        )
        self.session = combo([], "Current session")
        self.session.setSizeAdjustPolicy(
            QComboBox.AdjustToMinimumContentsLengthWithIcon
        )
        self.session.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.session.currentIndexChanged.connect(self.session_changed)
        self.import_btn = button(
            "Import logs", self.choose, "primary", "Import logs (Ctrl+O)"
        )
        self.alerts = button("Activity", self.activity)
        body.addLayout(row(self.workspace, self.session, self.alerts, self.import_btn))
        self.heading = label("", "title")
        self.subtitle = label("", "hint")
        self.subtitle.setWordWrap(True)
        self.subtitle.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.subtitle.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        body.addLayout(row(self.heading, self.subtitle))
        self.stack = QStackedWidget()
        body.addWidget(self.stack, 1)
        self.views = {}
        self.overview = Overview()
        self.overview.drill.connect(self.drill)
        self.rules = RuleManager()
        self.rules.save.connect(self.revise)
        self.setup_settings()
        for key in NAV:
            if key in COLUMNS:
                page = Explorer(key)
                page.request.connect(partial(self.reload, key))
                page.action.connect(partial(self.action, key))
                if key == "exports":
                    page.layout().insertWidget(
                        0,
                        button("Export session report…", self.export_report, "primary"),
                    )
            elif key == "overview":
                page = self.overview
            elif key == "rules":
                page = self.rules
            elif key == "settings":
                page = self.settings
            elif key == "storage":
                page = self.storage_controls()
            elif key == "help":
                page = viewer("Analyst guide")
                page.setPlainText(HELP)
            else:
                page = self.source_controls(key == "live")
            self.views[key] = page
            # Keep wide page controls reachable without imposing their minimum
            # width on the window or any other page in the stack.
            if key in ("rules", "storage") or isinstance(page, Explorer):
                viewport = QScrollArea()
                viewport.setFrameShape(QFrame.NoFrame)
                viewport.setWidgetResizable(True)
                viewport.setWidget(page)
                viewport.setFocusProxy(page)
                self.stack.addWidget(viewport)
            else:
                self.stack.addWidget(page)
        self.status = label("", "hint")
        self.status.setWordWrap(True)
        self.status.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setMaximumWidth(125)
        self.stop_btn = button("Cancel", self.cancel)
        self.progress.hide()
        self.stop_btn.hide()
        body.addLayout(row(self.status, self.progress, self.stop_btn))
        self.nav.setSpacing(1)
        self.nav.currentRowChanged.connect(self.navigate)
        for key, fn in [
            ("Ctrl+O", self.choose),
            ("Ctrl+B", self.collapse),
            ("Ctrl+K", self.command),
            ("Ctrl+F", self.find),
            ("Ctrl+L", self.results),
            ("Ctrl+E", self.export_report),
            ("Escape", self.cancel),
        ]:
            QShortcut(QKeySequence(key), self, activated=fn)
        self.apply_theme()
        self.density()
        self.restore()
        if self.prefs.value("collapsed", False, type=bool):
            self.collapse(False)
        self.go("overview" if self.meta else "import")
        self.notify("Local workspace   /   " + self.store.name)

    def setup_settings(self):
        self.settings = QWidget()
        f = QFormLayout(self.settings)
        self.colors = combo(list(theme.THEMES), "Theme")
        self.colors.setCurrentText(self.prefs.value("theme", "Dark"))
        self.colors.currentTextChanged.connect(self.apply_theme)
        f.addRow("Theme", self.colors)
        self.compact = QCheckBox("Compact table rows")
        self.compact.setChecked(self.prefs.value("compact", False, type=bool))
        self.compact.toggled.connect(self.density)
        f.addRow("Density", self.compact)
        self.motion = QCheckBox("Reduce motion")
        self.motion.setChecked(self.prefs.value("motion", False, type=bool))
        self.motion.toggled.connect(lambda v: self.prefs.setValue("motion", v))
        f.addRow("Accessibility", self.motion)
        self.ml = QSpinBox()
        self.ml.setRange(0, 20)
        try:
            self.ml.setValue(self.prefs.value("tail", 5, type=int))
        except (ValueError, TypeError):
            self.ml.setValue(5)
        self.ml.setSpecialValueText("Off")
        self.ml.setSuffix(" %")
        self.ml.valueChanged.connect(lambda v: self.prefs.setValue("tail", v))
        f.addRow("Model tail per import", self.ml)
        hint = label(
            "0 disables models. Up to 5,000 valid rows within 16 MiB. Choose full-session sampling at import. Rules remain active. Settings apply to future imports.",
            "hint",
        )
        hint.setWordWrap(True)
        f.addRow(hint)

        self.runtime = label(
            f"{DISPLAY_NAME} · Python {sys.version.split()[0]}\n"
            f"Qt {qVersion()} · SQLite {sqlite3.sqlite_version}\n"
            f"{ssl.OPENSSL_VERSION}\n\n"
            "Qt, PySide6 and Shiboken use the GNU LGPL v3. "
            "The standalone distribution includes license texts in the notices folder."
        )
        self.runtime.setWordWrap(True)
        self.runtime.setTextInteractionFlags(
            Qt.TextSelectableByKeyboard | Qt.TextSelectableByMouse
        )
        self.runtime.setFocusPolicy(Qt.StrongFocus)
        self.runtime.setAccessibleName("Runtime versions and licenses")
        self.runtime.setAccessibleDescription(self.runtime.text())
        f.addRow("About", self.runtime)

    def storage_controls(self):
        w = QWidget()
        f = QFormLayout(w)
        self.spaces = combo([], "Workspace name")
        f.addRow("Workspace", self.spaces)
        f.addRow(
            row(
                button("Open", lambda: self.switch(self.spaces.currentText())),
                button("Create…", self.create_space),
                button("Delete…", self.remove_space),
            )
        )
        f.addRow(
            "Recovery",
            row(
                button("Back up…", self.back_up),
                button("Restore…", self.restore_backup),
                button(
                    "Integrity check",
                    lambda: self.run(lambda *_: backup.check(self.store), self.notify),
                ),
            ),
        )
        self.days = QSpinBox()
        self.days.setRange(1, 3650)
        self.days.setValue(30)
        self.days.setSuffix(" days")
        f.addRow(
            "Delete sessions older than", row(self.days, button("Prune…", self.prune))
        )
        self.location = label("", "hint")
        self.location.setWordWrap(True)
        self.location.setTextInteractionFlags(Qt.TextSelectableByMouse)
        f.addRow(self.location)
        return w

    def source_controls(self, live):
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.addStretch()
        layout.addWidget(
            label(
                "Monitor authorized logs" if live else "Start a local investigation",
                "title",
            )
        )
        info = label(
            "Select up to 32 UTF-8 files or follow current and future .log files in one folder. Files are read from the beginning in polling order. Stop to finalize IP scores. ML stays off."
            if live
            else "Drop one or more logs here, or select files to preview them. Raw evidence stays in this workspace.\n\nSSH and syslog   /   web access and errors   /   firewall and DNS\nWindows JSON exports   /   CSV   /   JSON Lines   /   text\n\nUp to 32 local files, 256 MiB and 250,000 events per session.",
            "hint",
        )
        info.setWordWrap(True)
        layout.addWidget(info)
        layout.addLayout(
            row(
                button(
                    "Select files…" if live else "Choose logs…",
                    partial(self.choose, live),
                    "primary",
                ),
                button("Session history", lambda: self.go("history")),
                None,
            )
        )
        if live:
            layout.addWidget(button("Monitor a folder…", self.choose_folder))
        layout.addStretch(2)
        return w

    def apply_theme(self):
        name = self.colors.currentText()
        self.prefs.setValue("theme", name)
        theme.apply(QApplication.instance(), name)
        for i in range(self.nav.count()):
            self.nav.item(i).setIcon(theme.icon(i, theme.THEMES[name][5]))
        self.overview.set_theme(name)

    def density(self):
        self.prefs.setValue("compact", self.compact.isChecked())
        for w in [
            self.overview.grid,
            *[v.grid for v in self.views.values() if isinstance(v, Explorer)],
        ]:
            w.verticalHeader().setDefaultSectionSize(
                25 if self.compact.isChecked() else 33
            )

    def collapse(self, animate=True):
        collapsed = self.brand.isHidden()
        self.jump.clear()
        self.jump.setVisible(collapsed)
        self.brand.setVisible(collapsed)
        self.toggle.setText("Collapse    Ctrl+B" if collapsed else "›")
        self.toggle.setAccessibleName(
            ("Collapse" if collapsed else "Expand") + " sidebar (Ctrl+B)"
        )
        self.toggle.setToolTip(self.toggle.accessibleName())
        for i, name in enumerate(NAV.values()):
            self.nav.item(i).setText(name if collapsed else "")
        self.prefs.setValue("collapsed", not collapsed)
        end = 210 if collapsed else 64
        if hasattr(self, "animation"):
            self.animation.stop()
            self.animation.deleteLater()
            del self.animation
        if self.motion.isChecked() or not animate:
            self.rail.setFixedWidth(end)
        else:
            self.animation = QPropertyAnimation(self.rail, b"maximumWidth", self)
            self.animation.setStartValue(self.rail.width())
            self.animation.setEndValue(end)
            self.animation.valueChanged.connect(lambda v: self.rail.setMinimumWidth(v))
            self.animation.setDuration(150)
            self.animation.start()

    def command(self):
        if self.jump.isHidden():
            self.collapse()
        self.jump.setFocus()
        self.jump.selectAll()

    def results(self):
        current = self.views[self.key]
        if isinstance(current, Explorer):
            current.grid.setFocus()
        elif current is self.rules:
            self.rules.table.setFocus()
        elif current is self.overview:
            self.overview.grid.setFocus()

    def find(self):
        current = self.views[self.key]
        if isinstance(current, Explorer) or current is self.rules:
            current.search.setFocus()
        else:
            self.command()

    def filter_nav(self, text):
        for i, name in enumerate(NAV.values()):
            self.nav.item(i).setHidden(text.casefold() not in name.casefold())

    def first_view(self):
        for i in range(self.nav.count()):
            if not self.nav.item(i).isHidden():
                self.jump.clear()
                self.nav.setCurrentRow(i)
                self.nav.setFocus()
                break

    def go(self, key):
        self.jump.clear()
        i = list(NAV).index(key)
        if self.nav.currentRow() == i:
            self.navigate(i)
        else:
            self.nav.setCurrentRow(i)

    def navigate(self, index):
        if index < 0:
            return
        self.key = list(NAV)[index]
        self.serial += 1
        self.stack.setCurrentIndex(index)
        self.heading.setText(NAV[self.key])
        self.subtitle.setText(
            {
                "detections": "Heuristic findings   /   verify original evidence",
                "anomalies": self.meta.get("model", ""),
                "ips": "Local scoring   /   optional offline IP list",
                "techniques": "Enterprise v17.1   /   partial mappings",
                "exports": "Report history   /   current session",
                "rules": "Applies to future imports",
                "history": "500 most recent sessions",
            }.get(self.key, self.meta.get("state", ""))
        )
        if self.key == "storage":
            self.space_list()
        if self.key == "overview" and not self.meta:
            self.stack.setCurrentWidget(self.views["import"])
            self.subtitle.setText("No active session")
        self.reload(self.key)

    def restore(self, sid=None):
        self.history = self.store.history()
        self.session.blockSignals(True)
        self.session.clear()
        for item in self.history:
            self.session.addItem(
                f"{item['name']}    /    {item['created'][:10]}", item["id"]
            )
        self.session.setPlaceholderText("No analysis selected")
        self.session.setCurrentIndex(max(0, self.session.findData(sid)))
        self.session.blockSignals(False)
        self.rules.set_versions(self.store.versions())
        self.session_changed()

    def session_changed(self):
        self.meta = (
            self.history[self.session.currentIndex()]
            if self.session.currentIndex() >= 0
            else {}
        )
        self.serial += 1
        for v in self.views.values():
            if isinstance(v, Explorer):
                v.search.clear()
                v.level.setCurrentIndex(0)
                v.state.setCurrentIndex(0)
                v.timer.stop()
                v.ids = ()
                v.filters = {}
                v.page = 0
                v.setrows(0, [])
        if self.nav.currentRow() >= 0:
            self.navigate(self.nav.currentRow())

    def reload(self, key):
        if key != getattr(self, "key", ""):
            return
        sid = self.meta.get("id", 0)
        view = self.views[key]
        store = self.store
        if key == "overview":
            if sid:
                self.overview.hide()
                self.subtitle.setText("Loading summary…")

                def display(data):
                    self.subtitle.setText(self.meta["state"])
                    self.overview.update_data(self.meta, data)
                    self.overview.show()

                self.read(lambda: store.overview(sid), display)
        elif isinstance(view, Explorer):
            criteria = view.criteria()
            if key == "history":
                view.setrows(*local_rows(self.history, criteria))
                return

            def fetch():
                if key == "techniques":
                    with store.connect() as db:
                        counts = dict(
                            db.execute(
                                "SELECT json_extract(data,'$.technique') t,count(*) FROM records WHERE session=? AND kind='detections' GROUP BY t",
                                (sid,),
                            )
                        )
                    records = [
                        {
                            "technique": k,
                            "tactic": t,
                            "name": n,
                            "description": d,
                            "detections": counts.get(k, 0),
                        }
                        for k, (t, n, d) in detect.TECHNIQUES.items()
                    ]
                    return local_rows(records, criteria)
                return store.page(sid, key, *criteria)

            self.read(fetch, lambda result: view.setrows(*result))

    def drill(self, key, filters):
        view = self.views[key]
        view.search.clear()
        view.timer.stop()
        view.level.setCurrentIndex(0)
        view.state.setCurrentIndex(0)
        view.ids = tuple(filters.get("ids", []))
        view.filters = {k: v for k, v in filters.items() if k != "ids"}
        view.page = 0
        # Make prior evidence unavailable before the asynchronous drill query.
        view.setrows(0, [])
        view.status.setText("Loading records…")
        self.go(key)
        view.grid.setFocus()

    def action(self, key, action, item):
        view = self.views[key]
        sid = self.meta.get("id")
        if action == "Save search":
            self.store.save("search-" + key, view.search.text())
            self.notify("Search saved in workspace")
        elif action == "Recall":
            view.search.setText(self.store.preference("search-" + key, ""))
        elif action == "Open session" and item:
            self.session.setCurrentIndex(self.session.findData(item["id"]))
            self.go("overview")
        elif action == "Delete session" and item:
            if self.confirm("Delete this session, its incidents and evidence?"):
                self.run(
                    lambda *_: self.store.delete(item["id"]), lambda _: self.restore()
                )
        elif action == "View evidence":
            self.drill("events", {"ids": item.get("evidence") or [item["id"]]})
        elif action == "Check list…" and item:
            self.check_list(item["ip"])
        elif action == "Related events":
            self.drill("events", {"ip": item["ip"]})
        elif action in ("Detections", "Incidents"):
            self.drill(
                action.lower(),
                {field: item[field] for field in ("ip", "technique") if field in item},
            )
        elif sid and "incident" in action:
            self.edit_incident(sid, {} if action == "New incident" else item)
        else:
            self.notify("Select a session and record first")

    def check_list(self, address):
        filename, _ = QFileDialog.getOpenFileName(
            self, "Offline list · one IP or CIDR per line"
        )
        if not filename:
            return

        def show_result(match):
            result = f"Matched {match}" if match else "No matching network"
            box = QMessageBox(self)
            box.setWindowTitle("Offline indicator check")
            box.setTextFormat(Qt.PlainText)
            box.setText(
                f"{address}\n{result} in {Path(filename).name}\n\nCheck the list source and date. This comparison does not change the local score."
            )
            box.exec()

        self.run(
            lambda stop, _: ingest.match_indicator(Path(filename), address, stop),
            show_result,
            "Cancel",
        )

    def edit_incident(self, sid, item):
        form = dialogs.Incident(self, item)
        if not form.exec():
            return
        link = {k: item.get(k) for k in ("ip", "technique", "rule")}
        link["evidence"] = item.get("evidence") or (
            [item["id"]] if "id" in item else []
        )
        try:
            self.store.incident(
                sid,
                form.title.text(),
                form.state.currentText(),
                form.level.currentText(),
                form.note.toPlainText(),
                link,
                item.get("_seq") if "timeline" in item else None,
            )
        except (ValueError, sqlite3.Error) as exc:
            self.error(exc)
            return
        self.drill("incidents", {})
        self.notify("Incident timeline saved")

    def revise(self, rules):
        try:
            self.store.revise(rules)
            self.rules.set_versions(self.store.versions())
            self.notify("Revision saved for future imports")
        except (ValueError, sqlite3.Error) as exc:
            self.error(exc)

    def choose_folder(self):
        if self.busy:
            return
        folder = QFileDialog.getExistingDirectory(self, "Monitor local .log files")
        if folder:
            self.preview([Path(folder)], True, directory=True)

    def choose(self, live=False):
        if self.busy:
            return
        files = QFileDialog.getOpenFileNames(
            self, "Monitor UTF-8 logs" if live else "Import logs"
        )[0]
        if files:
            self.preview([Path(f) for f in files], live)

    def preview(self, paths, live=False, *, directory=False):
        if self.busy:
            return
        try:
            if len(paths) > 32:
                raise ValueError("Select at most 32 files")
            form = dialogs.Import(self, paths, live, directory=directory)
            if form.exec():
                self.start_import(
                    paths,
                    form.name.text(),
                    form.mode.currentText(),
                    form.interval.value() if live else 0,
                    directory=directory,
                    ordered=form.ordered.isChecked(),
                    uniform=form.uniform.isChecked(),
                )
        except (ValueError, OSError) as exc:
            self.error(exc)

    def start_import(
        self,
        paths,
        name,
        mode="Auto",
        interval=0,
        *,
        directory=False,
        ordered=False,
        uniform=False,
    ):
        store = self.store
        tail = self.ml.value() / 100

        def done(sid):
            self.restore(sid)
            self.go("overview")
            if self.meta.get("monitor_warning"):
                self.notify(f"Partial session · {self.meta['monitor_warning']}")
                announcement = (
                    "Partial monitoring session. Check unread or missing input."
                )
            else:
                self.notify(
                    f"Session saved   /   {self.meta['events']:,} events   /   {self.meta['detections']:,} detections"
                )
                announcement = "Session saved. Overview available."
            QAccessible.updateAccessibility(
                QAccessibleAnnouncementEvent(self.status, announcement)
            )

        self.run(
            lambda stop, update: service.analyze(
                store,
                paths,
                name,
                mode,
                tail,
                stop,
                update,
                interval,
                directory=directory,
                ordered=ordered,
                uniform=uniform,
            ),
            done,
            "Stop monitoring" if interval else "Cancel",
        )

    def dragEnterEvent(self, e):
        urls = e.mimeData().urls()
        if not self.busy and urls and all(u.isLocalFile() for u in urls):
            e.acceptProposedAction()
            self.status.setText("Drop to preview local files")

    def dragLeaveEvent(self, e):
        self.status.setText("Ready")

    def dropEvent(self, e):
        files = [
            Path(url.toLocalFile()) for url in e.mimeData().urls() if url.isLocalFile()
        ]
        if files and not self.busy:
            e.acceptProposedAction()
            QTimer.singleShot(0, lambda: self.preview(files))

    def export_report(self):
        if self.busy:
            return
        if not self.meta:
            self.notify("Import logs before creating a report")
            return
        form = dialogs.Report(self)
        if not form.exec():
            return
        suffix = form.kind.currentText().lower()
        file = QFileDialog.getSaveFileName(
            self,
            "Export session",
            "analysis." + suffix,
            f"{suffix.upper()} (*.{suffix})",
        )[0]
        if not file:
            return
        path = Path(file)
        if path.suffix.lower() != "." + suffix or path.name in self.meta["sources"]:
            self.notify("Use a different filename with the selected extension")
            return
        self.write_report(
            path,
            [k for k, v in form.sections.items() if v.isChecked()],
            form.redact.isChecked(),
        )

    def write_report(self, path, sections, redact):
        sid = self.meta["id"]
        store = self.store

        def work(stop, update):
            update("Preparing selected sections")
            update("Writing report")
            export.write_session(store, sid, sections, path, redact, cancel=stop.is_set)
            with store.connect() as db:
                add(
                    db,
                    sid,
                    "exports",
                    {
                        "time": now(),
                        "format": path.suffix[1:].upper(),
                        "sections": sections,
                        "disclosure": "Aggregate" if redact else "Full",
                        "file": path.name,
                    },
                )
            return "Saved " + path.name

        def done(message):
            self.notify(message)
            self.go("exports")

        self.run(work, done, "Cancel")

    def space_list(self):
        self.spaces.clear()
        self.spaces.addItems(
            sorted(
                p.stem[5:]
                for p in self.root.glob("case-*.sqlite")
                if not p.is_symlink()
            )
        )
        self.spaces.setCurrentText(self.store.name)
        self.location.setText(
            f"Active database   /   {self.store.path}\n{self.store.path.stat().st_size / 1048576:.2f} MiB   /   Raw evidence and backups are unencrypted. Restore trusted backups only."
        )

    def switch(self, name):
        if self.busy:
            return
        try:
            self.store = Store(self.root, name)
            self.prefs.setValue("workspace", name)
            self.workspace.setText(name[:20])
            self.workspace.setAccessibleName(f"Manage workspace · {name}")
            self.workspace.setToolTip(self.workspace.accessibleName())
            for page in self.views.values():
                if isinstance(page, Explorer):
                    page.search.clear()
            self.restore()
            self.go("overview" if self.meta else "import")
            self.notify("Opened workspace   /   " + name)
        except (OSError, sqlite3.Error, ValueError) as e:
            self.error(e)

    def create_space(self):
        name, ok = QInputDialog.getText(self, "Create workspace", "Name")
        if ok:
            self.switch(name)

    def remove_space(self):
        name = self.spaces.currentText()
        if self.busy:
            return
        if name == self.store.name:
            self.notify("Open a different workspace before deleting the active one")
            return
        if self.confirm(
            "Permanently delete the selected workspace and all its sessions?"
        ):
            try:
                path = self.root / ("case-" + name + ".sqlite")
                if path.samefile(self.store.path):
                    raise ValueError("Workspace in use")
                path.unlink()
                self.space_list()
            except (OSError, ValueError) as e:
                self.error(e)

    def back_up(self):
        file = QFileDialog.getSaveFileName(
            self, "Save a new unencrypted backup", "workspace.swbackup"
        )[0]
        if file:
            self.run(
                lambda *_: backup.write(self.store, Path(file)),
                lambda _: self.notify("Backup saved"),
            )

    def restore_backup(self):
        file = QFileDialog.getOpenFileName(
            self, "Choose a trusted backup", "", "Backup (*.swbackup *.csbackup)"
        )[0]
        if file:
            name, ok = QInputDialog.getText(
                self, "Restore workspace", "New workspace name"
            )
            if ok:
                self.run(
                    lambda *_: backup.restore(self.root, name, Path(file)),
                    lambda _: self.switch(name),
                )

    def prune(self):
        days = self.days.value()
        if self.confirm(
            f"Delete completed sessions older than {days} days, including their incidents?"
        ):

            def done(n):
                self.restore()
                self.notify(f"Deleted {n} sessions")

            self.run(lambda *_: backup.prune(self.store, days), done)

    def read(self, work, callback):
        self.serial += 1
        token = self.serial
        # Coalesce queued searches. Every query opens its own connection.
        self.query_pool.clear()
        job = Job(lambda *_: work())
        job.signals.done.connect(
            lambda result: callback(result) if token == self.serial else None,
            Qt.QueuedConnection,
        )
        job.signals.error.connect(self.error, Qt.QueuedConnection)
        job.signals.setParent(self)
        job.signals.done.connect(job.signals.deleteLater)
        job.signals.error.connect(job.signals.deleteLater)
        self.query_pool.start(job)

    def run(self, work, callback, stop_text=""):
        if self.busy:
            self.notify("Finish the current operation first")
            return
        self.busy = job = Job(work)
        self.stop_btn.setVisible(bool(stop_text))
        self.stop_btn.setText(stop_text)
        self.stop_btn.setAccessibleName(stop_text)
        self.progress.show()
        self.import_btn.setEnabled(False)
        self.session.setEnabled(False)
        self.status.setText("Working…")

        def finish(value, failed=False):
            self.busy = None
            self.stop_btn.hide()
            self.progress.hide()
            self.import_btn.setEnabled(True)
            self.session.setEnabled(True)
            self.status.setText("Ready")
            if failed:
                if isinstance(value, InterruptedError):
                    self.notify("Cancelled")
                else:
                    self.error(value)
            elif not self.closing:
                callback(value)
            if self.closing:
                self.close()

        job.signals.update.connect(self.status.setText, Qt.QueuedConnection)
        job.signals.done.connect(finish, Qt.QueuedConnection)
        job.signals.error.connect(lambda e: finish(e, True), Qt.QueuedConnection)
        job.signals.setParent(self)
        job.signals.done.connect(job.signals.deleteLater)
        job.signals.error.connect(job.signals.deleteLater)
        self.jobs.start(job)

    def cancel(self):
        if self.busy and self.stop_btn.isVisible():
            self.busy.stop.set()
            self.status.setText("Stopping after the current step…")

    def confirm(self, text):
        return (
            QMessageBox.question(
                self,
                "Confirm change",
                text,
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            == QMessageBox.Yes
        )

    def error(self, exc):
        message = f"{type(exc).__name__} · {str(exc)[:200]}"
        self.notify(message)
        if not self.closing:
            box = QMessageBox(self)
            box.setTextFormat(Qt.PlainText)
            box.setText(message)
            box.setWindowTitle("Operation failed")
            box.exec()

    def notify(self, text):
        self.status.setText(text)
        self.notices = ([now() + "   " + text] + self.notices)[:100]

    def activity(self):
        d = QDialog(self)
        d.setWindowTitle("Activity   /   current window")
        d.resize(670, 360)
        w = viewer("Notifications")
        w.setPlainText("\n".join(self.notices))
        QVBoxLayout(d).addWidget(w)
        d.exec()

    def closeEvent(self, event):
        self.closing = True
        if self.busy:
            self.busy.stop.set()
            event.ignore()
            return
        self.serial += 1
        self.query_pool.clear()
        self.query_pool.waitForDone()
        self.jobs.clear()
        self.jobs.waitForDone()
        self.prefs.setValue("geometry", self.saveGeometry())
        self.prefs.sync()
        event.accept()


def workspace_root(location: str) -> Path:
    """Reuse pre-rename data in place. Never merge two investigation folders."""
    current = Path(location)
    if not current.is_absolute() or current.name != "Siftwarden":
        raise ValueError("Invalid application data location")
    legacy = current.with_name("CyberSentinel")
    for root in (current, legacy):
        try:
            info = root.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError("Invalid or linked workspace directory")
        try:
            prefs = (root / "window.ini").lstat()
        except FileNotFoundError:
            if any(p.match("case-*.sqlite") for p in root.iterdir()):
                return root
        else:
            if not stat.S_ISREG(prefs.st_mode) or prefs.st_nlink != 1:
                raise ValueError("Invalid or linked desktop settings")
            return root
    return current


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setApplicationName("Siftwarden")
    app.setApplicationDisplayName(DISPLAY_NAME)
    app.setApplicationVersion(__version__)
    smoke = "--smoke" in sys.argv
    temp = TemporaryDirectory() if smoke else None
    try:
        path = (
            Path(temp.name)
            if temp
            else workspace_root(
                QStandardPaths.writableLocation(QStandardPaths.AppLocalDataLocation)
            )
        )
        window = Window(path)
    except (ValueError, OSError, sqlite3.Error) as e:
        if smoke:
            raise
        QMessageBox.critical(
            None,
            "Workspace unavailable",
            f"Check the data folder permissions and database. {type(e).__name__}",
        )
        return 1
    if smoke and "--upgrade-check" in sys.argv:
        # Never modify the original case during an upgrade rehearsal.
        import shutil

        source = (
            Path(sys.argv[sys.argv.index("--upgrade-check") + 1])
            / "case-Default.sqlite"
        )
        if (
            not source.is_file()
            or source.is_symlink()
            or source.stat().st_size > 10_000_000
        ):
            raise ValueError("Invalid upgrade fixture")
        fixture = Store(path, "Upgrade")
        shutil.copyfile(source, fixture.path)
        backup.check(fixture)
        previous = fixture.history()[0]
        restored = fixture.report(previous["id"], ["incidents", "events", "detections"])
        incident = restored["incidents"][0]
        if (
            len(restored["events"]) != 40
            or len(restored["detections"]) != 2
            or incident["timeline"][0]["note"] != "Check account owner"
            or incident["evidence"] != [33, 34, 35, 36, 37]
            or fixture.preference("search-events", "") != "example-ops"
        ):
            raise RuntimeError("Upgrade evidence mismatch")
        export.write(path / "previous.html", restored)
    if smoke:
        from .sigma import load_yaml

        # Require a functioning YAML reader even in the frozen executable.
        if load_yaml(b"selection: {EventID: 4698}") != {
            "selection": {"EventID": "4698"}
        }:
            raise RuntimeError("Installer YAML check failed")
        from scipy.special import bdtr

        from .models import analyze as rank

        # Exercise the compiled binomial CDF and both model paths on installed wheels.
        observations = [
            {
                "id": i,
                "ip": "192.0.2.2",
                "bytes": 100 + i % 7,
                "status": 200,
                "time": f"2026-01-01T10:{i % 60:02d}:00Z",
            }
            for i in range(99)
        ]
        observations.append(
            {
                "id": 99,
                "ip": "2001:db8::1",
                "bytes": 2**32,
                "status": 403,
                "time": "2026-01-02T03:00:00Z",
            }
        )
        if not abs(bdtr(1, 3, 0.5) - 0.5) < 1e-10 or [
            (r["id"], r["flag"]) for r in rank(observations, 0.01)
        ] != [(99, "Isolation Forest + LOF")]:
            raise RuntimeError("Installed statistical checks failed")
        # Exercise the installed parsers, model imports and report fonts as well as Qt.
        sample = path / "test.log"
        sample.write_text(
            "".join(
                f"Jan  1 12:00:{i:02d} lab sshd[41]: Failed password for test from 192.0.2.1 port {4000 + i} ssh2\n"
                for i in range(25)
            ),
            encoding="utf-8",
        )
        sid = service.analyze(window.store, [sample], "Installation check")
        result = window.store.report(sid, ["detections", "events", "ips"])
        if (
            len(result["events"]) != 25
            or not result["detections"]
            or not result["session"]["model"].startswith("IF")
        ):
            raise RuntimeError("Installation analysis check failed")
        export.write(path / "report.pdf", result)
        window.restore(sid)
        window.go("overview")
    window.show()
    if smoke:
        QTimer.singleShot(1000, window.close)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
