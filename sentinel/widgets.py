"""Shared native controls and paged record inspector."""

from functools import partial

from PySide6.QtCore import QAbstractTableModel, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFontDatabase
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .store import LEVELS, PAGE, STATES
from .theme import THEMES

COLUMNS = {
    "events": "id time category outcome ip user host action source error message",
    "detections": "severity time name ip rule technique confidence source",
    "ips": "ip score scope events detections failures successes first last",
    "incidents": "status severity title time ip rule",
    "anomalies": "id time flag forest lof ip",
    "techniques": "technique tactic name detections",
    "history": "name state created events detections anomalies errors duplicates",
    "exports": "time format sections disclosure file",
}
HEAD = {
    "time": "Time · UTC",
    "id": "Event",
    "ip": "Source IP",
    "lof": "LOF",
    "forest": "IF",
    "technique": "ATT&CK",
}


def label(text, style=""):
    w = QLabel()
    w.setTextFormat(Qt.PlainText)
    w.setText(text)
    w.setObjectName(style)
    return w


def button(text, fn, style="", tip=""):
    b = QPushButton(text)
    b.setObjectName(style)
    b.clicked.connect(lambda: fn())
    b.setToolTip(tip or text)
    b.setAccessibleName(tip or text)
    return b


def line(hint):
    w = QLineEdit()
    w.setPlaceholderText(hint)
    w.setAccessibleName(hint)
    w.setClearButtonEnabled(True)
    w.setMaxLength(160)
    return w


def combo(items, name):
    w = QComboBox()
    w.addItems(items)
    w.setAccessibleName(name)
    w.setToolTip(name)
    return w


def row(*widgets):
    layout = QHBoxLayout()
    for w in widgets:
        if w is None:
            layout.addStretch()
        else:
            layout.addWidget(w)
    return layout


def viewer(name):
    w = QPlainTextEdit()
    w.setTabChangesFocus(True)
    w.setReadOnly(True)
    w.setAccessibleName(name)
    w.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
    return w


def show(value):
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:.4f}"
    return str(value)


def session_state(item):
    state = show(item.get("state"))
    warning = item.get("monitor_warning")
    if state == "Partial" and isinstance(warning, str) and warning:
        return f"Partial · {warning[:240]}"
    return state


class Records(QAbstractTableModel):
    def __init__(self, kind):
        super().__init__()
        self.kind = kind
        self.fields = COLUMNS[kind].split()
        self.rows = []

    def replace(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent=None):
        return 0 if parent is not None and parent.isValid() else len(self.rows)

    def columnCount(self, parent=None):
        return 0 if parent is not None and parent.isValid() else len(self.fields)

    def data(self, index, role=Qt.DisplayRole):
        if (
            index.isValid()
            and role == Qt.ForegroundRole
            and self.fields[index.column()] == "severity"
            and self.rows[index.row()].get("severity") in ("HIGH", "CRITICAL")
        ):
            return QColor(
                THEMES[
                    "Light"
                    if QApplication.palette().window().color().lightness() > 128
                    else "Dark"
                ][8]
            )
        if (
            index.isValid()
            and self.kind == "history"
            and self.fields[index.column()] == "state"
            and role in (Qt.AccessibleTextRole, Qt.ToolTipRole)
        ):
            return session_state(self.rows[index.row()])
        if index.isValid() and role == Qt.DisplayRole:
            key = self.fields[index.column()]
            val = show(self.rows[index.row()].get(key))
            if key in ("time", "created", "first", "last") and len(val) >= 19:
                return val[:19].replace("T", " ")
            return val[:500]

    def headerData(self, i, orientation, role=Qt.DisplayRole):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            k = self.fields[i]
            return HEAD.get(k, k.title())


def table(model, name):
    w = QTableView()
    w.setTabKeyNavigation(False)
    w.setAccessibleName(name)
    w.setModel(model)
    w.setSelectionBehavior(QAbstractItemView.SelectRows)
    w.setSelectionMode(QAbstractItemView.SingleSelection)
    w.setShowGrid(False)
    w.verticalHeader().hide()
    h = w.horizontalHeader()
    h.setSectionsMovable(True)
    h.setStretchLastSection(True)
    h.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
    for i, key in enumerate(model.fields):
        h.resizeSection(
            i,
            {
                "time": 175,
                "created": 175,
                "name": 235,
                "title": 205,
                "ip": 145,
                "id": 72,
                "severity": 100,
                "flag": 210,
                "tactic": 170,
                "source": 170,
            }.get(key, 112),
        )
    return w


class Explorer(QWidget):
    request = Signal()
    action = Signal(str, dict)

    def __init__(self, kind):
        super().__init__()
        self.kind = kind
        self.model = Records(kind)
        self.grid = table(self.model, kind.title())
        self.details = viewer("Record details and evidence")
        self.search = line(f"Search {kind}…")
        self.level = combo(["All severities", *LEVELS], "Severity")
        self.level.setVisible(kind in ("incidents", "detections"))
        self.state = combo(["All states", *STATES], "Incident status")
        self.state.setVisible(kind == "incidents")
        self.status = label("", "hint")
        self.prev = button("Previous", partial(self.move, -1))
        self.next = button("Next", partial(self.move, 1))
        self.reset = button("Reset", self.clear)
        self.filters = {}
        self.ids = ()
        self.page = 0
        self.field = ""
        self.desc = False

        self.timer = QTimer(self, singleShot=True, interval=220)
        self.timer.timeout.connect(self.refresh)
        self.search.textChanged.connect(lambda: self.timer.start())
        self.level.activated.connect(self.refresh)
        self.state.activated.connect(self.refresh)
        self.grid.horizontalHeader().sectionClicked.connect(self.sort)
        self.grid.selectionModel().selectionChanged.connect(self.inspect)
        self.grid.setContextMenuPolicy(Qt.CustomContextMenu)
        self.grid.customContextMenuRequested.connect(self.menu)
        actions = {
            "events": ["Create incident"],
            "detections": ["View evidence", "Create incident"],
            "anomalies": ["View evidence", "Create incident"],
            "ips": [
                "Related events",
                "Check list…",
                "Detections",
                "Incidents",
                "Create incident",
            ],
            "techniques": ["Detections", "Incidents"],
            "history": ["Open session", "Delete session"],
            "incidents": ["Update incident", "View evidence", "New incident"],
        }.get(kind, [])
        self.actions = {a: button(a, partial(self.trigger, a)) for a in actions}
        if actions:
            primary = self.actions[actions[0]]
            self.grid.setAccessibleDescription(f"Enter to {actions[0].lower()}")
            self.grid.activated.connect(lambda _: primary.click())
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(
            row(
                self.search,
                self.level,
                self.state,
                button("Save search", partial(self.trigger, "Save search")),
                button("Recall", partial(self.trigger, "Recall")),
                self.reset,
            )
        )
        self.context = label("", "warning")
        self.context.setWordWrap(True)
        layout.addWidget(self.context)
        self.split = QSplitter(Qt.Vertical)
        self.split.addWidget(self.grid)
        self.split.addWidget(self.details)
        self.split.setSizes([380, 160])
        self.split.setChildrenCollapsible(False)
        layout.addWidget(self.split, 1)
        layout.addLayout(row(self.status, None, self.prev, self.next))
        layout.addLayout(row(*self.actions.values(), None))
        self.setrows(0, [])

    def clear(self):
        self.search.clear()
        self.level.setCurrentIndex(0)
        self.state.setCurrentIndex(0)
        self.filters = {}
        self.ids = ()
        self.refresh()

    def refresh(self):
        self.timer.stop()
        self.page = 0
        self.request.emit()

    def move(self, delta):
        self.page = max(0, self.page + delta)
        self.request.emit()

    def sort(self, i):
        key = self.model.fields[i]
        self.desc = not self.desc if key == self.field else False
        self.field = key
        h = self.grid.horizontalHeader()
        h.setSortIndicatorShown(True)
        h.setSortIndicator(i, Qt.DescendingOrder if self.desc else Qt.AscendingOrder)
        self.refresh()

    def criteria(self):
        f = self.filters.copy()
        if self.level.currentIndex():
            f["severity"] = self.level.currentText()
        if self.state.currentIndex():
            f["status"] = self.state.currentText()
        return self.search.text(), self.field, self.desc, self.page, f, self.ids

    def selected(self):
        rows = self.grid.selectionModel().selectedRows()
        return (
            self.model.rows[rows[0].row()]
            if rows and rows[0].row() < len(self.model.rows)
            else {}
        )

    def inspect(self):
        item = self.selected()
        for name, b in self.actions.items():
            b.setEnabled(
                name == "New incident"
                or bool(item)
                and (
                    name != "View evidence"
                    or bool(item.get("evidence") or item.get("id"))
                )
            )
        import json

        heading = ""
        if self.kind == "history":
            state = session_state(item) if item else ""
            self.details.setAccessibleDescription(state)
            if state.startswith("Partial · "):
                heading = state + "\n\n"
        self.details.setPlainText(
            heading
            + "\n".join(
                f"{k:>15}   {json.dumps(v, indent=2 if isinstance(v, dict) or k == 'timeline' else None, ensure_ascii=False) if isinstance(v, (list, dict)) else show(v)}"
                for k, v in item.items()
                if not k.startswith("_")
                and v is not None
                and not (heading and k == "monitor_warning")
            )
        )

    def trigger(self, name):
        self.action.emit(name, self.selected())

    def menu(self, pos):
        menu = QMenu(self)
        for a, b in self.actions.items():
            if b.isEnabled():
                menu.addAction(a, partial(self.trigger, a))
        menu.addAction(
            "Copy details",
            lambda: QApplication.clipboard().setText(self.details.toPlainText()),
        )
        menu.exec(self.grid.viewport().mapToGlobal(pos))
        menu.deleteLater()

    def setrows(self, count, rows):
        self.model.replace(rows)
        if rows:
            self.grid.selectRow(0)
        self.inspect()
        start = self.page * PAGE
        self.prev.setEnabled(start > 0)
        self.next.setEnabled(start + PAGE < count)
        self.status.setText(
            f"{start + 1:,}–{start + len(rows):,} of {count:,}"
            if rows
            else "No matching records"
        )
        text = "   ·   ".join(f"{k} = {v}" for k, v in self.filters.items())
        if self.ids:
            text = f"Supporting evidence · {len(self.ids)} linked events"
        self.context.setText(text[:200])
        self.context.setVisible(bool(text))
