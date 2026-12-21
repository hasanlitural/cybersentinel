"""Local rule browsing, revision selection and constrained rule editing."""

from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import QIODevice, QSaveFile, Qt, Signal
from PySide6.QtGui import QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTableView,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from . import detect, ingest

MAX_IMPORT = 2 * 1024 * 1024


def _unique(keys: list[tuple[str, object]]) -> dict:
    result = dict(keys)
    if len(result) != len(keys):
        raise ValueError("Repeated rule field. Use each key once.")
    return result


def read_rules(path: Path, active: list[dict] | None = None) -> list[dict]:
    if (
        str(path).startswith(("//", chr(92) * 2))
        or path.is_symlink()
        or not path.is_file()
    ):
        raise ValueError("Choose a regular JSON or YAML file.")
    with path.open("rb") as stream:
        data = stream.read(MAX_IMPORT + 1)
    if len(data) > MAX_IMPORT:
        raise ValueError("Rule JSON exceeds 2 MiB.")
    try:
        if path.suffix.lower() in {".yml", ".yaml"}:
            from .sigma import load_yaml

            rules = load_yaml(data)
        else:
            rules = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError("Rule JSON is nested too deeply.") from exc
    if isinstance(rules, dict) and active is not None:
        rules = [*active, detect.import_sigma(rules)]
    detect.validate(rules)
    return rules


def write_rules(path: Path, rules: list[dict]) -> None:
    detect.validate(rules)
    if str(path).startswith(("//", chr(92) * 2)) or path.is_symlink():
        raise ValueError("Choose a local file, without symbolic links.")
    data = json.dumps(rules, indent=2, ensure_ascii=False).encode("utf-8")
    file = QSaveFile(str(path))
    if not file.open(QIODevice.OpenModeFlag.WriteOnly):
        raise OSError(file.errorString())
    if file.write(data) != len(data) or not file.commit():
        raise OSError(file.errorString())


class RuleManager(QWidget):
    """The host stores each validated revision and supplies the updated history."""

    save = Signal(list)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.versions: list[tuple[str, list[dict]]] = []
        body = QVBoxLayout(self)
        body.setContentsMargins(0, 0, 0, 0)
        controls = QHBoxLayout()
        body.addLayout(controls)
        self.history = QComboBox()
        self.history.setAccessibleName("Rule version, newest first")
        self.history.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.history.setMinimumContentsLength(14)
        self.history.currentIndexChanged.connect(self._revision)
        controls.addWidget(self.history, 1)
        self.restore = QPushButton("Restore")
        self.restore.clicked.connect(self._restore)
        controls.addWidget(self.restore)
        load = QPushButton("Import rules…")
        load.clicked.connect(self._import)
        controls.addWidget(load)
        export = QPushButton("Export JSON…")
        export.clicked.connect(self._export)
        controls.addWidget(export)
        self.new_rule = QPushButton("New rule…")
        self.new_rule.setObjectName("primary")
        self.new_rule.clicked.connect(lambda: self._dialog(None))
        controls.addWidget(self.new_rule)
        filters = QHBoxLayout()
        body.addLayout(filters)
        self.search = QLineEdit()
        self.search.setAccessibleName("Search rules")
        self.search.setPlaceholderText(
            "Search by ID, description, technique or severity"
        )
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._refresh)
        filters.addWidget(self.search, 1)
        self.category = QComboBox()
        self.category.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.category.setMinimumContentsLength(16)
        self.category.setAccessibleName("Rule category")
        self.category.currentIndexChanged.connect(self._refresh)
        filters.addWidget(self.category)
        self.table = QTableView()
        self.table.setTabKeyNavigation(False)
        self.table.setAccessibleName("Rules in selected version")
        self.model = QStandardItemModel(self)
        self.model.setHorizontalHeaderLabels(
            ["Rule ID", "Name", "Severity", "State", "ATT&CK"]
        )
        self.table.setModel(self.model)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        self.table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self.table.setColumnWidth(0, 146)
        self.table.selectionModel().currentChanged.connect(self._describe)
        self.table.activated.connect(self._edit)
        body.addWidget(self.table, 1)
        self.description = QPlainTextEdit()
        self.description.setTabChangesFocus(True)
        self.description.setAccessibleName("Selected rule and status")
        self.description.setReadOnly(True)
        self.description.setMaximumHeight(self.fontMetrics().height() * 5 + 8)
        body.addWidget(self.description)
        footer = QHBoxLayout()
        body.addLayout(footer)
        self.count = QLabel()
        footer.addWidget(self.count, 1)
        self.edit = QPushButton("Edit and test…")
        self.edit.clicked.connect(self._edit)
        footer.addWidget(self.edit)
        self.set_versions([("Defaults", detect.DEFAULTS)])

    def set_versions(self, versions: list[tuple[str, list[dict]]]) -> None:
        self.versions = versions or [("Defaults", detect.DEFAULTS)]
        self.history.blockSignals(True)
        self.history.clear()
        for i, (stamp, _) in enumerate(self.versions):
            self.history.addItem(("Active · " if i == 0 else "") + stamp)
        self.history.blockSignals(False)
        self._revision()

    @property
    def rules(self) -> list[dict]:
        return self.versions[self.history.currentIndex()][1]

    def _revision(self) -> None:
        active = self.history.currentIndex() == 0
        self.restore.setEnabled(not active)
        self.new_rule.setEnabled(active)
        self.category.blockSignals(True)
        self.category.clear()
        self.category.addItem("All categories")
        self.category.addItems(sorted({rule["category"] for rule in self.rules}))
        self.category.blockSignals(False)
        self._refresh()

    def _refresh(self) -> None:
        self.model.removeRows(0, self.model.rowCount())
        query = self.search.text().casefold().strip()
        for idx, rule in enumerate(self.rules):
            if (
                self.category.currentIndex()
                and rule["category"] != self.category.currentText()
            ):
                continue
            if query and query not in " ".join(map(str, rule.values())).casefold():
                continue
            values = [
                rule["id"],
                rule["name"],
                rule["severity"],
                "Enabled" if rule["enabled"] else "Disabled",
                rule["technique"] or "—",
            ]
            items = [QStandardItem(value) for value in values]
            items[0].setData(idx, Qt.ItemDataRole.UserRole)
            self.model.appendRow(items)
        header = self.table.horizontalHeader()
        self.model.sort(header.sortIndicatorSection(), header.sortIndicatorOrder())
        self.table.selectRow(0)
        self._describe()

    def _index(self) -> int | None:
        row = self.table.currentIndex().row()
        return self.model.index(row, 0).data(Qt.ItemDataRole.UserRole)

    def _describe(self) -> None:
        idx = self._index()
        self.edit.setEnabled(idx is not None and self.history.currentIndex() == 0)
        self.count.setText(
            f"{self.model.rowCount()} of {len(self.rules)} rules   ·   Changes apply to new analyses"
        )
        if idx is None:
            self.description.setPlainText(
                "No matching rules. Clear the filters or create a rule."
            )
            return
        rule = self.rules[idx]
        self.description.setPlainText(
            f"{rule['category']}   ·   Threshold {rule['threshold']}   ·   Window {rule['seconds']} s\n{rule['description']}"
            + (
                "\n" + json.dumps(rule["sigma"], ensure_ascii=False)
                if "sigma" in rule
                else ""
            )
        )

    def _edit(self) -> None:
        if self.edit.isEnabled():
            self._dialog(self._index())

    def _dialog(self, index: int | None) -> None:
        dialog = RuleDialog(self.rules, index, self)
        if dialog.exec():
            self.search.clear()
            self.save.emit(dialog.result_rules)
        dialog.deleteLater()

    def _confirm(self, rules: list[dict]) -> None:
        enabled = sum(rule["enabled"] for rule in rules)
        msg = QMessageBox(self)
        msg.setWindowTitle("Replace active rules?")
        msg.setTextFormat(Qt.TextFormat.PlainText)
        msg.setText(
            f"Activate {len(rules)} rules ({enabled} enabled)? Review the rules in Details. History shows up to 30 saved versions."
        )
        msg.setDetailedText(json.dumps(rules, indent=2, ensure_ascii=False))
        msg.setStandardButtons(
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel
        )
        msg.setDefaultButton(QMessageBox.StandardButton.Cancel)
        if msg.exec() == QMessageBox.StandardButton.Yes:
            self.save.emit(rules)
        msg.deleteLater()

    def _restore(self) -> None:
        self._confirm(self.rules)

    def _import(self) -> None:
        file, _ = QFileDialog.getOpenFileName(
            self, "Import rule list", "", "Rules (*.json *.yaml *.yml)"
        )
        if file:
            try:
                self._confirm(read_rules(Path(file), self.versions[0][1]))
            except (ValueError, OSError) as exc:
                self.description.setPlainText(f"Import failed. {exc}"[:250])

    def _export(self) -> None:
        file, _ = QFileDialog.getSaveFileName(
            self, "Export rule list", "rules.json", "Rule lists (*.json)"
        )
        if file:
            try:
                write_rules(Path(file), self.rules)
                self.description.setPlainText("Selected version exported.")
            except (ValueError, OSError) as exc:
                self.description.setPlainText(f"Export failed. {exc}"[:250])


class RuleDialog(QDialog):
    """Edit a private draft. Only the parent manager can persist a revision."""

    def __init__(self, rules: list[dict], index: int | None, parent: QWidget):
        super().__init__(parent)
        self.rules = rules
        self.index = index
        self.result_rules: list[dict] = []
        rule = rules[index] if index is not None else {}
        custom = not rule or "contains" in rule
        self.setWindowTitle(
            "New literal rule"
            if not rule
            else f"{rule['id']}   ·   v{rule.get('version', 1)}"
        )
        self.resize(580, 480)
        body = QVBoxLayout(self)
        tabs = QTabWidget()
        body.addWidget(tabs)
        editor = QWidget()
        form = QFormLayout(editor)
        tabs.addTab(editor, "Rule")
        self.enabled = QCheckBox("Enabled for new analyses")
        self.enabled.setChecked(rule.get("enabled", True))
        form.addRow(self.enabled)
        self.fields: dict[str, QLineEdit] = {}
        for key, label in (
            ("id", "Rule ID"),
            ("name", "Name"),
            ("category", "Category"),
            ("description", "Description"),
            ("contains", "Contains"),
        ):
            if key == "contains" and not custom:
                continue
            field = QLineEdit(rule.get(key, ""))
            field.setAccessibleName(label)
            field.setReadOnly(not custom or (key == "id" and index is not None))
            self.fields[key] = field
            form.addRow(label, field)
        self.fields["id"].setPlaceholderText("Uppercase, e.g. LOCAL-01")
        if custom:
            self.fields["contains"].setPlaceholderText(
                "Case-insensitive literal in raw event"
            )
        self.mapping = QComboBox()
        self.mapping.setAccessibleName("ATT&CK technique")
        self.mapping.addItem("Unmapped", "")
        for tech, (_, name, _) in detect.TECHNIQUES.items():
            self.mapping.addItem(f"{tech}   {name}", tech)
        self.mapping.setCurrentIndex(self.mapping.findData(rule.get("technique", "")))
        self.mapping.setEnabled(custom)
        form.addRow("ATT&CK", self.mapping)
        self.severity = QComboBox()
        self.severity.setAccessibleName("Rule severity")
        self.severity.addItems(detect.SEVERITIES)
        self.severity.setCurrentText(rule.get("severity", "MEDIUM"))
        form.addRow("Severity", self.severity)
        self.threshold = QSpinBox()
        self.threshold.setAccessibleName("Threshold")
        self.threshold.setRange(1, 100)
        self.threshold.setEnabled("sigma" not in rule)
        self.threshold.setValue(rule.get("threshold", 1))
        self.seconds = QSpinBox()
        self.seconds.setAccessibleName("Correlation window in seconds")
        self.seconds.setRange(1, 86400)
        self.seconds.setSuffix(" s")
        self.seconds.setValue(rule.get("seconds", 300))
        window = QHBoxLayout()
        window.addWidget(self.threshold)
        window.addWidget(QLabel("within"))
        window.addWidget(self.seconds)
        form.addRow("Threshold", window)
        self.ignored = QLineEdit(", ".join(rule.get("ignore_ips", [])))
        self.ignored.setAccessibleName("Ignored source addresses")
        self.ignored.setPlaceholderText("Comma-separated source IPs, no ranges")
        form.addRow("Ignore", self.ignored)
        test = QWidget()
        test_layout = QVBoxLayout(test)
        tabs.addTab(test, "Test draft")
        instructions = QLabel(
            "Paste one log event per line in time order. Testing treats the draft as enabled and does not save samples. Thresholds above one need timestamps and a shared source IP or other matching entities."
        )
        instructions.setWordWrap(True)
        test_layout.addWidget(instructions)
        self.samples = QPlainTextEdit()
        self.samples.setTabChangesFocus(True)
        self.samples.setAccessibleName("Sample events")
        self.samples.setPlaceholderText("Up to 100 events, 64 KiB in total")
        test_layout.addWidget(self.samples)
        run = QPushButton("Run test")
        run.clicked.connect(self._test)
        test_layout.addWidget(run)
        self.output = QPlainTextEdit()
        self.output.setTabChangesFocus(True)
        self.output.setAccessibleName("Test results")
        self.output.setReadOnly(True)
        self.samples.textChanged.connect(self.output.clear)
        tabs.currentChanged.connect(self.output.clear)
        test_layout.addWidget(self.output)
        self.error = QLabel()
        self.error.setTextFormat(Qt.TextFormat.PlainText)
        self.error.setWordWrap(True)
        body.addWidget(self.error)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save
            | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)
        body.addWidget(buttons)

    def _candidate(self) -> list[dict]:
        proposed = self.rules.copy()
        draft = {key: field.text() for key, field in self.fields.items()}
        rule = dict(
            **draft,
            technique=self.mapping.currentData(),
            severity=self.severity.currentText(),
            enabled=self.enabled.isChecked(),
            threshold=self.threshold.value(),
            seconds=self.seconds.value(),
            ignore_ips=[
                ip.strip() for ip in self.ignored.text().split(",") if ip.strip()
            ],
        )
        if self.index is None:
            rule["version"] = 1
            proposed.append(rule)
        else:
            rule["version"] = self.rules[self.index].get("version", 1) + 1
            if "sigma" in self.rules[self.index]:
                rule["sigma"] = self.rules[self.index]["sigma"]
            proposed[self.index] = rule
        detect.validate(proposed)
        return proposed

    def _accept(self) -> None:
        try:
            proposed = self._candidate()
            if self.index is not None:
                current = self.rules[self.index]
                draft = proposed[self.index]
                if draft == {"ignore_ips": [], **current, "version": draft["version"]}:
                    self.error.setText(
                        "No changes to save. Cancel to close this draft."
                    )
                    return
            self.result_rules = proposed
        except ValueError as exc:
            self.error.setText(str(exc)[:250])
            return
        self.accept()

    def _test(self) -> None:
        self.error.clear()
        self.output.clear()
        try:
            draft = self._candidate()[self.index if self.index is not None else -1]
            engine = detect.Engine([dict(draft, enabled=True)])
            text = self.samples.toPlainText()
            if (
                not text.strip()
                or len(text.encode("utf-8")) > 65536
                or len(text.splitlines()) > 100
            ):
                raise ValueError("Enter 1–100 event lines (up to 64 KiB).")
            findings = []
            for line, raw in enumerate(text.splitlines(), 1):
                if not raw.strip():
                    continue
                event = ingest.parse_line(raw)
                if event.get("error"):
                    raise ValueError(f"Line {line}: {event['error']}")
                event["id"] = line
                for match in engine.feed(event):
                    findings.append(f"Lines {match['evidence']} · {match['reason']}")
            self.output.setPlainText(
                f"Matches: {len(findings)}\n" + "\n".join(findings)
            )
        except ValueError as exc:
            self.error.setText(str(exc)[:250])
