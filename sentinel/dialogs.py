from pathlib import Path

from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QPlainTextEdit,
    QSpinBox,
    QVBoxLayout,
)

from . import export, ingest
from .store import LEVELS, STATES
from .widgets import combo, label, line, viewer


class Form(QDialog):
    def __init__(self, parent, title, action):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(560, 400)
        layout = QVBoxLayout(self)
        self.form = QFormLayout()
        layout.addLayout(self.form, 1)
        box = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        box.accepted.connect(self.accept)
        box.rejected.connect(self.reject)
        self.ok = box.button(QDialogButtonBox.Ok)
        self.ok.setText(action)
        self.ok.setObjectName("primary")
        layout.addWidget(box)


class Import(Form):
    def __init__(self, parent, files: list[Path], live=False, *, directory=False):
        super().__init__(
            parent,
            "Monitor local logs" if live else "Import local logs",
            "Start monitoring" if live else "Analyze",
        )
        self.name = line("Session name")
        self.name.setMaxLength(120)
        self.name.setText(
            files[0].name + (f" + {len(files) - 1}" if len(files) > 1 else "")
        )
        self.mode = combo(ingest.MODES, "Parser")
        self.form.addRow("Session", self.name)
        self.interval = QSpinBox()
        self.interval.setRange(1, 300)
        self.interval.setValue(3)
        self.interval.setSuffix(" s")
        self.ordered = QCheckBox("Correlate in UTC order across files")
        self.uniform = QCheckBox("Sample across the full session")
        self.ordered.setToolTip(
            "Keep original event IDs. Process equal timestamps in selection order and undated events last."
        )
        self.uniform.setToolTip(
            "Reproducible reservoir of up to 5,000 valid events within 16 MiB. Requires models enabled in Settings."
        )
        if live:
            self.form.addRow("Poll every", self.interval)
            self.form.addRow("Correlation", self.ordered)
            self.ordered.setToolTip(
                "Late events replay the session before saving a poll. This can slow busy sources."
            )
            self.uniform.hide()
        else:
            self.form.addRow("Format", self.mode)
            self.form.addRow("Correlation", self.ordered)
            self.form.addRow("Anomaly analysis", self.uniform)
        if directory:
            folder = viewer("Folder to monitor")
            folder.setPlainText(str(files[0]))
            self.form.addRow("Folder", folder)
            warning = label(
                "This saves current and future non-dot .log files from this folder only, including raw text. Use a private authorized folder. Limit 32 filenames and 1,024 entries. No subfolders or linked files."
            )
            warning.setWordWrap(True)
            self.form.addRow(warning)
            return
        preview = viewer("First source preview")
        preview.setPlainText(ingest.preview(files[0]))
        self.form.addRow(f"First file preview   /   {len(files)} selected", preview)
        info = label(
            "Only import authorized data. Raw records are saved locally until deleted. "
            + (
                "Starts from the beginning. UTF-8, one record per line. Stop to finalize IP scores."
                if live
                else "By default, rules follow file order and models sample the beginning. UTC ordering keeps original evidence IDs."
            ),
            "hint",
        )
        info.setWordWrap(True)
        self.form.addRow(info)


class Incident(Form):
    def __init__(self, parent, item):
        super().__init__(parent, "Incident record", "Save incident")
        self.title = line("Investigation title")
        self.title.setText(item.get("title", item.get("name", "")))
        self.state = combo(STATES, "Status")
        self.state.setCurrentText(
            item.get("status", "New") if "timeline" in item else "New"
        )
        self.level = combo(LEVELS, "Severity")
        self.level.setCurrentText(item.get("severity") or "MEDIUM")
        self.note = QPlainTextEdit()
        self.note.setTabChangesFocus(True)
        self.note.setAccessibleName("New timeline note")
        self.form.addRow("Title", self.title)
        self.form.addRow("Status", self.state)
        self.form.addRow("Severity", self.level)
        self.form.addRow("Timeline note", self.note)


class Report(Form):
    def __init__(self, parent):
        super().__init__(parent, "Export session report", "Choose destination…")
        self.sections = {}
        for name in export.SECTIONS:
            field = QCheckBox(name.title())
            field.setChecked(name != "events")
            self.sections[name] = field
            self.form.addRow(field)
        self.kind = combo(["HTML", "JSON", "CSV", "PDF"], "File type")
        self.form.addRow("Format", self.kind)
        self.redact = QCheckBox("Redact to aggregate counts only")
        self.redact.setChecked(True)
        self.form.addRow(self.redact)
        warning = label(
            "Full reports can contain sensitive evidence. Use JSON, HTML or CSV for large reports. PDF allows 10,000 rows or 4 million JSON characters per section.",
            "warning",
        )
        warning.setWordWrap(True)
        self.form.addRow(warning)
