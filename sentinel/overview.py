"""Selectable indicators and a chart of recorded event days."""

from functools import partial

import pyqtgraph as pg
from PySide6.QtCore import Signal
from PySide6.QtWidgets import QHBoxLayout, QScrollArea, QVBoxLayout, QWidget

from .theme import THEMES
from .widgets import Records, button, combo, label, row, table


class Overview(QScrollArea):
    drill = Signal(str, dict)

    def __init__(self):
        super().__init__()
        self.setWidgetResizable(True)
        self.setFrameShape(QScrollArea.NoFrame)
        content = QWidget()
        self.setWidget(content)
        self.box = QVBoxLayout(content)
        self.box.setContentsMargins(0, 0, 0, 0)
        self.box.setSpacing(12)
        self.summary = label("", "hint")
        self.box.addWidget(self.summary)
        self.metrics = {}
        bar = QHBoxLayout()
        for key in ["events", "detections", "anomalies", "incidents"]:
            b = button(
                "",
                partial(
                    self.drill.emit, key, {"active": True} if key == "incidents" else {}
                ),
                "metric",
                "Browse " + key,
            )
            self.metrics[key] = b
            bar.addWidget(b, 1)
        self.box.addLayout(bar)
        self.chart = pg.PlotWidget()
        self.chart.setAccessibleName("Daily event counts in UTC")
        self.chart.setMinimumHeight(145)
        self.chart.hideButtons()
        self.chart.setMenuEnabled(False)
        self.chart.showGrid(y=True, alpha=0.15)
        self.chart.setMouseEnabled(x=True, y=False)
        self.chart.scene().sigMouseClicked.connect(self.clicked)
        self.days = []
        self.timeline = label("Event activity   /   UTC", "section")
        self.span = combo(
            ["Last 60 active days", "Last 30 active days", "Last 7 active days"],
            "Timeline range",
        )
        self.period = combo([], "Select UTC interval and event count")
        self.period.activated.connect(self.open_period)
        self.span.currentIndexChanged.connect(self.redraw)
        self.box.addLayout(
            row(
                self.timeline,
                None,
                self.period,
                self.span,
                button("Reset zoom", self.redraw),
            )
        )
        self.box.addWidget(self.chart, 2)
        self.facet = combo(
            ["Severity", "Categories", "Addresses", "Sources", "Outcomes"],
            "Break down counts by",
        )
        self.facet.currentIndexChanged.connect(self.breakdown)
        self.value = combo([], "Select a group")
        self.value.setMinimumWidth(190)
        self.group = label("", "section")
        self.box.addLayout(
            row(
                self.group,
                self.facet,
                self.value,
                button("Inspect group", self.open_group),
                None,
            )
        )
        self.model = Records("detections")
        self.grid = table(self.model, "Latest detections in import order")
        self.grid.hideColumn(self.model.fields.index("source"))
        self.grid.setMinimumHeight(145)
        self.grid.doubleClicked.connect(self.evidence)
        self.inspect = button("View evidence", self.evidence)
        self.box.addLayout(
            row(
                label("Latest detections   /   import order", "section"),
                None,
                self.inspect,
            )
        )
        self.box.addWidget(self.grid, 3)
        self.data = {}
        self.set_theme("Dark")

    def set_theme(self, name):
        colors = THEMES[name]
        self.accent = colors[6]
        self.chart.setBackground(colors[2])
        for side in ("left", "bottom"):
            axis = self.chart.getAxis(side)
            axis.setTextPen(colors[5])
            axis.setPen(colors[3])
        self.redraw()

    def open_period(self, index):
        if index >= 0:
            self.drill.emit(
                "events",
                {("hour" if self.data.get("hours") else "date"): self.days[index]},
            )

    def clicked(self, event):
        if self.days:
            i = round(self.chart.getViewBox().mapSceneToView(event.scenePos()).x())
            if 0 <= i < len(self.days):
                self.open_period(i)

    def evidence(self):
        index = self.grid.currentIndex()
        if index.isValid():
            self.drill.emit("events", {"ids": self.model.rows[index.row()]["evidence"]})

    def update_data(self, meta, data):
        self.data = data
        self.summary.setText(
            f"{len(meta['sources'])} {'source' if len(meta['sources']) == 1 else 'sources'}    /    {meta['errors']:,} record errors    /    {meta['duplicates']:,} repeats retained    /    {meta['model']}"
        )
        for k, b in self.metrics.items():
            count = data["active"] if k == "incidents" else meta[k]
            b.setText(
                f"{count:,}\n" + ("Active incidents" if k == "incidents" else k.title())
            )
        self.model.replace(data["recent"])
        self.inspect.setEnabled(bool(self.model.rows))
        if self.model.rows:
            self.grid.selectRow(0)
        self.breakdown()
        self.redraw()

    def redraw(self):
        self.chart.clear()
        hours = self.data.get("hours")
        self.span.setVisible(not hours and bool(self.data.get("days")))
        data = hours or self.data.get("days", {})
        if hours:
            day = next(iter(hours))[:10]
            self.days = [f"{day}T{hour:02d}" for hour in range(24)]
            self.timeline.setText(f"Hourly activity   /   {day} UTC")
        else:
            self.days = sorted(data)[-(60, 30, 7)[self.span.currentIndex()] :]
            self.timeline.setText(
                "Active days   /   UTC" if self.days else "No valid timestamps"
            )
        self.period.clear()
        self.period.setVisible(bool(self.days))
        self.period.setPlaceholderText("Inspect interval…")
        for day in self.days:
            count = data.get(day, 0)
            self.period.addItem(
                f"{day[-2:] + ':00' if hours else day} UTC · {count:,} events"
            )
        self.period.setCurrentIndex(-1)
        self.chart.setAccessibleName(
            "Hourly counts in UTC" if hours else "Daily counts in UTC"
        )
        self.chart.setVisible(bool(self.days))
        if not self.days:
            return
        counts = [data.get(d, 0) for d in self.days]
        ticks = [
            (i, d[-2:] + ":00" if hours else d)
            for i, d in enumerate(self.days)
            if i % ((len(self.days) + 5) // 6) == 0
        ]
        self.chart.getAxis("bottom").setTicks([ticks])
        self.chart.addItem(
            pg.BarGraphItem(
                x=list(range(len(counts))),
                height=counts,
                width=0.62,
                brush=self.accent,
                pen=None,
            )
        )
        self.chart.setRange(
            xRange=(-0.6, len(counts) - 0.4), yRange=(0, max(counts) * 1.1), padding=0
        )

    def breakdown(self):
        i = self.facet.currentIndex()
        self.group.setText("Detections by" if i < 3 else "Events by")
        self.value.clear()
        for name, n in self.data.get(self.facet.currentText().lower(), {}).items():
            self.value.addItem(f"{name[:30]}   ·   {n:,}", name)

    def open_group(self):
        if self.value.currentData():
            i = self.facet.currentIndex()
            self.drill.emit(
                "detections" if i < 3 else "events",
                {
                    ("severity", "category", "ip", "source", "outcome")[
                        i
                    ]: self.value.currentData()
                },
            )
