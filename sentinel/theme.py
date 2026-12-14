"""Application palette and original single-stroke navigation glyphs."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPalette, QPixmap
from PySide6.QtSvg import QSvgRenderer

# canvas, rail, inset, stroke, ink, secondary, teal, highlight, warm
THEMES = {
    "Dark": (
        "#161b20",
        "#101418",
        "#1e252c",
        "#344049",
        "#edf2f5",
        "#adbdc6",
        "#5dd6c4",
        "#233e40",
        "#ffb478",
    ),
    "Light": (
        "#f5f7f8",
        "#e9eff1",
        "#ffffff",
        "#c4d1d6",
        "#192933",
        "#485e69",
        "#00685e",
        "#d1ece7",
        "#92420a",
    ),
    "AMOLED": (
        "#000000",
        "#000000",
        "#0b0d0e",
        "#394247",
        "#ffffff",
        "#bbcad0",
        "#74efda",
        "#143933",
        "#ffc18a",
    ),
}
PATHS = [
    "M3 3h7v9H3zM14 3h7v5h-7zM3 16h7v5H3zM14 12h7v9h-7z",
    "M4 14v6h16v-6M12 3v12m-5-5 5 5 5-5",
    "M3 4h18v16H3zM3 9h18M3 14h18M9 9v11",
    "M12 3 2 20h20zM12 9v4m0 3v.5",
    "M2 12h5l3-8 4 16 3-8h5",
    "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4",
    "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM17 14v6m-3-3h6",
    "M3 6h7l2 3h9v11H3zM8 14h8",
    "M9 8a5 5 0 0 0 0 8M15 8a5 5 0 0 1 0 8M6 4a10 10 0 0 0 0 16M18 4a10 10 0 0 1 0 16M12 12h.1",
    "M3 6h4m5 0h9M3 12h10m5 0h3M3 18h5m5 0h8M7 4h5v4H7zM13 10h5v4h-5zM8 16h5v4H8z",
    "M5 3h10l4 4v14H5zM9 11h6m-6 4h6M14 3v5h5",
    "M3 4v6h6M3 10a9 9 0 1 1 1 7M12 7v6l4 2",
    "M2 8 12 3l10 5-10 5zM2 13l10 5 10-5M2 17l10 5 10-5",
    "M12 3a9 9 0 1 0 .01 0M12 9a3 3 0 1 0 .01 0M12 1v4m0 14v4M1 12h4m14 0h4",
    "M12 3a9 9 0 1 0 .01 0M9 9a3 3 0 1 1 4 3l-1 2m0 3v.1",
]


def icon(index: int, color: str) -> QIcon:
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="{PATHS[index]}" stroke="{color}" fill="none" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"/></svg>'
    pix = QPixmap(48, 48)
    pix.fill(Qt.transparent)
    painter = QPainter(pix)
    QSvgRenderer(svg.encode()).render(painter)
    painter.end()
    return QIcon(pix)


def apply(app, name: str) -> None:
    base, rail, surface, line, ink, muted, accent, selection, warm = THEMES[name]
    pal = QPalette()
    for role, color in [
        (QPalette.Window, base),
        (QPalette.Base, surface),
        (QPalette.Button, surface),
        (QPalette.Text, ink),
        (QPalette.ButtonText, ink),
        (QPalette.WindowText, ink),
        (QPalette.Highlight, selection),
        (QPalette.HighlightedText, accent),
        (QPalette.ToolTipBase, surface),
        (QPalette.ToolTipText, ink),
        (QPalette.PlaceholderText, muted),
        (QPalette.Link, accent),
    ]:
        pal.setColor(role, QColor(color))
    app.setPalette(pal)
    app.setStyleSheet(f"""
    QFrame#rail,QListWidget#nav {{ background:{rail};border:0; }}
    QLabel#title {{ font-size:16pt; font-weight:600; }}
    QLabel#brand {{ font-size:12pt; font-weight:700; }}
    QLabel#section {{font-weight:600; color:{muted};}}
    QLabel#hint,QStatusBar {{color:{muted};}}
    QLabel#warning {{color:{warm};}}
    QPlainTextEdit,QLineEdit,QComboBox,QTableView,QListWidget,QTextBrowser {{background:{surface};border:1px solid {line};border-radius:4px; padding:5px;selection-background-color:{selection};selection-color:{accent};}}
    QTableView {{padding:0;gridline-color:{line};}}
    QTableView::item {{padding:0 6px;border-bottom:1px solid {line};}}
    QHeaderView::section {{padding:7px;background:{rail};color:{muted};font-weight:600;border:none;border-right:1px solid {line};border-bottom:1px solid {line};}}
    QPushButton {{color:{ink};background:{surface};border:1px solid {line};padding:6px 10px;border-radius:4px;}}
    QPushButton:hover,QListWidget::item:hover {{background:{selection};}}
    QPushButton:pressed {{border-color:{accent};}}
    QPushButton#primary {{background:{accent};color:{rail};border:1px solid {accent};font-weight:600;}}
    QPushButton#primary:hover {{border-color:{ink};}}
    QPushButton:disabled {{color:{muted};background:{base};border-color:{line};}}
    QLineEdit:focus,QPushButton:focus,QComboBox:focus,QTableView:focus,QPlainTextEdit:focus,QListWidget:focus {{border:1px solid {accent};}}
    QListWidget#nav::item {{padding:5px 8px;border-left:3px solid transparent;}}
    QListWidget#nav::item:selected {{background:{selection};color:{accent};border-left:3px solid {accent};}}
    QPushButton#metric {{text-align:left;font-size:13pt;font-weight:600;border:0;border-radius:0;border-bottom:2px solid {accent};padding:12px;}}
    QSplitter::handle {{background:{line};}}
    QMenu {{background:{surface};color:{ink};}}
    QMenu::item:selected {{background:{selection};}}
    QToolTip {{background:{surface};color:{ink};border:1px solid {line};}}
    """)
