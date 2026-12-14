"""Exercise a real Qt event loop and capture the bundled, non-private sample sessions."""

import itertools
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtWidgets import QApplication

from sentinel.desktop import Window


def until(condition):
    loop = QEventLoop()
    poll = QTimer()
    poll.timeout.connect(lambda: loop.quit() if condition() else None)
    poll.start(20)
    timer = QTimer(singleShot=True)
    timer.timeout.connect(loop.quit)
    timer.start(30000)
    loop.exec()
    poll.stop()
    if not condition():
        raise TimeoutError("Desktop did not finish the sample operation")


def capture():
    start = perf_counter()
    app = QApplication([])
    app.setStyle("Fusion")
    with TemporaryDirectory() as directory:
        window = Window(Path(directory))
        window.resize(1366, 800)
        window.show()
        app.processEvents()
        print("First paint after imports, s", round(perf_counter() - start, 3))
        samples = []
        timer = QTimer()
        timer.timeout.connect(lambda: samples.append(perf_counter()))
        timer.start(20)
        start = perf_counter()
        window.start_import(
            sorted(Path("data/sample_logs").glob("*.sample")), "Included samples"
        )
        until(lambda: window.overview.isVisible() and bool(window.overview.model.rows))
        timer.stop()
        periods = [(b - a) * 1000 for a, b in itertools.pairwise(samples)]
        print(
            "Import through overview, s",
            round(perf_counter() - start, 3),
            "timer ms median/max",
            round(median(periods), 1),
            round(max(periods), 1),
        )
        target = Path("docs/screens")
        target.mkdir(exist_ok=True)
        for name, key in [
            ("Dark", "overview"),
            ("Light", "detections"),
            ("AMOLED", "rules"),
        ]:
            window.colors.setCurrentText(name)
            window.go(key)
            if key == "overview":
                until(window.overview.isVisible)
            if key == "detections":
                panel = window.views[key]
                panel.level.setCurrentText("HIGH")
                panel.refresh()
                until(
                    lambda panel=panel: (
                        bool(panel.model.rows)
                        and all(r["severity"] == "HIGH" for r in panel.model.rows)
                    )
                )
            app.processEvents()
            if not window.grab().save(str(target / f"{key}.png")):
                raise OSError("Screenshot failed")
        start = perf_counter()
        window.close()
        app.processEvents()
        print("Close, ms", round((perf_counter() - start) * 1000, 1))


if __name__ == "__main__":
    capture()
