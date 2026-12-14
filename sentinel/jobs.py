from threading import Event

from PySide6.QtCore import QObject, QRunnable, Signal, Slot


class Signals(QObject):
    done = Signal(object)
    error = Signal(object)
    update = Signal(str)


class Job(QRunnable):
    def __init__(self, work):
        super().__init__()
        self.work = work
        self.stop = Event()
        self.signals = Signals()

    @Slot()
    def run(self):
        try:
            result = self.work(self.stop, self.signals.update.emit)
        except Exception as exc:  # noqa: BLE001 - deliver every worker failure to the UI thread
            self.signals.error.emit(exc)
        else:
            self.signals.done.emit(result)
