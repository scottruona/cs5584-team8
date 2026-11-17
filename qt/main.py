# This Python file uses the following encoding: utf-8
import sys

from pages.monitor import MonitorPage
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QMainWindow
from widgets.sidebar import Sidebar


class MainWindow(QMainWindow):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumWidth(640)
        self.setMinimumHeight(480)
        self.setWindowTitle("HomeNetMonitor")
        self.addToolBar(Qt.LeftToolBarArea, Sidebar())
        self.setCentralWidget(MonitorPage(self))

if __name__ == "__main__":
    app = QApplication(sys.argv)

    widget = MainWindow()
    widget.show()

    sys.exit(app.exec())
