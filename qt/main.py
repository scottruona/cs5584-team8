# This Python file uses the following encoding: utf-8
import sys
from multiprocessing import freeze_support

from pages.configure import ConfigurePage
from pages.monitor import MonitorPage
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QMainWindow, QStackedWidget
from widgets.sidebar import Sidebar


class MainWindow(QMainWindow):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumWidth(640)
        self.setMinimumHeight(480)
        self.setWindowTitle("HomeNetMonitor")
        sidebar = Sidebar(self)
        self.addToolBar(Qt.LeftToolBarArea, sidebar)

        pages = QStackedWidget(self)
        monitor_page = MonitorPage(pages)
        configure_page = ConfigurePage(pages)
        pages.addWidget(monitor_page)
        pages.addWidget(configure_page)
        self.setCentralWidget(pages)

        sidebar.monitor_action.triggered.connect(
            lambda: pages.setCurrentWidget(monitor_page)
        )
        sidebar.configure_action.triggered.connect(
            lambda: pages.setCurrentWidget(configure_page)
        )


if __name__ == "__main__":
    freeze_support()
    app = QApplication(sys.argv)

    widget = MainWindow()
    widget.show()

    sys.exit(app.exec())
