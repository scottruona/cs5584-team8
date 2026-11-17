
from PySide6 import QtCore, QtGui, QtWidgets

class ConfigurePage(QtWidgets.QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QtWidgets.QVBoxLayout(self)
        label = QtWidgets.QLabel("Configuration Page", self)
        layout.addWidget(label)