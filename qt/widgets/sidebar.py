import sys

from PySide6 import QtCore, QtGui, QtWidgets

class Sidebar(QtWidgets.QToolBar):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFloatable(False)
        self.setMovable(False)
        self.setToolButtonStyle(QtCore.Qt.ToolButtonTextUnderIcon)

        self.addAction(QtGui.QIcon().fromTheme("dialog-warning"), "Monitor")
        self.addAction(QtGui.QIcon().fromTheme("document-properties"), "Configuration")



if __name__ == "__main__":
    app = QtWidgets.QApplication(sys.argv)

    widget = Sidebar()
    widget.show()

    sys.exit(app.exec())
