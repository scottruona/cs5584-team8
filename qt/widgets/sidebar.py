import sys

from PySide6 import QtCore, QtGui, QtWidgets


class Sidebar(QtWidgets.QToolBar):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFloatable(False)
        self.setMovable(False)
        self.setToolButtonStyle(QtCore.Qt.ToolButtonTextUnderIcon)

        self.action_group = QtGui.QActionGroup(self)
        self.action_group.setExclusive(True)
        self.monitor_action = self.addAction(
            QtGui.QIcon().fromTheme("dialog-warning"), "Monitor"
        )
        self.configure_action = self.addAction(
            QtGui.QIcon().fromTheme("document-properties"), "Configuration"
        )
        for action in (self.monitor_action, self.configure_action):
            action.setCheckable(True)
            self.action_group.addAction(action)
        self.monitor_action.setChecked(True)



if __name__ == "__main__":
    app = QtWidgets.QApplication(sys.argv)

    widget = Sidebar()
    widget.show()

    sys.exit(app.exec())
