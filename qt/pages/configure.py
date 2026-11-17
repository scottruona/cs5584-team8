from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from PySide6 import QtCore, QtGui, QtWidgets

CONFIG_CHECK_SCRIPT = Path(__file__).resolve().parents[1] / "config_scripts" / "config_check.py"
CHECK_NAMES = {
    "network_visibility": "Network visibility",
    "firewall_status": "Firewall",
    "remote_desktop": "Remote Desktop",
    "LLMNR": "LLMNR",
    "Defender_Cloud_Reporting": "Defender cloud reporting",
    "Defender_Realtime": "Defender real-time protection",
    "Defender_Script_Scanning": "Defender script scanning",
}
STATUS_COLORS = {
    "OK": "#18794e",
    "Warning": "#9a6700",
    "Fail": "#b42318",
}


class _ConfigCheckWorker(QtCore.QObject):
    results_ready = QtCore.Signal(dict)
    failed = QtCore.Signal(str)
    finished = QtCore.Signal()

    @QtCore.Slot()
    def run(self) -> None:
        try:
            result = subprocess.run(
                [sys.executable, str(CONFIG_CHECK_SCRIPT)],
                capture_output=True,
                check=True,
                text=True,
                timeout=30,
            )
            results = json.loads(result.stdout)
            if not isinstance(results, dict):
                raise TypeError("Configuration check returned an invalid result.")
        except subprocess.CalledProcessError as error:
            self.failed.emit(error.stderr.strip() or str(error))
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, TypeError) as error:
            self.failed.emit(str(error))
        else:
            self.results_ready.emit(results)
        finally:
            self.finished.emit()


class ConfigurePage(QtWidgets.QWidget):
    def __init__(self, parent: QtWidgets.QWidget | None = None) -> None:
        super().__init__(parent)
        self._thread: QtCore.QThread | None = None
        self._worker: _ConfigCheckWorker | None = None

        self.status_label = QtWidgets.QLabel("Configuration checks have not run yet.", self)
        self.refresh_button = QtWidgets.QPushButton("Run checks", self)
        self.results_table = QtWidgets.QTableWidget(0, 4, self)
        self.results_table.setHorizontalHeaderLabels(
            ["Check", "Status", "Result", "Recommendation"]
        )
        self.results_table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.results_table.setSelectionBehavior(
            QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.results_table.setWordWrap(True)
        self.results_table.verticalHeader().setVisible(False)
        header = self.results_table.horizontalHeader()
        header.setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QtWidgets.QHeaderView.ResizeMode.Stretch)

        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(self.status_label)
        layout.addWidget(self.results_table)
        layout.addWidget(self.refresh_button, alignment=QtCore.Qt.AlignmentFlag.AlignRight)
        self.refresh_button.clicked.connect(self.run_checks)

        self.run_checks()

    @QtCore.Slot()
    def run_checks(self) -> None:
        if self._thread is not None:
            return

        self.status_label.setText("Checking Windows configuration...")
        self.refresh_button.setEnabled(False)
        self.results_table.setRowCount(0)

        thread = QtCore.QThread(self)
        worker = _ConfigCheckWorker()
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.results_ready.connect(self._show_results)
        worker.failed.connect(self._show_error)
        worker.finished.connect(thread.quit)
        worker.finished.connect(worker.deleteLater)
        thread.finished.connect(self._checks_finished)
        thread.finished.connect(thread.deleteLater)

        self._thread = thread
        self._worker = worker
        thread.start()

    @QtCore.Slot(dict)
    def _show_results(self, results: dict[str, Any]) -> None:
        if not results:
            self._show_error("The configuration check returned no results.")
            return

        counts: Counter[str] = Counter()
        self.results_table.setRowCount(len(results))
        for row, (key, check) in enumerate(results.items()):
            if not isinstance(check, dict):
                continue
            name = CHECK_NAMES.get(key, key.replace("_", " ").title())
            status = str(check.get("status", "Unknown"))
            counts[status] += 1
            values = (
                name,
                status,
                str(check.get("result") or ""),
                str(check.get("comment") or ""),
            )
            for column, value in enumerate(values):
                item = QtWidgets.QTableWidgetItem(value)
                if column == 1:
                    item.setForeground(QtGui.QColor(STATUS_COLORS.get(status, "#333333")))
                self.results_table.setItem(row, column, item)

        self.results_table.resizeRowsToContents()
        summary = " | ".join(
            f"{status}: {counts[status]}" for status in ("Fail", "Warning", "OK") if counts[status]
        )
        self.status_label.setText(f"Configuration checks complete. {summary}")

    @QtCore.Slot(str)
    def _show_error(self, message: str) -> None:
        self.status_label.setText(f"Could not run configuration checks: {message}")

    @QtCore.Slot()
    def _checks_finished(self) -> None:
        self._worker = None
        self._thread = None
        self.refresh_button.setEnabled(True)
