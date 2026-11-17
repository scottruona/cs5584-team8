
from __future__ import annotations

import json
import sys
from collections.abc import Callable
from typing import Any

from home_net_monitor.app import build_service
from home_net_monitor.service.events import EventSink
from home_net_monitor.service.monitor import MonitoringService
from PySide6 import QtCore, QtGui, QtWidgets


def _npcap_installed() -> bool:
    if sys.platform != "win32":
        return True

    import winreg

    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\npcap"
        ):
            return True
    except FileNotFoundError:
        return False


class _QtEventSink(EventSink):
    def __init__(self, emit_event: Callable[[str, dict[str, Any]], None]) -> None:
        self._emit_event = emit_event

    def emit(self, event_type: str, payload: dict[str, Any]) -> None:
        self._emit_event(event_type, payload)


class _MonitorWorker(QtCore.QObject):
    event = QtCore.Signal(str, dict)
    failed = QtCore.Signal(str)
    finished = QtCore.Signal()
    stop_requested = QtCore.Signal()

    def __init__(self, interface: str) -> None:
        super().__init__()
        self._interface = interface
        self._service: MonitoringService | None = None
        self._stop_requested = False
        self.stop_requested.connect(
            self.stop, QtCore.Qt.ConnectionType.DirectConnection
        )

    @QtCore.Slot()
    def run(self) -> None:
        try:
            self._service = build_service(
                iface=self._interface,
                event_sink=_QtEventSink(self.event.emit),
            )
            if self._stop_requested:
                return
            self._service.run(install_signal_handlers=False)
        except (OSError, ValueError, RuntimeError) as error:
            self.failed.emit(str(error))
        finally:
            self.finished.emit()

    @QtCore.Slot()
    def stop(self) -> None:
        self._stop_requested = True
        if self._service is not None:
            self._service.stop()


class MonitorPage(QtWidgets.QWidget):
    def __init__(self, parent: QtWidgets.QWidget | None = None) -> None:
        super().__init__(parent)
        self._thread: QtCore.QThread | None = None
        self._worker: _MonitorWorker | None = None

        self.interface_input = QtWidgets.QLineEdit(self)
        self.interface_input.setPlaceholderText("Network interface (e.g. Wi-Fi)")
        self.start_button = QtWidgets.QPushButton("Start monitoring", self)
        self.stop_button = QtWidgets.QPushButton("Stop", self)
        self.stop_button.setEnabled(False)
        self.status_label = QtWidgets.QLabel("Stopped", self)
        self.event_log = QtWidgets.QTextEdit(self)
        self.event_log.setReadOnly(True)

        controls = QtWidgets.QHBoxLayout()
        controls.addWidget(self.interface_input)
        controls.addWidget(self.start_button)
        controls.addWidget(self.stop_button)

        layout = QtWidgets.QVBoxLayout(self)
        layout.addLayout(controls)
        layout.addWidget(self.status_label)
        layout.addWidget(self.event_log)

        self.start_button.clicked.connect(self.start_monitoring)
        self.stop_button.clicked.connect(self.stop_monitoring)

    @QtCore.Slot()
    def start_monitoring(self) -> None:
        interface = self.interface_input.text().strip()
        if not interface:
            self.status_label.setText("Enter a network interface to start.")
            return

        try:
            npcap_installed = _npcap_installed()
        except OSError as error:
            self.status_label.setText(f"Could not check for Npcap: {error}")
            return
        if not npcap_installed:
            self.status_label.setText("Npcap is required for packet capture.")
            if (
                QtWidgets.QMessageBox.question(
                    self,
                    "Npcap required",
                    "Npcap is required for packet capture on Windows. "
                    "Open the Npcap website to download and install it?",
                    QtWidgets.QMessageBox.StandardButton.Yes
                    | QtWidgets.QMessageBox.StandardButton.No,
                    QtWidgets.QMessageBox.StandardButton.Yes,
                )
                == QtWidgets.QMessageBox.StandardButton.Yes
                and not QtGui.QDesktopServices.openUrl(
                    QtCore.QUrl("https://npcap.com/")
                )
            ):
                QtWidgets.QMessageBox.warning(
                    self,
                    "Could not open browser",
                    "Open https://npcap.com/ to download and install Npcap.",
                )
            return

        self.event_log.clear()
        self.status_label.setText("Starting...")
        self.start_button.setEnabled(False)

        thread = QtCore.QThread(self)
        worker = _MonitorWorker(interface)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.event.connect(self._show_event)
        worker.failed.connect(self._show_error)
        worker.finished.connect(thread.quit)
        worker.finished.connect(worker.deleteLater)
        thread.finished.connect(self._monitoring_finished)
        thread.finished.connect(thread.deleteLater)

        self._thread = thread
        self._worker = worker
        thread.start()

    @QtCore.Slot()
    def stop_monitoring(self) -> None:
        if self._worker is not None:
            self.stop_button.setEnabled(False)
            self.status_label.setText("Stopping...")
            self._worker.stop_requested.emit()

    @QtCore.Slot(str, dict)
    def _show_event(self, event_type: str, payload: dict[str, object]) -> None:
        self.event_log.append(f"{event_type}: {json.dumps(payload, default=str)}")
        if event_type == "service.started":
            self.status_label.setText("Monitoring")
            self.stop_button.setEnabled(True)

    @QtCore.Slot(str)
    def _show_error(self, message: str) -> None:
        self.status_label.setText(f"Error: {message}")
        self.event_log.append(f"Error: {message}")

    @QtCore.Slot()
    def _monitoring_finished(self) -> None:
        self._worker = None
        self._thread = None
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        if not self.status_label.text().startswith("Error:"):
            self.status_label.setText("Stopped")

    def closeEvent(self, event: QtGui.QCloseEvent) -> None:
        if self._worker is not None and self._thread is not None:
            self._worker.stop_requested.emit()
            self._thread.wait()
        event.accept()