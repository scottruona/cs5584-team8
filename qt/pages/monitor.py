
from __future__ import annotations

import sys
from collections.abc import Callable
from typing import Any

from home_net_monitor.app import build_service
from home_net_monitor.capture.live_source import list_interfaces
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

        self.interface_dropdown = QtWidgets.QComboBox(self)
        self.interface_dropdown.setPlaceholderText("Select a network interface")
        self.interface_dropdown.setSizeAdjustPolicy(
            QtWidgets.QComboBox.SizeAdjustPolicy.AdjustToContents
        )
        self.start_button = QtWidgets.QPushButton("Start monitoring", self)
        self.stop_button = QtWidgets.QPushButton("Stop", self)
        self.stop_button.setEnabled(False)
        self.status_label = QtWidgets.QLabel("Stopped", self)
        self._populate_interfaces()
        self.event_table = QtWidgets.QTableWidget(0, 3, self)
        self.event_table.setHorizontalHeaderLabels(["Time", "Activity", "Details"])
        self.event_table.setEditTriggers(
            QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.event_table.setSelectionBehavior(
            QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.event_table.setWordWrap(True)
        self.event_table.verticalHeader().setVisible(False)
        header = self.event_table.horizontalHeader()
        header.setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QtWidgets.QHeaderView.ResizeMode.Stretch)

        controls = QtWidgets.QHBoxLayout()
        controls.addWidget(self.interface_dropdown)
        controls.addWidget(self.start_button)
        controls.addWidget(self.stop_button)

        layout = QtWidgets.QVBoxLayout(self)
        layout.addLayout(controls)
        layout.addWidget(self.status_label)
        layout.addWidget(self.event_table)

        self.start_button.clicked.connect(self.start_monitoring)
        self.stop_button.clicked.connect(self.stop_monitoring)

    def _populate_interfaces(self) -> None:
        try:
            interfaces = list_interfaces()
        except (OSError, RuntimeError) as error:
            self.status_label.setText(f"Could not list network interfaces: {error}")
            return

        for name, description, ip in interfaces:
            label = name
            if description and description != name:
                label += f" - {description}"
            if ip:
                label += f" ({ip})"
            self.interface_dropdown.addItem(label, name)

        self.interface_dropdown.setCurrentIndex(-1)
        if not interfaces:
            self.status_label.setText("No network interfaces are available.")

    @QtCore.Slot()
    def start_monitoring(self) -> None:
        interface = self.interface_dropdown.currentData()
        if not isinstance(interface, str) or not interface.strip():
            self.status_label.setText("Select a network interface to start.")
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

        self.event_table.setRowCount(0)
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
        activity, details = self._format_event(event_type, payload)
        self._append_event(
            activity,
            details,
            alert=event_type in {"threat.detected", "capture.error"},
        )
        if event_type == "service.started":
            self.status_label.setText("Monitoring")
            self.stop_button.setEnabled(True)

    @QtCore.Slot(str)
    def _show_error(self, message: str) -> None:
        self.status_label.setText(f"Error: {message}")
        self._append_event("Error", message, alert=True)

    @staticmethod
    def _format_event(event_type: str, payload: dict[str, object]) -> tuple[str, str]:
        if event_type == "service.started":
            interval = payload.get("interval_seconds")
            try:
                interval_text = f"{float(interval):g} seconds"
            except (OverflowError, TypeError, ValueError):
                interval_text = "an unspecified interval"
            details = [
                f"Bot detection: {payload.get('bot_detection', 'unknown')}",
                f"Periodic detection: {payload.get('periodic_detection', 'unknown')}",
                f"Status updates every {interval_text}",
            ]
            return "Monitoring started", "; ".join(details)
        if event_type == "service.stopped":
            return "Monitoring stopped", "Packet monitoring has stopped."
        if event_type == "monitoring.heartbeat":
            details = (
                f"Capture: {payload.get('capture_status', 'unknown')}  |  "
                f"Packets: {payload.get('packets_seen', 0)} "
                f"({payload.get('packets_dropped', 0)} dropped)  |  "
                f"Connections: {payload.get('flows_processed', 0)} processed, "
                f"{payload.get('active_flows', 0)} active  |  "
                f"Alerts: {payload.get('threats_detected', 0)}"
            )
            return "Status update", details
        if event_type == "threat.detected":
            return "Threat detected", str(
                payload.get("summary") or "A potential network threat was detected."
            )
        if event_type == "capture.error":
            return "Capture error", str(
                payload.get("message") or "Packet capture stopped unexpectedly."
            )
        activity = event_type.replace(".", " ").replace("_", " ").capitalize()
        return activity, "; ".join(
            f"{key.replace('_', ' ').capitalize()}: {value}"
            for key, value in payload.items()
        )

    def _append_event(self, activity: str, details: str, alert: bool = False) -> None:
        row = self.event_table.rowCount()
        self.event_table.insertRow(row)
        values = (
            QtCore.QDateTime.currentDateTime().toString("HH:mm:ss"),
            activity,
            details,
        )
        for column, value in enumerate(values):
            item = QtWidgets.QTableWidgetItem(value)
            if alert:
                item.setForeground(QtGui.QColor("#b42318"))
            self.event_table.setItem(row, column, item)
        self.event_table.resizeRowToContents(row)
        self.event_table.scrollToBottom()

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