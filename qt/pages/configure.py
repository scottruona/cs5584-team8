from __future__ import annotations

import ctypes
import os
import subprocess
from collections import Counter
from ctypes import wintypes
from typing import Any

from config_scripts.config_check import run_checks
from PySide6 import QtCore, QtGui, QtWidgets

CHECK_NAMES = {
    "network_visibility": "Network visibility",
    "firewall_status": "Firewall",
    "remote_desktop": "Remote Desktop",
    "LLMNR": "LLMNR",
    "Defender_Cloud_Reporting": "Defender cloud reporting",
    "Defender_Realtime": "Defender real-time protection",
    "Defender_Script_Scanning": "Defender script scanning",
}
SETTINGS_URIS = {
    "network_visibility": "ms-settings:network-status",
    "firewall_status": "windowsdefender://network/",
    "remote_desktop": "ms-settings:remotedesktop",
    "LLMNR": "ms-settings:network-status",
    "Defender_Cloud_Reporting": "windowsdefender://threatsettings",
    "Defender_Realtime": "windowsdefender://threatsettings",
}
STATUS_COLORS = {
    "OK": "#18794e",
    "Warning": "#9a6700",
    "Fail": "#b42318",
}
ERROR_CANCELLED = 1223
SEE_MASK_NOCLOSEPROCESS = 0x00000040
WAIT_OBJECT_0 = 0
INFINITE = 0xFFFFFFFF


class _ShellExecuteInfo(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", wintypes.DWORD),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", ctypes.c_void_p),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", ctypes.c_void_p),
        ("dwHotKey", wintypes.DWORD),
        ("hIcon", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


def _enable_script_scanning_as_admin() -> None:
    if os.name != "nt":
        raise OSError("Elevated Defender changes are only supported on Windows.")

    powershell_path = os.path.join(
        os.environ["WINDIR"],
        "System32",
        "WindowsPowerShell",
        "v1.0",
        "powershell.exe",
    )
    command = (
        "-NoProfile -NonInteractive -WindowStyle Hidden -Command "
        "\"try { "
        "$ErrorActionPreference = 'Stop'; "
        "Set-MpPreference -DisableScriptScanning $false; "
        "if ((Get-MpPreference).DisableScriptScanning -ne $false) { exit 1 }; "
        "exit 0 "
        "} catch { exit 1 }\""
    )
    execute_info = _ShellExecuteInfo()
    execute_info.cbSize = ctypes.sizeof(_ShellExecuteInfo)
    execute_info.fMask = SEE_MASK_NOCLOSEPROCESS
    execute_info.lpVerb = "runas"
    execute_info.lpFile = powershell_path
    execute_info.lpParameters = command
    execute_info.nShow = 0

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_ShellExecuteInfo)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL
    if not shell32.ShellExecuteExW(ctypes.byref(execute_info)):
        error = ctypes.get_last_error()
        if error == ERROR_CANCELLED:
            raise RuntimeError("Administrator approval was canceled.")
        raise ctypes.WinError(error)

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    try:
        wait_result = kernel32.WaitForSingleObject(execute_info.hProcess, INFINITE)
        if wait_result != WAIT_OBJECT_0:
            raise ctypes.WinError(ctypes.get_last_error())
        exit_code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(
            execute_info.hProcess, ctypes.byref(exit_code)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        if exit_code.value != 0:
            raise RuntimeError(
                "Windows did not enable script scanning. The setting may be "
                "managed by your organization or blocked by Defender protection."
            )
    finally:
        kernel32.CloseHandle(execute_info.hProcess)


class _ConfigCheckWorker(QtCore.QObject):
    results_ready = QtCore.Signal(dict)
    failed = QtCore.Signal(str)
    finished = QtCore.Signal()

    @QtCore.Slot()
    def run(self) -> None:
        try:
            results = run_checks()
            if not isinstance(results, dict):
                raise TypeError("Configuration check returned an invalid result.")
        except (
            OSError,
            subprocess.SubprocessError,
            IndexError,
            KeyError,
            TypeError,
        ) as error:
            self.failed.emit(str(error))
        else:
            self.results_ready.emit(results)
        finally:
            self.finished.emit()


class _EnableScriptScanningWorker(QtCore.QObject):
    succeeded = QtCore.Signal()
    failed = QtCore.Signal(str)
    finished = QtCore.Signal()

    @QtCore.Slot()
    def run(self) -> None:
        try:
            _enable_script_scanning_as_admin()
        except (OSError, RuntimeError) as error:
            self.failed.emit(str(error))
        else:
            self.succeeded.emit()
        finally:
            self.finished.emit()


class ConfigurePage(QtWidgets.QWidget):
    def __init__(self, parent: QtWidgets.QWidget | None = None) -> None:
        super().__init__(parent)
        self._thread: QtCore.QThread | None = None
        self._worker: _ConfigCheckWorker | _EnableScriptScanningWorker | None = None
        self._script_scanning_enabled = False

        self.status_label = QtWidgets.QLabel("Configuration checks have not run yet.", self)
        self.refresh_button = QtWidgets.QPushButton("Run checks", self)
        self.results_table = QtWidgets.QTableWidget(0, 5, self)
        self.results_table.setHorizontalHeaderLabels(
            ["Check", "Status", "Result", "Guidance", "Recommended Fix"]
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
        header.setSectionResizeMode(4, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)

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
            if status != "OK":
                if key == "Defender_Script_Scanning":
                    button = QtWidgets.QPushButton(
                        "Enable script scanning", self.results_table
                    )
                    button.clicked.connect(self._confirm_enable_script_scanning)
                    self.results_table.setCellWidget(row, 4, button)
                else:
                    settings_uri = SETTINGS_URIS.get(key)
                    if settings_uri is not None:
                        button = QtWidgets.QPushButton("Open Settings", self.results_table)
                        button.clicked.connect(
                            lambda _checked=False, uri=settings_uri: self._open_settings(uri)
                        )
                        self.results_table.setCellWidget(row, 4, button)

        self.results_table.resizeRowsToContents()
        summary = " | ".join(
            f"{status}: {counts[status]}" for status in ("Fail", "Warning", "OK") if counts[status]
        )
        self.status_label.setText(f"Configuration checks complete. {summary}")

    def _open_settings(self, uri: str) -> None:
        if not QtGui.QDesktopServices.openUrl(QtCore.QUrl(uri)):
            QtWidgets.QMessageBox.warning(
                self, "Unable to open Settings", f"Could not open {uri}."
            )

    def _confirm_enable_script_scanning(self, _checked: bool = False) -> None:
        if self._thread is not None:
            return
        answer = QtWidgets.QMessageBox.question(
            self,
            "Enable script scanning",
            "This will enable Microsoft Defender script scanning and request "
            "administrator approval. Continue?",
            QtWidgets.QMessageBox.StandardButton.Yes
            | QtWidgets.QMessageBox.StandardButton.No,
            QtWidgets.QMessageBox.StandardButton.No,
        )
        if answer != QtWidgets.QMessageBox.StandardButton.Yes:
            return

        self.status_label.setText("Waiting for administrator approval...")
        self.refresh_button.setEnabled(False)
        self.results_table.setEnabled(False)

        thread = QtCore.QThread(self)
        worker = _EnableScriptScanningWorker()
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.succeeded.connect(self._script_scanning_succeeded)
        worker.failed.connect(self._script_scanning_failed)
        worker.finished.connect(thread.quit)
        worker.finished.connect(worker.deleteLater)
        thread.finished.connect(self._script_scanning_finished)
        thread.finished.connect(thread.deleteLater)

        self._thread = thread
        self._worker = worker
        thread.start()

    @QtCore.Slot()
    def _script_scanning_succeeded(self) -> None:
        self._script_scanning_enabled = True
        self.status_label.setText("Script scanning enabled. Verifying the setting...")

    @QtCore.Slot(str)
    def _script_scanning_failed(self, message: str) -> None:
        self._script_scanning_enabled = False
        self.status_label.setText(f"Could not enable script scanning: {message}")

    @QtCore.Slot()
    def _script_scanning_finished(self) -> None:
        self._worker = None
        self._thread = None
        self.results_table.setEnabled(True)
        self.refresh_button.setEnabled(True)
        if self._script_scanning_enabled:
            self._script_scanning_enabled = False
            self.run_checks()

    @QtCore.Slot(str)
    def _show_error(self, message: str) -> None:
        self.status_label.setText(f"Could not run configuration checks: {message}")

    @QtCore.Slot()
    def _checks_finished(self) -> None:
        self._worker = None
        self._thread = None
        self.refresh_button.setEnabled(True)
