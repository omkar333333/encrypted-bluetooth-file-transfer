from __future__ import annotations

import os
import sys
import threading
import traceback
from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import QObject, QThread, pyqtSignal
from PyQt6.QtGui import QCloseEvent
from PyQt6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from transfer_logic import (
    TransferError,
    decrypt_file_package,
    encrypt_file_for_bluetooth,
    launch_windows_bluetooth_send_wizard,
    open_in_explorer,
)


CRASH_LOG_PATH = Path(__file__).with_name("crash.log")


def _append_crash_log(message: str, exc: BaseException | None = None) -> None:
    try:
        with open(CRASH_LOG_PATH, "a", encoding="utf-8") as log_file:
            timestamp = datetime.now().isoformat(timespec="seconds")
            log_file.write(f"[{timestamp}] {message}\n")
            if exc is not None:
                traceback.print_exception(type(exc), exc, exc.__traceback__, file=log_file)
            log_file.write("\n")
    except OSError:
        pass


def _get_default_output_dir() -> Path:
    candidates = [
        Path.home() / "Documents" / "WarpSpeed_Encrypted",
        Path.home() / "WarpSpeed_Encrypted",
        Path.cwd() / "WarpSpeed_Encrypted",
    ]
    for candidate in candidates:
        try:
            os.makedirs(candidate, exist_ok=True)
            return candidate
        except OSError:
            continue
    # Final fallback to current directory if all candidate folders fail.
    return Path.cwd()


def _global_excepthook(exc_type: type[BaseException], exc_value: BaseException, exc_traceback) -> None:
    if issubclass(exc_type, KeyboardInterrupt):
        sys.__excepthook__(exc_type, exc_value, exc_traceback)
        return

    _append_crash_log("Unhandled exception", exc_value)
    app = QApplication.instance()
    if app is not None:
        QMessageBox.critical(
            None,
            "WarpSpeed",
            f"Unexpected crash occurred.\nDetails were saved to:\n{CRASH_LOG_PATH}",
        )
    sys.__excepthook__(exc_type, exc_value, exc_traceback)


class TransferWorker(QObject):
    progress = pyqtSignal(int)
    log = pyqtSignal(str)
    finished = pyqtSignal(bool, str, str)

    def __init__(self, mode: str, source_path: str, passphrase: str, output_dir: str) -> None:
        super().__init__()
        self.mode = mode
        self.source_path = source_path
        self.passphrase = passphrase
        self.output_dir = output_dir
        self.stop_event = threading.Event()

    def run(self) -> None:
        try:
            if self.mode == "encrypt":
                result_path = encrypt_file_for_bluetooth(
                    file_path=self.source_path,
                    passphrase=self.passphrase,
                    output_dir=self.output_dir,
                    progress_callback=self._on_progress,
                    status_callback=self.log.emit,
                    stop_event=self.stop_event,
                )
                self.finished.emit(True, "Encrypted package created.", result_path)
                return

            if self.mode == "decrypt":
                result_path = decrypt_file_package(
                    package_path=self.source_path,
                    passphrase=self.passphrase,
                    output_dir=self.output_dir,
                    progress_callback=self._on_progress,
                    status_callback=self.log.emit,
                    stop_event=self.stop_event,
                )
                self.finished.emit(True, "File decrypted successfully.", result_path)
                return

            raise TransferError(f"Unsupported worker mode: {self.mode}")
        except TransferError as exc:
            self.finished.emit(False, str(exc), "")
        except Exception as exc:
            self.finished.emit(False, f"Unexpected error: {exc}", "")

    def stop(self) -> None:
        self.stop_event.set()

    def _on_progress(self, done: int, total: int) -> None:
        percent = 100 if total <= 0 else max(0, min(100, int((done / total) * 100)))
        self.progress.emit(percent)


class SecureTransferWindow(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.worker_thread: QThread | None = None
        self.worker: TransferWorker | None = None
        self.pending_action: str | None = None

        self.setWindowTitle("WarpSpeed Bluetooth Secure Transfer")
        self.resize(940, 720)

        self._build_ui()
        self._apply_styles()

    def _build_ui(self) -> None:
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(20, 20, 20, 20)
        root_layout.setSpacing(12)

        title = QLabel("WarpSpeed Bluetooth Secure Transfer")
        title.setObjectName("appTitle")
        subtitle = QLabel("Encrypt file on PC, then send package to phone using Bluetooth wizard")
        subtitle.setObjectName("appSubtitle")
        root_layout.addWidget(title)
        root_layout.addWidget(subtitle)

        tip = QLabel(
            "No web transfer is used. This app creates a strong encrypted package (.bin) and opens "
            "Windows Bluetooth send so you can send it to paired phone devices."
        )
        tip.setObjectName("tipLabel")
        tip.setWordWrap(True)
        root_layout.addWidget(tip)

        form = QFormLayout()
        form.setSpacing(8)

        self.file_input = QLineEdit()
        self.file_input.setPlaceholderText("Choose a file to encrypt and send")
        browse_file_button = QPushButton("Browse")
        browse_file_button.clicked.connect(self._browse_source_file)

        file_row = QHBoxLayout()
        file_row.addWidget(self.file_input)
        file_row.addWidget(browse_file_button)

        self.decrypt_package_input = QLineEdit()
        self.decrypt_package_input.setPlaceholderText("Choose encrypted package (.bin) to decrypt")
        browse_package_button = QPushButton("Browse")
        browse_package_button.clicked.connect(self._browse_decrypt_package)

        decrypt_package_row = QHBoxLayout()
        decrypt_package_row.addWidget(self.decrypt_package_input)
        decrypt_package_row.addWidget(browse_package_button)

        default_output = _get_default_output_dir()

        self.output_dir_input = QLineEdit(str(default_output))
        browse_output_button = QPushButton("Browse")
        browse_output_button.clicked.connect(self._browse_output_folder)

        output_row = QHBoxLayout()
        output_row.addWidget(self.output_dir_input)
        output_row.addWidget(browse_output_button)

        self.passphrase_input = QLineEdit()
        self.passphrase_input.setPlaceholderText("Enter passphrase (minimum 8 characters)")
        self.passphrase_input.setEchoMode(QLineEdit.EchoMode.Password)

        self.package_path_input = QLineEdit()
        self.package_path_input.setReadOnly(True)
        self.package_path_input.setPlaceholderText("Encrypted package path will appear here")

        self.decrypted_path_input = QLineEdit()
        self.decrypted_path_input.setReadOnly(True)
        self.decrypted_path_input.setPlaceholderText("Decrypted file path will appear here")

        form.addRow("Source File:", file_row)
        form.addRow("Encrypted Package:", decrypt_package_row)
        form.addRow("Passphrase:", self.passphrase_input)
        form.addRow("Output Folder:", output_row)
        form.addRow("Last Package:", self.package_path_input)
        form.addRow("Last Decrypted:", self.decrypted_path_input)

        root_layout.addLayout(form)

        self.encrypt_send_button = QPushButton("Encrypt and Send to Phone (Bluetooth)")
        self.encrypt_send_button.clicked.connect(self._start_encrypt_and_send)

        self.encrypt_only_button = QPushButton("Encrypt Only")
        self.encrypt_only_button.clicked.connect(self._start_encrypt_only)

        self.decrypt_button = QPushButton("Decrypt Package")
        self.decrypt_button.clicked.connect(self._start_decrypt)

        self.refresh_bluetooth_button = QPushButton("Refresh Bluetooth")
        self.refresh_bluetooth_button.clicked.connect(self._refresh_bluetooth)

        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self._cancel)

        button_row = QHBoxLayout()
        button_row.addWidget(self.encrypt_send_button)
        button_row.addWidget(self.encrypt_only_button)
        button_row.addWidget(self.decrypt_button)
        button_row.addWidget(self.refresh_bluetooth_button)
        button_row.addWidget(self.cancel_button)
        root_layout.addLayout(button_row)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        root_layout.addWidget(self.progress)

        usage = QLabel(
            "Phone transfer steps: pair phone in Windows Bluetooth settings, click Encrypt and Send, "
            "pick the phone device in wizard, and choose the created .bin package. Use Decrypt Package "
            "with the same passphrase key to restore files. Use Refresh Bluetooth if pairing state becomes stale."
        )
        usage.setObjectName("helpLabel")
        usage.setWordWrap(True)
        root_layout.addWidget(usage)

        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)
        self.log_output.setPlaceholderText("Activity log")
        root_layout.addWidget(self.log_output)

    def _start_encrypt_and_send(self) -> None:
        self._start_encrypt(action="send")

    def _start_encrypt_only(self) -> None:
        self._start_encrypt(action="encrypt")

    def _refresh_bluetooth(self) -> None:
        if self.worker_thread and self.worker_thread.isRunning():
            self._append_log("Cannot refresh Bluetooth while an operation is in progress.")
            return

        if os.name != "nt":
            self._show_warning("Bluetooth refresh is available only on Windows.")
            return

        self._append_log("Refreshing Bluetooth state...")
        try:
            startfile = getattr(os, "startfile", None)
            if callable(startfile):
                startfile("ms-settings:bluetooth")
                self._append_log("Opened Windows Bluetooth settings.")
        except OSError as exc:
            self._append_log(f"Could not open Bluetooth settings: {exc}")

        try:
            launch_windows_bluetooth_send_wizard()
            self._append_log("Opened Bluetooth send wizard.")
            self._show_info(
                "Bluetooth refreshed.\nReconnect or reselect your phone in the wizard and try sending again."
            )
        except TransferError as exc:
            self._append_log(str(exc))
            self._show_warning(str(exc))

    def _start_decrypt(self) -> None:
        package_path = self.decrypt_package_input.text().strip()
        passphrase = self.passphrase_input.text()
        output_dir = self.output_dir_input.text().strip()

        if not package_path:
            self._show_warning("Select an encrypted package to decrypt.")
            return
        if not os.path.isfile(package_path):
            self._show_warning("Encrypted package file does not exist.")
            return
        if len(passphrase) < 8:
            self._show_warning("Passphrase must be at least 8 characters.")
            return
        if not output_dir:
            self._show_warning("Output folder is required.")
            return

        if self.worker_thread and self.worker_thread.isRunning():
            self._append_log("An operation is already in progress.")
            return

        self.pending_action = "decrypt"
        self.progress.setValue(0)
        self._append_log(f"Starting decryption for: {package_path}")

        self.worker = TransferWorker(
            mode="decrypt",
            source_path=package_path,
            passphrase=passphrase,
            output_dir=output_dir,
        )
        self.worker_thread = QThread(self)
        self.worker.moveToThread(self.worker_thread)

        self.worker_thread.started.connect(self.worker.run)
        self.worker.progress.connect(self.progress.setValue)
        self.worker.log.connect(self._append_log)
        self.worker.finished.connect(self._on_worker_finished)

        self.worker.finished.connect(self.worker_thread.quit)
        self.worker.finished.connect(self.worker.deleteLater)
        self.worker_thread.finished.connect(self.worker_thread.deleteLater)
        self.worker_thread.finished.connect(self._reset_worker_handles)

        self.encrypt_send_button.setEnabled(False)
        self.encrypt_only_button.setEnabled(False)
        self.decrypt_button.setEnabled(False)
        self.refresh_bluetooth_button.setEnabled(False)
        self.cancel_button.setEnabled(True)

        self.worker_thread.start()

    def _start_encrypt(self, action: str) -> None:
        file_path = self.file_input.text().strip()
        passphrase = self.passphrase_input.text()
        output_dir = self.output_dir_input.text().strip()

        if not file_path:
            self._show_warning("Select a file to encrypt.")
            return
        if not os.path.isfile(file_path):
            self._show_warning("Source file does not exist.")
            return
        if len(passphrase) < 8:
            self._show_warning("Passphrase must be at least 8 characters.")
            return
        if not output_dir:
            self._show_warning("Output folder is required.")
            return

        if self.worker_thread and self.worker_thread.isRunning():
            self._append_log("An operation is already in progress.")
            return

        self.pending_action = action
        self.progress.setValue(0)
        self._append_log(f"Starting encryption for: {file_path}")

        self.worker = TransferWorker(
            mode="encrypt",
            source_path=file_path,
            passphrase=passphrase,
            output_dir=output_dir,
        )
        self.worker_thread = QThread(self)
        self.worker.moveToThread(self.worker_thread)

        self.worker_thread.started.connect(self.worker.run)
        self.worker.progress.connect(self.progress.setValue)
        self.worker.log.connect(self._append_log)
        self.worker.finished.connect(self._on_worker_finished)

        self.worker.finished.connect(self.worker_thread.quit)
        self.worker.finished.connect(self.worker.deleteLater)
        self.worker_thread.finished.connect(self.worker_thread.deleteLater)
        self.worker_thread.finished.connect(self._reset_worker_handles)

        self.encrypt_send_button.setEnabled(False)
        self.encrypt_only_button.setEnabled(False)
        self.decrypt_button.setEnabled(False)
        self.refresh_bluetooth_button.setEnabled(False)
        self.cancel_button.setEnabled(True)

        self.worker_thread.start()

    def _cancel(self) -> None:
        if self.worker:
            self.worker.stop()
            self._append_log("Cancelling operation...")

    def _on_worker_finished(self, success: bool, message: str, result_path: str) -> None:
        self.encrypt_send_button.setEnabled(True)
        self.encrypt_only_button.setEnabled(True)
        self.decrypt_button.setEnabled(True)
        self.refresh_bluetooth_button.setEnabled(True)
        self.cancel_button.setEnabled(False)

        self._append_log(message)
        if not success:
            self._show_warning(message)
            return

        if self.pending_action == "decrypt":
            self.decrypted_path_input.setText(result_path)
            self._append_log(f"Decrypted file ready: {result_path}")
            try:
                open_in_explorer(result_path)
            except TransferError as exc:
                self._append_log(str(exc))
            self._show_info("Package decrypted successfully.")
            return

        self.package_path_input.setText(result_path)
        self.decrypt_package_input.setText(result_path)
        self._append_log(f"Package ready: {result_path}")

        if self.pending_action == "send":
            try:
                open_in_explorer(result_path)
                launch_windows_bluetooth_send_wizard()
                self._append_log("Opened Explorer and Bluetooth send wizard.")
                self._show_info(
                    "Encrypted package created and Bluetooth wizard opened."
                    "\nChoose your phone device and send the .bin package file."
                )
            except TransferError as exc:
                self._append_log(str(exc))
                self._show_warning(str(exc))
        else:
            self._show_info("Encrypted package created successfully.")

    def _reset_worker_handles(self) -> None:
        self.worker_thread = None
        self.worker = None
        self.pending_action = None

    def _browse_source_file(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(self, "Select source file")
        if file_path:
            self.file_input.setText(file_path)

    def _browse_decrypt_package(self) -> None:
        package_path, _ = QFileDialog.getOpenFileName(self, "Select encrypted package")
        if package_path:
            self.decrypt_package_input.setText(package_path)

    def _browse_output_folder(self) -> None:
        directory = QFileDialog.getExistingDirectory(self, "Select output folder")
        if directory:
            self.output_dir_input.setText(directory)

    def _append_log(self, message: str) -> None:
        self.log_output.append(f"[{self._now()}] {message}")

    def _show_info(self, message: str) -> None:
        QMessageBox.information(self, "WarpSpeed", message)

    def _show_warning(self, message: str) -> None:
        QMessageBox.warning(self, "WarpSpeed", message)

    @staticmethod
    def _now() -> str:
        return datetime.now().strftime("%H:%M:%S")

    def _apply_styles(self) -> None:
        self.setStyleSheet(
            """
            QWidget {
                background: #f8fafc;
                color: #102a43;
                font-family: Segoe UI;
                font-size: 13px;
            }
            QLabel#appTitle {
                font-size: 30px;
                font-weight: 700;
                color: #0b7285;
            }
            QLabel#appSubtitle {
                color: #486581;
                margin-bottom: 6px;
            }
            QLabel#tipLabel {
                color: #1f3a5f;
                background: #e6fffa;
                border: 1px solid #99f6e4;
                border-radius: 6px;
                padding: 8px;
            }
            QLabel#helpLabel {
                color: #334e68;
                background: #eaf2f8;
                border: 1px solid #d9e2ec;
                border-radius: 6px;
                padding: 8px;
            }
            QLineEdit, QTextEdit {
                background: #ffffff;
                border: 1px solid #bcccdc;
                border-radius: 6px;
                padding: 6px;
            }
            QPushButton {
                background: #0b7285;
                color: #ffffff;
                border: none;
                border-radius: 7px;
                padding: 8px 12px;
                font-weight: 600;
            }
            QPushButton:hover {
                background: #0a6373;
            }
            QPushButton:disabled {
                background: #9fb3c8;
            }
            QProgressBar {
                border: 1px solid #bcccdc;
                border-radius: 7px;
                text-align: center;
                min-height: 18px;
                background: #edf2f7;
            }
            QProgressBar::chunk {
                border-radius: 7px;
                background-color: #14b8a6;
            }
            """
        )

    def closeEvent(self, event: QCloseEvent) -> None:
        if self.worker:
            self.worker.stop()

        if self.worker_thread and self.worker_thread.isRunning():
            self.worker_thread.quit()
            self.worker_thread.wait(2000)

        event.accept()


def main() -> None:
    sys.excepthook = _global_excepthook
    app = QApplication(sys.argv)
    window = SecureTransferWindow()
    window.show()
    exit_code = app.exec()
    if exit_code != 0:
        _append_crash_log(f"Qt event loop exited with non-zero code: {exit_code}")


if __name__ == "__main__":
    main()
