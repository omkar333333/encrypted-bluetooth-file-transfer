from __future__ import annotations

import base64
import json
import os
import struct
import subprocess
import threading
from datetime import datetime, timezone
from typing import BinaryIO, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"EFBT1"
HEADER_LEN_STRUCT = "!I"
HEADER_MAX_SIZE_BYTES = 64 * 1024
CHUNK_SIZE = 64 * 1024
GCM_IV_SIZE_BYTES = 12
GCM_TAG_SIZE_BYTES = 16
SALT_SIZE_BYTES = 16
PBKDF2_ITERATIONS = 390000
PACKAGE_EXTENSION = ".bin"

ProgressCallback = Callable[[int, int], None]
StatusCallback = Callable[[str], None]


class TransferError(Exception):
    """Raised when encrypted file packaging or Bluetooth handoff fails."""


def _emit_status(callback: StatusCallback | None, message: str) -> None:
    if callback:
        callback(message)


def _emit_progress(callback: ProgressCallback | None, done: int, total: int) -> None:
    if callback:
        callback(done, total)


def _to_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _from_b64(value: str, field_name: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise TransferError(f"Invalid base64 value for '{field_name}'.") from exc


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase:
        raise TransferError("Passphrase is required.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def _safe_filename(raw_name: str) -> str:
    name = os.path.basename(raw_name).strip()
    if not name:
        return "file"
    return name.replace("\\", "_").replace("/", "_")


def _unique_output_path(directory: str, filename: str) -> str:
    base, ext = os.path.splitext(filename)
    candidate = os.path.join(directory, filename)
    index = 1
    while os.path.exists(candidate):
        candidate = os.path.join(directory, f"{base}_{index}{ext}")
        index += 1
    return candidate


def _read_exact(file_obj: BinaryIO, size: int) -> bytes:
    data = file_obj.read(size)
    if len(data) != size:
        raise TransferError("Package is incomplete or corrupted.")
    return data


def encrypt_file_for_bluetooth(
    file_path: str,
    passphrase: str,
    output_dir: str | None = None,
    progress_callback: ProgressCallback | None = None,
    status_callback: StatusCallback | None = None,
    stop_event: threading.Event | None = None,
) -> str:
    if stop_event and stop_event.is_set():
        raise TransferError("Operation cancelled.")
    if not os.path.isfile(file_path):
        raise TransferError("Selected file does not exist.")
    if len(passphrase) < 8:
        raise TransferError("Passphrase must be at least 8 characters.")

    original_name = _safe_filename(os.path.basename(file_path))
    file_size = os.path.getsize(file_path)
    salt = os.urandom(SALT_SIZE_BYTES)
    iv = os.urandom(GCM_IV_SIZE_BYTES)
    key = _derive_key(passphrase, salt)

    target_dir = output_dir.strip() if output_dir else os.path.dirname(file_path)
    if not target_dir:
        target_dir = os.getcwd()
    os.makedirs(target_dir, exist_ok=True)

    package_name = f"{original_name}{PACKAGE_EXTENSION}"
    output_path = _unique_output_path(target_dir, package_name)
    temp_path = f"{output_path}.part"

    header = {
        "version": 1,
        "filename": original_name,
        "file_size": file_size,
        "salt": _to_b64(salt),
        "iv": _to_b64(iv),
        "created_utc": datetime.now(timezone.utc).isoformat(),
    }
    header_bytes = json.dumps(header, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if len(header_bytes) > HEADER_MAX_SIZE_BYTES:
        raise TransferError("Header too large.")

    _emit_status(status_callback, f"Encrypting '{original_name}' for Bluetooth transfer...")

    try:
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
        encryptor = cipher.encryptor()
        encryptor.authenticate_additional_data(header_bytes)

        encrypted_plain_bytes = 0
        with open(file_path, "rb") as in_file, open(temp_path, "wb") as out_file:
            out_file.write(MAGIC)
            out_file.write(struct.pack(HEADER_LEN_STRUCT, len(header_bytes)))
            out_file.write(header_bytes)

            while True:
                if stop_event and stop_event.is_set():
                    raise TransferError("Operation cancelled.")
                plain_chunk = in_file.read(CHUNK_SIZE)
                if not plain_chunk:
                    break
                encrypted_chunk = encryptor.update(plain_chunk)
                if encrypted_chunk:
                    out_file.write(encrypted_chunk)
                encrypted_plain_bytes += len(plain_chunk)
                _emit_progress(progress_callback, encrypted_plain_bytes, file_size)

            tail = encryptor.finalize()
            if tail:
                out_file.write(tail)
            out_file.write(encryptor.tag)

        os.replace(temp_path, output_path)
        _emit_progress(progress_callback, file_size, file_size)
        _emit_status(status_callback, f"Encrypted package created: {output_path}")
        return output_path
    except Exception:
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise


def decrypt_file_package(
    package_path: str,
    passphrase: str,
    output_dir: str,
    progress_callback: ProgressCallback | None = None,
    status_callback: StatusCallback | None = None,
    stop_event: threading.Event | None = None,
) -> str:
    if stop_event and stop_event.is_set():
        raise TransferError("Operation cancelled.")
    if not os.path.isfile(package_path):
        raise TransferError("Encrypted package file does not exist.")
    if len(passphrase) < 8:
        raise TransferError("Passphrase must be at least 8 characters.")

    os.makedirs(output_dir, exist_ok=True)

    try:
        with open(package_path, "rb") as in_file:
            magic = _read_exact(in_file, len(MAGIC))
            if magic != MAGIC:
                raise TransferError("Invalid encrypted package format.")

            header_len = struct.unpack(HEADER_LEN_STRUCT, _read_exact(in_file, 4))[0]
            if header_len <= 0 or header_len > HEADER_MAX_SIZE_BYTES:
                raise TransferError("Invalid encrypted package header size.")

            header_bytes = _read_exact(in_file, header_len)
            header = json.loads(header_bytes.decode("utf-8"))

            required = {"version", "filename", "file_size", "salt", "iv"}
            missing = required.difference(header.keys())
            if missing:
                raise TransferError(f"Missing package fields: {sorted(missing)}")

            original_name = _safe_filename(str(header["filename"]))
            file_size = int(header["file_size"])
            if file_size < 0:
                raise TransferError("Invalid package file size.")

            salt = _from_b64(str(header["salt"]), "salt")
            iv = _from_b64(str(header["iv"]), "iv")
            if len(salt) != SALT_SIZE_BYTES:
                raise TransferError("Invalid package salt size.")
            if len(iv) != GCM_IV_SIZE_BYTES:
                raise TransferError("Invalid package IV size.")

            key = _derive_key(passphrase, salt)
            cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
            decryptor = cipher.decryptor()
            decryptor.authenticate_additional_data(header_bytes)

            output_path = _unique_output_path(output_dir, original_name)
            temp_path = f"{output_path}.part"

            _emit_status(status_callback, f"Decrypting package '{os.path.basename(package_path)}'...")
            try:
                with open(temp_path, "wb") as out_file:
                    remaining = file_size
                    while remaining > 0:
                        if stop_event and stop_event.is_set():
                            raise TransferError("Operation cancelled.")
                        chunk_size = min(CHUNK_SIZE, remaining)
                        encrypted_chunk = _read_exact(in_file, chunk_size)
                        plain_chunk = decryptor.update(encrypted_chunk)
                        if plain_chunk:
                            out_file.write(plain_chunk)
                        remaining -= len(encrypted_chunk)
                        _emit_progress(progress_callback, file_size - remaining, file_size)

                    tag = _read_exact(in_file, GCM_TAG_SIZE_BYTES)
                    tail = decryptor.finalize_with_tag(tag)
                    if tail:
                        out_file.write(tail)

                os.replace(temp_path, output_path)
            except InvalidTag as exc:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
                raise TransferError(
                    "Decryption failed. Wrong passphrase or corrupted package."
                ) from exc
            except Exception:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
                raise

            _emit_progress(progress_callback, file_size, file_size)
            _emit_status(status_callback, f"Decrypted file saved to: {output_path}")
            return output_path
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise TransferError(f"Failed to decrypt package: {exc}") from exc


def open_in_explorer(file_path: str) -> None:
    if not os.path.isfile(file_path):
        raise TransferError("Cannot open Explorer. File does not exist.")
    if os.name != "nt":
        raise TransferError("Explorer integration is available only on Windows.")

    try:
        subprocess.Popen(["explorer.exe", "/select,", os.path.normpath(file_path)])
    except OSError as exc:
        raise TransferError(f"Failed to open Explorer: {exc}") from exc


def launch_windows_bluetooth_send_wizard() -> None:
    if os.name != "nt":
        raise TransferError("Bluetooth send wizard is available only on Windows.")

    errors: list[OSError] = []
    for cmd in (["fsquirt.exe", "-send"], ["fsquirt.exe"]):
        try:
            subprocess.Popen(cmd)
            return
        except OSError as exc:
            errors.append(exc)

    details = "; ".join(str(err) for err in errors) if errors else "unknown error"
    raise TransferError(
        "Failed to open Windows Bluetooth send wizard. Pair your phone first, then run fsquirt.exe. "
        f"Details: {details}"
    )
