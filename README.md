# WarpSpeed Bluetooth Secure Transfer (PyQt)

A desktop encrypted file transfer app built with Python and PyQt for sending files to phone devices over Bluetooth.

## Features

- Bluetooth-focused workflow (no web, no socket server)
- AES-256-GCM encrypted package creation (`.bin`)
- Passphrase-based key derivation (PBKDF2-SHA256)
- Progress bar and real-time activity logs
- One-click open of Windows Bluetooth send wizard
- Decrypt button for restoring files with the same passphrase
- Refresh Bluetooth button for reconnect/retry flow

## Requirements

- Python 3.10+
- Packages in `requirements.txt`

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run

```powershell
python main.py
```

## How To Use

1. Pair your phone with Windows Bluetooth settings first.
2. Open the app and choose a source file.
3. Enter a passphrase (minimum 8 characters).
4. Choose encrypted output folder.
5. Click **Encrypt and Send to Phone (Bluetooth)**.
6. In Bluetooth wizard, choose your phone and send the created `.bin` package.
7. To restore a file, choose the encrypted package and click **Decrypt Package** with the same passphrase.
8. If pairing or discovery gets stuck, click **Refresh Bluetooth** and retry.

## Notes

- The app encrypts locally first, then hands off to Bluetooth send wizard.
- The receiver needs the same passphrase to decrypt the `.bin` package.
- This workflow targets Windows because it uses `fsquirt.exe` for Bluetooth sending.
