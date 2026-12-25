# Custom SADP (v3.1)

HUSS HUSS HUSS HUSS

A fast, zero-dependency local web tool for discovering Hikvision cameras only, classifying them with
custom name-capture rules, previewing live snapshots, exporting inventory CSVs, batch-renaming
cameras (device name + OSD name), and configuring network parameters over ISAPI.

## Requirements
- Windows 10/11, Linux, or macOS
- Python 3.9+ (standard library only — no third-party packages required)
- PC connected to a routable network that can reach the cameras
- Hikvision camera credentials with permission to read device info (and change network settings, if used)

## Run on Windows
1. Open this folder in File Explorer.
2. Double-click `start_windows.bat`.
3. The server starts on `http://127.0.0.1:8765` and opens your browser once ready.

Alternatively, run from Command Prompt / PowerShell:
`py server.py --open`

## Run on Linux/macOS
From this folder:
`python3 server.py --open`


## Limitations
- Up to 4,096 host addresses per scan request.
- Binds strictly to `127.0.0.1` (local computer only).
- Credentials are never written to disk by the app.
- Always test network-parameter writes on a spare camera before running on production units.
