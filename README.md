# Custom SADP (v3.4)

A fast, local Hikvision camera discovery, classification, monitoring, and configuration tool with a web dashboard and Windows system-tray desktop app.

Developed by [ROBERA](https://robera.vercel.app).

## Features
- **Fast two-stage IP/subnet scanning:** Parallel TCP port sweep (`0–70%`) followed by `/ISAPI/System/deviceInfo` lookup (`70–100%`) with real-time NDJSON progress, ETA, activity log, and cancel support.
- **Layer-2 SADP multicast discovery:** Broadcasts UDP `239.255.255.250:37020` across local adapters to find activated and factory-default (`Inactive`) cameras on the same LAN.
- **One-click camera activation:** Set the initial admin password on `Inactive` devices over ISAPI with live Hikvision password-strength checks.
- **Custom capture & classification rules:** Group cameras by name pattern (default `KAM-*F`, presets, or regex), auto-suggest rules from a scan, and filter by group.
- **In-dashboard Live View & Camera Grid View:** Authenticated snapshot proxy (`/api/snapshot`) supporting sub-stream/main-stream, FPS control, pause/resume, JPG export, paginated grid wall (`max 4` concurrent requests), and `401` lockout protection.
- **NVR / channel health view:** Inspect device uptime, CPU, HDD storage capacity/status, and proxy channel recording state over ISAPI.
- **Batch operations:** Rename (`deviceName` + OSD channel name), modify IP/mask/gateway, check/sync time & NTP, and reboot selected cameras sequentially with live progress bars.
- **Duplicate IP / MAC conflict alerts:** Automatically flags conflicts after a scan with one-click filter chips.
- **PDF / printable handover report & CSV export:** Generate a floor-by-floor printable report with optional snapshot thumbnails, or export CSV.
- **Windows desktop tray app:** Optional **Start with Windows** toggle and configurable **auto-update check** (`version.json`).

## Run from source (Python 3.9+)
No third-party packages are required for the web dashboard + local helper:

```powershell
# Windows
.\start_windows.bat
# or
python server.py --open
```

The dashboard runs locally at `http://127.0.0.1:8765`.

## Build Windows Desktop EXE (Tray App)
Requires `pyinstaller`, `pystray`, and `pillow` (installed automatically by the script):

```powershell
.\build_exe.bat
```

Output: `dist\CustomSADP.exe`.
