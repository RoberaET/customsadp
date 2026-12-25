<div align="center">
  <img src="favicon.png" alt="Custom SADP Logo" width="88" height="88" />
  <h1>Custom SADP</h1>
  <p><b>Fast Hikvision camera discovery, classification, live snapshot wall, NVR health checks, and batch ISAPI configuration — in one local web dashboard or Windows tray app.</b></p>

  <p>
    <img src="https://img.shields.io/badge/version-3.4-1b4f9c?style=flat-square" alt="Version 3.4" />
    <img src="https://img.shields.io/badge/python-3.9%2B-3776ab?style=flat-square&logo=python&logoColor=white" alt="Python 3.9+" />
    <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-14202b?style=flat-square" alt="Platform" />
    <img src="https://img.shields.io/badge/dependencies-zero%20(stdlib)-2b7a4b?style=flat-square" alt="Zero Dependencies" />
    <img src="https://img.shields.io/badge/license-MIT-f2a900?style=flat-square" alt="License" />
  </p>

  <p>
    Developed by <a href="https://robera.vercel.app"><b>ROBERA</b></a>
  </p>
</div>

---

## Overview

**Custom SADP** combines the speed of a parallel TCP/ISAPI subnet scanner with Hikvision's Layer-2 SADP multicast discovery (`UDP 239.255.255.250:37020`), wrapped in a clean local browser UI (`127.0.0.1:8765`) and an optional standalone Windows system-tray executable (`CustomSADP.exe`).

No third-party Python packages are needed to run from source, and no credentials are ever written to disk.

---

## Features

| Category | What it does |
| --- | --- |
| **Fast Two-Stage Scan** | Stage 1 sweeps TCP ports in parallel (up to 128 workers, `0.8s` timeout). Stage 2 queries `/ISAPI/System/deviceInfo` only on open ports (up to 24 workers). Supports CIDRs, IP ranges (`10.10.162.1-50`), single IPs, and self-signed HTTPS redirects. |
| **Live Progress & Cancel** | Real-time NDJSON streaming shows exact `%`, stage, current IP, open ports, ETA, and an expandable activity log. Stop scans mid-way at any time. |
| **Layer-2 SADP Multicast** | Discovers activated and factory-default (`Inactive`) devices on the same LAN over `239.255.255.250:37020` without credentials or subnet routes. Automatically enriches names via ISAPI if login is provided. |
| **One-Click Activation** | Activates `Inactive` Hikvision cameras over `PUT /ISAPI/Security/activate` with live password-strength validation (8–16 chars, 2+ character classes). |
| **Custom Classification** | Groups cameras by name pattern (default `KAM-*F`, presets, or regex). Add, edit, reorder, toggle, or auto-suggest rules—saved in `localStorage`. |
| **Live View & Grid View** | Proxies `/ISAPI/Streaming/channels/102/picture` (sub-stream) or `101` (main-stream) using your scan credentials—no extra camera web-UI login or `ffmpeg` required. Includes a paginated Camera Grid View (max 4 concurrent requests, `401` lockout protection). |
| **NVR / Channel Health** | Inspects device uptime, CPU utilization, HDD status & capacity bars, and proxy channel recording states over ISAPI. |
| **Batch Management** | Sequentially **Rename** (`deviceName` + OSD channel name with templates), **Modify network** (IP/mask/gateway), **Sync time / NTP**, and **Reboot** selected cameras with live progress bars. |
| **Conflict Detection** | Automatically flags **duplicate IP** and **duplicate MAC** conflicts after every scan with clickable filter chips. |
| **Reports & Export** | Export clean Excel-ready **CSV** or generate a printable floor-by-floor **PDF handover report** with optional live snapshot thumbnails. |
| **Windows Tray App** | Optional **Start with Windows** toggle (`HKCU\...\Run`, no admin rights) and configurable **auto-update check** (`version.json`). |

---

## Quick Start

### Option 1: Standalone Windows EXE (No Python required)
1. Build with `.\build_exe.bat` (or download from **Releases** once published).
2. Double-click `dist\CustomSADP.exe`.
3. The app starts quietly in the Windows system tray and opens `http://127.0.0.1:8765`.

### Option 2: Run from source (Python 3.9+, zero pip installs)

**Windows:**
```powershell
.\start_windows.bat
# or
python server.py --open
```

**Linux / macOS:**
```bash
python3 server.py --open
```

Then open `http://127.0.0.1:8765` in your browser.

---

## Build the Windows EXE

Requires Python 3.9+ on Windows. The build script installs `pyinstaller`, `pystray`, and `pillow`, converts `favicon.png` into a multi-size `app_icon.ico`, and packages `dist\CustomSADP.exe`:

```powershell
.\build_exe.bat
```

---

## Project Structure

```text
customsadp/
├── server.py          # Local HTTP/NDJSON API server (TCP/ISAPI scan, SADP, proxy, config)
├── index.html         # Complete single-file responsive web dashboard
├── tray_app.py        # Windows system-tray launcher (pystray + Pillow)
├── favicon.png        # Web app icon & logo
├── app_icon.ico       # Multi-size Windows EXE icon
├── start_windows.bat  # Run from source on Windows
├── build_exe.bat      # Build standalone dist\CustomSADP.exe
├── CustomSADP.spec    # PyInstaller spec file
├── version.json       # Auto-update version manifest
├── LICENSE            # MIT License
└── README.md
```

---

## Auto-Update Manifest (`version.json`)

To enable update checks in **Settings** or from the tray menu, paste the raw URL of `version.json` into the **Version manifest URL** field:

```
https://raw.githubusercontent.com/RoberaET/customsadp/main/version.json
```

---

## Security & Safety Notes

- **Localhost only:** `server.py` binds strictly to `127.0.0.1`. Do not expose it on `0.0.0.0` on untrusted networks.
- **No stored passwords:** Camera credentials stay in browser/server memory during your session and are never saved to disk (only non-sensitive preferences like `update_check_url` are stored in `%APPDATA%\CustomSADP\settings.json`).
- **Avoid lockouts:** Scanning with the wrong password can trigger Hikvision's temporary account lockout (`401`). Verify credentials on one camera first, and test IP/network writes on a spare camera before applying to production units.
- **Authorized networks only:** Use only on networks you own or administer.

---

## License

Licensed under the [MIT License](LICENSE).
