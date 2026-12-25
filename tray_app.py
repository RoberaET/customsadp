#!/usr/bin/env python3
"""
Custom SADP — Windows Desktop Tray Launcher.
Starts the local HTTP helper on 127.0.0.1:8765 in a background thread,
shows a system tray icon (Open Dashboard / Copy URL / Quit), and works
seamlessly when bundled as a PyInstaller --windowed EXE.
"""
import argparse
import sys
import threading
import urllib.request
import webbrowser
from pathlib import Path

import pystray
from PIL import Image

import server


def is_already_running(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=0.6) as r:
            return r.status == 200
    except Exception:
        return False


def load_tray_image():
    icon_path = server.get_resource_root() / "favicon.png"
    if icon_path.exists():
        img = Image.open(icon_path).convert("RGBA")
        return img.resize((64, 64), Image.LANCZOS)
    return Image.new("RGBA", (64, 64), (27, 79, 156, 255))


def copy_to_clipboard(text):
    try:
        import subprocess
        subprocess.run(
            ["clip"],
            input=text.encode("utf-16-le"),
            check=False,
            creationflags=0x08000000 if sys.platform == "win32" else 0,
        )
    except Exception:
        pass


def main():
    parser = argparse.ArgumentParser(description=f"{server.APP_NAME} Desktop Tray App")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    url = f"http://127.0.0.1:{args.port}"

    # Single-instance friendly: if already running, just open the dashboard and exit
    if is_already_running(args.port):
        if not args.no_browser:
            webbrowser.open(url)
        return

    httpd = server.LocalHTTPServer(("127.0.0.1", args.port), server.Handler)
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    if not args.no_browser:
        threading.Timer(0.25, lambda: webbrowser.open(url)).start()

    def on_open(_icon, _item):
        webbrowser.open(url)

    def on_copy(_icon, _item):
        copy_to_clipboard(url)

    def on_toggle_startup(_icon, _item):
        server.set_startup_enabled(not server.get_startup_enabled())

    def on_check_update(icon, _item):
        def _worker():
            res = server.check_for_updates()
            msg = res.get("message") or res.get("error") or "Done."
            try:
                icon.notify(msg, server.APP_NAME)
            except Exception:
                pass
            if res.get("update_available") and res.get("download_url"):
                webbrowser.open(res["download_url"])
        threading.Thread(target=_worker, daemon=True).start()

    def on_quit(icon, _item):
        icon.stop()
        try:
            httpd.shutdown()
            httpd.server_close()
        except Exception:
            pass

    menu = pystray.Menu(
        pystray.MenuItem(f"{server.APP_NAME} v{server.APP_VERSION}", None, enabled=False),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Open Dashboard", on_open, default=True),
        pystray.MenuItem(f"Copy URL ({url})", on_copy),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(
            "Start with Windows",
            on_toggle_startup,
            checked=lambda _item: server.get_startup_enabled(),
        ),
        pystray.MenuItem("Check for Updates", on_check_update),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Quit", on_quit),
    )

    tray = pystray.Icon(
        "CustomSADP",
        load_tray_image(),
        f"{server.APP_NAME} v{server.APP_VERSION} ({url})",
        menu,
    )
    tray.run()


if __name__ == "__main__":
    main()
