"""Desktop App launcher and CLI passthrough entry point for ProxyLens.

When invoked with a CLI subcommand (``check``, ``layers``, ``web``, ``fix``,
``snapshots``, ``rollback``, ``mcp``), delegates straight to ``proxylens.cli.main``.
When double-clicked with no arguments (or ``--desktop``), launches the secured
``127.0.0.1`` Apple Ice-Mist workbench, opens it in a standalone Edge/Chrome
``--app`` window (falling back to the default browser), and shows a lightweight
desktop control window that stops the local server cleanly on exit.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from typing import Any
import webbrowser

from proxylens import __version__
from proxylens.cli import main as cli_main
from proxylens.fixer import default_snapshot_dir
from proxylens.web import ProxyLensWebServer, create_web_server

_CLI_SUBCOMMANDS: frozenset[str] = frozenset(
    {"check", "layers", "web", "fix", "snapshots", "rollback", "mcp"}
)
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_DETACHED_PROCESS = getattr(subprocess, "DETACHED_PROCESS", 0)


def _runtime_data_dir() -> Path:
    env_dir = os.environ.get("PROXYLENS_DATA_DIR")
    if env_dir and env_dir.strip():
        return Path(env_dir.strip())
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data and local_app_data.strip():
        return Path(local_app_data.strip()) / "ProxyLens"
    return Path.home() / ".proxylens"


def _redirect_windowed_stdio(log_dir: Path) -> None:
    """In PyInstaller --windowed mode sys.stdout/stderr are None; route to a log file."""
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "proxylens.log"
    except OSError:
        return

    if sys.stdout is None:
        try:
            sys.stdout = open(log_path, "a", encoding="utf-8", buffering=1)  # noqa: SIM115
        except OSError:
            pass
    elif hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    if sys.stderr is None:
        try:
            sys.stderr = open(log_path, "a", encoding="utf-8", buffering=1)  # noqa: SIM115
        except OSError:
            pass
    elif hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def find_app_browser_executable() -> str | None:
    """Locate Microsoft Edge or Google Chrome for standalone ``--app=`` window mode."""
    if sys.platform.startswith("win"):
        pf = os.environ.get("PROGRAMFILES", r"C:\Program Files")
        pf86 = os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")
        local = os.environ.get("LOCALAPPDATA", "")
        candidates = [
            Path(pf86) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            Path(pf) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            Path(pf) / "Google" / "Chrome" / "Application" / "chrome.exe",
            Path(pf86) / "Google" / "Chrome" / "Application" / "chrome.exe",
        ]
        if local:
            candidates.append(Path(local) / "Google" / "Chrome" / "Application" / "chrome.exe")
            candidates.append(Path(local) / "Microsoft" / "Edge" / "Application" / "msedge.exe")
        for cand in candidates:
            if cand.is_file():
                return str(cand)

    for name in ("msedge", "chrome", "google-chrome", "chromium"):
        found = shutil.which(name)
        if found:
            return found
    return None


def open_desktop_window(
    url: str,
    *,
    prefer_app_mode: bool = True,
    browser_finder=find_app_browser_executable,
    popen_fn=subprocess.Popen,
    webbrowser_open=webbrowser.open,
) -> str:
    """Open the workbench in an Edge/Chrome ``--app`` standalone window or default browser."""
    if prefer_app_mode:
        exe = browser_finder()
        if exe:
            try:
                kwargs: dict[str, Any] = {
                    "stdin": subprocess.DEVNULL,
                    "stdout": subprocess.DEVNULL,
                    "stderr": subprocess.DEVNULL,
                }
                if sys.platform.startswith("win"):
                    kwargs["creationflags"] = _DETACHED_PROCESS | _CREATE_NO_WINDOW
                popen_fn(
                    [exe, f"--app={url}", "--window-size=1280,840"],
                    **kwargs,
                )
                return "app_window"
            except OSError:
                pass
    webbrowser_open(url)
    return "browser"


def _open_folder(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform.startswith("win"):
        os.startfile(str(path))  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)], stdin=subprocess.DEVNULL)
    else:
        subprocess.Popen(["xdg-open", str(path)], stdin=subprocess.DEVNULL)


def wait_for_server_ready(port: int, timeout: float = 10.0) -> bool:
    """Poll localhost ``/api/snapshots`` until the workbench server accepts connections."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
        try:
            conn.request("GET", "/api/snapshots", headers={"Host": f"127.0.0.1:{port}"})
            resp = conn.getresponse()
            resp.read()
            if resp.status == 200:
                return True
        except OSError:
            time.sleep(0.08)
        finally:
            conn.close()
    return False


def run_headless_self_check(
    server: ProxyLensWebServer,
    check_file: Path | None = None,
) -> dict[str, Any]:
    """Verify the local workbench HTTP routes respond cleanly and write check JSON."""
    port = server.port
    ui_status = 0
    ui_ok = False
    snap_status = 0

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request("GET", "/", headers={"Host": f"127.0.0.1:{port}"})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        ui_status = resp.status
        ui_ok = ui_status == 200 and server.token in body and "主题工坊" in body
    finally:
        conn.close()

    conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn2.request("GET", "/api/snapshots", headers={"Host": f"127.0.0.1:{port}"})
        resp2 = conn2.getresponse()
        resp2.read()
        snap_status = resp2.status
    finally:
        conn2.close()

    payload = {
        "ok": bool(ui_ok and snap_status == 200),
        "url": server.url,
        "version": __version__,
        "ui_status": ui_status,
        "snapshots_status": snap_status,
        "frozen": bool(getattr(sys, "frozen", False)),
        "python_version": sys.version.split()[0],
    }
    if check_file is not None:
        check_file.parent.mkdir(parents=True, exist_ok=True)
        check_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


def _resolve_icon_path() -> Path | None:
    candidates: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / "packaging" / "app.ico")
    pkg_root = Path(__file__).resolve().parent.parent
    candidates.append(pkg_root / "packaging" / "app.ico")
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _run_tk_control_panel(
    url: str,
    snapshot_dir: Path,
    *,
    on_open_app,
    on_open_browser,
    on_quit,
) -> None:
    """Minimal Apple Ice-Mist desktop control panel to manage local server lifecycle."""
    import tkinter as tk

    ui_font = "Microsoft YaHei UI" if sys.platform.startswith("win") else "PingFang SC"
    win = tk.Tk()
    win.title(f"通不通 ProxyLens v{__version__}")
    win.geometry("430x252")
    win.resizable(False, False)
    win.configure(bg="#EBF1F8")

    icon_path = _resolve_icon_path()
    if icon_path is not None and sys.platform.startswith("win"):
        try:
            win.iconbitmap(default=str(icon_path))
        except Exception:
            pass

    card = tk.Frame(
        win,
        bg="#FFFFFF",
        highlightbackground="#D2E3F8",
        highlightthickness=1,
    )
    card.pack(fill="both", expand=True, padx=16, pady=16)

    head = tk.Frame(card, bg="#FFFFFF")
    head.pack(fill="x", padx=20, pady=(16, 4))
    tk.Label(
        head,
        text="通不通 · ProxyLens",
        bg="#FFFFFF",
        fg="#111C2A",
        font=(ui_font, 13, "bold"),
    ).pack(side="left")
    tk.Label(
        head,
        text="仅限本机 127.0.0.1",
        bg="#E8F4FD",
        fg="#0071E3",
        font=(ui_font, 8, "bold"),
        padx=8,
        pady=2,
    ).pack(side="right")

    tk.Label(
        card,
        text="本地代理体检台服务运行中 · 绝不读取节点配置或订阅",
        bg="#FFFFFF",
        fg="#44546A",
        font=(ui_font, 9),
    ).pack(anchor="w", padx=20, pady=(0, 8))

    tk.Label(
        card,
        text=f"服务地址：{url}",
        bg="#F4F8FD",
        fg="#111C2A",
        font=("Consolas", 9),
        padx=10,
        pady=6,
        anchor="w",
    ).pack(fill="x", padx=20, pady=(0, 14))

    btn_row = tk.Frame(card, bg="#FFFFFF")
    btn_row.pack(fill="x", padx=20, pady=(0, 10))
    tk.Button(
        btn_row,
        text="打开独立体检窗口",
        command=on_open_app,
        bg="#0071E3",
        fg="#FFFFFF",
        activebackground="#005EC0",
        activeforeground="#FFFFFF",
        relief="flat",
        font=(ui_font, 10, "bold"),
        padx=14,
        pady=7,
        cursor="hand2",
    ).pack(side="left", fill="x", expand=True, padx=(0, 8))
    tk.Button(
        btn_row,
        text="浏览器打开",
        command=on_open_browser,
        bg="#EDF2F8",
        fg="#111C2A",
        activebackground="#DDE7F2",
        relief="flat",
        font=(ui_font, 9),
        padx=10,
        pady=7,
        cursor="hand2",
    ).pack(side="left", padx=(0, 6))
    tk.Button(
        btn_row,
        text="快照目录",
        command=lambda: _open_folder(snapshot_dir),
        bg="#EDF2F8",
        fg="#111C2A",
        activebackground="#DDE7F2",
        relief="flat",
        font=(ui_font, 9),
        padx=10,
        pady=7,
        cursor="hand2",
    ).pack(side="left")

    foot = tk.Frame(card, bg="#FFFFFF")
    foot.pack(fill="x", padx=20, pady=(4, 12))
    tk.Label(
        foot,
        text="关闭此窗口将自动安全停止本地体检服务",
        bg="#FFFFFF",
        fg="#6B7C93",
        font=(ui_font, 8),
    ).pack(side="left")

    def _handle_close() -> None:
        on_quit()
        win.destroy()

    tk.Button(
        foot,
        text="安全退出",
        command=_handle_close,
        bg="#FEECEB",
        fg="#B42318",
        activebackground="#FAD7D4",
        relief="flat",
        font=(ui_font, 9),
        padx=10,
        pady=3,
        cursor="hand2",
    ).pack(side="right")

    win.protocol("WM_DELETE_WINDOW", _handle_close)
    win.mainloop()


def should_delegate_to_cli(argv: list[str]) -> bool:
    """Return True when argv invokes a ProxyLens CLI subcommand."""
    if not argv:
        return False
    first = argv[0].strip()
    return first in _CLI_SUBCOMMANDS or first in {"-h", "--help", "--version"}


def build_launcher_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ProxyLens",
        description="通不通 ProxyLens 桌面启动器（无参双击打开体检台，传入子命令透传 CLI）",
    )
    parser.add_argument("--port", type=int, default=0, help="监听端口（默认 0 自动分配空闲端口）")
    parser.add_argument("--no-browser", action="store_true", help="启动服务但不自动打开窗口")
    parser.add_argument("--no-app-mode", action="store_true", help="禁用 Edge/Chrome 独立窗口模式，改用默认浏览器")
    parser.add_argument("--no-gui", action="store_true", help="不弹出桌面控制窗，仅阻塞运行本地服务")
    parser.add_argument("--snapshot-dir", default=None, help="自定义快照目录")
    parser.add_argument("--headless-check", action="store_true", help="启动自检后退出（用于打包验收）")
    parser.add_argument("--check-file", default=None, help="将 --headless-check 自检 JSON 写入指定文件")
    return parser


def main(
    argv: list[str] | None = None,
    *,
    server_factory=create_web_server,
    open_window_fn=open_desktop_window,
) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if should_delegate_to_cli(raw_argv):
        return cli_main(raw_argv)

    parser = build_launcher_parser()
    args = parser.parse_args(raw_argv)

    if args.port < 0 or args.port > 65535:
        print("端口必须在 0 到 65535 之间。", file=sys.stderr)
        return 2

    _redirect_windowed_stdio(_runtime_data_dir())
    snap_dir = Path(args.snapshot_dir) if args.snapshot_dir else default_snapshot_dir()
    server = server_factory(port=args.port, snapshot_dir=snap_dir)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def _stop_server() -> None:
        server.shutdown()
        thread.join(timeout=3.0)
        server.server_close()

    if not wait_for_server_ready(server.port, timeout=10.0):
        _stop_server()
        return 1

    if args.headless_check:
        check_path = Path(args.check_file) if args.check_file else None
        payload = run_headless_self_check(server, check_file=check_path)
        print(f"HEADLESS_CHECK_OK {json.dumps(payload, ensure_ascii=False)}")
        _stop_server()
        return 0 if payload.get("ok") else 1

    if not args.no_browser:
        open_window_fn(server.url, prefer_app_mode=not args.no_app_mode)

    if args.no_gui:
        try:
            while thread.is_alive():
                thread.join(timeout=0.5)
        except KeyboardInterrupt:
            _stop_server()
        return 0

    try:
        _run_tk_control_panel(
            server.url,
            snap_dir,
            on_open_app=lambda: open_window_fn(server.url, prefer_app_mode=not args.no_app_mode),
            on_open_browser=lambda: webbrowser.open(server.url),
            on_quit=_stop_server,
        )
    except Exception:
        try:
            while thread.is_alive():
                thread.join(timeout=0.5)
        except KeyboardInterrupt:
            _stop_server()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
