"""Build ProxyLens Windows portable directory (and optional standalone single-file exe)."""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build ProxyLens Windows desktop bundles")
    parser.add_argument("--onefile", action="store_true", help="Also build single-file standalone exe")
    parser.add_argument("--clean", action="store_true", help="Pass --clean to PyInstaller")
    args = parser.parse_args(argv)

    if importlib.util.find_spec("PyInstaller") is None:
        print("PyInstaller is not installed. Run: python -m pip install pyinstaller", file=sys.stderr)
        return 1

    # Always generate fresh zero-dependency app.ico & app.png first
    subprocess.run([sys.executable, str(ROOT / "packaging" / "make_icon.py")], check=True, cwd=str(ROOT))

    common_flags = ["--noconfirm"]
    if args.clean:
        common_flags.append("--clean")

    print("Building portable directory bundle (packaging/proxylens.spec)...")
    subprocess.run(
        [sys.executable, "-m", "PyInstaller", *common_flags, str(ROOT / "packaging" / "proxylens.spec")],
        check=True,
        cwd=str(ROOT),
    )

    if args.onefile:
        print("Building single-file standalone exe (packaging/proxylens_onefile.spec)...")
        subprocess.run(
            [sys.executable, "-m", "PyInstaller", *common_flags, str(ROOT / "packaging" / "proxylens_onefile.spec")],
            check=True,
            cwd=str(ROOT),
        )

    print("Build completed cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
