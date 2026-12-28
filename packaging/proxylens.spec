# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path
from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPEC).resolve().parent.parent
ICON_PATH = str(ROOT / "packaging" / "app.ico") if (ROOT / "packaging" / "app.ico").is_file() else None

datas = []
for icon_file in ("app.ico", "app.png"):
    ip = ROOT / "packaging" / icon_file
    if ip.is_file():
        datas.append((str(ip), "packaging"))

hiddenimports = collect_submodules("proxylens")

excludes = [
    "pytest",
    "unittest",
    "numpy",
    "pandas",
    "scipy",
    "matplotlib",
    "PIL",
    "PyQt5",
    "PyQt6",
    "PySide6",
    "torch",
    "cv2",
    "IPython",
    "jupyter",
]

a = Analysis(
    [str(ROOT / "proxylens" / "launcher.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="ProxyLens",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    icon=ICON_PATH,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="ProxyLens",
)
