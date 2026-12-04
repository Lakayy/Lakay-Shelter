# -*- mode: python ; coding: utf-8 -*-
# Build: pyinstaller --clean LakayShelter.spec   (run from the repo root)
# SPECPATH is defined by PyInstaller: the directory containing this file.
import os

_pkg = os.path.join(SPECPATH, "src", "lakayshelter")

_DROP = ("qt6network", "qt6pdf", "qtnetwork", "qtpdf", "opengl32sw")


def _keep(entry):
    dest = os.path.basename(entry[0]).lower()
    return not any(bad in dest for bad in _DROP)


a = Analysis(
    [os.path.join(SPECPATH, "packaging", "launcher.py")],
    pathex=[os.path.join(SPECPATH, "src")],
    binaries=[],
    datas=[
        (os.path.join(_pkg, "wordlists", "english.txt"), "lakayshelter/wordlists"),
        (os.path.join(_pkg, "assets", "banner.png"), "lakayshelter/assets"),
        (os.path.join(_pkg, "assets", "shelter.ico"), "lakayshelter/assets"),
        (os.path.join(_pkg, "assets", "shelter-256.png"), "lakayshelter/assets"),
        (os.path.join(_pkg, "assets", "sounds", "retro-success.wav"), "lakayshelter/assets/sounds"),
        (os.path.join(_pkg, "assets", "sounds", "retro-error.wav"), "lakayshelter/assets/sounds"),
    ],
    hiddenimports=[],
    hookspath=[],
    runtime_hooks=[],
    excludes=[
        "PyQt6.QtNetwork", "PyQt6.QtPdf", "tkinter", "unittest",
        # LakayShelter never uses these; socket is left in (stdlib imports it).
        "ssl", "_ssl", "http", "urllib.request", "ftplib", "smtplib", "xmlrpc",
    ],
    noarchive=False,
)

a.binaries = [b for b in a.binaries if _keep(b)]
a.datas = [d for d in a.datas if _keep(d)]

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="LakayShelter",
    debug=False,
    strip=False,
    upx=False,
    console=False,
    icon=os.path.join(_pkg, "assets", "shelter.ico"),
)
