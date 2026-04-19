#!/usr/bin/env python3
"""Build pqc into a single portable executable.

Works on macOS, Linux, and Windows. Requires Python 3.10+.

Usage:
    python build.py            # build for the current platform
    python build.py --clean    # remove build artifacts
"""

from __future__ import annotations

import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
NAME = "pqc"
ENTRY = ROOT / "src" / "pqc" / "__main__.py"
DIST = ROOT / "dist"
BUILD = ROOT / "build"


def _ensure_pyinstaller() -> None:
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("PyInstaller not found -- installing build dependencies...")
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", "pyinstaller>=6.0"],
        )


def clean() -> None:
    for d in (DIST, BUILD):
        if d.exists():
            shutil.rmtree(d)
            print(f"Removed {d}")
    for spec in ROOT.glob("*.spec"):
        spec.unlink()
        print(f"Removed {spec}")


def build() -> None:
    _ensure_pyinstaller()

    is_mac = platform.system() == "Darwin"
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--onefile",
        "--name", NAME,
        "--clean",
        "--noconfirm",
        "--strip",
        "--optimize", "2",
        # UPX decompression + macOS codesign don't mix; skip it on macOS
        *(["--noupx"] if is_mac else []),
        str(ENTRY),
    ]

    print(f"Building for {platform.system()} {platform.machine()}...")
    subprocess.check_call(cmd, cwd=str(ROOT))

    ext = ".exe" if platform.system() == "Windows" else ""
    output = DIST / f"{NAME}{ext}"
    size_mb = output.stat().st_size / 1024 / 1024
    print(f"\nDone: {output} ({size_mb:.1f} MB)")


if __name__ == "__main__":
    if "--clean" in sys.argv:
        clean()
    else:
        build()
