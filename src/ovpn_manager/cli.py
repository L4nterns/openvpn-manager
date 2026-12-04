"""CLI entry point for OpenVPN Enterprise Console (GUI launch, version query, and bundle verification)."""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import sys
import tkinter as tk
from collections.abc import Sequence
from pathlib import Path
from tkinter import messagebox

from ovpn_manager import APP_NAME, APP_VERSION
from ovpn_manager.app.services import create_app_services
from ovpn_manager.infra.win_env import locate_bundled_auth_exe
from ovpn_manager.ui.main_window import MainWindow

try:
    from ovpn_manager._build_meta import AUTH_EXE_SHA256
except ImportError:
    AUTH_EXE_SHA256 = ""


def enable_dpi_awareness() -> None:
    """Enable Per-Monitor DPI v2 awareness on Windows with explicit Win64 ctypes signatures."""
    if sys.platform != "win32":
        return

    user32: ctypes.WinDLL | None = None
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
    except OSError:
        user32 = None

    # 1. Windows 10 1703+: DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (-4)
    if user32 is not None:
        try:
            set_ctx = user32.SetProcessDpiAwarenessContext
            set_ctx.argtypes = [ctypes.c_ssize_t]
            set_ctx.restype = wintypes.BOOL
            if set_ctx(ctypes.c_ssize_t(-4)):
                return
        except (AttributeError, OSError):
            pass

    # 2. Windows 8.1+: PROCESS_PER_MONITOR_DPI_AWARE (2), fallback SYSTEM_DPI_AWARE (1)
    try:
        shcore = ctypes.WinDLL("shcore", use_last_error=True)
        set_dpi = shcore.SetProcessDpiAwareness
        set_dpi.argtypes = [ctypes.c_int]
        set_dpi.restype = ctypes.c_long
        for level in (2, 1):
            hr = int(set_dpi(level))
            # S_OK (0) or E_ACCESSDENIED (0x80070005 / -2147024891 when already set via manifest)
            if hr in (0, -2147024891):
                return
    except (AttributeError, OSError):
        pass

    # 3. Legacy user32 fallback
    if user32 is not None:
        try:
            set_legacy = user32.SetProcessDPIAware
            set_legacy.argtypes = []
            set_legacy.restype = wintypes.BOOL
            set_legacy()
        except (AttributeError, OSError):
            pass


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vpn-gui", description=APP_NAME)
    parser.add_argument(
        "--data-dir",
        default="",
        help="自有数据目录路径（默认：程序同级目录 data）",
    )
    parser.add_argument(
        "--openvpn-dir",
        default="",
        help="OpenVPN 安装目录路径（默认：自动探测标准安装路径）",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="输出程序版本号后退出",
    )
    parser.add_argument(
        "--verify-bundle",
        action="store_true",
        help="校验内嵌 auth.exe 存在性与 SHA-256 完整性后退出",
    )
    return parser


def _run_verify_bundle() -> int:
    try:
        auth_path = Path(locate_bundled_auth_exe())
        if not auth_path.is_file():
            raise FileNotFoundError(f"Bundled auth.exe does not exist: {auth_path}")
        payload = auth_path.read_bytes()
        if not payload:
            raise ValueError(f"Bundled auth.exe is empty: {auth_path}")

        expected = AUTH_EXE_SHA256.strip().lower()
        if getattr(sys, "frozen", False) and not expected:
            raise RuntimeError("Frozen executable is missing AUTH_EXE_SHA256 metadata")
        if expected:
            actual = hashlib.sha256(payload).hexdigest().lower()
            if actual != expected:
                raise ValueError(
                    f"Bundled auth.exe SHA-256 mismatch: expected {expected}, got {actual}"
                )
    except Exception as exc:  # noqa: BLE001
        if sys.stderr is not None:
            sys.stderr.write(f"BUNDLE VERIFY FAILED: {exc}\n")
            sys.stderr.flush()
        return 1

    if sys.stdout is not None:
        sys.stdout.write("BUNDLE OK\n")
        sys.stdout.flush()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.version:
        if sys.stdout is not None:
            sys.stdout.write(f"{APP_VERSION}\n")
            sys.stdout.flush()
        return 0

    if args.verify_bundle:
        return _run_verify_bundle()

    enable_dpi_awareness()

    data_dir = Path(args.data_dir).resolve() if args.data_dir else None
    openvpn_dir = Path(args.openvpn_dir).resolve() if args.openvpn_dir else None

    try:
        services = create_app_services(data_dir=data_dir, openvpn_dir=openvpn_dir)
        window = MainWindow(services)
        window.mainloop()
        return 0
    except Exception as exc:  # noqa: BLE001
        if sys.stderr is not None:
            sys.stderr.write(f"{APP_NAME} 启动失败: {exc}\n")
            sys.stderr.flush()
        try:
            err_root = tk.Tk()
            err_root.withdraw()
            messagebox.showerror("程序启动失败", str(exc), parent=err_root)
            err_root.destroy()
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
