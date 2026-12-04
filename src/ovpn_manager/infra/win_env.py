from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import subprocess
import sys
from pathlib import Path

from ovpn_manager.domain.errors import EnvironmentCheckError
from ovpn_manager.domain.models import RuntimePaths
from ovpn_manager.infra.fs import (
    check_not_reparse_point,
    is_reparse_point,
    sha256_file,
    tree_has_reparse_point,
)

try:
    from ovpn_manager._build_meta import AUTH_EXE_SHA256
except ImportError:
    AUTH_EXE_SHA256 = ""

_TOKEN_QUERY = 0x0008
_TOKEN_USER_CLASS = 1
_SYSTEM_PROFILE_SIDS = frozenset({"S-1-5-18", "S-1-5-19", "S-1-5-20"})


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", wintypes.DWORD),
    ]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [
        ("User", _SID_AND_ATTRIBUTES),
    ]


def default_app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(os.path.abspath(sys.executable)).parent
    # 源码态：src/ovpn_manager/infra/win_env.py -> 仓库根目录
    return Path(__file__).resolve().parents[3]


def is_process_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        shell32.IsUserAnAdmin.argtypes = []
        shell32.IsUserAnAdmin.restype = wintypes.BOOL
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_ipv4_forwarding_enabled() -> bool:
    if os.name != "nt":
        return False
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            val, _ = winreg.QueryValueEx(key, "IPEnableRouter")
            return isinstance(val, int) and not isinstance(val, bool) and val == 1
    except Exception:
        return False


def current_user_sid() -> str | None:
    if os.name != "nt":
        return None
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL

    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL

    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
    ):
        return None

    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(
            token, _TOKEN_USER_CLASS, None, 0, ctypes.byref(needed)
        )
        if needed.value == 0:
            return None
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            token, _TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)
        ):
            return None
        token_user = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
        str_sid = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(
            token_user.User.Sid, ctypes.byref(str_sid)
        ):
            return None
        try:
            return str_sid.value
        finally:
            kernel32.LocalFree(ctypes.cast(str_sid, wintypes.HLOCAL))
    finally:
        kernel32.CloseHandle(token)


def _read_openvpn_registry() -> dict[str, str]:
    try:
        import winreg
    except ImportError:
        return {}

    views = (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY)
    subkeys = (r"SOFTWARE\OpenVPN", r"SOFTWARE\WOW6432Node\OpenVPN")
    value_names = (
        ("", "root"),
        ("bin_dir", "bin_dir"),
        ("autostart_config_dir", "autostart_config_dir"),
        ("log_dir", "log_dir"),
        ("exe_path", "exe_path"),
    )
    for view in views:
        for subkey in subkeys:
            try:
                key = winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    subkey,
                    0,
                    winreg.KEY_READ | view,
                )
            except OSError:
                continue
            with key:
                found: dict[str, str] = {}
                for reg_name, alias in value_names:
                    try:
                        val, _ = winreg.QueryValueEx(key, reg_name)
                    except OSError:
                        continue
                    if isinstance(val, str) and val.strip():
                        found[alias] = os.path.normpath(os.path.expandvars(val.strip()))
                if found:
                    return found
    return {}


def _safe_is_regular_file(path: Path) -> bool:
    try:
        return path.is_file() and not is_reparse_point(path)
    except (OSError, EnvironmentCheckError):
        return False


def detect_openvpn_dir() -> Path | None:
    reg = _read_openvpn_registry()
    candidates: list[Path] = []
    for key in ("root", "exe_path", "bin_dir", "autostart_config_dir", "log_dir"):
        raw = reg.get(key)
        if not raw:
            continue
        p = Path(raw)
        if key == "root":
            candidates.append(p)
        elif key == "exe_path":
            candidates.append(p.parent.parent)
        else:
            candidates.append(p.parent)

    for env_name in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env_name)
        if base:
            candidates.append(Path(base) / "OpenVPN")

    for candidate in candidates:
        resolved = Path(os.path.abspath(candidate))
        exe = resolved / "bin" / "openvpn.exe"
        if _safe_is_regular_file(exe):
            return resolved
    return None


def user_profile_roots() -> list[Path]:
    roots: list[Path] = []
    seen: set[str] = set()

    def _add(raw_path: str | Path) -> None:
        expanded = os.path.expandvars(str(raw_path).strip())
        if not expanded:
            return
        for variant in (os.path.abspath(expanded), os.path.realpath(expanded)):
            norm = os.path.normcase(variant)
            if norm not in seen:
                seen.add(norm)
                roots.append(Path(variant))

    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            try:
                prof_dir, _ = winreg.QueryValueEx(key, "ProfilesDirectory")
                if isinstance(prof_dir, str) and prof_dir.strip():
                    _add(prof_dir)
            except OSError:
                pass

            idx = 0
            while True:
                try:
                    sid_name = winreg.EnumKey(key, idx)
                except OSError:
                    break
                idx += 1
                if sid_name.upper() in _SYSTEM_PROFILE_SIDS:
                    continue
                try:
                    with winreg.OpenKey(
                        key, sid_name, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                    ) as sub:
                        img_path, _ = winreg.QueryValueEx(sub, "ProfileImagePath")
                        if isinstance(img_path, str) and img_path.strip():
                            _add(img_path)
                except OSError:
                    continue
    except (ImportError, OSError):
        pass

    home = Path.home()
    _add(home)
    if home.parent != home:
        _add(home.parent)

    return roots


def is_under_user_profile(path: Path) -> bool:
    targets = {
        os.path.normcase(os.path.abspath(path)),
        os.path.normcase(os.path.realpath(path)),
    }
    for root in user_profile_roots():
        root_norm = os.path.normcase(str(root))
        for target_norm in targets:
            try:
                if os.path.commonpath([root_norm, target_norm]) == root_norm:
                    return True
            except ValueError:
                continue
    return False


def resolve_runtime_paths(
    *,
    data_dir: Path | str | None = None,
    openvpn_dir: Path | str | None = None,
    app_dir: Path | str | None = None,
    auto_detect_openvpn: bool = True,
) -> RuntimePaths:
    resolved_app = Path(os.path.abspath(app_dir)) if app_dir else default_app_dir()
    resolved_data = (
        Path(os.path.abspath(data_dir))
        if data_dir
        else Path(os.path.abspath(resolved_app / "data"))
    )

    ovpn_root: Path | None = None
    if openvpn_dir is not None and str(openvpn_dir).strip():
        ovpn_root = Path(os.path.abspath(str(openvpn_dir).strip()))
    elif auto_detect_openvpn:
        ovpn_root = detect_openvpn_dir()

    bin_dir: Path | None = None
    config_dir: Path | None = None
    log_dir: Path | None = None
    openvpn_exe: Path | None = None
    openssl_exe: Path | None = None

    if ovpn_root is not None:
        reg = _read_openvpn_registry()
        reg_bin = reg.get("bin_dir", "")
        candidate_bin = ovpn_root / "bin"
        use_reg = bool(reg_bin) and (
            os.path.normcase(os.path.abspath(candidate_bin))
            == os.path.normcase(os.path.abspath(reg_bin))
        )
        if use_reg:
            bin_dir = Path(os.path.abspath(reg.get("bin_dir") or candidate_bin))
            config_dir = Path(
                os.path.abspath(
                    reg.get("autostart_config_dir") or (ovpn_root / "config-auto")
                )
            )
            log_dir = Path(os.path.abspath(reg.get("log_dir") or (ovpn_root / "log")))
        else:
            bin_dir = Path(os.path.abspath(candidate_bin))
            config_dir = Path(os.path.abspath(ovpn_root / "config-auto"))
            log_dir = Path(os.path.abspath(ovpn_root / "log"))

        cand_ovpn = bin_dir / "openvpn.exe"
        cand_ossl = bin_dir / "openssl.exe"
        if _safe_is_regular_file(cand_ovpn):
            openvpn_exe = cand_ovpn
        if _safe_is_regular_file(cand_ossl):
            openssl_exe = cand_ossl

    paths_to_check: list[Path] = [resolved_app, resolved_data]
    for optional_dir in (ovpn_root, bin_dir, config_dir, log_dir):
        if optional_dir is not None:
            paths_to_check.append(optional_dir)

    has_reparse = any(
        tree_has_reparse_point(p, max_depth=2 if p == resolved_data else 1)
        for p in paths_to_check
    )

    return RuntimePaths(
        app_dir=resolved_app,
        data_dir=resolved_data,
        openvpn_dir=ovpn_root,
        bin_dir=bin_dir,
        config_dir=config_dir,
        log_dir=log_dir,
        openvpn_exe=openvpn_exe,
        openssl_exe=openssl_exe,
        under_user_profile=is_under_user_profile(resolved_data),
        has_reparse_point=has_reparse,
    )


def locate_bundled_auth_exe(*, expected_sha256: str | None = None) -> Path:
    expected = (
        AUTH_EXE_SHA256.strip().lower()
        if expected_sha256 is None
        else expected_sha256.strip().lower()
    )
    frozen = bool(getattr(sys, "frozen", False))

    if frozen:
        meipass = getattr(sys, "_MEIPASS", None)
        if not meipass:
            raise EnvironmentCheckError("打包运行态缺少 _MEIPASS 解包目录，无法定位内嵌 auth.exe。")
        if not expected or len(expected) != 64:
            raise EnvironmentCheckError(
                "打包构建元数据缺少有效的 AUTH_EXE_SHA256，已拒绝加载 auth.exe。"
            )
        candidate = Path(os.path.abspath(os.path.join(meipass, "auth.exe")))
    else:
        repo_root = Path(__file__).resolve().parents[3]
        candidate = repo_root / "build" / "auth.exe"

    check_not_reparse_point(candidate)
    if not candidate.is_file():
        raise EnvironmentCheckError(f"未找到认证器二进制文件：{candidate}")
    try:
        size = candidate.stat().st_size
    except OSError as exc:
        raise EnvironmentCheckError(f"无法读取 auth.exe 文件信息：{exc}") from exc
    if size <= 0:
        raise EnvironmentCheckError(f"认证器二进制文件为空（0 字节）：{candidate}")

    if expected:
        if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            raise EnvironmentCheckError("AUTH_EXE_SHA256 元数据格式无效。")
        actual = sha256_file(candidate).lower()
        if actual != expected:
            raise EnvironmentCheckError(
                f"auth.exe SHA-256 校验失败（期望 {expected}，实际 {actual}）。"
            )

    return candidate


def relaunch_as_admin(data_dir: Path, openvpn_dir: Path | None = None) -> None:
    if os.name != "nt":
        raise EnvironmentCheckError("当前操作系统不支持 Windows UAC 提权重启。")

    cli_args = ["--data-dir", str(data_dir)]
    if openvpn_dir is not None:
        cli_args.extend(["--openvpn-dir", str(openvpn_dir)])

    exe = sys.executable
    if getattr(sys, "frozen", False):
        params = subprocess.list2cmdline(cli_args)
        cwd = str(default_app_dir())
    else:
        src_dir = str(Path(__file__).resolve().parents[2])
        bootstrap = (
            f"import sys; sys.path.insert(0, {src_dir!r}); "
            "from ovpn_manager.cli import main; raise SystemExit(main())"
        )
        params = subprocess.list2cmdline(["-c", bootstrap, *cli_args])
        cwd = str(default_app_dir())

    try:
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        shell32.ShellExecuteW.argtypes = [
            wintypes.HWND,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            ctypes.c_int,
        ]
        shell32.ShellExecuteW.restype = ctypes.c_ssize_t
        rc = int(
            shell32.ShellExecuteW(
                None,
                "runas",
                exe,
                params,
                cwd,
                1,
            )
        )
    except Exception as exc:
        raise EnvironmentCheckError(f"发起管理员提权启动失败：{exc}") from exc

    if rc <= 32:
        raise EnvironmentCheckError("未能获取管理员权限（UAC 提权请求被取消或拒绝）。")


__all__ = [
    "AUTH_EXE_SHA256",
    "current_user_sid",
    "default_app_dir",
    "detect_openvpn_dir",
    "is_ipv4_forwarding_enabled",
    "is_process_admin",
    "is_under_user_profile",
    "locate_bundled_auth_exe",
    "relaunch_as_admin",
    "resolve_runtime_paths",
    "user_profile_roots",
]
