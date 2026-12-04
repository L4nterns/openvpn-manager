from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from ovpn_manager import SERVICE_NAME
from ovpn_manager.domain.errors import EnvironmentCheckError
from ovpn_manager.infra.fs import check_not_reparse_point, tree_has_reparse_point
from ovpn_manager.infra.process import ProcessRunner
from ovpn_manager.infra.win_env import current_user_sid

SID_ADMINISTRATORS = "*S-1-5-32-544"
SID_LOCAL_SYSTEM = "*S-1-5-18"
SERVICE_ACCOUNT = rf"NT SERVICE\{SERVICE_NAME}"


@runtime_checkable
class AclAdapter(Protocol):
    """文件系统访问控制列表（ACL）端口协议。"""

    def lock_private_dir(self, path: Path) -> None: ...

    def lock_data_dir(self, path: Path) -> None: ...

    def lock_service_rw_dir(self, path: Path) -> None: ...

    def lock_ccd_dir(self, path: Path) -> None: ...

    def ensure_log_dir_access(self, log_dir: Path) -> None: ...

    def restrict_service_rw_file(self, path: Path) -> None: ...

    def restrict_secret_file(self, path: Path, *, service_read: bool = True) -> None: ...

    def grant_service_read(self, path: Path, *, executable: bool = False) -> None: ...

    def grant_service_dir_traverse(self, path: Path) -> None: ...

    def restrict_admin_export_file(self, path: Path) -> None: ...


class WindowsIcaclsAdapter:
    """基于 icacls.exe 与 Well-Known SID 的生产级 Windows ACL 适配器。"""

    def __init__(self, runner: ProcessRunner | None = None) -> None:
        self._runner = runner or ProcessRunner()

    def _check_safe_target(self, path: Path, *, recursive: bool = False) -> None:
        check_not_reparse_point(path)
        if recursive and tree_has_reparse_point(path, max_depth=6):
            raise EnvironmentCheckError(
                f"目录树内存在符号链接或目录联接点，拒绝递归修改 ACL：{path}"
            )

    def _run_icacls(self, args: list[str], *, action: str) -> None:
        self._runner.run_checked(
            ["icacls.exe", *args],
            action=action,
            error_cls=EnvironmentCheckError,
            encoding="oem",
            timeout=60.0,
        )

    def lock_private_dir(self, path: Path) -> None:
        """私钥与备份目录：仅对目录容器设置 Administrators 与 SYSTEM 继承完全控制（严禁加 /T）。"""
        self._check_safe_target(path, recursive=True)
        self._run_icacls(
            [
                str(path),
                "/L",
                "/inheritance:r",
                "/grant:r",
                f"{SID_ADMINISTRATORS}:(OI)(CI)F",
                f"{SID_LOCAL_SYSTEM}:(OI)(CI)F",
                "/Q",
            ],
            action=f"收紧私有目录权限 {path}",
        )

    def lock_data_dir(self, path: Path) -> None:
        """数据根目录：单条命令原子设置管理员/SYSTEM 继承完全控制 + 服务虚账户仅当前目录读取遍历（不加 OI/CI，不污染子目录）。"""
        self._check_safe_target(path, recursive=False)
        self._run_icacls(
            [
                str(path),
                "/L",
                "/inheritance:r",
                "/grant:r",
                f"{SID_ADMINISTRATORS}:(OI)(CI)F",
                f"{SID_LOCAL_SYSTEM}:(OI)(CI)F",
                f"{SERVICE_ACCOUNT}:RX",
                "/Q",
            ],
            action=f"收紧数据目录权限 {path}",
        )

    def lock_service_rw_dir(self, path: Path) -> None:
        """私有服务工作目录（data/tmp）：仅对目录容器设置管理员、SYSTEM 与 OpenVPNService 继承读写修改（严禁加 /T）。"""
        self._check_safe_target(path, recursive=True)
        self._run_icacls(
            [
                str(path),
                "/L",
                "/inheritance:r",
                "/grant:r",
                f"{SID_ADMINISTRATORS}:(OI)(CI)F",
                f"{SID_LOCAL_SYSTEM}:(OI)(CI)F",
                f"{SERVICE_ACCOUNT}:(OI)(CI)M",
                "/Q",
            ],
            action=f"收紧服务工作目录权限 {path}",
        )

    def lock_ccd_dir(self, path: Path) -> None:
        """客户端固定 IP 目录（ccd）：仅对目录容器设置管理员、SYSTEM 与服务继承只读遍历（严禁加 /T）。"""
        self._check_safe_target(path, recursive=True)
        self._run_icacls(
            [
                str(path),
                "/L",
                "/inheritance:r",
                "/grant:r",
                f"{SID_ADMINISTRATORS}:(OI)(CI)F",
                f"{SID_LOCAL_SYSTEM}:(OI)(CI)F",
                f"{SERVICE_ACCOUNT}:(OI)(CI)RX",
                "/Q",
            ],
            action=f"收紧 CCD 目录权限 {path}",
        )

    def ensure_log_dir_access(self, log_dir: Path) -> None:
        """OpenVPN 共享日志目录：仅对目录容器增量授予 OpenVPNService 修改继承权限，不剥离继承、不加 /T，绝不触碰 README.txt。"""
        self._check_safe_target(log_dir, recursive=False)
        self._run_icacls(
            [
                str(log_dir),
                "/L",
                "/grant",
                f"{SERVICE_ACCOUNT}:(OI)(CI)M",
                "/Q",
            ],
            action=f"授予 OpenVPNService 日志目录写入权限 {log_dir}",
        )

    def restrict_service_rw_file(self, path: Path) -> None:
        """本程序专属运行日志文件（server.log / openvpn-status.log）：剥离继承，仅允许管理员、SYSTEM 与 OpenVPNService 读写修改。"""
        self._check_safe_target(path, recursive=False)
        self._run_icacls(
            [
                str(path),
                "/L",
                "/inheritance:r",
                "/grant:r",
                f"{SID_ADMINISTRATORS}:F",
                f"{SID_LOCAL_SYSTEM}:F",
                f"{SERVICE_ACCOUNT}:M",
                "/Q",
            ],
            action=f"收紧运行日志文件权限 {path}",
        )

    def restrict_secret_file(self, path: Path, *, service_read: bool = True) -> None:
        """密钥与管理口令文件：剥离全部继承，仅管理员/SYSTEM（及可选 OpenVPNService 只读）可访问。"""
        self._check_safe_target(path, recursive=False)
        grants = [
            f"{SID_ADMINISTRATORS}:F",
            f"{SID_LOCAL_SYSTEM}:F",
        ]
        if service_read:
            grants.append(f"{SERVICE_ACCOUNT}:R")
        self._run_icacls(
            [
                str(path),
                "/L",
                "/inheritance:r",
                "/grant:r",
                *grants,
                "/Q",
            ],
            action=f"收紧敏感文件权限 {path}",
        )

    def grant_service_read(self, path: Path, *, executable: bool = False) -> None:
        """向 OpenVPNService 授予文件读取（或读取+执行）权限。"""
        self._check_safe_target(path, recursive=False)
        perm = "RX" if executable else "R"
        self._run_icacls(
            [
                str(path),
                "/L",
                "/grant",
                f"{SERVICE_ACCOUNT}:{perm}",
                "/Q",
            ],
            action=f"授予 OpenVPNService 访问权限 {path}",
        )

    def grant_service_dir_traverse(self, path: Path) -> None:
        """向 OpenVPNService 授予单个目录本身的读取与遍历（RX）权限，不剥离继承且不递归子项。"""
        self._check_safe_target(path, recursive=False)
        self._run_icacls(
            [
                str(path),
                "/L",
                "/grant",
                f"{SERVICE_ACCOUNT}:RX",
                "/Q",
            ],
            action=f"授予 OpenVPNService 目录遍历权限 {path}",
        )

    def restrict_admin_export_file(self, path: Path) -> None:
        """导出的节点接入包（含明文凭据）：仅允许当前操作者、Administrators 与 SYSTEM 访问。"""
        self._check_safe_target(path, recursive=False)
        grants = [
            f"{SID_ADMINISTRATORS}:F",
            f"{SID_LOCAL_SYSTEM}:F",
        ]
        user_sid = current_user_sid()
        if user_sid and f"*{user_sid}" not in (SID_ADMINISTRATORS, SID_LOCAL_SYSTEM):
            grants.append(f"*{user_sid}:F")
        self._run_icacls(
            [
                str(path),
                "/L",
                "/inheritance:r",
                "/grant:r",
                *grants,
                "/Q",
            ],
            action=f"收紧导出接入包文件权限 {path}",
        )


class NoOpAclAdapter:
    """非系统级单元测试使用的无副作用 ACL 适配器（保留重解析点安全检查）。"""

    def lock_private_dir(self, path: Path) -> None:
        check_not_reparse_point(path)

    def lock_data_dir(self, path: Path) -> None:
        check_not_reparse_point(path)

    def lock_service_rw_dir(self, path: Path) -> None:
        check_not_reparse_point(path)

    def lock_ccd_dir(self, path: Path) -> None:
        check_not_reparse_point(path)

    def ensure_log_dir_access(self, log_dir: Path) -> None:
        check_not_reparse_point(log_dir)

    def restrict_service_rw_file(self, path: Path) -> None:
        check_not_reparse_point(path)

    def restrict_secret_file(self, path: Path, *, service_read: bool = True) -> None:
        check_not_reparse_point(path)

    def grant_service_read(self, path: Path, *, executable: bool = False) -> None:
        check_not_reparse_point(path)

    def grant_service_dir_traverse(self, path: Path) -> None:
        check_not_reparse_point(path)

    def restrict_admin_export_file(self, path: Path) -> None:
        check_not_reparse_point(path)


__all__ = [
    "AclAdapter",
    "NoOpAclAdapter",
    "SERVICE_ACCOUNT",
    "SID_ADMINISTRATORS",
    "SID_LOCAL_SYSTEM",
    "WindowsIcaclsAdapter",
]
