from __future__ import annotations

from collections.abc import Sequence
import csv
import io
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path

from ovpn_manager import DEFAULT_PROFILE_NAME
from ovpn_manager.domain.errors import (
    AccountStoreError,
    EnvironmentCheckError,
    ValidationError,
)
from ovpn_manager.domain.models import Account, GuiSettings
from ovpn_manager.domain.password import validate_password_hash_format
from ovpn_manager.domain.validation import (
    RFC1918_NETWORKS,
    parse_rfc1918_subnet,
    validate_expires_at,
    validate_profile_name,
    validate_username,
)
from ovpn_manager.infra.acl import AclAdapter, WindowsIcaclsAdapter
from ovpn_manager.infra.fs import (
    atomic_write_text,
    backup_item,
    check_not_reparse_point,
    ensure_safe_dir,
    is_reparse_point,
)
from ovpn_manager.infra.win_env import is_process_admin

USERS_CSV_HEADER: list[str] = [
    "username",
    "password_hash",
    "enabled",
    "fixed_ip",
    "expires_at",
    "iroutes",
]
MAX_USERS_CSV_BYTES = 4 * 1024 * 1024
MAX_SETTINGS_JSON_BYTES = 256 * 1024


def _is_permission_denied(exc: BaseException) -> bool:
    cur: BaseException | None = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, PermissionError):
            return True
        if isinstance(cur, OSError) and getattr(cur, "winerror", None) == 5:
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _validate_csv_fixed_ip(raw_ip: str, username: str) -> str:
    if raw_ip == "":
        return ""
    if raw_ip != raw_ip.strip():
        raise AccountStoreError(
            f"users.csv 中账号 {username} 的 fixed_ip 包含非法首尾空白。"
        )
    try:
        addr = IPv4Address(raw_ip)
    except ValueError as exc:
        raise AccountStoreError(
            f"users.csv 中账号 {username} 的 fixed_ip 不是合法 IPv4 地址：{raw_ip!r}"
        ) from exc
    return str(addr)


def _validate_csv_expires_at(raw_expires: str, username: str) -> str:
    if raw_expires == "":
        return ""
    if raw_expires != raw_expires.strip() or len(raw_expires) != 10:
        raise AccountStoreError(
            f"users.csv 中账号 {username} 的 expires_at 格式无效（必须为精确 10 位 YYYY-MM-DD）：{raw_expires!r}"
        )
    try:
        return validate_expires_at(raw_expires)
    except ValidationError as exc:
        raise AccountStoreError(
            f"users.csv 中账号 {username} 的 expires_at 非法：{exc}"
        ) from exc


def _validate_csv_iroutes_tokens(
    tokens: Sequence[str],
    username: str,
    seen_iroutes: list[tuple[IPv4Network, str]],
) -> tuple[str, ...]:
    if not tokens:
        return ()

    row_nets: list[IPv4Network] = []
    for tok in tokens:
        if not tok or tok != tok.strip() or any(ch.isspace() for ch in tok):
            raise AccountStoreError(
                f"users.csv 中账号 {username} 的 iroutes 包含空项或空白字符：{tok!r}"
            )
        if "/" not in tok:
            raise AccountStoreError(
                f"users.csv 中账号 {username} 的 iroutes 缺少掩码前缀：{tok!r}"
            )
        try:
            net = IPv4Network(tok, strict=True)
        except ValueError as exc:
            raise AccountStoreError(
                f"users.csv 中账号 {username} 的 iroutes 不是严格归零的 IPv4 网段：{tok!r}"
            ) from exc

        if not (8 <= net.prefixlen <= 30):
            raise AccountStoreError(
                f"users.csv 中账号 {username} 的 iroute {net} 掩码长度不在 /8–/30 范围内。"
            )
        if not any(net.subnet_of(priv) for priv in RFC1918_NETWORKS):
            raise AccountStoreError(
                f"users.csv 中账号 {username} 的 iroute {net} 不属于 RFC 1918 私有地址段。"
            )

        for prev_net, prev_owner in seen_iroutes:
            if net.overlaps(prev_net):
                raise AccountStoreError(
                    f"users.csv 中账号 {username} 的 iroute {net} 与账号 {prev_owner} 的 {prev_net} 重叠。"
                )

        seen_iroutes.append((net, username))
        row_nets.append(net)

    if len(row_nets) > 16:
        raise AccountStoreError(
            f"users.csv 中账号 {username} 的 iroutes 超过 16 条上限。"
        )
    return tuple(str(n) for n in row_nets)


class AccountRepository:
    """操作严格六列 users.csv 唯一事实源，并幂等同步/清理 config-auto/ccd 派生目录。"""

    def __init__(
        self,
        csv_path: Path,
        acl: AclAdapter | None = None,
    ) -> None:
        self._csv_path = Path(os.path.abspath(csv_path))
        self._acl = acl or WindowsIcaclsAdapter()

    @property
    def csv_path(self) -> Path:
        return self._csv_path

    def list_all(self) -> list[Account]:
        check_not_reparse_point(self._csv_path)
        try:
            try:
                with os.scandir(self._csv_path.parent) as _it:
                    next(_it, None)
            except FileNotFoundError:
                return []
            if not self._csv_path.is_file():
                return []
            with open(self._csv_path, "rb") as f:
                raw = f.read(MAX_USERS_CSV_BYTES + 1)
        except OSError as exc:
            raise AccountStoreError(f"无法读取账号表 {self._csv_path}：{exc}") from exc

        if len(raw) == 0:
            return []
        if len(raw) > MAX_USERS_CSV_BYTES:
            raise AccountStoreError("users.csv 文件大小超过 4MB 安全上限。")
        if raw.startswith(b"\xef\xbb\xbf"):
            raise AccountStoreError(
                "users.csv 包含不支持的 UTF-8 BOM 头，请使用无 BOM 的 UTF-8 编码。"
            )

        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise AccountStoreError("users.csv 不是合法的 UTF-8 文本编码。") from exc

        try:
            reader = csv.reader(io.StringIO(text, newline=""), strict=True)
            rows = list(reader)
        except csv.Error as exc:
            raise AccountStoreError(f"users.csv CSV 语法损坏：{exc}") from exc

        if not rows:
            return []

        header = rows[0]
        if header != USERS_CSV_HEADER:
            raise AccountStoreError(
                "users.csv 表头格式无效（必须严格为 username,password_hash,enabled,fixed_ip,expires_at,iroutes 六列）。"
            )

        accounts: list[Account] = []
        seen_users: set[str] = set()
        seen_ips: dict[str, str] = {}
        seen_iroutes: list[tuple[IPv4Network, str]] = []

        for line_no, row in enumerate(rows[1:], start=2):
            if len(row) != 6:
                raise AccountStoreError(
                    f"users.csv 第 {line_no} 行列数无效（期望 6 列，实际 {len(row)} 列）。"
                )
            (
                username_raw,
                pw_hash_raw,
                enabled_raw,
                fixed_ip_raw,
                expires_at_raw,
                iroutes_raw,
            ) = row
            try:
                username = validate_username(username_raw)
            except ValidationError as exc:
                raise AccountStoreError(
                    f"users.csv 第 {line_no} 行用户名无效（{username_raw!r}）：{exc}"
                ) from exc

            lowered = username.lower()
            if lowered in seen_users:
                raise AccountStoreError(
                    f"users.csv 第 {line_no} 行存在重复用户名：{username}"
                )
            seen_users.add(lowered)

            try:
                validate_password_hash_format(pw_hash_raw)
            except ValidationError as exc:
                raise AccountStoreError(
                    f"users.csv 第 {line_no} 行账号 {username} 密码哈希损坏：{exc}"
                ) from exc

            if enabled_raw not in ("0", "1"):
                raise AccountStoreError(
                    f"users.csv 第 {line_no} 行账号 {username} 的 enabled 值无效（仅允许 '0' 或 '1'）。"
                )

            fixed_ip = _validate_csv_fixed_ip(fixed_ip_raw, username)
            if fixed_ip:
                if fixed_ip in seen_ips:
                    raise AccountStoreError(
                        f"users.csv 第 {line_no} 行固定 IP {fixed_ip} 与账号 {seen_ips[fixed_ip]} 重复。"
                    )
                seen_ips[fixed_ip] = username

            expires_at = _validate_csv_expires_at(expires_at_raw, username)
            iroutes_tokens = iroutes_raw.split(";") if iroutes_raw != "" else []
            iroutes = _validate_csv_iroutes_tokens(
                iroutes_tokens, username, seen_iroutes
            )

            accounts.append(
                Account(
                    username=username,
                    password_hash=pw_hash_raw,
                    enabled=(enabled_raw == "1"),
                    fixed_ip=fixed_ip,
                    expires_at=expires_at,
                    iroutes=iroutes,
                )
            )

        return accounts

    def save_all(self, accounts: Sequence[Account]) -> None:
        seen_users: set[str] = set()
        seen_ips: dict[str, str] = {}
        seen_iroutes: list[tuple[IPv4Network, str]] = []
        buf = io.StringIO(newline="")
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(USERS_CSV_HEADER)

        for acct in accounts:
            try:
                username = validate_username(acct.username)
                validate_password_hash_format(acct.password_hash)
            except ValidationError as exc:
                raise AccountStoreError(f"保存账号表前校验失败（{acct.username!r}）：{exc}") from exc

            lowered = username.lower()
            if lowered in seen_users:
                raise AccountStoreError(f"拒绝写入重复账号：{username}")
            seen_users.add(lowered)

            fixed_ip = _validate_csv_fixed_ip(acct.fixed_ip, username)
            if fixed_ip:
                if fixed_ip in seen_ips:
                    raise AccountStoreError(
                        f"拒绝写入重复固定虚拟 IP {fixed_ip}（{seen_ips[fixed_ip]} 与 {username}）。"
                    )
                seen_ips[fixed_ip] = username

            expires_at = _validate_csv_expires_at(acct.expires_at, username)
            iroutes = _validate_csv_iroutes_tokens(
                list(acct.iroutes), username, seen_iroutes
            )

            writer.writerow(
                [
                    username,
                    acct.password_hash,
                    "1" if acct.enabled else "0",
                    fixed_ip,
                    expires_at,
                    ";".join(iroutes),
                ]
            )

        atomic_write_text(
            self._csv_path,
            buf.getvalue(),
            encoding="utf-8",
            pre_replace_hook=self._acl.grant_service_read,
        )

    def reconcile_ccd(
        self,
        accounts: Sequence[Account],
        subnet: IPv4Network,
        ccd_dir: Path,
    ) -> None:
        net = parse_rfc1918_subnet(subnet)
        resolved_ccd = ensure_safe_dir(ccd_dir)
        ccd_real = Path(os.path.realpath(resolved_ccd))

        desired_files: dict[str, str] = {}
        for acct in accounts:
            if not acct.fixed_ip and not acct.iroutes:
                continue
            username = validate_username(acct.username)
            ccd_lines: list[str] = []
            if acct.fixed_ip:
                addr = IPv4Address(acct.fixed_ip)
                if addr not in net:
                    raise ValidationError(
                        f"账号 {username} 的固定 IP {addr} 不属于网段 {net}，无法同步 CCD。",
                        field="fixed_ip",
                    )
                ccd_lines.append(f"ifconfig-push {addr} {net.netmask}")

            for raw_ir in acct.iroutes:
                ir_net = IPv4Network(raw_ir, strict=True)
                if ir_net.overlaps(net):
                    raise ValidationError(
                        f"账号 {username} 的节点子网 iroute {ir_net} 与 VPN 网段 {net} 重叠，无法同步 CCD。",
                        field="iroutes",
                    )
                ccd_lines.append(f"iroute {ir_net.network_address} {ir_net.netmask}")

            desired_files[username] = "\n".join(ccd_lines) + "\n"

        # 1. 写入或更新目标 CCD 文件
        for username, content in desired_files.items():
            target = resolved_ccd / username
            check_not_reparse_point(target)
            target_parent = Path(os.path.realpath(target.parent))
            if os.path.normcase(str(target_parent)) != os.path.normcase(str(ccd_real)):
                raise EnvironmentCheckError(f"CCD 目标路径越界：{target}")

            need_write = True
            if target.is_file():
                try:
                    existing_text = target.read_text(encoding="ascii", errors="strict")
                    if existing_text == content:
                        need_write = False
                except (OSError, UnicodeDecodeError):
                    need_write = True

            if need_write:
                atomic_write_text(
                    target,
                    content,
                    encoding="ascii",
                    pre_replace_hook=self._acl.grant_service_read,
                )
            else:
                self._acl.grant_service_read(target)

        # 2. 全量清理所有不在期望集合内的孤儿 CCD 文件（消灭幽灵固定 IP 与孤儿 iroute）
        desired_lower = {u.lower() for u in desired_files}
        with os.scandir(resolved_ccd) as it:
            for entry in it:
                entry_path = Path(entry.path)
                if is_reparse_point(entry_path):
                    raise EnvironmentCheckError(
                        f"CCD 目录内检测到非法符号链接或联接点：{entry_path}"
                    )
                if entry.name.startswith(".") and entry.name.endswith(".tmp"):
                    continue
                if entry.is_file(follow_symlinks=False) and entry.name.lower() not in desired_lower:
                    os.unlink(entry_path)


class SettingsRepository:
    """读写 settings.json（持久化 openvpn_dir、public_host 与 profile_name 本地偏好）。"""

    def __init__(
        self,
        settings_path: Path,
        acl: AclAdapter | None = None,
    ) -> None:
        self._path = Path(os.path.abspath(settings_path))
        self._acl = acl or WindowsIcaclsAdapter()

    @property
    def path(self) -> Path:
        return self._path

    def load(self) -> GuiSettings:
        check_not_reparse_point(self._path)
        try:
            try:
                with os.scandir(self._path.parent) as _it:
                    next(_it, None)
            except FileNotFoundError:
                return GuiSettings()
            if not self._path.is_file():
                return GuiSettings()
            with open(self._path, "rb") as f:
                raw = f.read(MAX_SETTINGS_JSON_BYTES + 1)
        except OSError as exc:
            raise EnvironmentCheckError(f"无法读取设置文件 {self._path}：{exc}") from exc

        if len(raw) > MAX_SETTINGS_JSON_BYTES:
            raise EnvironmentCheckError(f"设置文件过大：{self._path}")
        if not raw.strip():
            raise EnvironmentCheckError(f"设置文件内容为空（非合法 JSON）：{self._path}")

        try:
            text = raw.decode("utf-8-sig", errors="strict")
            payload = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EnvironmentCheckError(f"设置文件 JSON 损坏（{self._path}）：{exc}") from exc

        if not isinstance(payload, dict):
            raise EnvironmentCheckError(f"设置文件顶层结构必须为 JSON 对象：{self._path}")

        ovpn_dir = payload.get("openvpn_dir", "")
        pub_host = payload.get("public_host", "")
        raw_profile = payload.get("profile_name", DEFAULT_PROFILE_NAME)
        if (
            not isinstance(ovpn_dir, str)
            or not isinstance(pub_host, str)
            or not isinstance(raw_profile, str)
        ):
            raise EnvironmentCheckError(
                f"设置文件字段类型无效（openvpn_dir、public_host 与 profile_name 必须为字符串）：{self._path}"
            )

        if raw_profile.strip() == "":
            profile_name = DEFAULT_PROFILE_NAME
        else:
            try:
                profile_name = validate_profile_name(raw_profile)
            except ValidationError as exc:
                raise EnvironmentCheckError(
                    f"设置文件中 profile_name 非法（{self._path}）：{exc}"
                ) from exc

        return GuiSettings(
            openvpn_dir=ovpn_dir.strip(),
            public_host=pub_host.strip(),
            profile_name=profile_name,
        )

    def load_or_quarantine(
        self,
        backup_dir: Path,
        *,
        lock_backup_dir: bool | None = None,
        is_admin: bool | None = None,
    ) -> tuple[GuiSettings, Path | None]:
        """加载设置；若 JSON 损坏则安全隔离备份至 backup_dir 并重置，非管理员遇权限保护则回退默认值。"""
        check_not_reparse_point(self._path)
        check_not_reparse_point(backup_dir)
        effective_admin = is_process_admin() if is_admin is None else bool(is_admin)
        should_lock = effective_admin if lock_backup_dir is None else lock_backup_dir

        try:
            return self.load(), None
        except (PermissionError, EnvironmentCheckError) as exc:
            if _is_permission_denied(exc):
                if not effective_admin:
                    return GuiSettings(), None
                raise
            try:
                is_regular_file = self._path.is_file() and not is_reparse_point(self._path)
            except OSError:
                if not effective_admin:
                    return GuiSettings(), None
                raise
            if not is_regular_file:
                raise
            if not effective_admin:
                try:
                    quarantined = backup_item(
                        self._path,
                        backup_dir,
                        label="settings.json.corrupt",
                        lock_backup_dir_hook=(
                            self._acl.lock_private_dir if should_lock else None
                        ),
                    )
                    reset = GuiSettings()
                    self.save(reset)
                    return reset, quarantined
                except (PermissionError, EnvironmentCheckError, OSError):
                    if is_reparse_point(self._path) or is_reparse_point(backup_dir):
                        raise
                    return GuiSettings(), None

            quarantined = backup_item(
                self._path,
                backup_dir,
                label="settings.json.corrupt",
                lock_backup_dir_hook=(
                    self._acl.lock_private_dir if should_lock else None
                ),
            )
            reset = GuiSettings()
            self.save(reset)
            return reset, quarantined

    def save(self, settings: GuiSettings) -> None:
        profile = (
            validate_profile_name(settings.profile_name)
            if settings.profile_name.strip()
            else DEFAULT_PROFILE_NAME
        )
        payload = {
            "openvpn_dir": settings.openvpn_dir,
            "public_host": settings.public_host,
            "profile_name": profile,
        }
        serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        atomic_write_text(self._path, serialized, encoding="utf-8")


__all__ = [
    "AccountRepository",
    "MAX_SETTINGS_JSON_BYTES",
    "MAX_USERS_CSV_BYTES",
    "SettingsRepository",
    "USERS_CSV_HEADER",
]
