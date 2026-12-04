from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import replace
import io
from ipaddress import IPv4Network
import os
from pathlib import Path
import secrets
import threading
import time
import zipfile

from ovpn_manager import DEFAULT_PROFILE_NAME, MGMT_HOST, MGMT_PORT, SERVICE_NAME
from ovpn_manager.app.state import (
    build_health_snapshot,
    find_conflicting_ovpn_files,
    read_applied_server_config_if_present,
)
from ovpn_manager.domain.config_codec import (
    build_client_config,
    build_node_readme,
    build_server_config,
)
from ovpn_manager.domain.errors import (
    AccountStoreError,
    ConfigDriftError,
    EnvironmentCheckError,
    ManagementError,
    OvpnManagerError,
    PkiError,
    ServiceControlError,
    ValidationError,
)
from ovpn_manager.domain.models import (
    Account,
    CertSummary,
    DriftFlag,
    GuiSettings,
    HealthSnapshot,
    MutationResult,
    OnlineSession,
    RuntimePaths,
    ServerNetworkConfig,
    ServiceState,
    SubnetChangeStrategy,
    SubnetConflict,
)
from ovpn_manager.domain.password import hash_password, verify_password
from ovpn_manager.domain.validation import (
    apply_subnet_migration,
    build_firewall_commands,
    compute_subnet_conflicts,
    parse_rfc1918_subnet,
    validate_expires_at,
    validate_fixed_ip,
    validate_iroutes,
    validate_password_strength,
    validate_profile_name,
    validate_public_host,
    validate_server_network_config,
    validate_username,
)
from ovpn_manager.infra.acl import AclAdapter, WindowsIcaclsAdapter
from ovpn_manager.infra.fs import (
    atomic_copy_file,
    atomic_write_bytes,
    atomic_write_text,
    backup_item,
    check_not_reparse_point,
    ensure_safe_dir,
    is_reparse_point,
    read_log_since,
    sha256_file,
    tail_text_lines,
    tree_has_reparse_point,
)
from ovpn_manager.infra.mgmt_client import ManagementClient
from ovpn_manager.infra.pki_store import PkiStore
from ovpn_manager.infra.process import ProcessRunner
from ovpn_manager.infra.repositories import AccountRepository, SettingsRepository
from ovpn_manager.infra.service_ctl import ServiceController, Win32ServiceController
from ovpn_manager.infra.win_env import (
    default_app_dir,
    is_process_admin,
    is_under_user_profile,
    locate_bundled_auth_exe,
    relaunch_as_admin,
    resolve_runtime_paths,
)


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


def _safe_is_regular_file(path: Path | None) -> bool:
    if path is None:
        return False
    try:
        return path.is_file() and not is_reparse_point(path)
    except (OSError, EnvironmentCheckError):
        return False


def _read_file_head(path: Path, nbytes: int = 512) -> bytes:
    try:
        if not path.is_file() or is_reparse_point(path):
            return b""
        with open(path, "rb") as f:
            return f.read(nbytes)
    except (OSError, EnvironmentCheckError):
        return b""


def _clear_directory_files(directory: Path) -> None:
    check_not_reparse_point(directory)
    if not directory.is_dir():
        return
    with os.scandir(directory) as it:
        for entry in it:
            entry_path = Path(entry.path)
            if is_reparse_point(entry_path):
                raise EnvironmentCheckError(
                    f"临时目录内检测到非法符号链接或联接点：{entry_path}"
                )
            if entry.is_file(follow_symlinks=False):
                try:
                    os.unlink(entry_path)
                except OSError:
                    pass


class AppServices:
    """无 UI 依赖的应用服务门面，封装部署、PKI、账号与会话监控全部事务编排。"""

    def __init__(
        self,
        *,
        paths: RuntimePaths,
        settings_repo: SettingsRepository | None = None,
        initial_settings: GuiSettings | None = None,
        account_repo: AccountRepository | None = None,
        acl: AclAdapter | None = None,
        service_ctl: ServiceController | None = None,
        mgmt_client: ManagementClient | None = None,
        pki_store: PkiStore | None = None,
        runner: ProcessRunner | None = None,
        is_admin_fn: Callable[[], bool] | None = None,
        auth_exe_locator: Callable[[], Path] | None = None,
        mgmt_port: int = MGMT_PORT,
        auto_detect_openvpn: bool = True,
        allow_user_profile_dir: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self._paths = paths
        self._is_admin_fn = is_admin_fn or is_process_admin
        self._runner = runner or ProcessRunner()
        self._acl = acl or WindowsIcaclsAdapter(runner=self._runner)
        self._service_ctl = service_ctl or Win32ServiceController(runner=self._runner)
        self._pki_store = pki_store or PkiStore(
            acl=self._acl,
            runner=self._runner,
            is_admin_fn=self._is_admin_fn,
        )
        self._settings_repo = settings_repo or SettingsRepository(
            paths.settings_file, acl=self._acl
        )
        self._account_repo = account_repo or AccountRepository(
            paths.users_csv, acl=self._acl
        )
        self._auth_exe_locator = auth_exe_locator or locate_bundled_auth_exe
        self._mgmt_port = mgmt_port
        self._auto_detect_openvpn = auto_detect_openvpn
        self._allow_user_profile_dir = allow_user_profile_dir
        self._accounts_permission_denied = False

        self._mgmt_client = mgmt_client or ManagementClient(
            host=MGMT_HOST,
            port=mgmt_port,
            verify_owner_exe=self._current_openvpn_exe,
            service_ctl=self._service_ctl,
        )

        if initial_settings is not None:
            self._settings = initial_settings
        else:
            is_adm = bool(self._is_admin_fn())
            try:
                loaded_settings, _ = self._settings_repo.load_or_quarantine(
                    paths.backup_dir,
                    lock_backup_dir=is_adm,
                    is_admin=is_adm,
                )
            except (PermissionError, EnvironmentCheckError) as exc:
                if not is_adm and _is_permission_denied(exc):
                    loaded_settings = GuiSettings()
                else:
                    raise
            self._settings = loaded_settings

    def _current_openvpn_exe(self) -> Path | None:
        with self._lock:
            return self._paths.openvpn_exe

    @property
    def paths(self) -> RuntimePaths:
        with self._lock:
            return self._paths

    @property
    def settings(self) -> GuiSettings:
        with self._lock:
            return self._settings

    @property
    def accounts_permission_denied(self) -> bool:
        with self._lock:
            return self._accounts_permission_denied

    def _raise_if_non_admin_locked(self, exc: BaseException) -> None:
        if not self._is_admin_fn() and _is_permission_denied(exc):
            raise EnvironmentCheckError(
                "数据目录已启用管理员访问保护，请点击右上角“以管理员身份重新启动”后再执行修改。"
            ) from exc

    def _ensure_service_log_file(self, log_file: Path) -> None:
        target = Path(os.path.abspath(log_file))
        check_not_reparse_point(target)
        if target.is_dir():
            raise EnvironmentCheckError(f"日志文件路径被同名目录占用：{target}")
        if not target.exists():
            atomic_write_bytes(
                target,
                b"",
                pre_replace_hook=self._acl.restrict_service_rw_file,
            )
        else:
            self._acl.restrict_service_rw_file(target)

    def _require_admin(self) -> None:
        if not self._is_admin_fn():
            raise EnvironmentCheckError("当前未具备管理员权限，请以管理员身份重新启动程序。")

    @staticmethod
    def _require_no_reparse(paths: RuntimePaths) -> None:
        if paths.has_reparse_point:
            raise EnvironmentCheckError(
                "程序目录、数据目录或 OpenVPN 目录内检测到符号链接/目录联接点，已拒绝执行。"
            )
        check_not_reparse_point(paths.app_dir)
        check_not_reparse_point(paths.data_dir)
        for opt in (paths.openvpn_dir, paths.bin_dir, paths.config_dir, paths.log_dir):
            if opt is not None:
                check_not_reparse_point(opt)

    def _refresh_paths_state(self) -> RuntimePaths:
        current = self._paths
        if current.openvpn_dir is None and self._auto_detect_openvpn:
            return resolve_runtime_paths(
                data_dir=current.data_dir,
                openvpn_dir=None,
                app_dir=current.app_dir,
                auto_detect_openvpn=True,
            )

        openvpn_exe: Path | None = None
        openssl_exe: Path | None = None
        if current.bin_dir is not None:
            cand_ovpn = current.bin_dir / "openvpn.exe"
            cand_ossl = current.bin_dir / "openssl.exe"
            if _safe_is_regular_file(cand_ovpn):
                openvpn_exe = cand_ovpn
            elif _safe_is_regular_file(current.openvpn_exe):
                openvpn_exe = current.openvpn_exe
            if _safe_is_regular_file(cand_ossl):
                openssl_exe = cand_ossl
            elif _safe_is_regular_file(current.openssl_exe):
                openssl_exe = current.openssl_exe
        else:
            if _safe_is_regular_file(current.openvpn_exe):
                openvpn_exe = current.openvpn_exe
            if _safe_is_regular_file(current.openssl_exe):
                openssl_exe = current.openssl_exe

        paths_to_check = [current.app_dir, current.data_dir]
        for opt in (current.openvpn_dir, current.bin_dir, current.config_dir, current.log_dir):
            if opt is not None:
                paths_to_check.append(opt)
        has_reparse = any(
            tree_has_reparse_point(p, max_depth=2 if p == current.data_dir else 1)
            for p in paths_to_check
        )

        return RuntimePaths(
            app_dir=current.app_dir,
            data_dir=current.data_dir,
            openvpn_dir=current.openvpn_dir,
            bin_dir=current.bin_dir,
            config_dir=current.config_dir,
            log_dir=current.log_dir,
            openvpn_exe=openvpn_exe,
            openssl_exe=openssl_exe,
            under_user_profile=is_under_user_profile(current.data_dir),
            has_reparse_point=has_reparse,
        )

    def inspect_health(self) -> HealthSnapshot:
        with self._lock:
            paths = self._refresh_paths_state()
            self._paths = paths
            settings = self._settings
            account_repo = self._account_repo

        return build_health_snapshot(
            is_admin=self._is_admin_fn(),
            paths=paths,
            settings=settings,
            service_ctl=self._service_ctl,
            pki_store=self._pki_store,
            mgmt_port=self._mgmt_port,
            account_repo=account_repo,
        )

    def set_openvpn_dir(self, openvpn_dir: str) -> HealthSnapshot:
        if not isinstance(openvpn_dir, str):
            raise ValidationError("OpenVPN 安装目录路径无效。", field="openvpn_dir")
        cleaned = openvpn_dir.strip()

        with self._lock:
            if cleaned:
                candidate = Path(os.path.abspath(cleaned))
                check_not_reparse_point(candidate)
                exe_path = candidate / "bin" / "openvpn.exe"
                if not exe_path.is_file() or is_reparse_point(exe_path):
                    raise ValidationError(
                        f"所选目录下未找到有效的 bin\\openvpn.exe：{candidate}",
                        field="openvpn_dir",
                    )
                new_paths = resolve_runtime_paths(
                    data_dir=self._paths.data_dir,
                    openvpn_dir=candidate,
                    app_dir=self._paths.app_dir,
                    auto_detect_openvpn=False,
                )
                persisted_dir = str(candidate)
            else:
                new_paths = resolve_runtime_paths(
                    data_dir=self._paths.data_dir,
                    openvpn_dir=None,
                    app_dir=self._paths.app_dir,
                    auto_detect_openvpn=self._auto_detect_openvpn,
                )
                persisted_dir = ""

            new_settings = GuiSettings(
                openvpn_dir=persisted_dir,
                public_host=self._settings.public_host,
                profile_name=self._settings.profile_name,
            )
            try:
                self._settings_repo.save(new_settings)
            except (PermissionError, EnvironmentCheckError, OSError) as exc:
                self._raise_if_non_admin_locked(exc)
                raise
            self._settings = new_settings
            self._paths = new_paths

        return self.inspect_health()

    def save_client_settings(
        self,
        public_host: str,
        profile_name: str = DEFAULT_PROFILE_NAME,
    ) -> GuiSettings:
        validated_host = validate_public_host(public_host)
        validated_profile = validate_profile_name(profile_name)
        with self._lock:
            new_settings = GuiSettings(
                openvpn_dir=self._settings.openvpn_dir,
                public_host=validated_host,
                profile_name=validated_profile,
            )
            try:
                self._settings_repo.save(new_settings)
            except (PermissionError, EnvironmentCheckError, OSError) as exc:
                self._raise_if_non_admin_locked(exc)
                raise
            self._settings = new_settings
            return new_settings

    def save_public_host(self, public_host: str) -> GuiSettings:
        with self._lock:
            current_profile = self._settings.profile_name
        return self.save_client_settings(public_host, current_profile)

    def request_admin_relaunch(self) -> None:
        with self._lock:
            paths = self._paths
        relaunch_as_admin(paths.data_dir, paths.openvpn_dir)

    def start_service(self) -> HealthSnapshot:
        self._require_admin()
        self._service_ctl.start()
        return self.inspect_health()

    def stop_service(self) -> HealthSnapshot:
        self._require_admin()
        self._service_ctl.stop()
        return self.inspect_health()

    def restart_service(self) -> HealthSnapshot:
        self._require_admin()
        self._service_ctl.restart()
        return self.inspect_health()

    def has_existing_pki_files(self) -> bool:
        with self._lock:
            paths = self._paths
        return self._pki_store.has_any_pki_files(paths)

    def initialize_pki(
        self,
        overwrite: bool = False,
        log_cb: Callable[[str], None] | None = None,
    ) -> CertSummary:
        self._require_admin()
        with self._lock:
            paths = self._paths
        self._require_no_reparse(paths)

        if paths.openvpn_exe is None or paths.config_dir is None:
            raise EnvironmentCheckError("请先配置有效的 OpenVPN 安装目录。")
        if paths.openssl_exe is None:
            raise EnvironmentCheckError(
                "未检测到 OpenVPN 自带的 openssl.exe，请在安装 OpenVPN 时勾选 OpenSSL Utilities。"
            )

        if self._pki_store.has_any_pki_files(paths) and not overwrite:
            raise PkiError(
                "检测到已存在的 PKI 证书或密钥；重新初始化将使已分发的客户端配置失效，请确认覆盖。"
            )

        return self._pki_store.initialize(paths, log_cb=log_cb)

    def renew_server_cert(
        self,
        restart_if_running: bool = True,
        log_cb: Callable[[str], None] | None = None,
    ) -> CertSummary:
        self._require_admin()
        emit = log_cb or (lambda _msg: None)
        with self._lock:
            paths = self._paths
        self._require_no_reparse(paths)

        if paths.config_dir is None or paths.openssl_exe is None:
            raise EnvironmentCheckError("未找到有效的 OpenVPN 或 OpenSSL 组件，无法续签证书。")

        summary = self._pki_store.renew_server_cert(paths, log_cb=log_cb)
        if restart_if_running and self._service_ctl.query_state() == ServiceState.RUNNING:
            emit(f"正在重启 {SERVICE_NAME} 以加载续签后的服务端证书…")
            self._service_ctl.restart()
            emit(f"{SERVICE_NAME} 已重启完成。")

        return summary

    def preview_subnet_conflicts(
        self,
        target_subnet: IPv4Network,
    ) -> list[SubnetConflict]:
        net = parse_rfc1918_subnet(target_subnet)
        with self._lock:
            paths = self._paths
            accounts = self._account_repo.list_all()
        parsed = read_applied_server_config_if_present(paths)
        old_subnet = parsed.network.subnet if parsed is not None else None
        return compute_subnet_conflicts(accounts, net, old_subnet=old_subnet)

    @staticmethod
    def _validate_accounts_iroutes_against_network(
        accounts: Sequence[Account],
        cfg: ServerNetworkConfig,
    ) -> None:
        for acct in accounts:
            for raw_ir in acct.iroutes:
                ir_net = IPv4Network(raw_ir, strict=True)
                if ir_net.overlaps(cfg.subnet):
                    raise ValidationError(
                        f"虚拟网段 {cfg.subnet} 与账号 {acct.username} 已配置的节点子网 iroute ({ir_net}) 重叠。",
                        field="subnet",
                    )
                for p_net in cfg.push_routes:
                    if ir_net.overlaps(p_net):
                        raise ValidationError(
                            f"推送内网路由 {p_net} 与账号 {acct.username} 的节点子网 iroute ({ir_net}) 重叠"
                            "（节点子网会自动推送，无需重复填写）。",
                            field="push_routes",
                        )

    def apply_server_config(
        self,
        config: ServerNetworkConfig,
        subnet_strategy: SubnetChangeStrategy = SubnetChangeStrategy.ABORT,
        log_cb: Callable[[str], None] | None = None,
    ) -> HealthSnapshot:
        emit = log_cb or (lambda _msg: None)

        # ---------------- 1. 严格前置检查（停服前全部完成，零半成品副作用） ---------------- #
        self._require_admin()
        validated_cfg = validate_server_network_config(config)

        with self._lock:
            paths = self._refresh_paths_state()
            self._paths = paths

        self._require_no_reparse(paths)

        if paths.under_user_profile and not self._allow_user_profile_dir:
            raise EnvironmentCheckError(
                f"数据目录位于用户个人目录内（{paths.data_dir}），系统服务无法可靠访问；"
                "请将程序整体移至机器级路径（如 C:\\OpenVPN-Manager）。"
            )

        if (
            paths.openvpn_exe is None
            or paths.config_dir is None
            or paths.log_dir is None
            or paths.ccd_dir is None
            or paths.server_ovpn is None
            or paths.server_log is None
            or paths.status_log is None
        ):
            raise EnvironmentCheckError("未找到有效的 OpenVPN 安装目录，请先指定安装位置。")

        if self._service_ctl.query_state() == ServiceState.NOT_INSTALLED:
            raise EnvironmentCheckError(
                f"未检测到系统服务 {SERVICE_NAME}，请在安装 OpenVPN 时勾选 OpenVPN Service 组件。"
            )

        conflicting = find_conflicting_ovpn_files(paths.config_dir)
        if conflicting:
            raise EnvironmentCheckError(
                f"config-auto 目录下存在其他 .ovpn 配置文件（{', '.join(conflicting)}），"
                f"{SERVICE_NAME} 会同时加载全部配置文件导致端口或网卡冲突；请先移走这些文件。"
            )

        self._pki_store.verify_source_pki(paths)

        old_parsed = read_applied_server_config_if_present(paths)
        old_subnet = old_parsed.network.subnet if old_parsed is not None else None

        with self._lock:
            existing_accounts = self._account_repo.list_all()

        self._validate_accounts_iroutes_against_network(existing_accounts, validated_cfg)

        migrated_accounts = apply_subnet_migration(
            existing_accounts,
            validated_cfg.subnet,
            subnet_strategy,
            old_subnet=old_subnet,
        )
        all_client_iroutes = [
            raw_ir for acct in migrated_accounts for raw_ir in acct.iroutes
        ]

        bundled_auth = self._auth_exe_locator()
        bundled_auth_hash = sha256_file(bundled_auth)
        rendered_ovpn = build_server_config(
            paths,
            validated_cfg,
            mgmt_port=self._mgmt_port,
            client_iroutes=all_client_iroutes,
        )

        # ---------------- 2. 停服优先（解除 auth.exe 锁并消除运行期权限窗口） ---------------- #
        emit(f"正在停止 {SERVICE_NAME} 服务…")
        self._service_ctl.stop()

        # ---------------- 3. 创建目录并收紧容器 ACL ---------------- #
        emit("正在校验目录结构并收紧系统权限…")
        ensure_safe_dir(paths.data_dir)
        if (
            paths.app_dir != paths.app_dir.parent
            and paths.data_dir.is_relative_to(paths.app_dir)
            and os.path.normcase(os.path.abspath(paths.data_dir))
            != os.path.normcase(os.path.abspath(paths.app_dir))
        ):
            self._acl.grant_service_dir_traverse(paths.app_dir)
        self._acl.lock_data_dir(paths.data_dir)
        ensure_safe_dir(paths.backup_dir, pre_acl_hook=self._acl.lock_private_dir)
        ensure_safe_dir(paths.pki_dir, pre_acl_hook=self._acl.lock_private_dir)

        ensure_safe_dir(paths.tmp_dir)
        _clear_directory_files(paths.tmp_dir)
        self._acl.lock_service_rw_dir(paths.tmp_dir)

        ensure_safe_dir(paths.config_dir)
        ensure_safe_dir(paths.ccd_dir, pre_acl_hook=self._acl.lock_ccd_dir)
        ensure_safe_dir(paths.log_dir, pre_acl_hook=self._acl.ensure_log_dir_access)
        self._ensure_service_log_file(paths.server_log)
        self._ensure_service_log_file(paths.status_log)

        # ---------------- 4. 原子更新 users.csv（含网段迁移结果） ---------------- #
        with self._lock:
            self._account_repo.save_all(migrated_accounts)

        # ---------------- 5. 释放并校验 data/auth.exe ---------------- #
        need_copy_auth = True
        if paths.auth_exe.is_file() and not is_reparse_point(paths.auth_exe):
            try:
                need_copy_auth = sha256_file(paths.auth_exe) != bundled_auth_hash
            except OSError:
                need_copy_auth = True

        if need_copy_auth:
            atomic_copy_file(
                bundled_auth,
                paths.auth_exe,
                pre_replace_hook=lambda p: self._acl.grant_service_read(
                    p, executable=True
                ),
            )
            emit(f"已更新认证器程序 → {paths.auth_exe}")
        else:
            self._acl.grant_service_read(paths.auth_exe, executable=True)

        if sha256_file(paths.auth_exe) != bundled_auth_hash:
            raise EnvironmentCheckError("释放后的 data/auth.exe SHA-256 复核不一致，已中止启动。")

        # ---------------- 6. 确保 management.pw 存在且权限最小化 ---------------- #
        if (
            not paths.mgmt_pw_file.is_file()
            or is_reparse_point(paths.mgmt_pw_file)
            or paths.mgmt_pw_file.stat().st_size == 0
        ):
            mgmt_secret = secrets.token_urlsafe(24) + "\n"
            atomic_write_text(
                paths.mgmt_pw_file,
                mgmt_secret,
                encoding="ascii",
                pre_replace_hook=lambda p: self._acl.restrict_secret_file(
                    p, service_read=True
                ),
            )
        else:
            self._acl.restrict_secret_file(paths.mgmt_pw_file, service_read=True)

        # ---------------- 7. 投影 PKI 与全量同步/清理 CCD ---------------- #
        emit("正在同步 PKI 证书并全量对账固定 IP 与节点子网配置（CCD）…")
        self._pki_store.project_to_config(paths)
        with self._lock:
            self._account_repo.reconcile_ccd(
                migrated_accounts,
                validated_cfg.subnet,
                paths.ccd_dir,
            )

        # ---------------- 8. 备份并原子写入 server.ovpn ---------------- #
        if paths.server_ovpn.is_file() and not is_reparse_point(paths.server_ovpn):
            bak = backup_item(
                paths.server_ovpn,
                paths.backup_dir,
                label="server.ovpn",
                lock_backup_dir_hook=self._acl.lock_private_dir,
            )
            emit(f"已备份原 server.ovpn → {bak}")

        atomic_write_text(
            paths.server_ovpn,
            rendered_ovpn,
            encoding="utf-8",
            pre_replace_hook=self._acl.grant_service_read,
        )
        emit("已写入新的 server.ovpn 配置文件。")

        # ---------------- 9. 记录日志偏移、启动服务并四重闭环核验 ---------------- #
        self._service_ctl.ensure_auto_start()
        try:
            initial_log_offset = (
                paths.server_log.stat().st_size
                if _safe_is_regular_file(paths.server_log)
                else 0
            )
        except OSError:
            initial_log_offset = 0
        initial_log_head = (
            _read_file_head(paths.server_log) if initial_log_offset > 0 else b""
        )

        emit(f"正在启动 {SERVICE_NAME} 并验证初始化状态…")
        self._service_ctl.start()

        deadline = time.monotonic() + 30.0
        accumulated_log = ""
        cursor = initial_log_offset
        tracked_head = initial_log_head
        init_completed = False
        biz_listening = False
        mgmt_listening = False

        while time.monotonic() < deadline:
            svc_state = self._service_ctl.query_state()
            current_head = _read_file_head(paths.server_log)
            if tracked_head and current_head and not current_head.startswith(tracked_head):
                cursor = 0
                accumulated_log = ""
                tracked_head = current_head
            elif not tracked_head and current_head:
                tracked_head = current_head

            delta, next_cursor = read_log_since(paths.server_log, cursor)
            if next_cursor < cursor:
                accumulated_log = delta
                tracked_head = _read_file_head(paths.server_log)
            elif delta:
                accumulated_log = (accumulated_log + delta)[-262_144:]
            cursor = next_cursor

            if (
                "Exiting due to fatal error" in accumulated_log
                or "Options error:" in accumulated_log
            ):
                tail = "\n".join(accumulated_log.splitlines()[-20:])
                raise ServiceControlError(
                    f"OpenVPN 启动期间报告致命错误，请核查配置与日志：\n{tail}"
                )

            if svc_state not in (ServiceState.RUNNING, ServiceState.START_PENDING):
                tail = tail_text_lines(paths.server_log, max_lines=20)
                raise ServiceControlError(
                    f"{SERVICE_NAME} 启动后意外停止（状态：{svc_state.value}）。\n{tail}"
                )

            if "Initialization Sequence Completed" in accumulated_log:
                init_completed = True

            biz_listening = self._service_ctl.is_port_listening(
                validated_cfg.port,
                validated_cfg.proto,
                expected_exe=paths.openvpn_exe,
            )
            mgmt_listening = self._service_ctl.is_port_listening(
                self._mgmt_port,
                "tcp",
                expected_exe=paths.openvpn_exe,
            )

            if (
                svc_state == ServiceState.RUNNING
                and init_completed
                and biz_listening
                and mgmt_listening
            ):
                break

            time.sleep(0.25)
        else:
            missing_checks: list[str] = []
            if self._service_ctl.query_state() != ServiceState.RUNNING:
                missing_checks.append("服务未保持运行态")
            if not init_completed:
                missing_checks.append("日志未出现 Initialization Sequence Completed")
            if not biz_listening:
                missing_checks.append(
                    f"业务端口 {validated_cfg.proto.upper()} {validated_cfg.port} 未监听"
                )
            if not mgmt_listening:
                missing_checks.append(f"管理端口 TCP {self._mgmt_port} 未监听")
            tail = tail_text_lines(paths.server_log, max_lines=20)
            detail = "；".join(missing_checks)
            raise ServiceControlError(
                f"服务端启动核验超时（{detail}）。\n{tail}"
            )

        fw_cmd = build_firewall_commands(
            validated_cfg,
            has_iroutes=bool(all_client_iroutes),
        )
        emit(
            f"部署生效：{validated_cfg.proto.upper()} {validated_cfg.port} 与管理端口已正常监听。\n"
            f"如需公网或跨网段接入，请在防火墙及系统路由执行以下命令：\n{fw_cmd}"
        )
        return self.inspect_health()

    def _verify_ready_for_export(
        self,
        draft_config: ServerNetworkConfig,
    ) -> tuple[RuntimePaths, ServerNetworkConfig]:
        validated_draft = validate_server_network_config(draft_config)
        snapshot = self.inspect_health()

        if (
            snapshot.applied_config is None
            or DriftFlag.UNCONFIGURED in snapshot.drift_flags
        ):
            raise ConfigDriftError(
                "服务端尚未完成部署（缺少生效的 server.ovpn 或数据目录运行组件），请先应用服务端配置后再导出。"
            )

        if validated_draft != snapshot.applied_config:
            raise ConfigDriftError(
                "当前网络参数存在未应用的草稿更改，与已生效的 server.ovpn 不一致；"
                "请先应用配置或还原草稿后再导出客户端配置。"
            )

        if DriftFlag.PKI_MISSING in snapshot.drift_flags:
            raise ConfigDriftError("PKI 证书或密钥文件缺失，请先初始化或重新应用配置。")

        if DriftFlag.PKI_MISMATCH in snapshot.drift_flags:
            raise ConfigDriftError(
                "PKI 证书校验失败或与运行目录不一致，请先检查证书并重新应用配置。"
            )

        return snapshot.paths, snapshot.applied_config

    def export_employee_profile(
        self,
        public_host: str,
        draft_config: ServerNetworkConfig,
        dest_file: Path,
        *,
        profile_name: str | None = None,
    ) -> None:
        host = validate_public_host(public_host)
        validated_profile = (
            validate_profile_name(profile_name) if profile_name is not None else None
        )
        paths, applied_cfg = self._verify_ready_for_export(draft_config)
        ca_pem, ta_pem = self._pki_store.read_client_bundle_pems(paths)
        profile_text = build_client_config(
            host,
            applied_cfg,
            ca_pem,
            ta_pem,
            unattended_node=False,
        )
        atomic_write_text(Path(dest_file), profile_text, encoding="utf-8")
        if validated_profile is not None:
            self.save_client_settings(host, validated_profile)
        else:
            self.save_public_host(host)

    def export_node_bundle(
        self,
        username: str,
        password: str,
        public_host: str,
        draft_config: ServerNetworkConfig,
        dest_zip: Path,
    ) -> None:
        uname = validate_username(username)
        host = validate_public_host(public_host)
        paths, applied_cfg = self._verify_ready_for_export(draft_config)

        with self._lock:
            accounts = self._account_repo.list_all()
        account = next((a for a in accounts if a.username == uname), None)
        if account is None:
            raise ValidationError(f"账号 {uname} 不存在。", field="username")
        if not account.enabled:
            raise ValidationError(
                f"账号 {uname} 当前处于禁用状态，请先启用账号后再导出节点接入包。",
                field="username",
            )
        if not verify_password(password, account.password_hash):
            raise ValidationError(
                "输入的密码与该账号当前密码不匹配。",
                field="password",
            )

        ovpn_name = f"{account.username}.ovpn"
        pass_name = f"{account.username}.pass"
        ca_pem, ta_pem = self._pki_store.read_client_bundle_pems(paths)
        client_ovpn = build_client_config(
            host,
            applied_cfg,
            ca_pem,
            ta_pem,
            unattended_node=True,
            pass_filename=pass_name,
        )
        readme_text = build_node_readme(
            username=account.username,
            fixed_ip=account.fixed_ip,
            public_host=host,
            cfg=applied_cfg,
            ovpn_file=ovpn_name,
            pass_file=pass_name,
        )
        pass_content = f"{account.username}\n{password}\n"

        mem_zip = io.BytesIO()
        with zipfile.ZipFile(mem_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(ovpn_name, client_ovpn.encode("utf-8"))
            zf.writestr(pass_name, pass_content.encode("utf-8"))
            zf.writestr("部署说明.txt", readme_text.encode("utf-8"))

        atomic_write_bytes(
            Path(dest_zip),
            mem_zip.getvalue(),
            pre_replace_hook=self._acl.restrict_admin_export_file,
        )
        self.save_public_host(host)

    def _active_network_context_for_accounts(
        self,
    ) -> tuple[IPv4Network, tuple[IPv4Network, ...], bool]:
        """返回 (校验目标网段, 已生效 push_routes, 是否已应用 server.ovpn)。"""
        with self._lock:
            paths = self._paths
        parsed = read_applied_server_config_if_present(paths)
        if parsed is not None:
            return parsed.network.subnet, parsed.network.push_routes, True
        default_cfg = ServerNetworkConfig()
        return default_cfg.subnet, default_cfg.push_routes, False

    def _sync_ccd_if_applicable(
        self,
        accounts: list[Account],
        subnet: IPv4Network,
        has_applied_server: bool,
    ) -> None:
        with self._lock:
            ccd_dir = self._paths.ccd_dir
        if ccd_dir is None:
            return
        try:
            ccd_exists = ccd_dir.is_dir()
        except OSError:
            ccd_exists = False
        if has_applied_server or ccd_exists:
            self._account_repo.reconcile_ccd(accounts, subnet, ccd_dir)

    def _try_kick_if_running(self, username: str, *, action_desc: str) -> str:
        if self._service_ctl.query_state() != ServiceState.RUNNING:
            return ""

        with self._lock:
            pw_file = self._paths.mgmt_pw_file

        if not _safe_is_regular_file(pw_file):
            return f"{action_desc}，但未找到 management.pw，无法自动断开该账号可能存在的在线会话。"

        try:
            self._mgmt_client.kick_client(username, pw_file)
            return ""
        except ManagementError as exc:
            msg_lower = str(exc).lower()
            if "common name" in msg_lower and "not found" in msg_lower:
                return ""
            return f"{action_desc}，但未能通过管理接口断开活跃会话：{exc}"
        except OSError as exc:
            return f"{action_desc}，但管理接口通信异常未能断开活跃会话：{exc}"

    def list_accounts(self) -> list[Account]:
        with self._lock:
            try:
                accounts = self._account_repo.list_all()
            except (PermissionError, AccountStoreError, EnvironmentCheckError) as exc:
                if not self._is_admin_fn() and _is_permission_denied(exc):
                    self._accounts_permission_denied = True
                    return []
                raise
            self._accounts_permission_denied = False
            return accounts

    def create_account(
        self,
        username: str,
        password: str,
        fixed_ip: str = "",
        expires_at: str = "",
        iroutes: str | Sequence[str] = (),
    ) -> Account:
        uname = validate_username(username)
        validate_password_strength(password)
        validated_expires = validate_expires_at(expires_at)
        subnet, push_routes, has_applied = self._active_network_context_for_accounts()

        with self._lock:
            try:
                accounts = self._account_repo.list_all()
                if any(a.username.lower() == uname.lower() for a in accounts):
                    raise ValidationError(f"账号 {uname} 已存在。", field="username")

                validated_ip = validate_fixed_ip(fixed_ip, uname, subnet, accounts)
                validated_iroutes = validate_iroutes(
                    iroutes,
                    username=uname,
                    vpn_subnet=subnet,
                    push_routes=push_routes,
                    existing_accounts=accounts,
                )
                pw_hash = hash_password(password)
                created = Account(
                    username=uname,
                    password_hash=pw_hash,
                    enabled=True,
                    fixed_ip=validated_ip,
                    expires_at=validated_expires,
                    iroutes=validated_iroutes,
                )
                updated_list = [*accounts, created]
                self._account_repo.save_all(updated_list)
                self._sync_ccd_if_applicable(updated_list, subnet, has_applied)
                return created
            except (PermissionError, AccountStoreError, EnvironmentCheckError, OSError) as exc:
                self._raise_if_non_admin_locked(exc)
                raise

    def update_account(
        self,
        username: str,
        new_password: str | None,
        fixed_ip: str,
        expires_at: str = "",
        iroutes: str | Sequence[str] = (),
    ) -> tuple[Account, MutationResult]:
        uname = validate_username(username)
        password_changed = new_password is not None and new_password != ""
        if password_changed:
            assert new_password is not None
            validate_password_strength(new_password)
        validated_expires = validate_expires_at(expires_at)

        subnet, push_routes, has_applied = self._active_network_context_for_accounts()

        with self._lock:
            try:
                accounts = self._account_repo.list_all()
                idx = next(
                    (i for i, a in enumerate(accounts) if a.username == uname),
                    None,
                )
                if idx is None:
                    raise ValidationError(f"账号 {uname} 不存在。", field="username")

                existing = accounts[idx]
                validated_ip = validate_fixed_ip(fixed_ip, uname, subnet, accounts)
                validated_iroutes = validate_iroutes(
                    iroutes,
                    username=uname,
                    vpn_subnet=subnet,
                    push_routes=push_routes,
                    existing_accounts=accounts,
                )
                pw_hash = (
                    hash_password(new_password)
                    if password_changed and new_password is not None
                    else existing.password_hash
                )
                updated_acct = Account(
                    username=existing.username,
                    password_hash=pw_hash,
                    enabled=existing.enabled,
                    fixed_ip=validated_ip,
                    expires_at=validated_expires,
                    iroutes=validated_iroutes,
                )
                updated_list = list(accounts)
                updated_list[idx] = updated_acct
                self._account_repo.save_all(updated_list)
                self._sync_ccd_if_applicable(updated_list, subnet, has_applied)
            except (PermissionError, AccountStoreError, EnvironmentCheckError, OSError) as exc:
                self._raise_if_non_admin_locked(exc)
                raise

        warning = (
            self._try_kick_if_running(uname, action_desc=f"账号 {uname} 密码已更新")
            if password_changed
            else ""
        )
        return updated_acct, MutationResult(warning=warning)

    def set_account_enabled(self, username: str, enabled: bool) -> MutationResult:
        uname = validate_username(username)
        target_enabled = bool(enabled)
        subnet, _push_routes, has_applied = self._active_network_context_for_accounts()

        with self._lock:
            try:
                accounts = self._account_repo.list_all()
                idx = next(
                    (i for i, a in enumerate(accounts) if a.username == uname),
                    None,
                )
                if idx is None:
                    raise ValidationError(f"账号 {uname} 不存在。", field="username")

                existing = accounts[idx]
                updated_acct = replace(existing, enabled=target_enabled)
                updated_list = list(accounts)
                updated_list[idx] = updated_acct
                self._account_repo.save_all(updated_list)
                self._sync_ccd_if_applicable(updated_list, subnet, has_applied)
            except (PermissionError, AccountStoreError, EnvironmentCheckError, OSError) as exc:
                self._raise_if_non_admin_locked(exc)
                raise

        warning = (
            self._try_kick_if_running(uname, action_desc=f"账号 {uname} 已禁用")
            if not target_enabled
            else ""
        )
        return MutationResult(warning=warning)

    def clear_account_fixed_ip(self, username: str) -> Account:
        uname = validate_username(username)
        subnet, _push_routes, has_applied = self._active_network_context_for_accounts()

        with self._lock:
            try:
                accounts = self._account_repo.list_all()
                idx = next(
                    (i for i, a in enumerate(accounts) if a.username == uname),
                    None,
                )
                if idx is None:
                    raise ValidationError(f"账号 {uname} 不存在。", field="username")

                existing = accounts[idx]
                updated_acct = replace(existing, fixed_ip="")
                updated_list = list(accounts)
                updated_list[idx] = updated_acct
                self._account_repo.save_all(updated_list)
                self._sync_ccd_if_applicable(updated_list, subnet, has_applied)
                return updated_acct
            except (PermissionError, AccountStoreError, EnvironmentCheckError, OSError) as exc:
                self._raise_if_non_admin_locked(exc)
                raise

    def delete_account(self, username: str) -> MutationResult:
        uname = validate_username(username)
        subnet, _push_routes, has_applied = self._active_network_context_for_accounts()

        with self._lock:
            try:
                accounts = self._account_repo.list_all()
                if not any(a.username == uname for a in accounts):
                    raise ValidationError(f"账号 {uname} 不存在。", field="username")

                remaining = [a for a in accounts if a.username != uname]
                self._account_repo.save_all(remaining)
                self._sync_ccd_if_applicable(remaining, subnet, has_applied)
            except (PermissionError, AccountStoreError, EnvironmentCheckError, OSError) as exc:
                self._raise_if_non_admin_locked(exc)
                raise

        warning = self._try_kick_if_running(uname, action_desc=f"账号 {uname} 已删除")
        return MutationResult(warning=warning)

    def poll_monitor(
        self,
        max_log_lines: int = 200,
    ) -> tuple[list[OnlineSession], str, str | None]:
        with self._lock:
            paths = self._paths

        log_text = (
            tail_text_lines(paths.server_log, max_lines=max_log_lines)
            if paths.server_log is not None
            else ""
        )

        svc_state = self._service_ctl.query_state()
        if svc_state != ServiceState.RUNNING:
            return [], log_text, f"{SERVICE_NAME} 当前未运行（{svc_state.value}）。"

        try:
            has_pw = paths.mgmt_pw_file.is_file() and not is_reparse_point(
                paths.mgmt_pw_file
            )
        except PermissionError:
            if not self._is_admin_fn():
                return (
                    [],
                    log_text,
                    "当前为普通权限，请以管理员身份重新启动以查看实时会话。",
                )
            return [], log_text, "无权读取管理接口认证文件 management.pw。"
        except (OSError, EnvironmentCheckError) as exc:
            return [], log_text, str(exc)

        if not has_pw:
            return [], log_text, "尚未生成管理接口认证文件 management.pw。"

        try:
            sessions = self._mgmt_client.read_online_sessions(paths.mgmt_pw_file)
            return sessions, log_text, None
        except (OvpnManagerError, OSError) as exc:
            return [], log_text, str(exc)

    def kick_session(self, cn: str) -> None:
        self._require_admin()
        with self._lock:
            pw_file = self._paths.mgmt_pw_file

        if self._service_ctl.query_state() != ServiceState.RUNNING:
            raise ManagementError(f"{SERVICE_NAME} 当前未运行，无法执行强制下线。")
        if not pw_file.is_file():
            raise ManagementError("未找到 management.pw，无法连接管理接口。")

        self._mgmt_client.kick_client(cn, pw_file)


def create_app_services(
    data_dir: Path | None = None,
    openvpn_dir: Path | None = None,
) -> AppServices:
    app_root = default_app_dir()
    resolved_data = (
        Path(os.path.abspath(data_dir))
        if data_dir is not None and str(data_dir).strip()
        else Path(os.path.abspath(app_root / "data"))
    )

    is_adm = is_process_admin()
    runner = ProcessRunner()
    acl = WindowsIcaclsAdapter(runner=runner)
    settings_repo = SettingsRepository(resolved_data / "settings.json", acl=acl)
    try:
        settings, _ = settings_repo.load_or_quarantine(
            resolved_data / "backup",
            lock_backup_dir=is_adm,
            is_admin=is_adm,
        )
    except (PermissionError, EnvironmentCheckError) as exc:
        if not is_adm and _is_permission_denied(exc):
            settings = GuiSettings()
        else:
            raise

    chosen_ovpn: Path | None = None
    if openvpn_dir is not None and str(openvpn_dir).strip():
        chosen_ovpn = Path(os.path.abspath(openvpn_dir))
    elif settings.openvpn_dir:
        stored = Path(os.path.abspath(settings.openvpn_dir))
        if _safe_is_regular_file(stored / "bin" / "openvpn.exe"):
            chosen_ovpn = stored

    paths = resolve_runtime_paths(
        data_dir=resolved_data,
        openvpn_dir=chosen_ovpn,
        app_dir=app_root,
        auto_detect_openvpn=(chosen_ovpn is None),
    )
    return AppServices(
        paths=paths,
        settings_repo=settings_repo,
        initial_settings=settings,
        acl=acl,
        runner=runner,
        auto_detect_openvpn=True,
    )


__all__ = [
    "AppServices",
    "create_app_services",
]
