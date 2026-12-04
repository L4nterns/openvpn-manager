from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
import os
from pathlib import Path
import secrets
import shutil

from ovpn_manager.domain.errors import EnvironmentCheckError, PkiError
from ovpn_manager.domain.models import CertSummary, RuntimePaths
from ovpn_manager.infra.acl import AclAdapter, WindowsIcaclsAdapter
from ovpn_manager.infra.fs import (
    atomic_copy_file,
    atomic_write_text,
    backup_item,
    check_not_reparse_point,
    ensure_safe_dir,
    is_reparse_point,
    sha256_file,
)
from ovpn_manager.infra.process import ProcessRunner
from ovpn_manager.infra.win_env import is_process_admin

PROTECTED_PKI_DETAIL = "数据目录已启用管理员访问保护，请以管理员身份运行以查看证书状态。"
ORPHAN_PROJECTED_PKI_DETAIL = (
    "data\\pki 尚未初始化（检测到 config-auto 存在旧证书残留，点击初始化可自动备份并覆盖）。"
)

PKI_SOURCE_FILES: tuple[str, ...] = (
    "ca.key",
    "ca.crt",
    "server.key",
    "server.crt",
    "ta.key",
)
PROJECTED_CONFIG_FILES: tuple[str, ...] = (
    "ca.crt",
    "server.crt",
    "server.key",
    "ta.key",
)

_MINIMAL_OPENSSL_CNF = """\
[ req ]
prompt = no
distinguished_name = req_dn

[ req_dn ]
CN = OpenVPN
"""

_SERVER_X509_EXT = """\
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = DNS:server
"""

_OPENSSL_MONTHS: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}


def _random_serial_hex() -> str:
    # RFC 5280 §4.1.2.2：序列号为最高位非 1 的正整数（127-bit 随机正数，保证 >= 2^64）
    serial = secrets.randbits(127) | (1 << 64)
    return f"0x{serial:032x}"


def parse_openssl_utc_date(raw: str) -> datetime | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    parts = cleaned.split()
    # 标准 OpenSSL ASN1_TIME_print 格式：'Dec  4 03:10:00 2026 GMT'
    if len(parts) >= 4 and parts[0] in _OPENSSL_MONTHS:
        try:
            month = _OPENSSL_MONTHS[parts[0]]
            day = int(parts[1])
            hh, mm, ss = (int(x) for x in parts[2].split(":"))
            year = int(parts[3])
            return datetime(year, month, day, hh, mm, ss, tzinfo=timezone.utc)
        except (ValueError, IndexError):
            return None

    # 兼容 ISO 8601 格式兜底
    try:
        iso = cleaned.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _format_utc(dt: datetime | None, fallback: str = "") -> str:
    if dt is None:
        return fallback
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _is_access_denied_error(exc: BaseException) -> bool:
    cur: BaseException | None = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, PermissionError):
            return True
        if isinstance(cur, OSError) and getattr(cur, "winerror", None) == 5:
            return True
        cur = cur.__cause__ or cur.__context__
    msg = str(exc)
    msg_lower = msg.lower()
    return "permission denied" in msg_lower or "拒绝访问" in msg


class PkiStore:
    """管理 ECDSA P-256 PKI 与 tls-crypt 密钥的事务化生成、续签、核验与同步投影。"""

    def __init__(
        self,
        acl: AclAdapter | None = None,
        runner: ProcessRunner | None = None,
        is_admin_fn: Callable[[], bool] | None = None,
    ) -> None:
        self._acl = acl or WindowsIcaclsAdapter()
        self._runner = runner or ProcessRunner()
        self._is_admin_fn = is_admin_fn or is_process_admin

    @staticmethod
    def has_projected_config_files(paths: RuntimePaths) -> bool:
        if paths.config_dir is None:
            return False
        for name in PROJECTED_CONFIG_FILES:
            candidate = paths.config_dir / name
            try:
                if candidate.exists() or is_reparse_point(candidate):
                    return True
            except (OSError, EnvironmentCheckError):
                continue
        projected_lower = {name.lower() for name in PROJECTED_CONFIG_FILES}
        try:
            with os.scandir(paths.config_dir) as it:
                for entry in it:
                    if entry.name.lower() in projected_lower:
                        return True
        except OSError:
            pass
        return False

    @staticmethod
    def has_any_pki_files(paths: RuntimePaths) -> bool:
        for name in PKI_SOURCE_FILES:
            candidate = paths.pki_dir / name
            try:
                if candidate.exists() or is_reparse_point(candidate):
                    return True
            except (OSError, EnvironmentCheckError):
                continue
        return PkiStore.has_projected_config_files(paths)

    def _extract_cert_fields(
        self,
        openssl_exe: Path,
        cert_path: Path,
    ) -> tuple[str, datetime | None, datetime | None, str, str]:
        check_not_reparse_point(cert_path)
        res = self._runner.run_checked(
            [
                openssl_exe,
                "x509",
                "-in",
                cert_path,
                "-noout",
                "-subject",
                "-dates",
                "-nameopt",
                "RFC2253",
            ],
            action=f"读取证书元数据 {cert_path.name}",
            error_cls=PkiError,
            encoding="utf-8",
            timeout=30.0,
        )
        subject = ""
        raw_before = ""
        raw_after = ""
        for raw_line in res.stdout.splitlines():
            line = raw_line.strip()
            if line.startswith("subject="):
                subject = line[len("subject=") :].strip()
            elif line.startswith("notBefore="):
                raw_before = line[len("notBefore=") :].strip()
            elif line.startswith("notAfter="):
                raw_after = line[len("notAfter=") :].strip()

        dt_before = parse_openssl_utc_date(raw_before)
        dt_after = parse_openssl_utc_date(raw_after)
        return (
            subject,
            dt_before,
            dt_after,
            _format_utc(dt_before, raw_before),
            _format_utc(dt_after, raw_after),
        )

    def _extract_cert_pubkey(self, openssl_exe: Path, cert_path: Path) -> str:
        res = self._runner.run_checked(
            [openssl_exe, "x509", "-in", cert_path, "-noout", "-pubkey"],
            action=f"提取证书公钥 {cert_path.name}",
            error_cls=PkiError,
            encoding="utf-8",
            timeout=30.0,
        )
        return res.stdout.strip()

    def _extract_key_pubkey(self, openssl_exe: Path, key_path: Path) -> str:
        res = self._runner.run_checked(
            [openssl_exe, "pkey", "-in", key_path, "-pubout"],
            action=f"提取私钥对应公钥 {key_path.name}",
            error_cls=PkiError,
            encoding="utf-8",
            timeout=30.0,
        )
        return res.stdout.strip()

    def _verify_key_cert_pair_and_chain(
        self,
        openssl_exe: Path,
        *,
        ca_key: Path | None,
        ca_crt: Path,
        server_key: Path,
        server_crt: Path,
        ta_key: Path | None = None,
    ) -> None:
        ca_pub = self._extract_cert_pubkey(openssl_exe, ca_crt)
        if not ca_pub:
            raise PkiError("CA 证书公钥为空。")
        if ca_key is not None:
            ca_key_pub = self._extract_key_pubkey(openssl_exe, ca_key)
            if ca_pub != ca_key_pub:
                raise PkiError("CA 根证书（ca.crt）与 CA 私钥（ca.key）不匹配。")

        srv_pub = self._extract_cert_pubkey(openssl_exe, server_crt)
        srv_key_pub = self._extract_key_pubkey(openssl_exe, server_key)
        if not srv_pub or srv_pub != srv_key_pub:
            raise PkiError("服务端证书（server.crt）与服务端私钥（server.key）不匹配。")

        self._runner.run_checked(
            [
                openssl_exe,
                "verify",
                "-CAfile",
                ca_crt,
                "-purpose",
                "sslserver",
                server_crt,
            ],
            action="校验服务端证书签名链与用途扩展",
            error_cls=PkiError,
            encoding="utf-8",
            timeout=30.0,
        )

        if ta_key is not None:
            check_not_reparse_point(ta_key)
            try:
                ta_text = ta_key.read_text(encoding="utf-8", errors="strict")
            except (OSError, UnicodeDecodeError) as exc:
                raise PkiError(f"无法读取 tls-crypt 密钥 {ta_key.name}：{exc}") from exc
            if "-----BEGIN OpenVPN Static key V1-----" not in ta_text:
                raise PkiError("ta.key 不是有效的 OpenVPN Static key V1 格式。")

    def inspect_certificates(self, paths: RuntimePaths) -> CertSummary:
        pki_dir = paths.pki_dir
        try:
            for check_dir in (paths.data_dir, pki_dir):
                with os.scandir(check_dir) as _it:
                    next(_it, None)
            existing = [
                name
                for name in PKI_SOURCE_FILES
                if (pki_dir / name).is_file() and not is_reparse_point(pki_dir / name)
            ]
        except FileNotFoundError:
            existing = []
        except OvpnErrorOrOs as exc:
            if not self._is_admin_fn() and _is_access_denied_error(exc):
                return CertSummary(
                    present=False,
                    valid=False,
                    detail=PROTECTED_PKI_DETAIL,
                )
            return CertSummary(
                present=False,
                valid=False,
                detail=str(exc),
            )

        if not existing:
            if self.has_projected_config_files(paths):
                return CertSummary(
                    present=False,
                    valid=False,
                    detail=ORPHAN_PROJECTED_PKI_DETAIL,
                )
            return CertSummary(
                present=False,
                valid=False,
                detail="尚未初始化 PKI 证书与密钥。",
            )

        missing = [name for name in PKI_SOURCE_FILES if name not in existing]
        if missing:
            return CertSummary(
                present=True,
                valid=False,
                detail=f"data/pki 缺少关键文件：{', '.join(missing)}。",
            )

        if paths.openssl_exe is None or not paths.openssl_exe.is_file():
            return CertSummary(
                present=True,
                valid=False,
                detail="未找到 OpenVPN 自带的 openssl.exe，无法校验 PKI 证书状态。",
            )

        try:
            ca_subj, _, ca_after_dt, _, ca_after_str = self._extract_cert_fields(
                paths.openssl_exe, pki_dir / "ca.crt"
            )
            srv_subj, _, srv_after_dt, srv_before_str, srv_after_str = (
                self._extract_cert_fields(paths.openssl_exe, pki_dir / "server.crt")
            )
        except OvpnErrorOrOs as exc:
            if not self._is_admin_fn() and _is_access_denied_error(exc):
                return CertSummary(
                    present=False,
                    valid=False,
                    detail=PROTECTED_PKI_DETAIL,
                )
            return CertSummary(present=True, valid=False, detail=str(exc))

        now_utc = datetime.now(timezone.utc)
        ca_days = (ca_after_dt - now_utc).days if ca_after_dt is not None else -1
        srv_days = (srv_after_dt - now_utc).days if srv_after_dt is not None else -1

        try:
            self._verify_key_cert_pair_and_chain(
                paths.openssl_exe,
                ca_key=pki_dir / "ca.key",
                ca_crt=pki_dir / "ca.crt",
                server_key=pki_dir / "server.key",
                server_crt=pki_dir / "server.crt",
                ta_key=pki_dir / "ta.key",
            )
        except OvpnErrorOrOs as exc:
            if not self._is_admin_fn() and _is_access_denied_error(exc):
                return CertSummary(
                    present=False,
                    valid=False,
                    detail=PROTECTED_PKI_DETAIL,
                )
            return CertSummary(
                present=True,
                valid=False,
                ca_subject=ca_subj,
                ca_not_after=ca_after_str,
                ca_days_left=ca_days,
                server_subject=srv_subj,
                server_not_before=srv_before_str,
                server_not_after=srv_after_str,
                server_days_left=srv_days,
                detail=str(exc),
            )

        if ca_after_dt is None or srv_after_dt is None:
            return CertSummary(
                present=True,
                valid=False,
                ca_subject=ca_subj,
                ca_not_after=ca_after_str,
                ca_days_left=ca_days,
                server_subject=srv_subj,
                server_not_before=srv_before_str,
                server_not_after=srv_after_str,
                server_days_left=srv_days,
                detail="无法解析证书到期时间。",
            )

        if now_utc >= ca_after_dt or now_utc >= srv_after_dt:
            return CertSummary(
                present=True,
                valid=False,
                ca_subject=ca_subj,
                ca_not_after=ca_after_str,
                ca_days_left=ca_days,
                server_subject=srv_subj,
                server_not_before=srv_before_str,
                server_not_after=srv_after_str,
                server_days_left=srv_days,
                detail="证书已过期，请立即续签或重新初始化。",
            )

        return CertSummary(
            present=True,
            valid=True,
            ca_subject=ca_subj,
            ca_not_after=ca_after_str,
            ca_days_left=ca_days,
            server_subject=srv_subj,
            server_not_before=srv_before_str,
            server_not_after=srv_after_str,
            server_days_left=srv_days,
            detail="PKI 证书链与密钥配对校验正常。",
        )

    def verify_source_pki(self, paths: RuntimePaths) -> CertSummary:
        summary = self.inspect_certificates(paths)
        if not summary.present:
            raise PkiError("尚未初始化 PKI 证书与密钥，请先执行初始化。")
        if not summary.valid:
            raise PkiError(f"PKI 校验未通过：{summary.detail}")
        return summary

    def check_config_projection(self, paths: RuntimePaths) -> tuple[bool, bool, str]:
        """返回 (projected_all_present, projected_all_matching, detail)。"""
        if paths.config_dir is None:
            return False, False, "未配置 OpenVPN config-auto 目录。"

        missing: list[str] = []
        mismatched: list[str] = []
        for name in PROJECTED_CONFIG_FILES:
            src = paths.pki_dir / name
            dst = paths.config_dir / name
            try:
                src_exists = src.is_file()
                dst_exists = dst.is_file()
            except OSError as exc:
                return False, False, str(exc)
            if not src_exists:
                missing.append(f"pki/{name}")
                continue
            if not dst_exists:
                missing.append(f"config-auto/{name}")
                continue
            try:
                if sha256_file(src) != sha256_file(dst):
                    mismatched.append(name)
            except (OSError, EnvironmentCheckError) as exc:
                return True, False, str(exc)

        if missing:
            return False, False, f"缺少证书投影文件：{', '.join(missing)}"
        if mismatched:
            return True, False, f"config-auto 与 data/pki 内容不一致：{', '.join(mismatched)}"
        return True, True, ""

    def project_to_config(self, paths: RuntimePaths) -> None:
        if paths.config_dir is None:
            raise EnvironmentCheckError("未找到 OpenVPN config-auto 目录，无法同步证书。")
        ensure_safe_dir(paths.config_dir)

        for pub_name in ("ca.crt", "server.crt"):
            atomic_copy_file(
                paths.pki_dir / pub_name,
                paths.config_dir / pub_name,
                pre_replace_hook=self._acl.grant_service_read,
            )

        for secret_name in ("server.key", "ta.key"):
            atomic_copy_file(
                paths.pki_dir / secret_name,
                paths.config_dir / secret_name,
                pre_replace_hook=lambda p: self._acl.restrict_secret_file(
                    p, service_read=True
                ),
            )

    @staticmethod
    def read_client_bundle_pems(paths: RuntimePaths) -> tuple[str, str]:
        ca_path = paths.pki_dir / "ca.crt"
        ta_path = paths.pki_dir / "ta.key"
        check_not_reparse_point(ca_path)
        check_not_reparse_point(ta_path)
        try:
            ca_pem = ca_path.read_text(encoding="utf-8", errors="strict")
            ta_pem = ta_path.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeDecodeError) as exc:
            raise PkiError(f"读取客户端证书材料失败：{exc}") from exc
        return ca_pem, ta_pem

    def _new_locked_staging_dir(self, pki_dir: Path, prefix: str) -> Path:
        ensure_safe_dir(pki_dir, pre_acl_hook=self._acl.lock_private_dir)
        staging = pki_dir / f".staging-{prefix}-{os.getpid()}-{secrets.token_hex(6)}"
        check_not_reparse_point(staging)
        os.makedirs(staging, exist_ok=False)
        self._acl.lock_private_dir(staging)
        return staging

    @staticmethod
    def _cleanup_staging_dir(staging: Path) -> None:
        try:
            if staging.exists() and not is_reparse_point(staging):
                shutil.rmtree(staging, ignore_errors=True)
        except OSError:
            pass

    def initialize(
        self,
        paths: RuntimePaths,
        *,
        log_cb: Callable[[str], None] | None = None,
    ) -> CertSummary:
        emit = log_cb or (lambda _msg: None)
        if paths.openssl_exe is None or not paths.openssl_exe.is_file():
            raise EnvironmentCheckError("未找到 OpenVPN 自带的 openssl.exe，无法初始化 PKI。")
        if paths.openvpn_exe is None or not paths.openvpn_exe.is_file():
            raise EnvironmentCheckError("未找到 openvpn.exe，无法生成 tls-crypt 密钥。")
        if paths.config_dir is None:
            raise EnvironmentCheckError("未找到 OpenVPN config-auto 目录。")

        ensure_safe_dir(paths.data_dir)
        staging = self._new_locked_staging_dir(paths.pki_dir, "init")
        try:
            openssl_cnf = staging / "openssl.cnf"
            ext_cnf = staging / "server_ext.cnf"
            atomic_write_text(openssl_cnf, _MINIMAL_OPENSSL_CNF, encoding="ascii")
            atomic_write_text(ext_cnf, _SERVER_X509_EXT, encoding="ascii")

            stage_ca_key = staging / "ca.key"
            stage_ca_crt = staging / "ca.crt"
            stage_srv_key = staging / "server.key"
            stage_srv_csr = staging / "server.csr"
            stage_srv_crt = staging / "server.crt"
            stage_ta_key = staging / "ta.key"
            ossl_env = {"OPENSSL_CONF": str(openssl_cnf)}

            steps: list[tuple[str, list[str | Path]]] = [
                (
                    "生成 ECDSA P-256 根证书私钥",
                    [
                        paths.openssl_exe,
                        "genpkey",
                        "-algorithm",
                        "EC",
                        "-pkeyopt",
                        "ec_paramgen_curve:P-256",
                        "-out",
                        stage_ca_key,
                    ],
                ),
                (
                    "签发 CA 根证书（3650 天，RFC 5280 扩展）",
                    [
                        paths.openssl_exe,
                        "req",
                        "-new",
                        "-x509",
                        "-days",
                        "3650",
                        "-sha256",
                        "-key",
                        stage_ca_key,
                        "-out",
                        stage_ca_crt,
                        "-subj",
                        "/CN=OpenVPN-CA",
                        "-set_serial",
                        _random_serial_hex(),
                        "-addext",
                        "basicConstraints=critical,CA:TRUE,pathlen:0",
                        "-addext",
                        "keyUsage=critical,keyCertSign,cRLSign",
                        "-addext",
                        "subjectKeyIdentifier=hash",
                    ],
                ),
                (
                    "生成 ECDSA P-256 服务端私钥",
                    [
                        paths.openssl_exe,
                        "genpkey",
                        "-algorithm",
                        "EC",
                        "-pkeyopt",
                        "ec_paramgen_curve:P-256",
                        "-out",
                        stage_srv_key,
                    ],
                ),
                (
                    "生成服务端证书签名请求（CSR）",
                    [
                        paths.openssl_exe,
                        "req",
                        "-new",
                        "-sha256",
                        "-key",
                        stage_srv_key,
                        "-out",
                        stage_srv_csr,
                        "-subj",
                        "/CN=server",
                    ],
                ),
                (
                    "签发服务端证书（825 天，SAN=DNS:server）",
                    [
                        paths.openssl_exe,
                        "x509",
                        "-req",
                        "-days",
                        "825",
                        "-sha256",
                        "-in",
                        stage_srv_csr,
                        "-CA",
                        stage_ca_crt,
                        "-CAkey",
                        stage_ca_key,
                        "-set_serial",
                        _random_serial_hex(),
                        "-out",
                        stage_srv_crt,
                        "-extfile",
                        ext_cnf,
                    ],
                ),
                (
                    "生成 tls-crypt 静态认证密钥",
                    [
                        paths.openvpn_exe,
                        "--genkey",
                        "secret",
                        stage_ta_key,
                    ],
                ),
            ]

            for label, cmd in steps:
                emit(f"正在{label}…")
                self._runner.run_checked(
                    cmd,
                    action=label,
                    error_cls=PkiError,
                    encoding="utf-8",
                    env_overrides=ossl_env,
                    timeout=120.0,
                )

            self._verify_key_cert_pair_and_chain(
                paths.openssl_exe,
                ca_key=stage_ca_key,
                ca_crt=stage_ca_crt,
                server_key=stage_srv_key,
                server_crt=stage_srv_crt,
                ta_key=stage_ta_key,
            )

            # 若存在旧证书材料，先锁定 backup_dir 再完整备份
            existing_pki = [
                paths.pki_dir / name
                for name in PKI_SOURCE_FILES
                if (paths.pki_dir / name).is_file()
            ]
            if existing_pki:
                ensure_safe_dir(paths.backup_dir, pre_acl_hook=self._acl.lock_private_dir)
                for old_file in existing_pki:
                    bak = backup_item(
                        old_file,
                        paths.backup_dir,
                        label=f"pki-{old_file.name}",
                        lock_backup_dir_hook=self._acl.lock_private_dir,
                    )
                    emit(f"已备份旧 PKI 文件 → {bak}")

            existing_cfg = [
                paths.config_dir / name
                for name in PROJECTED_CONFIG_FILES
                if (paths.config_dir / name).is_file()
            ]
            if existing_cfg:
                ensure_safe_dir(paths.backup_dir, pre_acl_hook=self._acl.lock_private_dir)
                for old_cfg in existing_cfg:
                    bak = backup_item(
                        old_cfg,
                        paths.backup_dir,
                        label=f"config-{old_cfg.name}",
                        lock_backup_dir_hook=self._acl.lock_private_dir,
                    )
                    emit(f"已备份旧运行目录证书 → {bak}")

            # 先原子写入唯一事实源 data/pki（私钥临时文件先锁 ACL）
            for secret_name in ("ca.key", "server.key", "ta.key"):
                atomic_copy_file(
                    staging / secret_name,
                    paths.pki_dir / secret_name,
                    pre_replace_hook=lambda p: self._acl.restrict_secret_file(
                        p, service_read=False
                    ),
                )
            for cert_name in ("ca.crt", "server.crt"):
                atomic_copy_file(
                    staging / cert_name,
                    paths.pki_dir / cert_name,
                )

            # 再投影同步至 config-auto
            self.project_to_config(paths)
            emit("PKI 证书与密钥初始化完成，已同步至运行配置目录。")
            return self.verify_source_pki(paths)
        finally:
            self._cleanup_staging_dir(staging)

    def renew_server_cert(
        self,
        paths: RuntimePaths,
        *,
        log_cb: Callable[[str], None] | None = None,
    ) -> CertSummary:
        emit = log_cb or (lambda _msg: None)
        if paths.openssl_exe is None or not paths.openssl_exe.is_file():
            raise EnvironmentCheckError("未找到 OpenVPN 自带的 openssl.exe，无法续签服务端证书。")
        if paths.config_dir is None:
            raise EnvironmentCheckError("未找到 OpenVPN config-auto 目录。")

        ca_key = paths.pki_dir / "ca.key"
        ca_crt = paths.pki_dir / "ca.crt"
        old_srv_key = paths.pki_dir / "server.key"
        old_srv_crt = paths.pki_dir / "server.crt"
        ta_key = paths.pki_dir / "ta.key"

        missing = [
            p.name
            for p in (ca_key, ca_crt, old_srv_key, old_srv_crt, ta_key)
            if not p.is_file()
        ]
        if missing:
            raise PkiError(
                f"data/pki 缺少续签必需的原始证书或密钥（{', '.join(missing)}），请使用初始化重建。"
            )

        # 续签前强制核验 CA 公私钥匹配，且若 config-auto 已部署 ca.crt 必须与 data/pki/ca.crt 一致
        ca_pub = self._extract_cert_pubkey(paths.openssl_exe, ca_crt)
        ca_key_pub = self._extract_key_pubkey(paths.openssl_exe, ca_key)
        if not ca_pub or ca_pub != ca_key_pub:
            raise PkiError("data/pki 中 CA 证书与 CA 私钥不匹配，已中止续签。")

        cfg_ca_crt = paths.config_dir / "ca.crt"
        if cfg_ca_crt.is_file() and sha256_file(cfg_ca_crt) != sha256_file(ca_crt):
            raise PkiError(
                "config-auto/ca.crt 与 data/pki/ca.crt 不一致，为防止客户端失联已中止续签；请先核查或重新应用配置。"
            )

        staging = self._new_locked_staging_dir(paths.pki_dir, "renew")
        try:
            openssl_cnf = staging / "openssl.cnf"
            ext_cnf = staging / "server_ext.cnf"
            atomic_write_text(openssl_cnf, _MINIMAL_OPENSSL_CNF, encoding="ascii")
            atomic_write_text(ext_cnf, _SERVER_X509_EXT, encoding="ascii")
            ossl_env = {"OPENSSL_CONF": str(openssl_cnf)}

            new_srv_key = staging / "server.key"
            new_srv_csr = staging / "server.csr"
            new_srv_crt = staging / "server.crt"

            emit("正在轮换生成新的 ECDSA P-256 服务端私钥…")
            self._runner.run_checked(
                [
                    paths.openssl_exe,
                    "genpkey",
                    "-algorithm",
                    "EC",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-out",
                    new_srv_key,
                ],
                action="生成新服务端私钥",
                error_cls=PkiError,
                encoding="utf-8",
                env_overrides=ossl_env,
                timeout=60.0,
            )

            emit("正在生成服务端证书签名请求…")
            self._runner.run_checked(
                [
                    paths.openssl_exe,
                    "req",
                    "-new",
                    "-sha256",
                    "-key",
                    new_srv_key,
                    "-out",
                    new_srv_csr,
                    "-subj",
                    "/CN=server",
                ],
                action="生成新服务端 CSR",
                error_cls=PkiError,
                encoding="utf-8",
                env_overrides=ossl_env,
                timeout=60.0,
            )

            emit("正在使用现有 CA 根证书签发新服务端证书（825 天）…")
            self._runner.run_checked(
                [
                    paths.openssl_exe,
                    "x509",
                    "-req",
                    "-days",
                    "825",
                    "-sha256",
                    "-in",
                    new_srv_csr,
                    "-CA",
                    ca_crt,
                    "-CAkey",
                    ca_key,
                    "-set_serial",
                    _random_serial_hex(),
                    "-out",
                    new_srv_crt,
                    "-extfile",
                    ext_cnf,
                ],
                action="续签服务端证书",
                error_cls=PkiError,
                encoding="utf-8",
                env_overrides=ossl_env,
                timeout=60.0,
            )

            self._verify_key_cert_pair_and_chain(
                paths.openssl_exe,
                ca_key=ca_key,
                ca_crt=ca_crt,
                server_key=new_srv_key,
                server_crt=new_srv_crt,
                ta_key=ta_key,
            )

            # 备份原服务端私钥与证书（失败必抛异常中止，绝不静默继续）
            try:
                bak_key = backup_item(
                    old_srv_key,
                    paths.backup_dir,
                    label="pki-server.key",
                    lock_backup_dir_hook=self._acl.lock_private_dir,
                )
                bak_crt = backup_item(
                    old_srv_crt,
                    paths.backup_dir,
                    label="pki-server.crt",
                    lock_backup_dir_hook=self._acl.lock_private_dir,
                )
            except OSError as exc:
                raise PkiError(f"备份原服务端证书或私钥失败，已中止续签：{exc}") from exc
            emit(f"已备份原服务端证书与私钥 → {bak_crt.parent}")

            # 严格顺序：先原子更新唯一事实源 data/pki，再投影同步至 config-auto
            try:
                atomic_copy_file(
                    new_srv_key,
                    old_srv_key,
                    pre_replace_hook=lambda p: self._acl.restrict_secret_file(
                        p, service_read=False
                    ),
                )
                atomic_copy_file(new_srv_crt, old_srv_crt)
                self.project_to_config(paths)
            except OSError as exc:
                raise PkiError(f"写入续签证书或同步运行目录失败：{exc}") from exc

            emit("服务端证书与私钥已完成续签并同步至运行配置目录。")
            return self.verify_source_pki(paths)
        finally:
            self._cleanup_staging_dir(staging)


OvpnErrorOrOs = (PkiError, EnvironmentCheckError, OSError)

__all__ = [
    "ORPHAN_PROJECTED_PKI_DETAIL",
    "PKI_SOURCE_FILES",
    "PROJECTED_CONFIG_FILES",
    "PROTECTED_PKI_DETAIL",
    "PkiStore",
    "parse_openssl_utc_date",
]
