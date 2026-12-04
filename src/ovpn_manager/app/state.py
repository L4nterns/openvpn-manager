from __future__ import annotations

from ipaddress import IPv4Network
import os
from pathlib import Path
import stat

from ovpn_manager import MGMT_HOST, MGMT_PORT
from ovpn_manager.domain.config_codec import parse_applied_server_config
from ovpn_manager.domain.errors import OvpnManagerError
from ovpn_manager.domain.models import (
    DriftFlag,
    GuiSettings,
    HealthSnapshot,
    ParsedServerConfig,
    RuntimePaths,
    ServerNetworkConfig,
)
from ovpn_manager.infra.fs import is_reparse_point
from ovpn_manager.infra.pki_store import PkiStore
from ovpn_manager.infra.repositories import AccountRepository
from ovpn_manager.infra.service_ctl import ServiceController
from ovpn_manager.infra.win_env import is_ipv4_forwarding_enabled


def _norm_path(raw: str | Path | None) -> str:
    if raw is None:
        return ""
    s = str(raw).strip()
    if not s:
        return ""
    return os.path.normcase(os.path.abspath(s))


def find_conflicting_ovpn_files(config_dir: Path | None) -> tuple[str, ...]:
    if config_dir is None:
        return ()
    try:
        if not config_dir.is_dir() or is_reparse_point(config_dir):
            return ()
    except (OSError, OvpnManagerError):
        return ()

    conflicts: list[str] = []
    try:
        with os.scandir(config_dir) as it:
            for entry in it:
                name = entry.name
                if name.lower() == "server.ovpn":
                    continue
                if name.lower().endswith(".ovpn"):
                    conflicts.append(name)
    except OSError:
        return ()

    return tuple(sorted(conflicts, key=str.lower))


def has_server_path_mismatch(
    parsed: ParsedServerConfig,
    paths: RuntimePaths,
    *,
    mgmt_port: int = MGMT_PORT,
) -> bool:
    if (
        paths.config_dir is None
        or paths.ccd_dir is None
        or paths.server_log is None
        or paths.status_log is None
    ):
        return True

    expected_pairs: tuple[tuple[str, Path], ...] = (
        (parsed.auth_exe, paths.auth_exe),
        (parsed.mgmt_pw, paths.mgmt_pw_file),
        (parsed.ccd_dir, paths.ccd_dir),
        (parsed.tmp_dir, paths.tmp_dir),
        (parsed.ca_crt, paths.config_dir / "ca.crt"),
        (parsed.server_crt, paths.config_dir / "server.crt"),
        (parsed.server_key, paths.config_dir / "server.key"),
        (parsed.ta_key, paths.config_dir / "ta.key"),
        (parsed.status_log, paths.status_log),
        (parsed.server_log, paths.server_log),
    )
    for actual_raw, expected_path in expected_pairs:
        if not actual_raw or _norm_path(actual_raw) != _norm_path(expected_path):
            return True

    if parsed.mgmt_host != MGMT_HOST or parsed.mgmt_port != mgmt_port:
        return True

    return False


def _is_access_denied(exc: BaseException) -> bool:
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


def has_missing_runtime_artifacts(
    paths: RuntimePaths,
    *,
    is_admin: bool,
) -> bool:
    try:
        with os.scandir(paths.data_dir) as it:
            entries = {entry.name.lower(): entry for entry in it}
    except FileNotFoundError:
        return True
    except OSError as exc:
        if not is_admin and _is_access_denied(exc):
            return False
        return True

    for fname in ("auth.exe", "management.pw", "users.csv"):
        entry = entries.get(fname)
        if entry is None:
            return True
        try:
            if not entry.is_file(follow_symlinks=False) or is_reparse_point(Path(entry.path)):
                return True
        except (OSError, OvpnManagerError) as exc:
            if not is_admin and _is_access_denied(exc):
                continue
            return True

    tmp_entry = entries.get("tmp")
    if tmp_entry is None:
        return True
    try:
        if not tmp_entry.is_dir(follow_symlinks=False) or is_reparse_point(Path(tmp_entry.path)):
            return True
    except (OSError, OvpnManagerError) as exc:
        if not is_admin and _is_access_denied(exc):
            pass
        else:
            return True

    if paths.ccd_dir is None:
        return True
    try:
        ccd_stat = os.stat(paths.ccd_dir)
        if not stat.S_ISDIR(ccd_stat.st_mode) or is_reparse_point(paths.ccd_dir):
            return True
    except FileNotFoundError:
        return True
    except (OSError, OvpnManagerError) as exc:
        if not is_admin and _is_access_denied(exc):
            return False
        return True

    return False


def read_applied_server_config_if_present(
    paths: RuntimePaths,
) -> ParsedServerConfig | None:
    if paths.server_ovpn is None:
        return None
    try:
        if not paths.server_ovpn.is_file() or is_reparse_point(paths.server_ovpn):
            return None
        text = paths.server_ovpn.read_text(encoding="utf-8-sig", errors="strict")
    except (OSError, UnicodeDecodeError, OvpnManagerError):
        return None

    try:
        return parse_applied_server_config(text)
    except OvpnManagerError:
        return None


def build_health_snapshot(
    *,
    is_admin: bool,
    paths: RuntimePaths,
    settings: GuiSettings,
    service_ctl: ServiceController,
    pki_store: PkiStore,
    mgmt_port: int = MGMT_PORT,
    account_repo: AccountRepository | None = None,
) -> HealthSnapshot:
    drift: set[DriftFlag] = set()

    if paths.under_user_profile:
        drift.add(DriftFlag.USER_PROFILE_DIR)

    conflicting_ovpn = find_conflicting_ovpn_files(paths.config_dir)
    if conflicting_ovpn:
        drift.add(DriftFlag.CONFLICTING_OVPN)

    cert = pki_store.inspect_certificates(paths)
    if not cert.present:
        drift.add(DriftFlag.PKI_MISSING)
    elif not cert.valid:
        drift.add(DriftFlag.PKI_MISMATCH)

    applied_config: ServerNetworkConfig | None = None
    parsed: ParsedServerConfig | None = None
    ovpn_present = False
    if paths.server_ovpn is not None:
        try:
            ovpn_present = paths.server_ovpn.is_file() and not is_reparse_point(
                paths.server_ovpn
            )
        except (OSError, OvpnManagerError):
            ovpn_present = False

    if not ovpn_present or paths.server_ovpn is None:
        drift.add(DriftFlag.UNCONFIGURED)
    else:
        try:
            raw_ovpn = paths.server_ovpn.read_text(encoding="utf-8-sig", errors="strict")
            parsed = parse_applied_server_config(raw_ovpn)
        except (OSError, UnicodeDecodeError, OvpnManagerError):
            drift.add(DriftFlag.UNCONFIGURED)
        else:
            applied_config = parsed.network
            if has_server_path_mismatch(parsed, paths, mgmt_port=mgmt_port):
                drift.add(DriftFlag.PATH_MISMATCH)

            if has_missing_runtime_artifacts(paths, is_admin=is_admin):
                drift.add(DriftFlag.UNCONFIGURED)

            if cert.present:
                proj_present, proj_matching, _ = pki_store.check_config_projection(paths)
                if not proj_present:
                    drift.add(DriftFlag.PKI_MISSING)
                elif not proj_matching:
                    drift.add(DriftFlag.PKI_MISMATCH)

            if DriftFlag.UNCONFIGURED not in drift:
                repo = account_repo or AccountRepository(paths.users_csv)
                try:
                    accounts = repo.list_all()
                except (PermissionError, OvpnManagerError, OSError):
                    accounts = None

                if accounts is not None:
                    desired_iroutes: set[IPv4Network] = set()
                    for acct in accounts:
                        for raw_ir in acct.iroutes:
                            try:
                                desired_iroutes.add(IPv4Network(raw_ir, strict=True))
                            except ValueError:
                                continue
                    if desired_iroutes != set(parsed.applied_iroutes):
                        drift.add(DriftFlag.IROUTE_UNAPPLIED)

    service_state = service_ctl.query_state()
    port_listening = (
        service_ctl.is_port_listening(
            applied_config.port,
            applied_config.proto,
            expected_exe=paths.openvpn_exe,
        )
        if applied_config is not None
        else False
    )
    mgmt_listening = service_ctl.is_port_listening(
        mgmt_port,
        "tcp",
        expected_exe=paths.openvpn_exe,
    )

    return HealthSnapshot(
        is_admin=is_admin,
        paths=paths,
        settings=settings,
        service_state=service_state,
        applied_config=applied_config,
        port_listening=port_listening,
        mgmt_listening=mgmt_listening,
        cert=cert,
        drift_flags=frozenset(drift),
        conflicting_ovpn_files=conflicting_ovpn,
        ipv4_forwarding_enabled=is_ipv4_forwarding_enabled(),
    )


__all__ = [
    "build_health_snapshot",
    "find_conflicting_ovpn_files",
    "has_missing_runtime_artifacts",
    "has_server_path_mismatch",
    "read_applied_server_config_if_present",
]
