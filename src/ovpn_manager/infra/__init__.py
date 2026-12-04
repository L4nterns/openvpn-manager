from __future__ import annotations

from ovpn_manager.infra.acl import (
    AclAdapter,
    NoOpAclAdapter,
    WindowsIcaclsAdapter,
)
from ovpn_manager.infra.fs import (
    atomic_copy_file,
    atomic_write_bytes,
    atomic_write_text,
    backup_item,
    check_not_reparse_point,
    ensure_safe_dir,
    is_reparse_point,
    read_log_since,
    replace_with_retry,
    sha256_file,
    tail_text_lines,
    tree_has_reparse_point,
)
from ovpn_manager.infra.mgmt_client import ManagementClient
from ovpn_manager.infra.pki_store import PkiStore, parse_openssl_utc_date
from ovpn_manager.infra.process import ProcessResult, ProcessRunner
from ovpn_manager.infra.repositories import (
     USERS_CSV_HEADER,
    AccountRepository,
    SettingsRepository,
)
from ovpn_manager.infra.service_ctl import ServiceController, Win32ServiceController
from ovpn_manager.infra.win32_net import (
    PortListener,
    get_process_image_path,
    list_port_listeners,
    query_service_status,
)
from ovpn_manager.infra.win_env import (
    AUTH_EXE_SHA256,
    current_user_sid,
    default_app_dir,
    detect_openvpn_dir,
    is_ipv4_forwarding_enabled,
    is_process_admin,
    is_under_user_profile,
    locate_bundled_auth_exe,
    relaunch_as_admin,
    resolve_runtime_paths,
)

__all__ = [
    "AUTH_EXE_SHA256",
    "AclAdapter",
    "AccountRepository",
    "ManagementClient",
    "NoOpAclAdapter",
    "PkiStore",
    "PortListener",
    "ProcessResult",
    "ProcessRunner",
    "ServiceController",
    "SettingsRepository",
    "USERS_CSV_HEADER",
    "Win32ServiceController",
    "WindowsIcaclsAdapter",
    "atomic_copy_file",
    "atomic_write_bytes",
    "atomic_write_text",
    "backup_item",
    "check_not_reparse_point",
    "current_user_sid",
    "default_app_dir",
    "detect_openvpn_dir",
    "ensure_safe_dir",
    "get_process_image_path",
    "is_ipv4_forwarding_enabled",
    "is_process_admin",
    "is_reparse_point",
    "is_under_user_profile",
    "list_port_listeners",
    "locate_bundled_auth_exe",
    "parse_openssl_utc_date",
    "query_service_status",
    "read_log_since",
    "relaunch_as_admin",
    "replace_with_retry",
    "resolve_runtime_paths",
    "sha256_file",
    "tail_text_lines",
    "tree_has_reparse_point",
]
