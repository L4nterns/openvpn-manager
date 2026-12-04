from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from enum import Enum
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Literal

from ovpn_manager import (
    DEFAULT_AUTH_TOKEN_SECONDS,
    DEFAULT_MAX_CLIENTS,
    DEFAULT_MSSFIX,
    DEFAULT_PROFILE_NAME,
    STATIC_HOST_MAX,
    STATIC_HOST_MIN,
)

Proto = Literal["udp", "tcp"]


class ServiceState(str, Enum):
    RUNNING = "RUNNING"
    STOPPED = "STOPPED"
    START_PENDING = "START_PENDING"
    STOP_PENDING = "STOP_PENDING"
    PAUSED = "PAUSED"
    NOT_INSTALLED = "NOT_INSTALLED"
    UNKNOWN = "UNKNOWN"


class DriftFlag(str, Enum):
    UNCONFIGURED = "UNCONFIGURED"
    PKI_MISSING = "PKI_MISSING"
    PKI_MISMATCH = "PKI_MISMATCH"
    PATH_MISMATCH = "PATH_MISMATCH"
    CONFLICTING_OVPN = "CONFLICTING_OVPN"
    USER_PROFILE_DIR = "USER_PROFILE_DIR"
    IROUTE_UNAPPLIED = "IROUTE_UNAPPLIED"


class SubnetChangeStrategy(str, Enum):
    ABORT = "abort"
    REMAP_OFFSET = "remap_offset"
    CLEAR_CONFLICTS = "clear"


@dataclass(frozen=True, slots=True)
class RuntimePaths:
    app_dir: Path
    data_dir: Path
    openvpn_dir: Path | None = None
    bin_dir: Path | None = None
    config_dir: Path | None = None
    log_dir: Path | None = None
    openvpn_exe: Path | None = None
    openssl_exe: Path | None = None
    under_user_profile: bool = False
    has_reparse_point: bool = False

    @property
    def pki_dir(self) -> Path:
        return self.data_dir / "pki"

    @property
    def backup_dir(self) -> Path:
        return self.data_dir / "backup"

    @property
    def tmp_dir(self) -> Path:
        return self.data_dir / "tmp"

    @property
    def users_csv(self) -> Path:
        return self.data_dir / "users.csv"

    @property
    def mgmt_pw_file(self) -> Path:
        return self.data_dir / "management.pw"

    @property
    def auth_exe(self) -> Path:
        return self.data_dir / "auth.exe"

    @property
    def settings_file(self) -> Path:
        return self.data_dir / "settings.json"

    @property
    def server_ovpn(self) -> Path | None:
        return self.config_dir / "server.ovpn" if self.config_dir is not None else None

    @property
    def ccd_dir(self) -> Path | None:
        return self.config_dir / "ccd" if self.config_dir is not None else None

    @property
    def server_log(self) -> Path | None:
        return self.log_dir / "server.log" if self.log_dir is not None else None

    @property
    def status_log(self) -> Path | None:
        return self.log_dir / "openvpn-status.log" if self.log_dir is not None else None


@dataclass(frozen=True, slots=True)
class ServerNetworkConfig:
    port: int = 1194
    proto: Proto = "udp"
    subnet: IPv4Network = IPv4Network("10.8.0.0/24")
    client_to_client: bool = False
    bind_ip: str = ""
    push_routes: tuple[IPv4Network, ...] = ()
    redirect_gateway: bool = False
    dns_servers: tuple[str, ...] = ()
    dns_domain: str = ""
    duplicate_cn: bool = False
    mssfix: int = DEFAULT_MSSFIX
    max_clients: int = DEFAULT_MAX_CLIENTS
    auth_token_seconds: int = DEFAULT_AUTH_TOKEN_SECONDS
    log_verb: int = 3

    def __post_init__(self) -> None:
        if not isinstance(self.push_routes, tuple):
            object.__setattr__(self, "push_routes", tuple(self.push_routes))
        if not isinstance(self.dns_servers, tuple):
            object.__setattr__(self, "dns_servers", tuple(self.dns_servers))
        if self.proto == "tcp" and self.mssfix != 0:
            object.__setattr__(self, "mssfix", 0)

    @property
    def _static_end_offset(self) -> int:
        if self.subnet.prefixlen == 24:
            return STATIC_HOST_MAX
        return min(max(STATIC_HOST_MAX, self.subnet.num_addresses // 4 - 1), 4095)

    @property
    def gateway_ip(self) -> IPv4Address:
        return self.subnet.network_address + 1

    @property
    def static_min_ip(self) -> IPv4Address:
        return self.subnet.network_address + STATIC_HOST_MIN

    @property
    def static_max_ip(self) -> IPv4Address:
        return self.subnet.network_address + self._static_end_offset

    @property
    def pool_min_ip(self) -> IPv4Address:
        return self.subnet.network_address + (self._static_end_offset + 1)

    @property
    def pool_max_ip(self) -> IPv4Address:
        return self.subnet.network_address + (self.subnet.num_addresses - 2)

    @property
    def static_range_bounds(self) -> tuple[IPv4Address, IPv4Address]:
        return (self.static_min_ip, self.static_max_ip)

    @property
    def dynamic_range_bounds(self) -> tuple[IPv4Address, IPv4Address]:
        return (self.pool_min_ip, self.pool_max_ip)

    @property
    def static_range_text(self) -> str:
        return f"{self.static_min_ip} – {self.static_max_ip}"

    @property
    def dynamic_range_text(self) -> str:
        return f"{self.pool_min_ip} – {self.pool_max_ip}"

    @property
    def total_capacity(self) -> int:
        return max(0, self.subnet.num_addresses - 3)


@dataclass(frozen=True, slots=True)
class ParsedServerConfig:
    network: ServerNetworkConfig
    auth_exe: str = ""
    mgmt_host: str = ""
    mgmt_port: int | None = None
    mgmt_pw: str = ""
    ccd_dir: str = ""
    tmp_dir: str = ""
    ca_crt: str = ""
    server_crt: str = ""
    server_key: str = ""
    ta_key: str = ""
    status_log: str = ""
    server_log: str = ""
    applied_iroutes: tuple[IPv4Network, ...] = ()


@dataclass(frozen=True, slots=True)
class GuiSettings:
    openvpn_dir: str = ""
    public_host: str = ""
    profile_name: str = DEFAULT_PROFILE_NAME


@dataclass(frozen=True, slots=True)
class Account:
    username: str
    password_hash: str
    enabled: bool
    fixed_ip: str = ""
    expires_at: str = ""
    iroutes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.iroutes, tuple):
            object.__setattr__(self, "iroutes", tuple(self.iroutes))

    def is_expired(self, today: date | None = None) -> bool:
        if not self.expires_at:
            return False
        ref = today or date.today()
        return ref > date.fromisoformat(self.expires_at)


@dataclass(frozen=True, slots=True)
class SubnetConflict:
    username: str
    old_ip: str
    remapped_ip: str


@dataclass(frozen=True, slots=True)
class CertSummary:
    present: bool
    valid: bool
    ca_subject: str = ""
    ca_not_after: str = ""
    ca_days_left: int = -1
    server_subject: str = ""
    server_not_before: str = ""
    server_not_after: str = ""
    server_days_left: int = -1
    detail: str = ""


@dataclass(frozen=True, slots=True)
class OnlineSession:
    cn: str
    real_addr: str
    virtual_ip: str
    bytes_rx: int
    bytes_tx: int
    connected_since: str


@dataclass(frozen=True, slots=True)
class HealthSnapshot:
    is_admin: bool
    paths: RuntimePaths
    settings: GuiSettings
    service_state: ServiceState
    applied_config: ServerNetworkConfig | None
    port_listening: bool
    mgmt_listening: bool
    cert: CertSummary
    drift_flags: frozenset[DriftFlag] = frozenset()
    conflicting_ovpn_files: tuple[str, ...] = ()
    ipv4_forwarding_enabled: bool = False


@dataclass(frozen=True, slots=True)
class MutationResult:
    warning: str = ""


__all__ = [
    "Account",
    "CertSummary",
    "DriftFlag",
    "GuiSettings",
    "HealthSnapshot",
    "MutationResult",
    "OnlineSession",
    "ParsedServerConfig",
    "Proto",
    "RuntimePaths",
    "ServerNetworkConfig",
    "ServiceState",
    "SubnetChangeStrategy",
    "SubnetConflict",
]
