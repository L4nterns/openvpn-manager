from __future__ import annotations

import ast
from datetime import date
import io
from ipaddress import IPv4Network
from pathlib import Path
import shutil
import subprocess
import sys
import time
import tomllib
import zipfile

import pytest

from ovpn_manager import APP_NAME, APP_VERSION
import ovpn_manager.cli as cli_mod
from ovpn_manager.app.services import AppServices, create_app_services
from ovpn_manager.domain.config_codec import build_server_config
from ovpn_manager.domain.errors import (
    AccountStoreError,
    ConfigDriftError,
    EnvironmentCheckError,
    ManagementError,
    PkiError,
    ServiceControlError,
    ValidationError,
)
from ovpn_manager.domain.models import (
    Account,
    CertSummary,
    DriftFlag,
    OnlineSession,
    Proto,
    RuntimePaths,
    ServerNetworkConfig,
    ServiceState,
    SubnetChangeStrategy,
)
from ovpn_manager.domain.password import MIN_ITERATIONS, hash_password
import ovpn_manager.infra.acl as acl_mod
from ovpn_manager.infra.acl import NoOpAclAdapter, WindowsIcaclsAdapter
from ovpn_manager.infra.fs import atomic_copy_file, atomic_write_text
from ovpn_manager.infra.pki_store import (
    ORPHAN_PROJECTED_PKI_DETAIL,
    PKI_SOURCE_FILES,
    PROJECTED_CONFIG_FILES,
    PROTECTED_PKI_DETAIL,
    PkiStore,
)
from ovpn_manager.infra.process import ProcessResult, ProcessRunner
from ovpn_manager.infra.repositories import AccountRepository, SettingsRepository
from ovpn_manager.infra.win32_net import PortListener
from ovpn_manager.infra.win_env import current_user_sid, is_process_admin
import ovpn_manager.ui.tab_accounts as tab_accounts_mod
import ovpn_manager.ui.tab_deploy as tab_deploy_mod
from ovpn_manager.ui.main_window import MainWindow
from ovpn_manager.ui.theme import PALETTE

REPO_ROOT = Path(__file__).resolve().parents[1]


# --------------------------------------------------------------------------- #
# Test Doubles for Isolated Service & UI Orchestration
# --------------------------------------------------------------------------- #
class _RecordingAclAdapter(NoOpAclAdapter):
    def __init__(self, events: list[str]) -> None:
        self._events = events
        self.fail_on_lock_data_dir: Exception | None = None

    def grant_service_dir_traverse(self, path: Path) -> None:
        super().grant_service_dir_traverse(path)
        self._events.append("acl.grant_service_dir_traverse")

    def lock_data_dir(self, path: Path) -> None:
        super().lock_data_dir(path)
        self._events.append("acl.lock_data_dir")
        if self.fail_on_lock_data_dir is not None:
            raise self.fail_on_lock_data_dir

    def lock_service_rw_dir(self, path: Path) -> None:
        super().lock_service_rw_dir(path)
        self._events.append(f"acl.lock_service_rw_dir:{path.name}")

    def ensure_log_dir_access(self, log_dir: Path) -> None:
        super().ensure_log_dir_access(log_dir)
        self._events.append(f"acl.ensure_log_dir_access:{log_dir.name}")

    def restrict_service_rw_file(self, path: Path) -> None:
        super().restrict_service_rw_file(path)
        self._events.append(f"acl.restrict_service_rw_file:{path.name}")


class _FakeServiceController:
    def __init__(
        self,
        *,
        state: ServiceState = ServiceState.RUNNING,
        server_log: Path | None = None,
        events: list[str] | None = None,
    ) -> None:
        self.state = state
        self.server_log = server_log
        self.events = events if events is not None else []
        self.port_ready = True
        self.mgmt_ready = True

    def query_state(self) -> ServiceState:
        return self.state

    def ensure_auto_start(self) -> None:
        self.events.append("service.ensure_auto_start")

    def stop(self, *, timeout: float = 20.0) -> ServiceState:
        self.events.append("service.stop")
        self.state = ServiceState.STOPPED
        return self.state

    def start(self, *, timeout: float = 25.0) -> ServiceState:
        self.events.append("service.start")
        self.state = ServiceState.RUNNING
        if self.server_log is not None:
            self.server_log.parent.mkdir(parents=True, exist_ok=True)
            with open(self.server_log, "a", encoding="utf-8") as f:
                f.write("2026-12-04 03:30:00 Initialization Sequence Completed\n")
        return self.state

    def restart(
        self,
        *,
        stop_timeout: float = 20.0,
        start_timeout: float = 25.0,
    ) -> ServiceState:
        self.stop(timeout=stop_timeout)
        return self.start(timeout=start_timeout)

    def find_port_listeners(self, port: int, proto: Proto) -> list[PortListener]:
        return []

    def is_port_listening(
        self,
        port: int,
        proto: Proto,
        *,
        expected_exe: Path | None = None,
        strict_owner: bool = False,
    ) -> bool:
        if self.state != ServiceState.RUNNING:
            return False
        return self.port_ready if port != 17505 else self.mgmt_ready


class _FakeMgmtClient:
    def __init__(self, *, kick_error: Exception | None = None) -> None:
        self.kick_error = kick_error
        self.kicked: list[str] = []
        self.sessions: list[OnlineSession] = []

    def read_online_sessions(self, pw_file: Path) -> list[OnlineSession]:
        return list(self.sessions)

    def kick_client(self, cn: str, pw_file: Path) -> None:
        self.kicked.append(cn)
        if self.kick_error is not None:
            raise self.kick_error


class _FakePkiStore(PkiStore):
    FAKE_CA_PEM = "-----BEGIN CERTIFICATE-----\nFAKECA==\n-----END CERTIFICATE-----\n"
    FAKE_SRV_CRT = "-----BEGIN CERTIFICATE-----\nFAKESRV==\n-----END CERTIFICATE-----\n"
    FAKE_KEY = "-----BEGIN PRIVATE KEY-----\nFAKEKEY==\n-----END PRIVATE KEY-----\n"
    FAKE_TA = "-----BEGIN OpenVPN Static key V1-----\n001122\n-----END OpenVPN Static key V1-----\n"

    def __init__(self, acl: NoOpAclAdapter) -> None:
        super().__init__(acl=acl)

    def seed_pki(self, paths: RuntimePaths, *, project: bool = False) -> None:
        paths.pki_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(paths.pki_dir / "ca.key", self.FAKE_KEY)
        atomic_write_text(paths.pki_dir / "ca.crt", self.FAKE_CA_PEM)
        atomic_write_text(paths.pki_dir / "server.key", self.FAKE_KEY)
        atomic_write_text(paths.pki_dir / "server.crt", self.FAKE_SRV_CRT)
        atomic_write_text(paths.pki_dir / "ta.key", self.FAKE_TA)
        if project and paths.config_dir is not None:
            paths.config_dir.mkdir(parents=True, exist_ok=True)
            for name in PROJECTED_CONFIG_FILES:
                atomic_copy_file(paths.pki_dir / name, paths.config_dir / name)

    def inspect_certificates(self, paths: RuntimePaths) -> CertSummary:
        if not (paths.pki_dir / "ca.crt").is_file():
            return CertSummary(present=False, valid=False, detail="missing")
        return CertSummary(
            present=True,
            valid=True,
            ca_subject="CN=OpenVPN-CA",
            ca_not_after="2036-12-01 00:00:00 UTC",
            ca_days_left=3650,
            server_subject="CN=server",
            server_not_before="2026-12-04 00:00:00 UTC",
            server_not_after="2029-03-08 00:00:00 UTC",
            server_days_left=824,
            detail="OK",
        )


def _make_isolated_env(
    tmp_path: Path,
    *,
    svc_state: ServiceState = ServiceState.RUNNING,
    kick_error: Exception | None = None,
    allow_user_profile_dir: bool = True,
) -> tuple[AppServices, RuntimePaths, _FakeServiceController, _FakeMgmtClient, _FakePkiStore, list[str]]:
    events: list[str] = []
    app_dir = tmp_path / "app"
    data_dir = app_dir / "data"
    ovpn_dir = tmp_path / "openvpn"
    bin_dir = ovpn_dir / "bin"
    config_dir = ovpn_dir / "config-auto"
    log_dir = ovpn_dir / "log"
    for d in (app_dir, data_dir, bin_dir, config_dir, log_dir):
        d.mkdir(parents=True, exist_ok=True)

    ovpn_exe = bin_dir / "openvpn.exe"
    ossl_exe = bin_dir / "openssl.exe"
    ovpn_exe.write_bytes(b"MZ-fake-openvpn")
    ossl_exe.write_bytes(b"MZ-fake-openssl")

    fake_auth = tmp_path / "bundled_auth.exe"
    fake_auth.write_bytes(b"MZ-fake-bundled-auth")

    paths = RuntimePaths(
        app_dir=app_dir,
        data_dir=data_dir,
        openvpn_dir=ovpn_dir,
        bin_dir=bin_dir,
        config_dir=config_dir,
        log_dir=log_dir,
        openvpn_exe=ovpn_exe,
        openssl_exe=ossl_exe,
        under_user_profile=True,
        has_reparse_point=False,
    )
    acl = _RecordingAclAdapter(events)
    svc_ctl = _FakeServiceController(
        state=svc_state,
        server_log=paths.server_log,
        events=events,
    )
    mgmt = _FakeMgmtClient(kick_error=kick_error)
    pki = _FakePkiStore(acl=acl)
    settings_repo = SettingsRepository(paths.settings_file, acl=acl)
    account_repo = AccountRepository(paths.users_csv, acl=acl)

    services = AppServices(
        paths=paths,
        settings_repo=settings_repo,
        account_repo=account_repo,
        acl=acl,
        service_ctl=svc_ctl,
        mgmt_client=mgmt,  # type: ignore[arg-type]
        pki_store=pki,
        is_admin_fn=lambda: True,
        auth_exe_locator=lambda: fake_auth,
        mgmt_port=17505,
        auto_detect_openvpn=False,
        allow_user_profile_dir=allow_user_profile_dir,
    )
    return services, paths, svc_ctl, mgmt, pki, events


# --------------------------------------------------------------------------- #
# 1. AccountRepository Strict 6-Column Schema & CCD Fixed-IP / iroute Sync
# --------------------------------------------------------------------------- #
class TestAccountRepositoryAndCcd:
    CSV_HEADER_6 = "username,password_hash,enabled,fixed_ip,expires_at,iroutes"

    def test_six_column_schema_rejects_legacy_4col_bom_bad_cols_dates_iroutes_and_dups(
        self, tmp_path: Path
    ) -> None:
        csv_path = tmp_path / "users.csv"
        repo = AccountRepository(csv_path, acl=NoOpAclAdapter())
        valid_hash = hash_password("StrongPass#2026!", iterations=MIN_ITERATIONS)

        # Save & load clean roundtrip (UTF-8 without BOM, exact 6 columns)
        repo.save_all(
            [
                Account(
                    "alice",
                    valid_hash,
                    True,
                    "10.8.0.2",
                    "2027-12-31",
                    ("192.168.20.0/24", "10.50.0.0/16"),
                ),
                Account("bob", valid_hash, False, "", "", ()),
            ]
        )
        raw_bytes = csv_path.read_bytes()
        assert not raw_bytes.startswith(b"\xef\xbb\xbf")
        raw_text = raw_bytes.decode("utf-8")
        assert raw_text.splitlines()[0] == self.CSV_HEADER_6
        assert ";10.50.0.0/16" in raw_text

        loaded = repo.list_all()
        assert len(loaded) == 2
        assert loaded[0].username == "alice"
        assert loaded[0].fixed_ip == "10.8.0.2"
        assert loaded[0].expires_at == "2027-12-31"
        assert loaded[0].iroutes == ("192.168.20.0/24", "10.50.0.0/16")
        assert loaded[0].is_expired(date(2027, 12, 31)) is False
        assert loaded[0].is_expired(date(2028, 1, 1)) is True
        assert loaded[1].username == "bob" and loaded[1].enabled is False
        assert loaded[1].is_expired(date(2099, 1, 1)) is False

        # 1) Legacy 4-column header (with or without rows) MUST be directly rejected!
        csv_path.write_text("username,password_hash,enabled,fixed_ip\n", encoding="utf-8")
        with pytest.raises(AccountStoreError, match="六列"):
            repo.list_all()

        csv_path.write_text(
            f"username,password_hash,enabled,fixed_ip\nalice,{valid_hash},1,10.8.0.2\n",
            encoding="utf-8",
        )
        with pytest.raises(AccountStoreError, match="六列"):
            repo.list_all()

        # 2) UTF-8 BOM on 6-column header -> rejected
        csv_path.write_bytes(b"\xef\xbb\xbf" + (self.CSV_HEADER_6 + "\n").encode("utf-8"))
        with pytest.raises(AccountStoreError, match="BOM"):
            repo.list_all()

        # 3) Legacy password_sha256 column name -> rejected
        legacy_col = "password_" + "sha256"
        csv_path.write_text(
            f"username,{legacy_col},enabled,fixed_ip,expires_at,iroutes\n",
            encoding="utf-8",
        )
        with pytest.raises(AccountStoreError):
            repo.list_all()

        # 4) Wrong column counts (5-col header or 4-col row under 6-col header) -> rejected
        csv_path.write_text(
            "username,password_hash,enabled,fixed_ip,expires_at\n",
            encoding="utf-8",
        )
        with pytest.raises(AccountStoreError):
            repo.list_all()

        csv_path.write_text(
            f"{self.CSV_HEADER_6}\nalice,{valid_hash},1,10.8.0.2\n",
            encoding="utf-8",
        )
        with pytest.raises(AccountStoreError):
            repo.list_all()

        # 5) Bad enabled value -> rejected
        csv_path.write_text(
            f"{self.CSV_HEADER_6}\nalice,{valid_hash},true,,,\n",
            encoding="utf-8",
        )
        with pytest.raises(AccountStoreError, match="enabled"):
            repo.list_all()

        # 6) Duplicate username & duplicate fixed_ip -> rejected
        csv_path.write_text(
            f"{self.CSV_HEADER_6}\n"
            f"alice,{valid_hash},1,10.8.0.2,,\n"
            f"alice,{valid_hash},0,10.8.0.3,,\n",
            encoding="utf-8",
        )
        with pytest.raises(AccountStoreError, match="重复"):
            repo.list_all()

        csv_path.write_text(
            f"{self.CSV_HEADER_6}\n"
            f"alice,{valid_hash},1,10.8.0.2,,\n"
            f"bob,{valid_hash},1,10.8.0.2,,\n",
            encoding="utf-8",
        )
        with pytest.raises(AccountStoreError, match="重复"):
            repo.list_all()

        # 7) Invalid expires_at & invalid/overlapping iroutes -> rejected
        for bad_row in (
            f"alice,{valid_hash},1,,2026-02-30,",
            f"alice,{valid_hash},1,,,192.168.20.1/24",
            f"alice,{valid_hash},1,,,8.8.8.0/24",
            f"alice,{valid_hash},1,,,192.168.20.0/24;",
            f"alice,{valid_hash},1,,,192.168.20.0/24\nbob,{valid_hash},1,,,192.168.20.0/25",
        ):
            csv_path.write_text(f"{self.CSV_HEADER_6}\n{bad_row}\n", encoding="utf-8")
            with pytest.raises(AccountStoreError):
                repo.list_all()

    def test_reconcile_ccd_handles_fixed_ip_only_iroutes_only_both_and_purges_orphans(
        self, tmp_path: Path
    ) -> None:
        repo = AccountRepository(tmp_path / "users.csv", acl=NoOpAclAdapter())
        ccd_dir = tmp_path / "ccd"
        ccd_dir.mkdir()

        # Seed orphan/ghost CCD files from deleted or dynamic-pool accounts
        (ccd_dir / "ghost_deleted").write_text(
            "ifconfig-push 10.8.0.88 255.255.252.0\n", encoding="ascii"
        )
        (ccd_dir / "emp_dynamic").write_text(
            "ifconfig-push 10.8.0.9 255.255.252.0\n", encoding="ascii"
        )

        h = hash_password("StrongPass#2026!", iterations=MIN_ITERATIONS)
        accounts = [
            Account(
                "node-both",
                h,
                True,
                "10.8.0.2",
                "",
                ("192.168.20.0/24", "10.60.0.0/16"),
            ),
            Account("node-fixed-only", h, True, "10.8.0.10", "", ()),
            Account("node-iroute-only", h, True, "", "", ("172.20.10.0/24",)),
            Account("emp_dynamic", h, True, "", "2027-12-31", ()),
        ]
        repo.reconcile_ccd(accounts, IPv4Network("10.8.0.0/22"), ccd_dir)

        remaining_files = sorted(p.name for p in ccd_dir.iterdir())
        assert remaining_files == ["node-both", "node-fixed-only", "node-iroute-only"]

        assert (ccd_dir / "node-both").read_text(encoding="ascii") == (
            "ifconfig-push 10.8.0.2 255.255.252.0\n"
            "iroute 192.168.20.0 255.255.255.0\n"
            "iroute 10.60.0.0 255.255.0.0\n"
        )
        assert (ccd_dir / "node-fixed-only").read_text(encoding="ascii") == (
            "ifconfig-push 10.8.0.10 255.255.252.0\n"
        )
        assert (ccd_dir / "node-iroute-only").read_text(encoding="ascii") == (
            "iroute 172.20.10.0 255.255.255.0\n"
        )


# --------------------------------------------------------------------------- #
# 2. AppServices Orchestration, Stop-First Order, Subnet Migration & Exports
# --------------------------------------------------------------------------- #
class TestAppServices:
    def test_edit_account_preserves_disabled_state_and_kick_failure_returns_warning(
        self, tmp_path: Path
    ) -> None:
        services, paths, _svc, mgmt, _pki, _events = _make_isolated_env(
            tmp_path,
            svc_state=ServiceState.RUNNING,
            kick_error=ManagementError("socket timeout talking to management port"),
        )
        paths.mgmt_pw_file.write_text("mgmt-pw-secret\n", encoding="ascii")

        created = services.create_account("alice", "InitStrong#2026!", "10.8.0.5")
        assert created.enabled is True

        # Disable while service running & kick fails -> warning must be non-empty
        dis_res = services.set_account_enabled("alice", False)
        assert dis_res.warning != ""
        assert "alice" in mgmt.kicked

        # Update fixed_ip only (new_password=None) -> MUST preserve enabled=False!
        updated1, mut1 = services.update_account("alice", None, "10.8.0.6")
        assert updated1.enabled is False
        assert updated1.fixed_ip == "10.8.0.6"
        assert mut1.warning == ""  # No password change -> no kick attempted

        # Update password while disabled -> MUST still preserve enabled=False + kick warning
        updated2, mut2 = services.update_account("alice", "RotatedStrong#2026!", "10.8.0.7")
        assert updated2.enabled is False
        assert updated2.fixed_ip == "10.8.0.7"
        assert mut2.warning != ""

        # Delete account while service running & kick fails -> warning must be non-empty
        del_res = services.delete_account("alice")
        assert del_res.warning != ""
        assert services.list_accounts() == []

        # If OpenVPN returns "common name '...' not found", warning should be empty
        services.create_account("bob", "InitStrong#2026!")
        mgmt.kick_error = ManagementError("ERROR: common name 'bob' not found")
        not_online_res = services.set_account_enabled("bob", False)
        assert not_online_res.warning == ""

    def test_apply_server_config_stop_first_subnet_strategies_and_export_drift_guards(
        self, tmp_path: Path
    ) -> None:
        # First verify user-profile directory guard blocks BEFORE stopping service when disallowed
        services_strict, _, _, _, pki_strict, events_strict = _make_isolated_env(
            tmp_path / "strict_case",
            svc_state=ServiceState.RUNNING,
            allow_user_profile_dir=False,
        )
        pki_strict.seed_pki(services_strict.paths)
        with pytest.raises(EnvironmentCheckError, match="用户个人目录"):
            services_strict.apply_server_config(ServerNetworkConfig())
        assert "service.stop" not in events_strict

        # Now test full deployment workflow in isolated harness
        services, paths, _svc, _mgmt, pki, events = _make_isolated_env(
            tmp_path / "deploy_case",
            svc_state=ServiceState.RUNNING,
            allow_user_profile_dir=True,
        )
        pki.seed_pki(paths)

        # Before deployment: export MUST be blocked with ConfigDriftError
        cfg_10_8 = ServerNetworkConfig(port=1194, proto="udp", subnet=IPv4Network("10.8.0.0/24"))
        with pytest.raises(ConfigDriftError):
            services.export_employee_profile("vpn.example.com", cfg_10_8, tmp_path / "emp.ovpn")

        # Create two accounts with fixed IPs on 10.8.0.0/24
        services.create_account("node-a", "NodePass#2026A!", "10.8.0.10")
        services.create_account("node-b", "NodePass#2026B!", "10.8.0.25")
        events.clear()

        # Deploy 10.8.0.0/24 and verify STOP happens strictly BEFORE writes and START
        snap = services.apply_server_config(cfg_10_8)
        assert DriftFlag.UNCONFIGURED not in snap.drift_flags
        assert snap.applied_config == cfg_10_8
        stop_idx = events.index("service.stop")
        traverse_idx = events.index("acl.grant_service_dir_traverse")
        lock_idx = events.index("acl.lock_data_dir")
        log_dir_idx = events.index("acl.ensure_log_dir_access:log")
        start_idx = events.index("service.start")
        assert stop_idx < traverse_idx < lock_idx < log_dir_idx < start_idx
        assert "acl.lock_service_rw_dir:tmp" in events
        assert "acl.lock_service_rw_dir:log" not in events
        assert paths.server_log is not None and paths.server_log.is_file()
        assert paths.status_log is not None and paths.status_log.is_file()

        # Dirty draft export check: applied is 1194/udp, draft is 8443/tcp -> ConfigDriftError!
        dirty_draft = ServerNetworkConfig(port=8443, proto="tcp", subnet=IPv4Network("10.8.0.0/24"))
        with pytest.raises(ConfigDriftError, match="草稿"):
            services.export_employee_profile("vpn.example.com", dirty_draft, tmp_path / "emp.ovpn")

        # Clean client settings + employee export (with custom profile_name) + Node ZIP bundle export
        saved_settings = services.save_client_settings("vpn-old.example.com", "corp-hq")
        assert saved_settings.public_host == "vpn-old.example.com"
        assert saved_settings.profile_name == "corp-hq"

        emp_out = tmp_path / "shanghai-hq.ovpn"
        services.export_employee_profile(
            "vpn.example.com", cfg_10_8, emp_out, profile_name="shanghai-hq"
        )
        assert "remote vpn.example.com 1194" in emp_out.read_text(encoding="utf-8")
        assert services.settings.public_host == "vpn.example.com"
        assert services.settings.profile_name == "shanghai-hq"
        assert SettingsRepository(paths.settings_file, acl=NoOpAclAdapter()).load().profile_name == "shanghai-hq"

        node_zip = tmp_path / "node-a-bundle.zip"
        with pytest.raises(ValidationError):
            services.export_node_bundle(
                "node-a", "WrongPassword#123!", "vpn.example.com", cfg_10_8, node_zip
            )

        services.export_node_bundle(
            "node-a", "NodePass#2026A!", "vpn.example.com", cfg_10_8, node_zip
        )
        with zipfile.ZipFile(node_zip, "r") as zf:
            names = set(zf.namelist())
            assert names == {"node-a.ovpn", "node-a.pass", "部署说明.txt"}
            assert "auth-user-pass node-a.pass" in zf.read("node-a.ovpn").decode("utf-8")
            assert zf.read("node-a.pass").decode("utf-8") == "node-a\nNodePass#2026A!\n"
            readme_txt = zf.read("部署说明.txt").decode("utf-8")
            assert "node-a.ovpn" in readme_txt
            assert "node-a.pass" in readme_txt
            assert "10.8.0.10" in readme_txt
            assert "*S-1-5-32-544:F" in readme_txt

        # Preview subnet conflicts & migrate to 10.50.0.0/24 via REMAP_OFFSET
        cfg_10_50 = ServerNetworkConfig(port=1194, proto="udp", subnet=IPv4Network("10.50.0.0/24"))
        conflicts = services.preview_subnet_conflicts(cfg_10_50.subnet)
        assert [(c.username, c.old_ip, c.remapped_ip) for c in conflicts] == [
            ("node-a", "10.8.0.10", "10.50.0.10"),
            ("node-b", "10.8.0.25", "10.50.0.25"),
        ]

        # ABORT strategy fails BEFORE stopping the running service
        events.clear()
        with pytest.raises(ValidationError):
            services.apply_server_config(cfg_10_50, SubnetChangeStrategy.ABORT)
        assert "service.stop" not in events

        # REMAP_OFFSET strategy translates .10 and .25 into 10.50.0.x in both users.csv & ccd/
        services.apply_server_config(cfg_10_50, SubnetChangeStrategy.REMAP_OFFSET)
        accts_remapped = {a.username: a.fixed_ip for a in services.list_accounts()}
        assert accts_remapped == {"node-a": "10.50.0.10", "node-b": "10.50.0.25"}
        assert "10.50.0.10" in (paths.ccd_dir / "node-a").read_text(encoding="ascii")  # type: ignore[operator]

        # CLEAR_CONFLICTS strategy to 192.168.77.0/24 wipes fixed IPs & removes CCD files
        cfg_192 = ServerNetworkConfig(port=1194, proto="udp", subnet=IPv4Network("192.168.77.0/24"))
        services.apply_server_config(cfg_192, SubnetChangeStrategy.CLEAR_CONFLICTS)
        assert all(a.fixed_ip == "" for a in services.list_accounts())
        assert list(paths.ccd_dir.iterdir()) == []  # type: ignore[union-attr]

    def test_iroute_unapplied_drift_lifecycle_and_pre_stop_overlap_interception(
        self, tmp_path: Path
    ) -> None:
        services, paths, _svc, _mgmt, pki, events = _make_isolated_env(
            tmp_path / "iroute_drift_case",
            svc_state=ServiceState.RUNNING,
            allow_user_profile_dir=True,
        )
        pki.seed_pki(paths)

        base_cfg = ServerNetworkConfig(
            port=1194,
            proto="udp",
            subnet=IPv4Network("10.8.0.0/22"),
            push_routes=(IPv4Network("172.16.0.0/16"),),
        )
        snap0 = services.apply_server_config(base_cfg)
        assert DriftFlag.IROUTE_UNAPPLIED not in snap0.drift_flags

        # 1) Adding a branch node with iroutes writes CCD immediately and sets IROUTE_UNAPPLIED
        created = services.create_account(
            "branch-sh",
            "BranchPass#2026!",
            fixed_ip="10.8.0.2",
            expires_at="2028-12-31",
            iroutes="192.168.20.0/24",
        )
        assert created.iroutes == ("192.168.20.0/24",)
        assert paths.ccd_dir is not None
        assert "iroute 192.168.20.0 255.255.255.0\n" in (paths.ccd_dir / "branch-sh").read_text(
            encoding="ascii"
        )

        snap_after_add = services.inspect_health()
        assert DriftFlag.IROUTE_UNAPPLIED in snap_after_add.drift_flags

        # 2) Applying server config writes top-level route + push route and clears IROUTE_UNAPPLIED
        snap_applied = services.apply_server_config(base_cfg)
        assert DriftFlag.IROUTE_UNAPPLIED not in snap_applied.drift_flags
        assert paths.server_ovpn is not None
        ovpn_txt = paths.server_ovpn.read_text(encoding="utf-8")
        assert "route 192.168.20.0 255.255.255.0\n" in ovpn_txt
        assert 'push "route 192.168.20.0 255.255.255.0"\n' in ovpn_txt

        # 3) Modifying account iroutes triggers IROUTE_UNAPPLIED again until re-applied
        services.update_account(
            "branch-sh",
            None,
            "10.8.0.2",
            expires_at="2028-12-31",
            iroutes=("192.168.20.0/24", "192.168.21.0/24"),
        )
        assert DriftFlag.IROUTE_UNAPPLIED in services.inspect_health().drift_flags

        snap_reapplied = services.apply_server_config(base_cfg)
        assert DriftFlag.IROUTE_UNAPPLIED not in snap_reapplied.drift_flags

        # 4) Overlap between draft push_routes or subnet and existing iroutes aborts BEFORE stopping service
        events.clear()
        overlapping_push_cfg = ServerNetworkConfig(
            port=1194,
            proto="udp",
            subnet=IPv4Network("10.8.0.0/22"),
            push_routes=(IPv4Network("192.168.0.0/16"),),
        )
        with pytest.raises(ValidationError) as exc_push:
            services.apply_server_config(overlapping_push_cfg)
        assert exc_push.value.field == "push_routes"
        assert "service.stop" not in events

        overlapping_sub_cfg = ServerNetworkConfig(
            port=1194,
            proto="udp",
            subnet=IPv4Network("192.168.20.0/24"),
        )
        with pytest.raises(ValidationError) as exc_sub:
            services.apply_server_config(overlapping_sub_cfg, SubnetChangeStrategy.CLEAR_CONFLICTS)
        assert exc_sub.value.field == "subnet"
        assert "service.stop" not in events

    def test_corrupt_settings_json_quarantine_with_real_icacls_non_admin(
        self, tmp_path: Path
    ) -> None:
        data_dir = tmp_path / "data"
        ovpn_dir = tmp_path / "openvpn"
        (ovpn_dir / "bin").mkdir(parents=True)
        (ovpn_dir / "config-auto").mkdir(parents=True)
        (ovpn_dir / "log").mkdir(parents=True)
        (ovpn_dir / "bin" / "openvpn.exe").write_bytes(b"MZ-fake-openvpn")
        data_dir.mkdir(parents=True)

        settings_file = data_dir / "settings.json"
        settings_file.write_text("{corrupt-json-payload!!!", encoding="utf-8")

        try:
            services = create_app_services(data_dir=data_dir, openvpn_dir=ovpn_dir)
            assert services.settings.openvpn_dir == ""
            assert services.settings.public_host == ""
            quarantined_files = list((data_dir / "backup").glob("settings.json.corrupt.*.bak"))
            assert len(quarantined_files) == 1
            assert quarantined_files[0].read_text(encoding="utf-8") == "{corrupt-json-payload!!!"
            assert '"public_host": ""' in settings_file.read_text(encoding="utf-8")

            # Second consecutive corruption on existing backup_dir must also recover cleanly
            settings_file.write_text("[not-a-dict-json]", encoding="utf-8")
            services2 = create_app_services(data_dir=data_dir, openvpn_dir=ovpn_dir)
            assert services2.settings.public_host == ""
            quarantined_files2 = list((data_dir / "backup").glob("settings.json.corrupt.*.bak"))
            assert len(quarantined_files2) == 2
        finally:
            subprocess.run(
                ["icacls.exe", str(tmp_path), "/reset", "/T", "/Q"],
                capture_output=True,
                check=False,
            )

    def test_apply_server_config_detects_server_log_truncate_rewrite_when_size_exceeds_old_offset(
        self, tmp_path: Path
    ) -> None:
        services, paths, svc_ctl, _mgmt, pki, _events = _make_isolated_env(
            tmp_path / "truncate_log_case",
            svc_state=ServiceState.RUNNING,
            allow_user_profile_dir=True,
        )
        pki.seed_pki(paths)
        assert paths.server_log is not None and paths.server_log.name == "server.log"

        # Pre-seed old server.log of 120 bytes
        paths.server_log.write_text(
            "2026-12-04 01:00:00 Old Run Header\n" + ("X" * 85) + "\n",
            encoding="utf-8",
        )
        old_size = paths.server_log.stat().st_size

        def start_with_truncate_rewrite(*, timeout: float = 25.0) -> ServiceState:
            svc_ctl.state = ServiceState.RUNNING
            assert paths.server_log is not None
            # Simulate openvpnserv2.exe --log truncating & rewriting >= old_size bytes
            # with Initialization Sequence Completed placed BEFORE old_size!
            new_content = (
                "2026-12-04 09:45:00 Initialization Sequence Completed\n"
                + ("Y" * (old_size + 40))
                + "\n"
            )
            paths.server_log.write_text(new_content, encoding="utf-8")
            return svc_ctl.state

        svc_ctl.start = start_with_truncate_rewrite  # type: ignore[method-assign]
        snap = services.apply_server_config(ServerNetworkConfig())
        assert snap.service_state == ServiceState.RUNNING

    def test_non_admin_post_deploy_locked_data_dir_graceful_degradation_and_ui_startup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        app_dir = tmp_path / "openvpn-manager"
        data_dir = app_dir / "data"
        pki_dir = data_dir / "pki"
        ovpn_dir = tmp_path / "openvpn"
        for d in (pki_dir, ovpn_dir / "bin", ovpn_dir / "config-auto", ovpn_dir / "log"):
            d.mkdir(parents=True, exist_ok=True)
        (ovpn_dir / "bin" / "openvpn.exe").write_bytes(b"MZ-fake-openvpn")
        (ovpn_dir / "bin" / "openssl.exe").write_bytes(b"MZ-fake-openssl")

        (data_dir / "settings.json").write_text('{"public_host": "vpn.example.com"}\n', encoding="utf-8")
        h = hash_password("StrongPass#2026!", iterations=MIN_ITERATIONS)
        (data_dir / "users.csv").write_text(
            "username,password_hash,enabled,fixed_ip,expires_at,iroutes\n"
            f"alice,{h},1,10.8.0.5,2028-12-31,\n",
            encoding="utf-8",
        )
        (pki_dir / "ca.crt").write_text(_FakePkiStore.FAKE_CA_PEM, encoding="utf-8")

        real_acl = WindowsIcaclsAdapter()
        try:
            subprocess.run(
                [
                    "icacls.exe",
                    str(pki_dir),
                    "/L",
                    "/inheritance:r",
                    "/grant:r",
                    "*S-1-5-32-544:(OI)(CI)F",
                    "*S-1-5-18:(OI)(CI)F",
                    "/Q",
                ],
                check=True,
                capture_output=True,
            )
            real_acl.lock_data_dir(data_dir)

            # Force non-admin perspective regardless of test runner privilege
            monkeypatch.setattr("ovpn_manager.infra.repositories.is_process_admin", lambda: False)
            monkeypatch.setattr("ovpn_manager.infra.pki_store.is_process_admin", lambda: False)
            monkeypatch.setattr("ovpn_manager.app.services.is_process_admin", lambda: False)

            if is_process_admin():
                orig_scandir = __import__("os").scandir

                def deny_locked_scandir(p):  # type: ignore[no-untyped-def]
                    p_str = str(p)
                    if str(data_dir) in p_str or str(pki_dir) in p_str:
                        raise PermissionError(5, "拒绝访问", p_str)
                    return orig_scandir(p)

                monkeypatch.setattr("os.scandir", deny_locked_scandir)

            services = create_app_services(data_dir=data_dir, openvpn_dir=ovpn_dir)
            assert services.settings.public_host == ""

            snap = services.inspect_health()
            assert snap.is_admin is False
            assert snap.cert.present is False
            assert snap.cert.valid is False
            assert snap.cert.detail == PROTECTED_PKI_DETAIL

            assert services.list_accounts() == []
            assert services.accounts_permission_denied is True

            # MainWindow must launch cleanly without crashing and keep elevation button clickable
            win = MainWindow(services, auto_poll=False)
            try:
                win.withdraw()
                win.update_idletasks()
                assert str(win.btn_elevate.cget("state")) == "normal"
                assert "管理员" in win._var_status.get()
                assert "需提权" in win.lbl_cert.cget("text")
            finally:
                if win.winfo_exists():
                    win._on_close()
        finally:
            for item in (pki_dir, data_dir, app_dir, tmp_path):
                subprocess.run(
                    ["icacls.exe", str(item), "/reset", "/Q"],
                    capture_output=True,
                    check=False,
                )
                subprocess.run(
                    ["icacls.exe", str(item), "/reset", "/T", "/Q"],
                    capture_output=True,
                    check=False,
                )

    def test_fresh_deploy_end_to_end_with_real_icacls_and_immutable_msi_readme(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        user_sid = current_user_sid()
        assert user_sid
        if not is_process_admin():
            monkeypatch.setattr(acl_mod, "SID_ADMINISTRATORS", f"*{user_sid}")

        sys_ovpn_bin = Path(r"C:\Program Files\OpenVPN\bin")
        sys_ossl = sys_ovpn_bin / "openssl.exe"
        sys_ovpn = sys_ovpn_bin / "openvpn.exe"
        has_real_toolchain = sys_ossl.is_file() and sys_ovpn.is_file()

        root = tmp_path / "fresh_deploy"
        app_dir = root / "openvpn-manager"
        data_dir = app_dir / "data"  # Intentionally NOT pre-created -> pure fresh deployment!
        ovpn_dir = root / "OpenVPN"
        bin_dir = ovpn_dir / "bin"
        config_dir = ovpn_dir / "config-auto"
        log_dir = root / "ProgramData_OpenVPN_Log"
        for d in (app_dir, bin_dir, config_dir, log_dir):
            d.mkdir(parents=True, exist_ok=True)

        # Seed immutable MSI README.txt files in BOTH config-auto and Log (deny WDAC/WO/W/D)
        cfg_readme = config_dir / "README.txt"
        log_readme = log_dir / "README.txt"
        cfg_readme.write_text("OpenVPN config-auto MSI README\n", encoding="utf-8")
        log_readme.write_text("OpenVPN Log MSI README\n", encoding="utf-8")

        if has_real_toolchain:
            ovpn_exe = sys_ovpn
            ossl_exe = sys_ossl
        else:
            ovpn_exe = bin_dir / "openvpn.exe"
            ossl_exe = bin_dir / "openssl.exe"
            ovpn_exe.write_bytes(b"MZ-stub-openvpn")
            ossl_exe.write_bytes(b"MZ-stub-openssl")

        class _RecordingRealRunner(ProcessRunner):
            def __init__(self) -> None:
                self.icacls_cmds: list[list[str]] = []

            def run_checked(self, cmd, **kwargs) -> ProcessResult:  # type: ignore[no-untyped-def]
                args = [str(a) for a in cmd]
                if args and args[0].lower().endswith("icacls.exe"):
                    self.icacls_cmds.append(args)
                    return super().run_checked(cmd, **kwargs)
                if has_real_toolchain:
                    return super().run_checked(cmd, **kwargs)
                if "--genkey" in args and "secret" in args:
                    Path(args[-1]).write_text(_FakePkiStore.FAKE_TA, encoding="utf-8")
                    return ProcessResult(args, 0, "", "")
                if "-out" in args:
                    out_p = Path(args[args.index("-out") + 1])
                    if "genpkey" in args:
                        out_p.write_text(f"KEY-{out_p.name}\n", encoding="utf-8")
                    elif out_p.suffix == ".csr":
                        out_p.write_text("CSR\n", encoding="utf-8")
                    else:
                        out_p.write_text(f"CERT-{out_p.name}\n", encoding="utf-8")
                    return ProcessResult(args, 0, "", "")
                if "-pubkey" in args or ("pkey" in args and "-pubout" in args):
                    in_p = Path(args[args.index("-in") + 1])
                    in_p.read_bytes()  # Must actually open file on disk to catch any 0-ACE!
                    pub = "PUB-CA\n" if "ca" in in_p.name else "PUB-SRV\n"
                    return ProcessResult(args, 0, pub, "")
                if "verify" in args:
                    Path(args[-1]).read_bytes()
                    return ProcessResult(args, 0, "server.crt: OK\n", "")
                if "-dates" in args:
                    in_p = Path(args[args.index("-in") + 1])
                    in_p.read_bytes()
                    subj = "CN=OpenVPN-CA" if "ca" in in_p.name else "CN=server"
                    not_after = "Dec  1 00:00:00 2036 GMT" if "ca" in in_p.name else "Mar  8 00:00:00 2029 GMT"
                    return ProcessResult(
                        args,
                        0,
                        f"subject={subj}\nnotBefore=Dec  4 00:00:00 2026 GMT\nnotAfter={not_after}\n",
                        "",
                    )
                return ProcessResult(args, 0, "", "")

        fake_auth = root / "bundled_auth.exe"
        fake_auth.write_bytes(b"MZ-real-icacls-bundled-auth")

        paths = RuntimePaths(
            app_dir=app_dir,
            data_dir=data_dir,
            openvpn_dir=ovpn_dir,
            bin_dir=sys_ovpn_bin if has_real_toolchain else bin_dir,
            config_dir=config_dir,
            log_dir=log_dir,
            openvpn_exe=ovpn_exe,
            openssl_exe=ossl_exe,
            under_user_profile=True,
            has_reparse_point=False,
        )

        runner = _RecordingRealRunner()
        real_acl = WindowsIcaclsAdapter(runner=runner)
        svc_ctl = _FakeServiceController(
            state=ServiceState.STOPPED,
            server_log=paths.server_log,
        )
        mgmt = _FakeMgmtClient()
        real_pki = PkiStore(acl=real_acl, runner=runner, is_admin_fn=lambda: True)
        services = AppServices(
            paths=paths,
            settings_repo=SettingsRepository(paths.settings_file, acl=real_acl),
            account_repo=AccountRepository(paths.users_csv, acl=real_acl),
            acl=real_acl,
            service_ctl=svc_ctl,
            mgmt_client=mgmt,  # type: ignore[arg-type]
            pki_store=real_pki,
            runner=runner,
            is_admin_fn=lambda: True,
            auth_exe_locator=lambda: fake_auth,
            mgmt_port=17505,
            auto_detect_openvpn=False,
            allow_user_profile_dir=True,
        )

        try:
            for ro_readme in (cfg_readme, log_readme):
                subprocess.run(
                    [
                        "icacls.exe",
                        str(ro_readme),
                        "/L",
                        "/inheritance:r",
                        "/grant:r",
                        f"*{user_sid}:R",
                        "*S-1-5-32-544:R",
                        "*S-1-3-4:R",
                        "*S-1-5-18:F",
                        "/Q",
                    ],
                    check=True,
                    capture_output=True,
                )

            # Step 1: Fresh health inspection -> unconfigured & PKI missing
            snap0 = services.inspect_health()
            assert snap0.cert.present is False
            assert DriftFlag.PKI_MISSING in snap0.drift_flags
            assert DriftFlag.UNCONFIGURED in snap0.drift_flags

            # Step 2: Initialize PKI in fresh data/pki
            cert1 = services.initialize_pki()
            assert cert1.present is True and cert1.valid is True

            # Step 3: Create fixed-IP account & apply server config (1st run)
            services.create_account("node-01", "FreshDeploy#2026!", "10.8.0.10")
            snap1 = services.apply_server_config(ServerNetworkConfig())
            assert snap1.cert.present is True and snap1.cert.valid is True
            assert DriftFlag.UNCONFIGURED not in snap1.drift_flags
            assert DriftFlag.PKI_MISSING not in snap1.drift_flags
            assert DriftFlag.PKI_MISMATCH not in snap1.drift_flags

            # Step 4: Re-apply server config (2nd run on populated pki/, ccd/, backup/, log/) + export profile
            snap2 = services.apply_server_config(ServerNetworkConfig())
            assert snap2.cert.present is True and snap2.cert.valid is True
            emp_ovpn = root / "employee.ovpn"
            services.export_employee_profile("vpn.example.com", ServerNetworkConfig(), emp_ovpn)
            assert "<ca>" in emp_ovpn.read_text(encoding="utf-8")

            # Verify all PKI files, CCD files, and log files are readable and carry valid ACLs (zero /T!)
            assert all("/T" not in cmd for cmd in runner.icacls_cmds)
            for pki_name in PKI_SOURCE_FILES:
                assert (paths.pki_dir / pki_name).read_text(encoding="utf-8") != ""
            assert paths.server_log is not None and paths.status_log is not None
            for log_f in (paths.server_log, paths.status_log):
                res_acl = subprocess.run(
                    ["icacls.exe", str(log_f)],
                    check=True,
                    capture_output=True,
                    text=True,
                    encoding="oem",
                    errors="replace",
                )
                assert "OpenVPNService:(M)" in res_acl.stdout
        finally:
            for ro_readme in (cfg_readme, log_readme):
                if ro_readme.exists():
                    ro_readme.unlink()
            for item in (data_dir, config_dir, log_dir, app_dir, root, tmp_path):
                subprocess.run(
                    ["icacls.exe", str(item), "/reset", "/Q"],
                    capture_output=True,
                    check=False,
                )
                subprocess.run(
                    ["icacls.exe", str(item), "/reset", "/T", "/Q"],
                    capture_output=True,
                    check=False,
                )


# --------------------------------------------------------------------------- #
# 3. Isolated MainWindow Smoke Test & Static Architecture / Legacy Guards
# --------------------------------------------------------------------------- #
class TestUiSmokeAndArchitectureGuards:
    def test_main_window_tab_switching_refresh_and_clean_shutdown(
        self, tmp_path: Path
    ) -> None:
        services, paths, _svc, _mgmt, pki, _events = _make_isolated_env(
            tmp_path / "ui_smoke",
            svc_state=ServiceState.STOPPED,
            allow_user_profile_dir=True,
        )
        pki.seed_pki(paths, project=True)
        services.create_account("alice", "UiSmokePass#2026!", "10.8.0.5")

        win = MainWindow(services, auto_poll=False)
        try:
            win.withdraw()
            win.update_idletasks()
            assert win.notebook.index("end") == 3

            for tab_idx in (0, 1, 2, 0):
                win.notebook.select(tab_idx)
                win.update_idletasks()

            snap = services.inspect_health()
            win._apply_snapshot(snap, initial=False)
            win.tab_accounts.reload_accounts(quiet=True)
            win.update_idletasks()
            assert win._var_status.get() != ""
        finally:
            if win.winfo_exists():
                win._on_close()

        assert win.runner.is_closed is True

    def test_main_window_profile_name_collapsible_advanced_tcp_zero_false_dirty_and_expired_tag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        services, paths, _svc, _mgmt, pki, _events = _make_isolated_env(
            tmp_path / "ui_v2_interactions",
            svc_state=ServiceState.RUNNING,
            allow_user_profile_dir=True,
        )
        pki.seed_pki(paths, project=True)
        services.save_client_settings("vpn.example.com", "shanghai-hq")

        # Create active, expired, and disabled+iroute accounts, then deploy UDP /22 baseline
        services.create_account("emp-active", "ActivePass#2026!", "", expires_at="2099-12-31")
        services.create_account("emp-expired", "ExpiredPass#2026!", "", expires_at="2020-01-01")
        services.create_account(
            "node-branch",
            "BranchPass#2026!",
            fixed_ip="10.8.0.5",
            iroutes="192.168.20.0/24",
        )
        services.set_account_enabled("node-branch", False)

        udp_cfg = ServerNetworkConfig(port=1194, proto="udp", subnet=IPv4Network("10.8.0.0/22"))
        services.apply_server_config(udp_cfg)

        captured_saveas_kwargs: list[dict[str, object]] = []

        def fake_asksaveasfilename(**kwargs: object) -> str:
            captured_saveas_kwargs.append(dict(kwargs))
            return str(tmp_path / "ui_v2_interactions" / str(kwargs.get("initialfile", "out.ovpn")))

        monkeypatch.setattr(tab_accounts_mod.filedialog, "asksaveasfilename", fake_asksaveasfilename)

        win = MainWindow(services, auto_poll=False)
        try:
            win.withdraw()
            win.update_idletasks()

            # 1) Expired account row rendering & stats badge
            tree = win.tab_accounts.table.tree
            expired_values = tree.item("emp-expired", "values")
            expired_tags = tree.item("emp-expired", "tags")
            assert expired_values[1] == "已过期"
            assert "expired" in expired_tags
            assert str(tree.tag_configure("expired", "foreground")).upper() == PALETTE.row_expired_fg.upper()
            assert "已过期 1" in win.tab_accounts._badge_stats._label.cget("text")

            # 2) Profile name hydration, save_client_settings persistence & export prefill linkage
            assert win.tab_accounts._var_profile_name.get() == "shanghai-hq"
            win.tab_accounts._var_profile_name.set("研发总部-vpn")
            win.tab_accounts.save_client_settings()

            deadline = time.monotonic() + 5.0
            while win.runner.is_busy and time.monotonic() < deadline:
                win.update()
                time.sleep(0.01)
            win.update()
            assert services.settings.profile_name == "研发总部-vpn"

            win.tab_accounts.export_employee_profile()
            deadline = time.monotonic() + 5.0
            while win.runner.is_busy and time.monotonic() < deadline:
                win.update()
                time.sleep(0.01)
            win.update()
            assert len(captured_saveas_kwargs) == 1
            assert captured_saveas_kwargs[0].get("initialfile") == "研发总部-vpn.ovpn"
            assert (tmp_path / "ui_v2_interactions" / "研发总部-vpn.ovpn").is_file()

            # 3) Collapsible advanced section expand / collapse & auto-expand on advanced validation error
            assert win.tab_deploy._advanced_expanded is False
            assert win.tab_deploy._adv_frame.grid_info() == {}
            assert win.tab_deploy._badge_adv_summary.grid_info() != {}

            win.tab_deploy.toggle_advanced_section()
            assert win.tab_deploy._advanced_expanded is True
            assert win.tab_deploy.btn_toggle_advanced.cget("text").startswith("▾")
            assert win.tab_deploy._adv_frame.grid_info() != {}
            assert win.tab_deploy._badge_adv_summary.grid_info() == {}

            win.tab_deploy.toggle_advanced_section()
            assert win.tab_deploy._advanced_expanded is False
            assert win.tab_deploy.btn_toggle_advanced.cget("text").startswith("▸")
            assert win.tab_deploy._adv_frame.grid_info() == {}

            # Trigger an advanced validation error while collapsed -> auto-expands advanced panel
            win.tab_deploy._var_mssfix.set("999")
            win.tab_deploy.submit_network_config()
            assert win.tab_deploy._advanced_expanded is True
            win.tab_deploy.revert_to_applied_config()
            assert win.tab_deploy.is_dirty is False

            # 4) Switching to TCP mode disables mssfix and NEVER causes false dirty state
            win.tab_deploy._var_proto.set("tcp")
            assert str(win.tab_deploy.ent_mssfix.cget("state")) == "disabled"
            assert win.tab_deploy._lbl_mssfix_hint.cget("text") == "TCP 无需 mssfix"
            # Against UDP applied config, proto="tcp" is legitimately dirty; switching back restores clean state
            assert win.tab_deploy.is_dirty is True
            win.tab_deploy._var_proto.set("udp")
            assert str(win.tab_deploy.ent_mssfix.cget("state")) == "normal"
            assert win.tab_deploy._var_mssfix.get() == "1400"
            assert win.tab_deploy.is_dirty is False

            # Now deploy a real TCP config (applied.mssfix == 0) while UI keeps remembered UDP mssfix="1400":
            # DeployTab.is_dirty MUST remain False (zero false dirty state!) and profile export stays enabled!
            tcp_applied = ServerNetworkConfig(
                port=8443, proto="tcp", subnet=IPv4Network("10.8.0.0/22")
            )
            snap_tcp = services.apply_server_config(tcp_applied)
            win._apply_snapshot(snap_tcp, initial=False)
            win.update_idletasks()
            assert str(win.tab_deploy.ent_mssfix.cget("state")) == "disabled"
            assert win.tab_deploy.is_dirty is False
            assert win.tab_deploy._badge_dirty.grid_info() == {}
            assert str(win.tab_accounts.btn_export_emp.cget("state")) == "normal"
        finally:
            if win.winfo_exists():
                win._on_close()

    @pytest.mark.parametrize("scale", [1.0, 1.5, 2.0])
    def test_placeholder_entries_fit_without_pixel_clipping_across_dpi_scales(
        self, tmp_path: Path, scale: float
    ) -> None:
        import tkinter.font as tkfont

        services, paths, _svc, _mgmt, pki, _events = _make_isolated_env(
            tmp_path / f"ui_placeholder_scale_{scale}",
            svc_state=ServiceState.STOPPED,
            allow_user_profile_dir=True,
        )
        pki.seed_pki(paths, project=True)

        win = MainWindow(services, override_scale=scale, auto_poll=False)
        try:
            win.attributes("-alpha", 0.0)
            win.deiconify()
            win.tab_deploy.set_advanced_expanded(True)

            text_font = tkfont.nametofont("TkTextFont", root=win)
            pad_px = win.scaler.px(16)

            for tab_idx, ctrls in (
                (0, (win.tab_accounts._exp_ctrl, win.tab_accounts._iroutes_ctrl)),
                (
                    2,
                    (
                        win.tab_deploy._push_routes_ctrl,
                        win.tab_deploy._dns_servers_ctrl,
                        win.tab_deploy._dns_domain_ctrl,
                        win.tab_deploy._bind_ip_ctrl,
                    ),
                ),
            ):
                win.notebook.select(tab_idx)
                win.update()
                for ctrl in ctrls:
                    placeholder = ctrl._placeholder
                    measured_px = int(text_font.measure(placeholder))
                    actual_w = int(ctrl.entry.winfo_width())
                    assert measured_px <= actual_w - pad_px, (
                        f"scale={scale} placeholder {placeholder!r} ({measured_px}px) "
                        f"exceeds inner entry width ({actual_w - pad_px}px)"
                    )
        finally:
            if win.winfo_exists():
                win._on_close()

    def test_deploy_and_renew_midflight_failure_immediately_refreshes_header_service_stopped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import time

        services, paths, svc_ctl, _mgmt, pki, _events = _make_isolated_env(
            tmp_path / "ui_fail_refresh",
            svc_state=ServiceState.RUNNING,
            allow_user_profile_dir=True,
        )
        pki.seed_pki(paths, project=True)
        # Seed applied server.ovpn so initial state is RUNNING + deployed
        services.apply_server_config(ServerNetworkConfig())
        assert svc_ctl.state == ServiceState.RUNNING

        acl_double = services._acl
        assert isinstance(acl_double, _RecordingAclAdapter)

        dialog_seen_svc_labels: list[str] = []

        monkeypatch.setattr(tab_deploy_mod.messagebox, "askyesno", lambda *a, **kw: True)

        def fake_showerror(_title: str, _msg: str, **_kw: object) -> None:
            dialog_seen_svc_labels.append(win.lbl_svc.cget("text"))

        monkeypatch.setattr(tab_deploy_mod.messagebox, "showerror", fake_showerror)

        win = MainWindow(services, auto_poll=False)
        try:
            win.withdraw()
            win.update_idletasks()
            assert win.lbl_svc.cget("text") == "服务：运行中"

            # 1) submit_network_config fails at Step 3 (lock_data_dir) AFTER Step 2 stopped the service
            acl_double.fail_on_lock_data_dir = EnvironmentCheckError("模拟收紧权限失败 (退出码 87)")
            win.tab_deploy.submit_network_config()

            deadline = time.monotonic() + 5.0
            while (win.runner.is_busy or not dialog_seen_svc_labels) and time.monotonic() < deadline:
                win.update()
                time.sleep(0.01)
            win.update()

            assert svc_ctl.state == ServiceState.STOPPED
            assert dialog_seen_svc_labels == ["服务：已停止"]
            assert win.lbl_svc.cget("text") == "服务：已停止"
            assert str(win.btn_start_svc.cget("state")) == "normal"

            # 2) _on_renew_server_cert fails during service restart after stopping the service
            acl_double.fail_on_lock_data_dir = None
            svc_ctl.state = ServiceState.RUNNING
            win._apply_snapshot(services.inspect_health(), initial=False)
            assert win.lbl_svc.cget("text") == "服务：运行中"
            dialog_seen_svc_labels.clear()

            def fake_renew_and_fail_restart(*_a: object, **_kw: object) -> CertSummary:
                svc_ctl.stop()
                raise ServiceControlError("续签后重启服务失败")

            monkeypatch.setattr(services, "renew_server_cert", fake_renew_and_fail_restart)
            win.tab_deploy._on_renew_server_cert()

            deadline = time.monotonic() + 5.0
            while (win.runner.is_busy or not dialog_seen_svc_labels) and time.monotonic() < deadline:
                win.update()
                time.sleep(0.01)
            win.update()

            assert dialog_seen_svc_labels == ["服务：已停止"]
            assert win.lbl_svc.cget("text") == "服务：已停止"
        finally:
            if win.winfo_exists():
                win._on_close()

    def test_orphan_config_auto_pki_residual_ui_confirmation_backup_and_reinit_closed_loop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sys_ovpn_bin = Path(r"C:\Program Files\OpenVPN\bin")
        sys_ossl = sys_ovpn_bin / "openssl.exe"
        sys_ovpn = sys_ovpn_bin / "openvpn.exe"
        has_real_toolchain = sys_ossl.is_file() and sys_ovpn.is_file()

        app_dir = tmp_path / "orphan_pki_case" / "app"
        data_dir = app_dir / "data"
        ovpn_dir = tmp_path / "orphan_pki_case" / "openvpn"
        bin_dir = ovpn_dir / "bin"
        config_dir = ovpn_dir / "config-auto"
        log_dir = ovpn_dir / "log"
        for d in (app_dir, data_dir, bin_dir, config_dir, log_dir):
            d.mkdir(parents=True, exist_ok=True)

        if has_real_toolchain:
            ovpn_exe = sys_ovpn
            ossl_exe = sys_ossl
            pki_runner: ProcessRunner | None = None
        else:
            ovpn_exe = bin_dir / "openvpn.exe"
            ossl_exe = bin_dir / "openssl.exe"
            ovpn_exe.write_bytes(b"MZ-stub-openvpn")
            ossl_exe.write_bytes(b"MZ-stub-openssl")

            class _StubPkiRunner(ProcessRunner):
                def run_checked(self, cmd, **kwargs) -> ProcessResult:  # type: ignore[no-untyped-def]
                    args = [str(a) for a in cmd]
                    if "--genkey" in args and "secret" in args:
                        Path(args[-1]).write_text(_FakePkiStore.FAKE_TA, encoding="utf-8")
                        return ProcessResult(args, 0, "", "")
                    if "-out" in args:
                        out_p = Path(args[args.index("-out") + 1])
                        if "genpkey" in args:
                            key_tag = "CA" if "ca.key" in out_p.name else "SRV"
                            out_p.write_text(f"KEY-{key_tag}\n", encoding="utf-8")
                        elif out_p.suffix == ".csr":
                            out_p.write_text("CSR\n", encoding="utf-8")
                        else:
                            crt_tag = "CA" if "ca.crt" in out_p.name else "SRV"
                            out_p.write_text(f"CERT-{crt_tag}\n", encoding="utf-8")
                        return ProcessResult(args, 0, "", "")
                    if "-pubkey" in args:
                        in_p = Path(args[args.index("-in") + 1])
                        pub = "PUB-CA\n" if "ca" in in_p.name else "PUB-SRV\n"
                        return ProcessResult(args, 0, pub, "")
                    if "pkey" in args and "-pubout" in args:
                        in_p = Path(args[args.index("-in") + 1])
                        pub = "PUB-CA\n" if "ca" in in_p.name else "PUB-SRV\n"
                        return ProcessResult(args, 0, pub, "")
                    if "verify" in args:
                        return ProcessResult(args, 0, "server.crt: OK\n", "")
                    if "-dates" in args:
                        in_p = Path(args[args.index("-in") + 1])
                        subj = "CN=OpenVPN-CA" if "ca" in in_p.name else "CN=server"
                        not_after = (
                            "Dec  1 00:00:00 2036 GMT"
                            if "ca" in in_p.name
                            else "Mar  8 00:00:00 2029 GMT"
                        )
                        out = (
                            f"subject={subj}\n"
                            "notBefore=Dec  4 00:00:00 2026 GMT\n"
                            f"notAfter={not_after}\n"
                        )
                        return ProcessResult(args, 0, out, "")
                    return ProcessResult(args, 0, "", "")

            pki_runner = _StubPkiRunner()

        fake_auth = tmp_path / "orphan_pki_case" / "bundled_auth.exe"
        fake_auth.write_bytes(b"MZ-fake-bundled-auth")

        paths = RuntimePaths(
            app_dir=app_dir,
            data_dir=data_dir,
            openvpn_dir=ovpn_dir,
            bin_dir=sys_ovpn_bin if has_real_toolchain else bin_dir,
            config_dir=config_dir,
            log_dir=log_dir,
            openvpn_exe=ovpn_exe,
            openssl_exe=ossl_exe,
            under_user_profile=True,
            has_reparse_point=False,
        )
        acl = NoOpAclAdapter()
        svc_ctl = _FakeServiceController(
            state=ServiceState.STOPPED,
            server_log=paths.server_log,
        )
        mgmt = _FakeMgmtClient()
        real_pki = PkiStore(acl=acl, runner=pki_runner, is_admin_fn=lambda: True)
        services = AppServices(
            paths=paths,
            settings_repo=SettingsRepository(paths.settings_file, acl=acl),
            account_repo=AccountRepository(paths.users_csv, acl=acl),
            acl=acl,
            service_ctl=svc_ctl,
            mgmt_client=mgmt,  # type: ignore[arg-type]
            pki_store=real_pki,
            is_admin_fn=lambda: True,
            auth_exe_locator=lambda: fake_auth,
            mgmt_port=17505,
            auto_detect_openvpn=False,
            allow_user_profile_dir=True,
        )

        # 1) Verify all 3 empty-data states (deleted data/, empty data/, empty data/pki/)
        #    and all 4 PROJECTED_CONFIG_FILES produce 100% consistent detection
        for dir_mode in ("deleted_data", "empty_data", "empty_pki"):
            if data_dir.exists():
                shutil.rmtree(data_dir)
            if dir_mode == "empty_data":
                data_dir.mkdir(parents=True)
            elif dir_mode == "empty_pki":
                paths.pki_dir.mkdir(parents=True)

            clean_summary = real_pki.inspect_certificates(paths)
            assert clean_summary.present is False
            assert clean_summary.detail == "尚未初始化 PKI 证书与密钥。"
            assert services.has_existing_pki_files() is False

            for proj_name in PROJECTED_CONFIG_FILES:
                proj_file = config_dir / proj_name
                proj_file.write_text(f"RESIDUAL-{proj_name}\n", encoding="utf-8")
                try:
                    orphan_summary = real_pki.inspect_certificates(paths)
                    assert orphan_summary.present is False
                    assert orphan_summary.valid is False
                    assert orphan_summary.detail == ORPHAN_PROJECTED_PKI_DETAIL
                    assert services.has_existing_pki_files() is True
                finally:
                    proj_file.unlink()

        # 2) Reproduce exact user upgrade deadlock scenario:
        #    data/ deleted completely, while config-auto/ retains ca.crt + server.ovpn + ghost CCD
        if data_dir.exists():
            shutil.rmtree(data_dir)
        legacy_ca_payload = "-----BEGIN CERTIFICATE-----\nLEGACY-ORPHAN-CA-2025\n-----END CERTIFICATE-----\n"
        (config_dir / "ca.crt").write_text(legacy_ca_payload, encoding="utf-8")
        assert paths.server_ovpn is not None and paths.ccd_dir is not None
        paths.server_ovpn.write_text(
            build_server_config(paths, ServerNetworkConfig(), mgmt_port=17505),
            encoding="utf-8",
        )
        paths.ccd_dir.mkdir(parents=True, exist_ok=True)
        (paths.ccd_dir / "ghost_old_node").write_text(
            "ifconfig-push 10.8.0.55 255.255.255.0\n",
            encoding="ascii",
        )

        assert services.has_existing_pki_files() is True
        snap_initial = services.inspect_health()
        assert snap_initial.cert.present is False
        assert snap_initial.cert.detail == ORPHAN_PROJECTED_PKI_DETAIL
        assert DriftFlag.PKI_MISSING in snap_initial.drift_flags
        assert DriftFlag.UNCONFIGURED in snap_initial.drift_flags

        # Without overwrite=True, backend rejects initialization
        with pytest.raises(PkiError, match="请确认覆盖"):
            services.initialize_pki(overwrite=False)

        # 3) Verify MainWindow + DeployTab._on_initialize_pki confirmation & overwrite=True flow
        prompts: list[tuple[str, str, dict[str, object]]] = []
        ui_errors: list[tuple[str, str]] = []
        confirm_answer = False

        def fake_askyesno(title: str, message: str, **kw: object) -> bool:
            prompts.append((title, message, dict(kw)))
            return confirm_answer

        def fake_showerror(title: str, message: str, **_kw: object) -> None:
            ui_errors.append((title, message))

        monkeypatch.setattr(tab_deploy_mod.messagebox, "askyesno", fake_askyesno)
        monkeypatch.setattr(tab_deploy_mod.messagebox, "showerror", fake_showerror)

        win = MainWindow(services, auto_poll=False)
        try:
            win.withdraw()
            win.update_idletasks()
            # Residual server.ovpn without data/ runtime files opens directly on DeployTab (index 2)
            assert win.notebook.index(win.notebook.select()) == 2
            assert win.tab_deploy._lbl_ca_meta.cget("text") == ORPHAN_PROJECTED_PKI_DETAIL
            assert str(win.tab_deploy.btn_renew_cert.cget("state")) == "disabled"

            # User clicks "No" -> aborts cleanly without touching orphan ca.crt
            confirm_answer = False
            win.tab_deploy._on_initialize_pki()
            assert len(prompts) == 1
            p_title, p_msg, p_kw = prompts[0]
            assert "config-auto" in p_msg and "data\\backup" in p_msg
            assert p_kw.get("icon") == "warning"
            assert p_kw.get("default") == tab_deploy_mod.messagebox.NO
            assert (config_dir / "ca.crt").read_text(encoding="utf-8") == legacy_ca_payload
            assert not paths.pki_dir.exists()

            # User clicks "Yes" -> passes overwrite=True, backs up config-auto/ca.crt, and initializes PKI
            prompts.clear()
            confirm_answer = True
            win.tab_deploy._on_initialize_pki()

            deadline = time.monotonic() + 20.0
            while win.runner.is_busy and time.monotonic() < deadline:
                win.update()
                time.sleep(0.02)
            win.update()

            assert len(prompts) == 1
            assert ui_errors == []

            backups = list(paths.backup_dir.glob("config-ca.crt.*.bak"))
            assert len(backups) == 1
            assert backups[0].read_text(encoding="utf-8") == legacy_ca_payload

            for src_name in PKI_SOURCE_FILES:
                assert (paths.pki_dir / src_name).is_file()
            for cfg_name in PROJECTED_CONFIG_FILES:
                assert (config_dir / cfg_name).is_file()
            assert (config_dir / "ca.crt").read_text(encoding="utf-8") != legacy_ca_payload

            assert win._snapshot is not None
            assert win._snapshot.cert.present is True
            assert win._snapshot.cert.valid is True
            # Until apply_server_config restores data/{auth.exe, management.pw, tmp, users.csv},
            # UNCONFIGURED stays set so premature client profile export remains gated
            assert DriftFlag.UNCONFIGURED in win._snapshot.drift_flags
            assert str(win.tab_accounts.btn_export_emp.cget("state")) == "disabled"

            # Apply server config to complete recovery & purge ghost CCD file
            snap_deployed = services.apply_server_config(ServerNetworkConfig())
            win._apply_snapshot(snap_deployed, initial=False)
            assert DriftFlag.UNCONFIGURED not in snap_deployed.drift_flags
            assert paths.auth_exe.is_file()
            assert paths.mgmt_pw_file.is_file()
            assert paths.users_csv.is_file()
            assert paths.tmp_dir.is_dir()
            assert not (paths.ccd_dir / "ghost_old_node").exists()
        finally:
            if win.winfo_exists():
                win._on_close()

    def test_ast_layer_boundaries_zero_tkinter_in_backend_and_zero_legacy_identifiers(
        self,
    ) -> None:
        src_pkg = REPO_ROOT / "src" / "ovpn_manager"
        forbidden_by_layer: dict[str, set[str]] = {
            "domain": {"tkinter", "ovpn_manager.infra", "ovpn_manager.app", "ovpn_manager.ui"},
            "infra": {"tkinter", "ovpn_manager.app", "ovpn_manager.ui"},
            "app": {"tkinter", "ovpn_manager.ui"},
        }

        for layer, forbidden_prefixes in forbidden_by_layer.items():
            layer_dir = src_pkg / layer
            py_files = sorted(layer_dir.glob("*.py"))
            assert py_files, f"Expected Python modules in {layer_dir}"
            for py_file in py_files:
                tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
                for node in ast.walk(tree):
                    imported: list[str] = []
                    if isinstance(node, ast.Import):
                        imported.extend(alias.name for alias in node.names)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imported.append(node.module)

                    for mod in imported:
                        for bad in forbidden_prefixes:
                            assert not (
                                mod == bad or mod.startswith(bad + ".")
                            ), f"{py_file.name} illegally imports {mod!r} (violates {bad!r})"

        # Scan all production source files in src/ and cmd/ (excluding *_test.go) for legacy tokens
        legacy_tokens = (
            "password_" + "sha256",
            "OPENVPN_" + "USERS_CSV",
            "username,password_hash,enabled,fixed_ip\n",
        )
        prod_files = [
            *sorted((REPO_ROOT / "src").rglob("*.py")),
            *[
                p
                for p in sorted((REPO_ROOT / "cmd").rglob("*.go"))
                if not p.name.endswith("_test.go")
            ],
        ]
        assert prod_files
        for src_file in prod_files:
            content = src_file.read_text(encoding="utf-8")
            for token in legacy_tokens:
                assert token not in content, f"Legacy token {token!r} found in {src_file}"


# --------------------------------------------------------------------------- #
# 8. CLI --version & Release v1.0.0 Metadata Anti-Drift Gates
# --------------------------------------------------------------------------- #
class TestCliVersionAndReleaseMetadata:
    def test_pyproject_and_pyinstaller_spec_match_app_version_1_0_0(self) -> None:
        assert APP_VERSION == "1.0.0"
        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        assert pyproject["project"]["version"] == APP_VERSION == "1.0.0"

        spec_path = REPO_ROOT / "vpn-gui.spec"
        spec_source = spec_path.read_text(encoding="utf-8")
        spec_tree = ast.parse(spec_source, filename=str(spec_path))

        preamble_nodes: list[ast.stmt] = []
        exe_has_version_kw = False
        for stmt in spec_tree.body:
            if (
                isinstance(stmt, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "a" for t in stmt.targets)
            ):
                break
            preamble_nodes.append(stmt)

        for node in ast.walk(spec_tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "EXE":
                exe_has_version_kw = any(
                    kw.arg == "version"
                    and isinstance(kw.value, ast.Name)
                    and kw.value.id == "APP_VERSION_INFO"
                    for kw in node.keywords
                )

        assert exe_has_version_kw, "EXE(...) in vpn-gui.spec must receive version=APP_VERSION_INFO"

        preamble_mod = ast.Module(body=preamble_nodes, type_ignores=[])
        ns: dict[str, object] = {"SPECPATH": str(REPO_ROOT)}
        exec(compile(preamble_mod, str(spec_path), "exec"), ns)

        assert ns["APP_NAME"] == APP_NAME
        assert ns["APP_VERSION"] == "1.0.0"
        assert ns["APP_VERSION_TUPLE"] == (1, 0, 0, 0)

        ver_info = ns["APP_VERSION_INFO"]
        raw_bytes = ver_info.toRaw()  # type: ignore[attr-defined]
        assert isinstance(raw_bytes, bytes) and len(raw_bytes) > 0
        assert ver_info.ffi.fileVersionMS == (1 << 16) | 0  # type: ignore[attr-defined]
        assert ver_info.ffi.fileVersionLS == 0  # type: ignore[attr-defined]
        assert ver_info.ffi.productVersionMS == (1 << 16) | 0  # type: ignore[attr-defined]
        assert ver_info.ffi.productVersionLS == 0  # type: ignore[attr-defined]

        str_table = ver_info.kids[0].kids[0]  # type: ignore[attr-defined]
        assert str_table.name == "080404B0"
        entries = {item.name: item.val for item in str_table.kids}
        assert entries["FileVersion"] == "1.0.0"
        assert entries["ProductVersion"] == "1.0.0"
        assert entries["FileDescription"] == APP_NAME
        assert entries["ProductName"] == APP_NAME
        assert entries["InternalName"] == "vpn-gui"
        assert entries["OriginalFilename"] == "vpn-gui.exe"

    def test_cli_version_flag_writes_exact_version_and_skips_gui_startup(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def forbid_services(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("create_app_services must not be called for --version")

        monkeypatch.setattr(cli_mod, "create_app_services", forbid_services)
        buf_out = io.StringIO()
        buf_err = io.StringIO()
        monkeypatch.setattr(sys, "stdout", buf_out)
        monkeypatch.setattr(sys, "stderr", buf_err)

        assert cli_mod.main(["--version"]) == 0
        assert buf_out.getvalue() == f"{APP_VERSION}\n" == "1.0.0\n"
        assert buf_err.getvalue() == ""

    def test_cli_version_flag_returns_zero_when_stdout_and_stderr_are_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def forbid_services(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("create_app_services must not be called for --version")

        monkeypatch.setattr(cli_mod, "create_app_services", forbid_services)
        monkeypatch.setattr(sys, "stdout", None)
        monkeypatch.setattr(sys, "stderr", None)

        assert cli_mod.main(["--version"]) == 0
