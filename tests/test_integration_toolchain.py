from __future__ import annotations

from datetime import date, timedelta
from ipaddress import IPv4Network
import os
from pathlib import Path
import shutil
import socket
import subprocess
import time

import pytest

from ovpn_manager.domain.config_codec import (
    build_client_config,
    build_server_config,
    parse_applied_server_config,
)
from ovpn_manager.domain.errors import PkiError
from ovpn_manager.domain.models import (
    Account,
    Proto,
    RuntimePaths,
    ServerNetworkConfig,
)
from ovpn_manager.domain.password import MIN_ITERATIONS, hash_password
from ovpn_manager.infra.acl import NoOpAclAdapter
from ovpn_manager.infra.fs import sha256_file
from ovpn_manager.infra.mgmt_client import ManagementClient
from ovpn_manager.infra.pki_store import PkiStore
from ovpn_manager.infra.process import CREATE_NO_WINDOW
from ovpn_manager.infra.repositories import AccountRepository

REPO_ROOT = Path(__file__).resolve().parents[1]
BUILT_AUTH_EXE = (
    REPO_ROOT / "build" / "auth.exe"
    if (REPO_ROOT / "build" / "auth.exe").is_file()
    else REPO_ROOT / "dist" / "auth.exe"
)
SYSTEM_OPENVPN_BIN = Path(r"C:\Program Files\OpenVPN\bin")
SYSTEM_OPENSSL_EXE = SYSTEM_OPENVPN_BIN / "openssl.exe"
SYSTEM_OPENVPN_EXE = SYSTEM_OPENVPN_BIN / "openvpn.exe"
HAS_OPENVPN_TOOLCHAIN = SYSTEM_OPENSSL_EXE.is_file() and SYSTEM_OPENVPN_EXE.is_file()


def _allocate_ephemeral_port() -> int:
    import random

    for _ in range(60):
        candidate = random.randint(20000, 45000)
        if candidate == 7505:
            continue
        try:
            with (
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stcp,
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sudp,
            ):
                stcp.bind(("127.0.0.1", candidate))
                sudp.bind(("127.0.0.1", candidate))
                return candidate
        except OSError:
            continue
    raise RuntimeError("Unable to allocate isolated unreserved port in 20000..45000")


# --------------------------------------------------------------------------- #
# 1. Cross-Language Contract: Python 6-Column CSV <-> Go build/auth.exe
# --------------------------------------------------------------------------- #
class TestPythonGoAuthBinaryContract:
    def test_auth_exe_verifies_6col_csv_expiry_iroutes_and_rejects_legacy_4col(
        self, tmp_path: Path
    ) -> None:
        assert BUILT_AUTH_EXE.is_file(), f"Missing compiled {BUILT_AUTH_EXE}"

        auth_dir = tmp_path / "isolated auth dir"
        auth_dir.mkdir()
        local_auth_exe = auth_dir / "auth.exe"
        shutil.copy2(BUILT_AUTH_EXE, local_auth_exe)

        csv_path = auth_dir / "users.csv"
        repo = AccountRepository(csv_path, acl=NoOpAclAdapter())
        pw_ascii = "Correct-Horse-Battery-99!"
        pw_utf8 = "安全口令-2026-Strong!"
        pw_hash_ascii = hash_password(pw_ascii, iterations=MIN_ITERATIONS)

        today = date.today()
        today_str = today.isoformat()
        yesterday_str = (today - timedelta(days=1)).isoformat()

        repo.save_all(
            [
                Account(
                    "alice",
                    pw_hash_ascii,
                    True,
                    "10.8.0.2",
                    "",
                    ("192.168.20.0/24", "10.50.0.0/16"),
                ),
                Account(
                    "utf8user",
                    hash_password(pw_utf8, iterations=MIN_ITERATIONS),
                    True,
                    "",
                ),
                Account("expiring_today", pw_hash_ascii, True, "", today_str, ()),
                Account("expired_yesterday", pw_hash_ascii, True, "", yesterday_str, ()),
                Account("disabled1", pw_hash_ascii, False, ""),
            ]
        )

        def run_auth(cred_bytes: bytes, extra_env: dict[str, str] | None = None) -> int:
            cred_file = tmp_path / f"cred_{time.monotonic_ns()}.txt"
            cred_file.write_bytes(cred_bytes)
            env = dict(os.environ)
            if extra_env:
                env.update(extra_env)
            res = subprocess.run(
                [str(local_auth_exe), str(cred_file)],
                capture_output=True,
                creationflags=CREATE_NO_WINDOW,
                env=env,
                timeout=15.0,
                check=False,
            )
            return res.returncode

        # 1) Valid ASCII & UTF-8 accounts (long-term with semicolon iroutes, LF and CRLF) -> 0
        assert run_auth(f"alice\n{pw_ascii}\n".encode("utf-8")) == 0
        assert run_auth(f"utf8user\r\n{pw_utf8}".encode("utf-8")) == 0

        # 2) Expiration calendar boundary: expiring today -> 0 (allowed all day); expired yesterday -> 1
        assert run_auth(f"expiring_today\n{pw_ascii}\n".encode("utf-8")) == 0
        assert run_auth(f"expired_yesterday\n{pw_ascii}\n".encode("utf-8")) == 1

        # 3) Wrong password & disabled account -> 1
        assert run_auth(b"alice\nWrong-Password-999!\n") == 1
        assert run_auth(f"disabled1\n{pw_ascii}\n".encode("utf-8")) == 1

        # 4) Leading/trailing whitespace around username -> 1 (zero silent trimming!)
        assert run_auth(f" alice\n{pw_ascii}\n".encode("utf-8")) == 1
        assert run_auth(f"alice \n{pw_ascii}\n".encode("utf-8")) == 1

        # 5) Multi-line (>2 lines), bare CR, and oversized (>4096B) credential files -> 1
        assert run_auth(f"alice\n{pw_ascii}\nextra-line\n".encode("utf-8")) == 1
        assert run_auth(f"alice\r{pw_ascii}\n".encode("utf-8")) == 1
        assert run_auth(b"alice\n" + (b"A" * 4100) + b"\n") == 1

        # 6) Removed environment backdoor: setting OPENVPN_USERS_CSV to a decoy CSV is ignored
        decoy_csv = tmp_path / "decoy.csv"
        decoy_repo = AccountRepository(decoy_csv, acl=NoOpAclAdapter())
        decoy_repo.save_all(
            [Account("attacker", pw_hash_ascii, True, "")]
        )
        env_key = "OPENVPN_" + "USERS_CSV"
        assert (
            run_auth(
                f"attacker\n{pw_ascii}\n".encode("utf-8"),
                extra_env={env_key: str(decoy_csv)},
            )
            == 1
        )

        # 7) Legacy 4-column users.csv MUST fail closed (rejects even valid alice credentials!)
        csv_path.write_text(
            "username,password_hash,enabled,fixed_ip\n"
            f"alice,{pw_hash_ascii},1,10.8.0.2\n",
            encoding="utf-8",
        )
        assert run_auth(f"alice\n{pw_ascii}\n".encode("utf-8")) == 1

        # 8) Invalid expires_at or invalid iroutes in ANY row MUST fail closed across entire table
        for corrupted_row in (
            f"bad_date,{pw_hash_ascii},1,,2026-02-30,",
            f"bad_ir_mask,{pw_hash_ascii},1,,,192.168.20.1/24",
            f"bad_ir_empty,{pw_hash_ascii},1,,,192.168.20.0/24;",
            f"bad_ir_slash32,{pw_hash_ascii},1,,,192.168.20.1/32",
        ):
            csv_path.write_text(
                "username,password_hash,enabled,fixed_ip,expires_at,iroutes\n"
                f"alice,{pw_hash_ascii},1,10.8.0.2,,\n"
                f"{corrupted_row}\n",
                encoding="utf-8",
            )
            assert run_auth(f"alice\n{pw_ascii}\n".encode("utf-8")) == 1


# --------------------------------------------------------------------------- #
# 2. Real OpenSSL + OpenVPN User-Mode Integration in Isolated Space-Path %TEMP%
# --------------------------------------------------------------------------- #
@pytest.mark.skipif(
    not HAS_OPENVPN_TOOLCHAIN,
    reason=r"Requires C:\Program Files\OpenVPN\bin\{openssl.exe, openvpn.exe}",
)
class TestRealOpenVpnToolchainIntegration:
    @staticmethod
    def _make_temp_paths_with_spaces(tmp_path: Path) -> RuntimePaths:
        base = tmp_path / "OpenVPN Isolated Test Workspace"
        app_dir = base / "Console App"
        data_dir = app_dir / "data dir"
        ovpn_root = base / "OpenVPN Runtime"
        config_dir = ovpn_root / "config-auto"
        log_dir = ovpn_root / "log dir"
        for d in (app_dir, data_dir, config_dir, log_dir):
            d.mkdir(parents=True, exist_ok=True)

        return RuntimePaths(
            app_dir=app_dir,
            data_dir=data_dir,
            openvpn_dir=ovpn_root,
            bin_dir=SYSTEM_OPENVPN_BIN,
            config_dir=config_dir,
            log_dir=log_dir,
            openvpn_exe=SYSTEM_OPENVPN_EXE,
            openssl_exe=SYSTEM_OPENSSL_EXE,
        )

    @staticmethod
    def _openssl_x509_text(cert_path: Path) -> str:
        res = subprocess.run(
            [str(SYSTEM_OPENSSL_EXE), "x509", "-in", str(cert_path), "-noout", "-text"],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            creationflags=CREATE_NO_WINDOW,
        )
        return res.stdout

    @staticmethod
    def _openssl_serial(cert_path: Path) -> str:
        res = subprocess.run(
            [str(SYSTEM_OPENSSL_EXE), "x509", "-in", str(cert_path), "-noout", "-serial"],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            creationflags=CREATE_NO_WINDOW,
        )
        return res.stdout.strip()

    def test_pki_initialize_extensions_renew_key_rotation_and_rollback_atomicity(
        self, tmp_path: Path
    ) -> None:
        paths = self._make_temp_paths_with_spaces(tmp_path)
        pki = PkiStore(acl=NoOpAclAdapter())

        summary = pki.initialize(paths)
        assert summary.present is True
        assert summary.valid is True
        assert summary.ca_days_left >= 3648
        assert summary.server_days_left >= 823

        ca_text = self._openssl_x509_text(paths.pki_dir / "ca.crt")
        assert "CA:TRUE, pathlen:0" in ca_text
        assert "Certificate Sign" in ca_text
        assert "CRL Sign" in ca_text
        assert "X509v3 Subject Key Identifier" in ca_text

        srv_text = self._openssl_x509_text(paths.pki_dir / "server.crt")
        assert "CA:FALSE" in srv_text
        assert "TLS Web Server Authentication" in srv_text
        assert "DNS:server" in srv_text
        assert "X509v3 Subject Key Identifier" in srv_text
        assert "X509v3 Authority Key Identifier" in srv_text

        proj_present, proj_match, _ = pki.check_config_projection(paths)
        assert proj_present is True and proj_match is True

        ca_hash_before = sha256_file(paths.pki_dir / "ca.crt")
        srv_key_hash_before = sha256_file(paths.pki_dir / "server.key")
        srv_serial_before = self._openssl_serial(paths.pki_dir / "server.crt")

        assert paths.config_dir is not None
        tampered_ca = paths.config_dir / "ca.crt"
        orig_ca_bytes = tampered_ca.read_bytes()
        tampered_ca.write_bytes(orig_ca_bytes + b"\n")
        with pytest.raises(PkiError, match="不一致"):
            pki.renew_server_cert(paths)
        assert sha256_file(paths.pki_dir / "server.key") == srv_key_hash_before
        assert self._openssl_serial(paths.pki_dir / "server.crt") == srv_serial_before

        tampered_ca.write_bytes(orig_ca_bytes)
        renewed = pki.renew_server_cert(paths)
        assert renewed.valid is True
        assert sha256_file(paths.pki_dir / "ca.crt") == ca_hash_before
        assert sha256_file(paths.pki_dir / "server.key") != srv_key_hash_before
        assert self._openssl_serial(paths.pki_dir / "server.crt") != srv_serial_before

        proj_present2, proj_match2, _ = pki.check_config_projection(paths)
        assert proj_present2 is True and proj_match2 is True
        assert list(paths.backup_dir.glob("pki-server.key.*.bak"))
        assert list(paths.backup_dir.glob("pki-server.crt.*.bak"))

    @pytest.mark.parametrize("proto", ["udp", "tcp"])
    def test_usermode_openvpn_dev_null_udp_and_tcp_with_real_management_handshake(
        self, tmp_path: Path, proto: Proto
    ) -> None:
        paths = self._make_temp_paths_with_spaces(tmp_path / f"proto_{proto}")
        assert paths.config_dir is not None and paths.ccd_dir is not None and paths.server_log is not None

        paths.tmp_dir.mkdir(parents=True, exist_ok=True)
        paths.ccd_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(BUILT_AUTH_EXE, paths.auth_exe)
        paths.mgmt_pw_file.write_text("RealMgmtHandshakeSecret2026\n", encoding="ascii")

        pki = PkiStore(acl=NoOpAclAdapter())
        pki.initialize(paths)

        biz_port = _allocate_ephemeral_port()
        mgmt_port = _allocate_ephemeral_port()
        while mgmt_port == biz_port:
            mgmt_port = _allocate_ephemeral_port()

        cfg = ServerNetworkConfig(
            port=biz_port,
            proto=proto,
            subnet=IPv4Network("10.188.0.0/24"),
            client_to_client=False,
            bind_ip="127.0.0.1",
        )
        rendered = build_server_config(paths, cfg, mgmt_port=mgmt_port)
        test_ovpn = paths.config_dir / f"server-{proto}.ovpn"
        test_ovpn.write_text(
            "ifconfig-noexec\nroute-noexec\n" + rendered,
            encoding="utf-8",
        )

        proc = subprocess.Popen(
            [str(SYSTEM_OPENVPN_EXE), "--config", str(test_ovpn), "--dev", "null"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        try:
            deadline = time.monotonic() + 12.0
            ready = False
            while time.monotonic() < deadline:
                if paths.server_log.is_file():
                    log_txt = paths.server_log.read_text(encoding="utf-8", errors="replace")
                    if "Initialization Sequence Completed" in log_txt:
                        ready = True
                        break
                    if "Options error:" in log_txt or "Exiting due to fatal error" in log_txt:
                        pytest.fail(f"OpenVPN ({proto}) failed with error:\n{log_txt}")
                if proc.poll() is not None:
                    out = proc.stdout.read() if proc.stdout else ""
                    log_txt = (
                        paths.server_log.read_text(encoding="utf-8", errors="replace")
                        if paths.server_log.is_file()
                        else ""
                    )
                    pytest.fail(
                        f"OpenVPN ({proto}) exited prematurely (rc={proc.returncode}):\n{out}\n{log_txt}"
                    )
                time.sleep(0.2)

            assert ready, f"Timed out waiting for OpenVPN ({proto}) Initialization Sequence Completed"
            final_srv_log = paths.server_log.read_text(encoding="utf-8", errors="replace")
            assert "not supported by ovpn-dco" not in final_srv_log.lower(), final_srv_log

            mgmt = ManagementClient(host="127.0.0.1", port=mgmt_port, timeout=5.0)
            ver_lines = mgmt.execute("version", paths.mgmt_pw_file, expect_multiline=True)
            assert any("OpenVPN Version:" in ln for ln in ver_lines)

            status_lines = mgmt.execute("status 3", paths.mgmt_pw_file, expect_multiline=True)
            assert any(ln.startswith("TITLE\tOpenVPN") for ln in status_lines)
            assert mgmt.read_online_sessions(paths.mgmt_pw_file) == []
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5.0)

    def test_enterprise_slash22_mssfix_routes_iroutes_dns_redirect_gw_real_openvpn_boot(
        self, tmp_path: Path
    ) -> None:
        paths = self._make_temp_paths_with_spaces(tmp_path / "enterprise_full_boot")
        assert (
            paths.config_dir is not None
            and paths.log_dir is not None
            and paths.ccd_dir is not None
            and paths.server_log is not None
        )
        paths.tmp_dir.mkdir(parents=True, exist_ok=True)
        paths.ccd_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(BUILT_AUTH_EXE, paths.auth_exe)
        paths.mgmt_pw_file.write_text("EntFullBootMgmtSecret2026\n", encoding="ascii")

        pki = PkiStore(acl=NoOpAclAdapter())
        pki.initialize(paths)

        repo = AccountRepository(paths.users_csv, acl=NoOpAclAdapter())
        pw_hash = hash_password("BranchNode#2026!", iterations=MIN_ITERATIONS)
        accounts = [
            Account(
                "branch-sh",
                pw_hash,
                True,
                "10.192.0.2",
                "2028-12-31",
                ("192.168.20.0/24", "192.168.30.0/24"),
            ),
            Account("emp-01", pw_hash, True, "", "2027-06-30", ()),
        ]
        repo.save_all(accounts)

        subnet_s22 = IPv4Network("10.192.0.0/22")
        repo.reconcile_ccd(accounts, subnet_s22, paths.ccd_dir)
        assert (paths.ccd_dir / "branch-sh").is_file()

        biz_port = _allocate_ephemeral_port()
        mgmt_port = _allocate_ephemeral_port()
        while mgmt_port == biz_port:
            mgmt_port = _allocate_ephemeral_port()

        full_cfg = ServerNetworkConfig(
            port=biz_port,
            proto="udp",
            subnet=subnet_s22,
            client_to_client=False,
            bind_ip="127.0.0.1",
            push_routes=(IPv4Network("172.16.0.0/16"), IPv4Network("10.200.1.0/24")),
            redirect_gateway=True,
            dns_servers=("223.5.5.5", "10.192.0.1"),
            dns_domain="corp.internal",
            duplicate_cn=False,
            mssfix=1400,
            max_clients=500,
            auth_token_seconds=43200,
            log_verb=3,
        )
        all_iroutes = [ir for acct in accounts for ir in acct.iroutes]
        rendered = build_server_config(
            paths, full_cfg, mgmt_port=mgmt_port, client_iroutes=all_iroutes
        )
        assert "server 10.192.0.0 255.255.252.0 nopool\n" in rendered
        assert "ifconfig-pool 10.192.1.0 10.192.3.254 255.255.252.0\n" in rendered
        assert "mssfix 1400\n" in rendered
        assert "route 192.168.20.0 255.255.255.0\n" in rendered
        assert 'push "route 172.16.0.0 255.255.0.0"\n' in rendered
        assert 'push "redirect-gateway def1"\n' in rendered
        assert 'push "block-outside-dns"\n' in rendered
        assert 'push "dhcp-option DNS 223.5.5.5"\n' in rendered
        assert 'push "dhcp-option DOMAIN corp.internal"\n' in rendered
        assert "disable-dco" not in rendered

        parsed_back = parse_applied_server_config(rendered)
        assert parsed_back.network == full_cfg
        assert parsed_back.applied_iroutes == (
            IPv4Network("192.168.20.0/24"),
            IPv4Network("192.168.30.0/24"),
        )

        server_ovpn = paths.config_dir / "server.ovpn"
        server_ovpn.write_text(
            "ifconfig-noexec\nroute-noexec\n" + rendered,
            encoding="utf-8",
        )

        proc = subprocess.Popen(
            [
                str(SYSTEM_OPENVPN_EXE),
                "--log",
                str(paths.server_log),
                "--config",
                str(server_ovpn),
                "--dev",
                "null",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        try:
            deadline = time.monotonic() + 12.0
            log_txt = ""
            ready = False
            while time.monotonic() < deadline:
                if paths.server_log.is_file():
                    log_txt = paths.server_log.read_text(encoding="utf-8", errors="replace")
                    if "Initialization Sequence Completed" in log_txt:
                        ready = True
                        break
                    if "Options error:" in log_txt or "Exiting due to fatal error" in log_txt:
                        pytest.fail(f"Enterprise OpenVPN config failed:\n{log_txt}")
                if proc.poll() is not None:
                    out = proc.stdout.read() if proc.stdout else ""
                    pytest.fail(
                        f"Enterprise OpenVPN exited early (rc={proc.returncode}):\n{out}\n{log_txt}"
                    )
                time.sleep(0.2)

            assert ready, f"Timed out waiting for enterprise server boot:\n{log_txt}"
            lowered = log_txt.lower()
            assert "options error" not in lowered, log_txt
            assert "not supported by ovpn-dco" not in lowered, log_txt
            for ln in lowered.splitlines():
                if "disabling data channel offload" in ln:
                    assert "null tun type selected" in ln, log_txt
            assert "deprecated option" not in lowered, log_txt
            assert "unsupported" not in lowered, log_txt

            mgmt = ManagementClient(host="127.0.0.1", port=mgmt_port, timeout=5.0)
            status_lines = mgmt.execute("status 3", paths.mgmt_pw_file, expect_multiline=True)
            assert any(ln.startswith("TITLE\tOpenVPN") for ln in status_lines)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5.0)

    def test_openvpnserv2_cli_log_override_writes_server_log_with_zero_ecdh_warnings(
        self, tmp_path: Path
    ) -> None:
        paths = self._make_temp_paths_with_spaces(tmp_path / "openvpnserv2_sim")
        assert (
            paths.config_dir is not None
            and paths.log_dir is not None
            and paths.ccd_dir is not None
            and paths.server_log is not None
        )
        assert paths.server_log == paths.log_dir / "server.log"

        paths.tmp_dir.mkdir(parents=True, exist_ok=True)
        paths.ccd_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(BUILT_AUTH_EXE, paths.auth_exe)
        paths.mgmt_pw_file.write_text("Serv2SimMgmtSecret2026\n", encoding="ascii")

        pki = PkiStore(acl=NoOpAclAdapter())
        pki.initialize(paths)

        biz_port = _allocate_ephemeral_port()
        mgmt_port = _allocate_ephemeral_port()
        while mgmt_port == biz_port:
            mgmt_port = _allocate_ephemeral_port()

        cfg = ServerNetworkConfig(
            port=biz_port,
            proto="udp",
            subnet=IPv4Network("10.189.0.0/24"),
            client_to_client=False,
            bind_ip="127.0.0.1",
        )
        rendered = build_server_config(paths, cfg, mgmt_port=mgmt_port)
        assert "tls-groups X25519:secp256r1" in rendered
        assert "ecdh-curve" not in rendered
        assert "data-ciphers AES-256-GCM:AES-128-GCM\n" in rendered
        assert "CHACHA20-POLY1305" not in rendered
        assert "auth SHA256" not in rendered
        assert "disable-dco" not in rendered

        server_ovpn = paths.config_dir / "server.ovpn"
        server_ovpn.write_text(
            "ifconfig-noexec\nroute-noexec\n" + rendered,
            encoding="utf-8",
        )

        cli_log_path = paths.log_dir / "server.log"
        proc = subprocess.Popen(
            [
                str(SYSTEM_OPENVPN_EXE),
                "--log",
                str(cli_log_path),
                "--config",
                str(server_ovpn),
                "--dev",
                "null",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        try:
            deadline = time.monotonic() + 12.0
            log_txt = ""
            ready = False
            while time.monotonic() < deadline:
                if paths.server_log.is_file():
                    log_txt = paths.server_log.read_text(encoding="utf-8", errors="replace")
                    if "Initialization Sequence Completed" in log_txt:
                        ready = True
                        break
                    if "Options error:" in log_txt or "Exiting due to fatal error" in log_txt:
                        pytest.fail(f"OpenVPN failed under --log override:\n{log_txt}")
                if proc.poll() is not None:
                    out = proc.stdout.read() if proc.stdout else ""
                    pytest.fail(
                        f"OpenVPN exited prematurely (rc={proc.returncode}):\n{out}\n{log_txt}"
                    )
                time.sleep(0.2)

            assert ready, f"Timed out waiting for Initialization Sequence Completed in {paths.server_log}"
            assert not (paths.log_dir / "openvpn.log").exists()
            lowered_log = log_txt.lower()
            assert "ecdh-curve" not in lowered_log, log_txt
            assert "not supported by ovpn-dco" not in lowered_log, log_txt
            assert "unsupported" not in lowered_log, log_txt
            assert "deprecated option" not in lowered_log, log_txt
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5.0)

    def test_dco_ciphers_disable_dco_pairing_and_client_profile_zero_dco_warnings(
        self, tmp_path: Path
    ) -> None:
        paths = self._make_temp_paths_with_spaces(tmp_path / "dco_verification")
        assert (
            paths.config_dir is not None
            and paths.log_dir is not None
            and paths.ccd_dir is not None
            and paths.server_log is not None
        )
        paths.tmp_dir.mkdir(parents=True, exist_ok=True)
        paths.ccd_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(BUILT_AUTH_EXE, paths.auth_exe)
        paths.mgmt_pw_file.write_text("DcoCheckMgmtSecret2026\n", encoding="ascii")

        pki = PkiStore(acl=NoOpAclAdapter())
        pki.initialize(paths)

        biz_port = _allocate_ephemeral_port()
        mgmt_port = _allocate_ephemeral_port()
        while mgmt_port == biz_port:
            mgmt_port = _allocate_ephemeral_port()

        c2c_cfg = ServerNetworkConfig(
            port=biz_port,
            proto="udp",
            subnet=IPv4Network("10.190.0.0/24"),
            client_to_client=True,
            bind_ip="127.0.0.1",
        )
        c2c_rendered = build_server_config(paths, c2c_cfg, mgmt_port=mgmt_port)
        assert "client-to-client\ndisable-dco\n" in c2c_rendered
        assert "data-ciphers AES-256-GCM:AES-128-GCM\n" in c2c_rendered
        assert "CHACHA20-POLY1305" not in c2c_rendered
        assert "auth SHA256" not in c2c_rendered

        c2c_ovpn = paths.config_dir / "server-c2c.ovpn"
        c2c_ovpn.write_text(
            "ifconfig-noexec\nroute-noexec\n" + c2c_rendered,
            encoding="utf-8",
        )
        srv_proc = subprocess.Popen(
            [str(SYSTEM_OPENVPN_EXE), "--config", str(c2c_ovpn), "--dev", "null"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        try:
            deadline = time.monotonic() + 12.0
            srv_ready = False
            srv_log = ""
            while time.monotonic() < deadline:
                if paths.server_log.is_file():
                    srv_log = paths.server_log.read_text(encoding="utf-8", errors="replace")
                    if "Initialization Sequence Completed" in srv_log:
                        srv_ready = True
                        break
                    if "Options error:" in srv_log or "Exiting due to fatal error" in srv_log:
                        pytest.fail(f"OpenVPN server (c2c+disable-dco) failed:\n{srv_log}")
                if srv_proc.poll() is not None:
                    out = srv_proc.stdout.read() if srv_proc.stdout else ""
                    pytest.fail(f"OpenVPN server exited early (rc={srv_proc.returncode}):\n{out}\n{srv_log}")
                time.sleep(0.2)

            assert srv_ready, f"Timed out waiting for c2c+disable-dco server:\n{srv_log}"
            assert "not supported by ovpn-dco" not in srv_log.lower(), srv_log
        finally:
            if srv_proc.poll() is None:
                srv_proc.kill()
            srv_proc.wait(timeout=5.0)

        # Verify node client.ovpn (<username>.ovpn + <username>.pass) with real `dev tun`
        # triggers zero ovpn-dco cipher fallback warnings
        ca_pem, ta_pem = pki.read_client_bundle_pems(paths)
        closed_tcp_port = _allocate_ephemeral_port()
        client_tcp_cfg = ServerNetworkConfig(
            port=closed_tcp_port,
            proto="tcp",
            subnet=IPv4Network("10.190.0.0/24"),
            client_to_client=False,
        )
        client_rendered = build_client_config(
            "203.0.113.10",
            client_tcp_cfg,
            ca_pem,
            ta_pem,
            unattended_node=True,
            pass_filename="branch-sh.pass",
        )
        assert "dev tun\n" in client_rendered
        assert "data-ciphers AES-256-GCM:AES-128-GCM\n" in client_rendered
        assert "auth-user-pass branch-sh.pass\n" in client_rendered

        client_dir = tmp_path / "isolated_client_dco_check"
        client_dir.mkdir(parents=True, exist_ok=True)
        pass_file = client_dir / "branch-sh.pass"
        pass_file.write_text("branch-sh\nCorrect-Horse-Battery-99!\n", encoding="utf-8")
        escaped_pass = str(pass_file).replace("\\", "\\\\")

        client_ovpn_text = client_rendered.replace(
            f"remote 203.0.113.10 {closed_tcp_port}",
            f"remote 127.0.0.1 {closed_tcp_port}\nconnect-retry 0 1\nconnect-retry-max 1",
        ).replace(
            "auth-user-pass branch-sh.pass",
            f'auth-user-pass "{escaped_pass}"',
        )
        client_ovpn = client_dir / "branch-sh.ovpn"
        client_ovpn.write_text(client_ovpn_text, encoding="utf-8")

        cli_res = subprocess.run(
            [str(SYSTEM_OPENVPN_EXE), "--config", str(client_ovpn)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=15.0,
            check=False,
        )
        cli_out = (cli_res.stdout or "") + "\n" + (cli_res.stderr or "")
        lowered_cli = cli_out.lower()
        assert "options error:" not in lowered_cli, cli_out
        assert "not supported by ovpn-dco" not in lowered_cli, cli_out
        assert "disabling data channel offload" not in lowered_cli, cli_out
        assert "openvpn" in lowered_cli, cli_out
