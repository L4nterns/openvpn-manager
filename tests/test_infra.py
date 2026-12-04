from __future__ import annotations

from collections.abc import Callable
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

import pytest

from ovpn_manager.domain.errors import EnvironmentCheckError, ManagementError
import ovpn_manager.infra.acl as acl_mod
from ovpn_manager.infra.acl import AclAdapter, WindowsIcaclsAdapter
from ovpn_manager.infra.fs import (
    atomic_write_text,
    check_not_reparse_point,
    copy_tree_no_reparse,
    is_reparse_point,
    replace_with_retry,
    tree_has_reparse_point,
)
from ovpn_manager.infra.mgmt_client import ManagementClient
from ovpn_manager.infra.process import ProcessResult, ProcessRunner
from ovpn_manager.infra.service_ctl import Win32ServiceController
import ovpn_manager.infra.win32_net as win32_net_mod
from ovpn_manager.infra.win32_net import (
    AF_INET,
    AF_INET6,
    _SYSTEM_PROCESS_ID_INFORMATION,
    _UNICODE_STRING,
    _nt_device_path_to_dos_path,
    _query_process_image_nt,
    get_process_image_path,
    list_port_listeners,
    query_service_status,
)
from ovpn_manager.infra.win_env import (
    current_user_sid,
    is_ipv4_forwarding_enabled,
    is_process_admin,
)


# --------------------------------------------------------------------------- #
# 1. ManagementClient Stream Protocol Torture Tests (Mock TCP Server)
# --------------------------------------------------------------------------- #
class _MockMgmtServer:
    def __init__(self, handler: Callable[[socket.socket], None]) -> None:
        self._handler = handler
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(16)
        self.port: int = self._srv.getsockname()[1]
        self._stop = threading.Event()
        self.active_conns = 0
        self.max_concurrent_conns = 0
        self._counter_lock = threading.Lock()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        self._srv.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with self._counter_lock:
                self.active_conns += 1
                if self.active_conns > self.max_concurrent_conns:
                    self.max_concurrent_conns = self.active_conns

            try:
                conn.settimeout(3.0)
                self._handler(conn)
            except OSError:
                pass
            finally:
                with self._counter_lock:
                    self.active_conns -= 1
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def __enter__(self) -> _MockMgmtServer:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _recv_line(conn: socket.socket) -> str:
    buf = bytearray()
    while b"\n" not in buf:
        chunk = conn.recv(256)
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf).decode("utf-8", errors="replace").strip()


class TestManagementClientProtocol:
    @staticmethod
    def _write_pw(tmp_path: Path, secret: str = "mgmt-secret-123") -> Path:
        pw_file = tmp_path / "management.pw"
        pw_file.write_text(secret + "\n", encoding="utf-8")
        return pw_file

    def test_1byte_fragmentation_split_banner_blank_lines_and_async_events(
        self, tmp_path: Path
    ) -> None:
        pw_file = self._write_pw(tmp_path, "s3cr3tPW")

        def handler(conn: socket.socket) -> None:
            # Split Banner and ENTER PASSWORD: + send 1 byte at a time
            greeting = (
                b">INFO:OpenVPN Management Interface Version 5\r\n"
                b">STATE:1700000000,CONNECTED,SUCCESS\r\n"
                b"ENTER PASSWORD:"
            )
            for b in greeting:
                conn.sendall(bytes([b]))
                time.sleep(0.0005)

            pw = _recv_line(conn)
            assert pw == "s3cr3tPW"

            auth_reply = (
                b">BYTECOUNT:100,200\r\n"
                b"\r\n"
                b"SUCCESS: password is correct\r\n"
            )
            for b in auth_reply:
                conn.sendall(bytes([b]))

            cmd = _recv_line(conn)
            assert cmd == "status 3"

            # Response contains embedded empty lines AND async > notifications before END
            body = (
                b">CLIENT:ENV,common_name=alice\r\n"
                b"TITLE\tOpenVPN 2.7\r\n"
                b"\r\n"
                b"HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\r\n"
                b"CLIENT_LIST\talice\t198.51.100.7:50000\t10.8.0.100\t\t4096\t8192\t2026-12-04 03:00:00\r\n"
                b"\r\n"
                b">BYTECOUNT_CLI:1,4096,8192\r\n"
                b"END\r\n"
            )
            for i in range(0, len(body), 3):
                conn.sendall(body[i : i + 3])
                time.sleep(0.0005)

        with _MockMgmtServer(handler) as srv:
            client = ManagementClient(host="127.0.0.1", port=srv.port, timeout=5.0)
            lines = client.execute("status 3", pw_file, expect_multiline=True)
            # Empty lines inside multiline payload MUST be preserved without premature EOF
            assert "" in lines
            assert any(line.startswith("CLIENT_LIST\talice\t") for line in lines)
            assert not any(line.startswith(">") for line in lines)

            sessions = client.read_online_sessions(pw_file)
            assert len(sessions) == 1
            assert sessions[0].cn == "alice"
            assert sessions[0].virtual_ip == "10.8.0.100"

    def test_error_response_raises_management_error(self, tmp_path: Path) -> None:
        pw_file = self._write_pw(tmp_path)

        def handler(conn: socket.socket) -> None:
            conn.sendall(b"ENTER PASSWORD:")
            _recv_line(conn)
            conn.sendall(b"SUCCESS: password is correct\r\n")
            _recv_line(conn)
            conn.sendall(b"ERROR: common name 'ghost' not found\r\n")

        with _MockMgmtServer(handler) as srv:
            client = ManagementClient(host="127.0.0.1", port=srv.port, timeout=3.0)
            with pytest.raises(ManagementError, match="ERROR:"):
                client.kick_client("ghost", pw_file)

    def test_premature_eof_without_end_raises_management_error(self, tmp_path: Path) -> None:
        pw_file = self._write_pw(tmp_path)

        def handler(conn: socket.socket) -> None:
            conn.sendall(b"ENTER PASSWORD:")
            _recv_line(conn)
            conn.sendall(b"SUCCESS: password is correct\r\n")
            _recv_line(conn)
            # Send partial status without END and close socket
            conn.sendall(b"TITLE\tOpenVPN 2.7\r\nCLIENT_LIST\talice\r\n")

        with _MockMgmtServer(handler) as srv:
            client = ManagementClient(host="127.0.0.1", port=srv.port, timeout=3.0)
            with pytest.raises(ManagementError, match="断开"):
                client.execute("status 3", pw_file, expect_multiline=True)

    def test_response_timeout_raises_management_error(self, tmp_path: Path) -> None:
        pw_file = self._write_pw(tmp_path)

        def handler(conn: socket.socket) -> None:
            conn.sendall(b"ENTER PASSWORD:")
            _recv_line(conn)
            conn.sendall(b"SUCCESS: password is correct\r\n")
            _recv_line(conn)
            conn.sendall(b"TITLE\tOpenVPN 2.7\r\n")
            # Stall without sending END
            time.sleep(0.6)

        with _MockMgmtServer(handler) as srv:
            client = ManagementClient(host="127.0.0.1", port=srv.port, timeout=0.25)
            with pytest.raises(ManagementError, match="超时"):
                client.execute("status 3", pw_file, expect_multiline=True)

    def test_missing_password_prompt_fails_closed(self, tmp_path: Path) -> None:
        pw_file = self._write_pw(tmp_path)

        def handler(conn: socket.socket) -> None:
            # Server without management password directly greets without ENTER PASSWORD:
            conn.sendall(b"OpenVPN Management Unprotected Ready\r\n")

        with _MockMgmtServer(handler) as srv:
            client = ManagementClient(host="127.0.0.1", port=srv.port, timeout=2.0)
            with pytest.raises(ManagementError):
                client.execute("version", pw_file)

    def test_concurrent_calls_serialized_by_internal_mutex(self, tmp_path: Path) -> None:
        pw_file = self._write_pw(tmp_path)

        def handler(conn: socket.socket) -> None:
            conn.sendall(b"ENTER PASSWORD:")
            _recv_line(conn)
            conn.sendall(b"SUCCESS: ok\r\n")
            cmd = _recv_line(conn)
            time.sleep(0.03)
            conn.sendall(f"OpenVPNMockReply:{cmd}\r\nEND\r\n".encode("utf-8"))

        with _MockMgmtServer(handler) as srv:
            client = ManagementClient(host="127.0.0.1", port=srv.port, timeout=5.0)
            results: list[list[str]] = [[] for _ in range(6)]
            errors: list[Exception] = []

            def worker(idx: int) -> None:
                try:
                    results[idx] = client.execute("version", pw_file, expect_multiline=True)
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5.0)

            assert not errors
            assert all(r == ["OpenVPNMockReply:version"] for r in results)
            assert srv.max_concurrent_conns == 1


# --------------------------------------------------------------------------- #
# 2. WindowsIcaclsAdapter & Atomic Replace ACL Preservation in %TEMP%
# --------------------------------------------------------------------------- #
class TestWindowsIcaclsAndFsSecurity:
    @staticmethod
    def _save_sddl(path: Path, scratch_dir: Path) -> str:
        acl_dump = scratch_dir / f"acl_{time.monotonic_ns()}.txt"
        subprocess.run(
            ["icacls.exe", str(path), "/save", str(acl_dump), "/Q"],
            check=True,
            capture_output=True,
        )
        # icacls /save writes UTF-16LE SDDL
        return acl_dump.read_text(encoding="utf-16-le", errors="replace")

    @staticmethod
    def _query_icacls_text(path: Path) -> str:
        res = subprocess.run(
            ["icacls.exe", str(path)],
            check=True,
            capture_output=True,
            text=True,
            encoding="oem",
            errors="replace",
        )
        return res.stdout

    def test_icacls_grant_service_read_and_preserved_across_atomic_replace(
        self, tmp_path: Path
    ) -> None:
        acl = WindowsIcaclsAdapter()
        target = tmp_path / "users.csv"
        try:
            atomic_write_text(
                target,
                "username,password_hash,enabled,fixed_ip,expires_at,iroutes\n",
                pre_replace_hook=acl.grant_service_read,
            )
            out1 = self._query_icacls_text(target)
            assert "OpenVPNService:(R)" in out1

            # Overwrite via atomic replace again -> new temp file must also carry OpenVPNService:(R)
            atomic_write_text(
                target,
                "username,password_hash,enabled,fixed_ip,expires_at,iroutes\n",
                pre_replace_hook=acl.grant_service_read,
            )
            out2 = self._query_icacls_text(target)
            assert "OpenVPNService:(R)" in out2
            assert target.read_text(encoding="utf-8").startswith("username,password_hash")

            # Also verify restrict_secret_file sets S-1-5-32-544, S-1-5-18, and OpenVPNService
            secret_file = tmp_path / "management.pw"
            secret_file.write_text("secret\n", encoding="ascii")
            acl.restrict_secret_file(secret_file, service_read=True)
            out_secret = self._query_icacls_text(secret_file)
            sddl_secret = self._save_sddl(secret_file, tmp_path)
            assert "OpenVPNService:(R)" in out_secret
            assert "BA" in sddl_secret or "S-1-5-32-544" in sddl_secret
            assert "SY" in sddl_secret or "S-1-5-18" in sddl_secret
        finally:
            subprocess.run(
                ["icacls.exe", str(tmp_path), "/reset", "/T", "/Q"],
                capture_output=True,
                check=False,
            )

    def test_all_10_icacls_adapter_methods_real_execution_and_exit_code_zero(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _RecordingRunner(ProcessRunner):
            def __init__(self) -> None:
                self.calls: list[tuple[list[str], int]] = []

            def run(self, cmd, **kwargs) -> ProcessResult:  # type: ignore[no-untyped-def]
                res = super().run(cmd, **kwargs)
                self.calls.append(([str(a) for a in cmd], res.returncode))
                return res

        expected_methods = {
            "lock_private_dir",
            "lock_data_dir",
            "lock_service_rw_dir",
            "lock_ccd_dir",
            "ensure_log_dir_access",
            "restrict_service_rw_file",
            "restrict_secret_file",
            "grant_service_read",
            "grant_service_dir_traverse",
            "restrict_admin_export_file",
        }
        protocol_methods = {
            name
            for name in dir(AclAdapter)
            if not name.startswith("_") and callable(getattr(AclAdapter, name))
        }
        assert protocol_methods == expected_methods

        def _reset_tree(root: Path, targets: list[Path]) -> None:
            for item in targets:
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
            subprocess.run(
                ["icacls.exe", str(root), "/reset", "/T", "/Q"],
                capture_output=True,
                check=False,
            )

        # Phase 1: Unmodified production SIDs (*S-1-5-32-544, *S-1-5-18, NT SERVICE\OpenVPNService)
        # Because ALL container ACL methods strictly omit /T, all 10 methods succeed with rc == 0!
        prod_root = tmp_path / "prod_sids"
        app_dir = prod_root / "openvpn-manager"
        data_dir = app_dir / "data"
        priv_dir = prod_root / "pki"
        rw_dir = prod_root / "tmp"
        ccd_dir = prod_root / "ccd"
        log_dir = prod_root / "log"
        for d in (app_dir, data_dir, priv_dir, rw_dir, ccd_dir, log_dir):
            d.mkdir(parents=True, exist_ok=True)

        secret_svc = prod_root / "management.pw"
        secret_priv = prod_root / "ca.key"
        svc_log = log_dir / "server.log"
        csv_file = prod_root / "users.csv"
        auth_exe = prod_root / "auth.exe"
        export_zip = prod_root / "node.zip"
        for f in (secret_svc, secret_priv, svc_log, csv_file, auth_exe, export_zip):
            f.write_text("payload", encoding="utf-8")

        prod_targets = [
            priv_dir,
            rw_dir,
            ccd_dir,
            log_dir,
            data_dir,
            app_dir,
            secret_svc,
            secret_priv,
            svc_log,
            csv_file,
            auth_exe,
            export_zip,
        ]
        try:
            prod_runner = _RecordingRunner()
            prod_acl = WindowsIcaclsAdapter(runner=prod_runner)

            prod_acl.grant_service_dir_traverse(app_dir)
            app_icacls = self._query_icacls_text(app_dir)
            assert "OpenVPNService:(RX)" in app_icacls
            assert "OpenVPNService:(OI)" not in app_icacls
            assert "OpenVPNService:(CI)" not in app_icacls

            prod_acl.lock_data_dir(data_dir)
            data_sddl = self._save_sddl(data_dir, tmp_path)
            assert "PAI" in data_sddl
            # Service account ACE on data_dir MUST NOT carry OI or CI inheritance flags
            for ace in data_sddl.split("("):
                if "S-1-5-80-" in ace:
                    ace_flags = ace.split(";")[1]
                    assert "OI" not in ace_flags and "CI" not in ace_flags

            prod_acl.ensure_log_dir_access(log_dir)
            assert "OpenVPNService:(OI)(CI)(M)" in self._query_icacls_text(log_dir)

            prod_acl.restrict_service_rw_file(svc_log)
            assert "OpenVPNService:(M)" in self._query_icacls_text(svc_log)

            prod_acl.restrict_secret_file(secret_svc, service_read=True)
            prod_acl.restrict_secret_file(secret_priv, service_read=False)
            prod_acl.grant_service_read(csv_file, executable=False)
            prod_acl.grant_service_read(auth_exe, executable=True)
            assert "OpenVPNService:(RX)" in self._query_icacls_text(auth_exe)
            prod_acl.restrict_admin_export_file(export_zip)

            prod_acl.lock_private_dir(priv_dir)
            prod_acl.lock_service_rw_dir(rw_dir)
            prod_acl.lock_ccd_dir(ccd_dir)

            assert len(prod_runner.calls) == 12
            assert all(rc == 0 for _, rc in prod_runner.calls), prod_runner.calls
            assert all("/T" not in cmd for cmd, _ in prod_runner.calls)
            for locked_dir in (priv_dir, rw_dir, ccd_dir):
                assert "PAI" in self._save_sddl(locked_dir, tmp_path)
        finally:
            _reset_tree(prod_root, prod_targets)

        # Phase 2: Populated directory trees -> verify zero /T, rc == 0, and child files stay 100% readable
        tree_root = tmp_path / "all10_rc0"
        t_app = tree_root / "app"
        t_data = t_app / "data"
        t_pki = t_data / "pki"
        t_backup = t_data / "backup"
        t_tmp = t_data / "tmp"
        t_ccd = tree_root / "ccd"
        t_log = tree_root / "log"
        for d in (t_app, t_data, t_pki, t_backup, t_tmp, t_ccd, t_log):
            d.mkdir(parents=True, exist_ok=True)
        (t_pki / "ca.key").write_text("ca-key", encoding="utf-8")
        (t_pki / "ca.crt").write_text("ca-crt", encoding="utf-8")
        (t_pki / "server.crt").write_text("srv-crt", encoding="utf-8")
        (t_backup / "old.bak").write_text("bak", encoding="utf-8")
        (t_tmp / "verify.tmp").write_text("tmp", encoding="utf-8")
        (t_ccd / "node1").write_text("ifconfig-push 10.8.0.2 255.255.255.0\n", encoding="ascii")
        t_srv_log = t_log / "server.log"
        t_secret = t_data / "management.pw"
        t_users = t_data / "users.csv"
        t_auth = t_data / "auth.exe"
        t_export = tree_root / "export.zip"
        for f in (t_srv_log, t_secret, t_users, t_auth, t_export):
            f.write_text("data", encoding="utf-8")

        if not is_process_admin():
            user_sid = current_user_sid()
            assert user_sid
            monkeypatch.setattr(acl_mod, "SID_ADMINISTRATORS", f"*{user_sid}")

        tree_targets = [
            t_pki,
            t_backup,
            t_tmp,
            t_ccd,
            t_log,
            t_data,
            t_app,
            t_srv_log,
            t_secret,
            t_users,
            t_auth,
            t_export,
        ]
        try:
            rc0_runner = _RecordingRunner()
            rc0_acl = WindowsIcaclsAdapter(runner=rc0_runner)

            rc0_acl.grant_service_dir_traverse(t_app)
            rc0_acl.lock_data_dir(t_data)
            rc0_acl.lock_private_dir(t_pki)
            rc0_acl.lock_private_dir(t_backup)
            rc0_acl.lock_service_rw_dir(t_tmp)
            rc0_acl.lock_ccd_dir(t_ccd)
            rc0_acl.ensure_log_dir_access(t_log)
            rc0_acl.restrict_service_rw_file(t_srv_log)
            rc0_acl.restrict_secret_file(t_secret, service_read=True)
            rc0_acl.restrict_secret_file(t_pki / "ca.key", service_read=False)
            rc0_acl.grant_service_read(t_users, executable=False)
            rc0_acl.grant_service_read(t_auth, executable=True)
            rc0_acl.restrict_admin_export_file(t_export)

            assert len(rc0_runner.calls) == 13
            assert all(rc == 0 for _, rc in rc0_runner.calls), rc0_runner.calls
            assert all("/T" not in cmd for cmd, _ in rc0_runner.calls)

            # Verify OpenVPNService is NEVER inherited into data/pki or data/backup
            assert "OpenVPNService" not in self._query_icacls_text(t_pki)
            assert "OpenVPNService" not in self._query_icacls_text(t_pki / "ca.key")
            assert "OpenVPNService" not in self._query_icacls_text(t_pki / "ca.crt")
            assert "OpenVPNService" not in self._query_icacls_text(t_backup)
            assert "OpenVPNService:(OI)(CI)(M)" in self._query_icacls_text(t_tmp)
            assert "OpenVPNService:(OI)(CI)(RX)" in self._query_icacls_text(t_ccd)
            assert "OpenVPNService:(OI)(CI)(M)" in self._query_icacls_text(t_log)
            assert "OpenVPNService:(M)" in self._query_icacls_text(t_srv_log)

            # Verify child files in populated directories remain 100% readable (NEVER 0-ACE!)
            assert (t_pki / "ca.crt").read_text(encoding="utf-8") == "ca-crt"
            assert (t_pki / "server.crt").read_text(encoding="utf-8") == "srv-crt"
            assert (t_backup / "old.bak").read_text(encoding="utf-8") == "bak"
            assert (t_tmp / "verify.tmp").read_text(encoding="utf-8") == "tmp"
            assert "10.8.0.2" in (t_ccd / "node1").read_text(encoding="ascii")
        finally:
            _reset_tree(tree_root, tree_targets)

    def test_non_empty_dirs_keep_child_files_readable_without_zero_ace_across_repeated_locks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if not is_process_admin():
            user_sid = current_user_sid()
            assert user_sid
            monkeypatch.setattr(acl_mod, "SID_ADMINISTRATORS", f"*{user_sid}")

        acl = WindowsIcaclsAdapter()
        pki_dir = tmp_path / "pki"
        rw_dir = tmp_path / "tmp_rw"
        ccd_dir = tmp_path / "ccd"
        for d in (pki_dir, rw_dir, ccd_dir):
            d.mkdir(parents=True, exist_ok=True)

        try:
            # 1) Pre-lock empty directories (as in PKI initialize), write files, then re-lock (as in apply_server_config)
            acl.lock_private_dir(pki_dir)
            acl.lock_service_rw_dir(rw_dir)
            acl.lock_ccd_dir(ccd_dir)

            ca_crt = pki_dir / "ca.crt"
            srv_crt = pki_dir / "server.crt"
            rw_file = rw_dir / "state.tmp"
            ccd_user = ccd_dir / "ccd_user"

            ca_crt.write_text("-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n", encoding="utf-8")
            srv_crt.write_text("-----BEGIN CERTIFICATE-----\nSRV\n-----END CERTIFICATE-----\n", encoding="utf-8")
            rw_file.write_text("rw-payload", encoding="utf-8")
            ccd_user.write_text("ifconfig-push 10.8.0.12 255.255.255.0\n", encoding="ascii")

            # Re-locking populated containers (no /T!) MUST preserve inherited ACEs and NEVER create 0-ACE DACLs
            acl.lock_private_dir(pki_dir)
            acl.lock_service_rw_dir(rw_dir)
            acl.lock_ccd_dir(ccd_dir)

            for child in (ca_crt, srv_crt, rw_file, ccd_user):
                assert child.is_file()
                assert child.read_text(encoding="utf-8") != ""
                sddl = self._save_sddl(child, tmp_path)
                # Empty 0-ACE DACL ends with "D:PAI" and zero "(A;...)" clauses; assert non-empty ACEs exist
                assert "(A;" in sddl, f"Unexpected 0-ACE SDDL on {child.name}: {sddl!r}"

            assert "OpenVPNService" not in self._query_icacls_text(ca_crt)
            assert "OpenVPNService:(I)(M)" in self._query_icacls_text(rw_file)
            assert "OpenVPNService:(I)(RX)" in self._query_icacls_text(ccd_user)

            # 2) Also verify locking a directory that already contains newly created files
            pre_pop_dir = tmp_path / "pre_populated_pki"
            pre_pop_dir.mkdir()
            pre_ca = pre_pop_dir / "ca.crt"
            pre_ca.write_text("PRE-CA", encoding="utf-8")
            acl.lock_private_dir(pre_pop_dir)
            assert pre_ca.read_text(encoding="utf-8") == "PRE-CA"
            assert "(A;" in self._save_sddl(pre_ca, tmp_path)
        finally:
            for item in (pki_dir, rw_dir, ccd_dir, tmp_path):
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

    def test_ensure_log_dir_access_and_restrict_service_rw_file_coexist_with_immutable_readme(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        user_sid = current_user_sid()
        assert user_sid
        if not is_process_admin():
            monkeypatch.setattr(acl_mod, "SID_ADMINISTRATORS", f"*{user_sid}")

        mock_log = tmp_path / "mock_log"
        mock_log.mkdir()
        readme = mock_log / "README.txt"
        readme_text = "OpenVPN Log Directory (MSI System Owned)\n"
        readme.write_text(readme_text, encoding="utf-8")

        acl = WindowsIcaclsAdapter()
        try:
            # Remove WRITE_DAC for Owner (*S-1-3-4:R), Administrators (*S-1-5-32-544:R), and current user
            # to authentically simulate TrustedInstaller-owned README.txt in C:\ProgramData\OpenVPN\Log
            subprocess.run(
                [
                    "icacls.exe",
                    str(readme),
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
            probe = subprocess.run(
                ["icacls.exe", str(readme), "/L", "/grant", "NT SERVICE\\OpenVPNService:R", "/Q"],
                capture_output=True,
            )
            assert probe.returncode == 5, "Expected README.txt DACL modification to fail with Access Denied (5)"
            readme_sddl_before = self._save_sddl(readme, tmp_path)

            # ensure_log_dir_access MUST succeed with zero errors without touching README.txt
            acl.ensure_log_dir_access(mock_log)
            assert "OpenVPNService:(OI)(CI)(M)" in self._query_icacls_text(mock_log)
            assert self._save_sddl(readme, tmp_path) == readme_sddl_before
            assert readme.read_text(encoding="utf-8") == readme_text

            # restrict_service_rw_file on server.log and openvpn-status.log MUST succeed and grant OpenVPNService:(M)
            for log_name in ("server.log", "openvpn-status.log"):
                log_file = mock_log / log_name
                log_file.write_bytes(b"")
                acl.restrict_service_rw_file(log_file)
                icacls_out = self._query_icacls_text(log_file)
                sddl_out = self._save_sddl(log_file, tmp_path)
                assert "OpenVPNService:(M)" in icacls_out
                assert "PAI" in sddl_out
                assert "SY" in sddl_out or "S-1-5-18" in sddl_out
                assert log_file.read_bytes() == b""
        finally:
            if readme.exists():
                readme.unlink()
            subprocess.run(
                ["icacls.exe", str(mock_log), "/reset", "/T", "/Q"],
                capture_output=True,
                check=False,
            )

    def test_is_reparse_point_returns_false_on_permission_error_but_blocks_parent_junction(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_dir = tmp_path / "real_dir"
        real_dir.mkdir()
        locked_leaf = tmp_path / "locked_leaf.json"

        orig_lstat = os.lstat

        def fake_lstat(p):  # type: ignore[no-untyped-def]
            if os.path.normcase(str(p)).endswith("locked_leaf.json"):
                raise PermissionError(13, "Access is denied", str(p))
            return orig_lstat(p)

        monkeypatch.setattr(os, "lstat", fake_lstat)
        assert is_reparse_point(locked_leaf) is False
        check_not_reparse_point(locked_leaf)

        junction = tmp_path / "parent_junc"
        subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(junction), str(real_dir)],
            check=True,
            capture_output=True,
        )
        try:
            with pytest.raises(EnvironmentCheckError, match="Reparse Point"):
                check_not_reparse_point(junction / "locked_leaf.json")
        finally:
            os.rmdir(junction)

    def test_ntfs_junction_reparse_point_blocked_across_fs_and_acl(
        self, tmp_path: Path
    ) -> None:
        real_dir = tmp_path / "real_target"
        real_dir.mkdir()
        (real_dir / "keep.txt").write_text("safe", encoding="utf-8")

        junction = tmp_path / "evil_junction"
        subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(junction), str(real_dir)],
            check=True,
            capture_output=True,
        )
        try:
            assert is_reparse_point(junction) is True
            assert tree_has_reparse_point(tmp_path) is True

            with pytest.raises(EnvironmentCheckError):
                check_not_reparse_point(junction)

            with pytest.raises(EnvironmentCheckError):
                check_not_reparse_point(junction / "nested" / "file.txt")

            with pytest.raises(EnvironmentCheckError):
                atomic_write_text(junction / "injected.txt", "blocked")

            container = tmp_path / "src_tree"
            container.mkdir()
            inner_junc = container / "sub_junc"
            subprocess.run(
                ["cmd.exe", "/c", "mklink", "/J", str(inner_junc), str(real_dir)],
                check=True,
                capture_output=True,
            )
            try:
                with pytest.raises(EnvironmentCheckError):
                    copy_tree_no_reparse(container, tmp_path / "dst_tree")
            finally:
                os.rmdir(inner_junc)

            acl = WindowsIcaclsAdapter()
            with pytest.raises(EnvironmentCheckError):
                acl.grant_service_read(junction)
        finally:
            if junction.exists() or is_reparse_point(junction):
                os.rmdir(junction)

        # Target file inside real_dir was never touched or deleted
        assert (real_dir / "keep.txt").read_text(encoding="utf-8") == "safe"

    def test_replace_with_retry_succeeds_after_transient_lock_and_times_out_when_pinned(
        self, tmp_path: Path
    ) -> None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        generic_read = 0x80000000
        file_share_read = 0x00000001  # No FILE_SHARE_DELETE -> blocks os.replace!
        open_existing = 3
        invalid_handle = wintypes.HANDLE(-1).value

        def lock_without_share_delete(path: Path) -> int:
            h = kernel32.CreateFileW(
                str(path),
                generic_read,
                file_share_read,
                None,
                open_existing,
                0,
                None,
            )
            assert h != invalid_handle and h is not None
            return h

        # Case A: Transient lock released after ~120ms -> replace_with_retry succeeds
        dst = tmp_path / "locked_target.txt"
        src = tmp_path / "staged_new.txt"
        dst.write_text("old", encoding="utf-8")
        src.write_text("new-content", encoding="utf-8")

        handle_a = lock_without_share_delete(dst)

        def release_later() -> None:
            time.sleep(0.12)
            kernel32.CloseHandle(handle_a)

        releaser = threading.Thread(target=release_later, daemon=True)
        releaser.start()
        replace_with_retry(src, dst, attempts=15, delay=0.03)
        releaser.join(timeout=1.0)
        assert dst.read_text(encoding="utf-8") == "new-content"
        assert not src.exists()

        # Case B: Persistent lock -> replace_with_retry exhausts retries and raises PermissionError
        src2 = tmp_path / "staged_fail.txt"
        src2.write_text("never-lands", encoding="utf-8")
        handle_b = lock_without_share_delete(dst)
        try:
            with pytest.raises(PermissionError):
                replace_with_retry(src2, dst, attempts=3, delay=0.02)
        finally:
            kernel32.CloseHandle(handle_b)
        assert dst.read_text(encoding="utf-8") == "new-content"


# --------------------------------------------------------------------------- #
# 3. win32_net Dual-Stack (127.0.0.1 & [::1]) Real TCP/UDP Listener Detection
# --------------------------------------------------------------------------- #
class TestWin32NetDualStackListeners:
    def test_ipv4_and_ipv6_tcp_and_udp_port_listeners_detected(self) -> None:
        svc_ctl = Win32ServiceController()
        my_pid = os.getpid()
        my_exe = Path(getattr(sys, "_base_executable", sys.executable))

        # IPv4 TCP
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s4_tcp:
            s4_tcp.bind(("127.0.0.1", 0))
            s4_tcp.listen(1)
            port4_tcp = s4_tcp.getsockname()[1]

            items = list_port_listeners(port4_tcp, "tcp")
            assert any(
                it.family == AF_INET and it.local_ip == "127.0.0.1" and it.pid == my_pid
                for it in items
            )
            assert svc_ctl.is_port_listening(
                port4_tcp, "tcp", expected_exe=my_exe, strict_owner=True
            )

        assert not svc_ctl.is_port_listening(
            port4_tcp, "tcp", expected_exe=my_exe, strict_owner=True
        )

        # IPv6 TCP
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s6_tcp:
            s6_tcp.bind(("::1", 0))
            s6_tcp.listen(1)
            port6_tcp = s6_tcp.getsockname()[1]

            items6 = list_port_listeners(port6_tcp, "tcp")
            assert any(
                it.family == AF_INET6 and it.local_ip == "::1" and it.pid == my_pid
                for it in items6
            )
            assert svc_ctl.is_port_listening(
                port6_tcp, "tcp", expected_exe=my_exe, strict_owner=True
            )

        # IPv4 UDP & IPv6 UDP
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s4_udp,
            socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s6_udp,
        ):
            s4_udp.bind(("127.0.0.1", 0))
            port4_udp = s4_udp.getsockname()[1]
            s6_udp.bind(("::1", 0))
            port6_udp = s6_udp.getsockname()[1]

            udp4_items = list_port_listeners(port4_udp, "udp")
            assert any(
                it.family == AF_INET and it.local_ip == "127.0.0.1" and it.pid == my_pid
                for it in udp4_items
            )
            udp6_items = list_port_listeners(port6_udp, "udp")
            assert any(
                it.family == AF_INET6 and it.local_ip == "::1" and it.pid == my_pid
                for it in udp6_items
            )

    def test_current_process_image_path_matches_win32_and_nt_query(self) -> None:
        my_pid = os.getpid()
        expected_exe = Path(getattr(sys, "_base_executable", sys.executable))
        expected_norm = os.path.normcase(os.path.realpath(expected_exe))

        via_public = get_process_image_path(my_pid)
        via_nt = _query_process_image_nt(my_pid)

        assert via_public is not None and via_public.is_file()
        assert via_nt is not None and via_nt.is_file()
        assert os.path.normcase(os.path.realpath(via_public)) == expected_norm
        assert os.path.normcase(os.path.realpath(via_nt)) == expected_norm

        # Boundary / invalid PIDs must fail closed with None
        for invalid_pid in (-1, 0, 4, 0xFFFFFFFC, 0x1_0000_0000):
            assert get_process_image_path(invalid_pid) is None
            assert _query_process_image_nt(invalid_pid) is None

    def test_nt_device_path_to_dos_path_volume_prefix_boundary_safety(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1) Real OS QueryDosDeviceW check against system drive (e.g. C: -> \Device\HarddiskVolumeN)
        sys_drive = os.environ.get("SystemDrive", "C:").rstrip("\\")
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.QueryDosDeviceW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            wintypes.DWORD,
        ]
        kernel32.QueryDosDeviceW.restype = wintypes.DWORD
        dev_buf = ctypes.create_unicode_buffer(4096)
        nchars = kernel32.QueryDosDeviceW(sys_drive, dev_buf, 4096)
        assert nchars > 0
        real_dev = dev_buf.value.rstrip("\\")
        assert real_dev.lower().startswith("\\device\\")

        resolved_cmd = _nt_device_path_to_dos_path(f"{real_dev}\\Windows\\System32\\cmd.exe")
        assert resolved_cmd == Path(f"{sys_drive}\\Windows\\System32\\cmd.exe")

        resolved_case = _nt_device_path_to_dos_path(
            f"{real_dev.lower()}\\Windows\\System32\\cmd.exe"
        )
        assert resolved_case == Path(f"{sys_drive}\\Windows\\System32\\cmd.exe")
        assert _nt_device_path_to_dos_path(real_dev) == Path(f"{sys_drive}\\")

        # Appending digits (e.g. Volume3 -> Volume30) MUST NEVER match sys_drive as C:\0\foo.exe
        bogus_collision = _nt_device_path_to_dos_path(f"{real_dev}0\\foo.exe")
        assert bogus_collision != Path(f"{sys_drive}\\0\\foo.exe")

        # 2) Controlled multi-volume boundary check: \Device\HarddiskVolume1 vs \Device\HarddiskVolume10
        drive_targets = {
            "C:": r"\Device\HarddiskVolume1",
            "D:": r"\Device\HarddiskVolume10",
        }

        class _FakeFn:
            def __init__(self, fn):  # type: ignore[no-untyped-def]
                self._fn = fn
                self.argtypes = None
                self.restype = None

            def __call__(self, *args):  # type: ignore[no-untyped-def]
                return self._fn(*args)

        class _FakeKernel32:
            def __init__(self) -> None:
                self.QueryDosDeviceW = _FakeFn(self._query_dos_device)

            @staticmethod
            def _query_dos_device(drive: str, buf, buf_len: int) -> int:  # type: ignore[no-untyped-def]
                target = drive_targets.get(drive.upper())
                if not target:
                    return 0
                payload = target + "\x00\x00"
                assert len(payload) <= buf_len
                for i, ch in enumerate(payload):
                    buf[i] = ch
                return len(payload)

        orig_windll = win32_net_mod.ctypes.WinDLL

        def fake_windll(name: str, *args, **kwargs):  # type: ignore[no-untyped-def]
            if name.lower() == "kernel32":
                return _FakeKernel32()
            return orig_windll(name, *args, **kwargs)

        monkeypatch.setattr(win32_net_mod.ctypes, "WinDLL", fake_windll)

        assert _nt_device_path_to_dos_path(r"\Device\HarddiskVolume1\foo.exe") == Path(
            r"C:\foo.exe"
        )
        assert _nt_device_path_to_dos_path(r"\Device\HarddiskVolume10\foo.exe") == Path(
            r"D:\foo.exe"
        )
        assert _nt_device_path_to_dos_path(
            r"\device\harddiskvolume10\Program Files\OpenVPN\bin\openvpn.exe"
        ) == Path(r"D:\Program Files\OpenVPN\bin\openvpn.exe")
        assert _nt_device_path_to_dos_path(r"\Device\HarddiskVolume1") == Path("C:\\")
        assert _nt_device_path_to_dos_path(r"\Device\HarddiskVolume10") == Path("D:\\")
        assert _nt_device_path_to_dos_path(r"\Device\HarddiskVolume19\foo.exe") is None
        assert _nt_device_path_to_dos_path("") is None

    def test_unicode_string_64bit_alignment_and_length_mismatch_retry(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if ctypes.sizeof(ctypes.c_void_p) == 8:
            assert ctypes.sizeof(_UNICODE_STRING) == 16
            assert _UNICODE_STRING.Length.offset == 0
            assert _UNICODE_STRING.MaximumLength.offset == 2
            assert _UNICODE_STRING.Buffer.offset == 8
            assert ctypes.sizeof(_SYSTEM_PROCESS_ID_INFORMATION) == 24
            assert _SYSTEM_PROCESS_ID_INFORMATION.ProcessId.offset == 0
            assert _SYSTEM_PROCESS_ID_INFORMATION.ImageName.offset == 8

        sys_drive = os.environ.get("SystemDrive", "C:").rstrip("\\")
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.QueryDosDeviceW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            wintypes.DWORD,
        ]
        kernel32.QueryDosDeviceW.restype = wintypes.DWORD
        dev_buf = ctypes.create_unicode_buffer(4096)
        assert kernel32.QueryDosDeviceW(sys_drive, dev_buf, 4096) > 0
        real_dev = dev_buf.value.rstrip("\\")

        nt_sample = f"{real_dev}\\Program Files\\OpenVPN\\bin\\openvpn.exe"
        seen_max_lengths: list[int] = []

        class _FakeFn:
            def __init__(self, fn):  # type: ignore[no-untyped-def]
                self._fn = fn
                self.argtypes = None
                self.restype = None

            def __call__(self, *args):  # type: ignore[no-untyped-def]
                return self._fn(*args)

        class _FakeNtdll:
            def __init__(self) -> None:
                self.NtQuerySystemInformation = _FakeFn(self._nt_query)

            @staticmethod
            def _nt_query(info_class: int, info_ref, info_len: int, ret_len_ref) -> int:  # type: ignore[no-untyped-def]
                assert info_class == 88
                assert info_len == ctypes.sizeof(_SYSTEM_PROCESS_ID_INFORMATION)
                info_obj: _SYSTEM_PROCESS_ID_INFORMATION = info_ref._obj
                seen_max_lengths.append(int(info_obj.ImageName.MaximumLength))
                if len(seen_max_lengths) == 1:
                    info_obj.ImageName.MaximumLength = 4096
                    return -1073741820  # STATUS_INFO_LENGTH_MISMATCH (0xC0000004)

                # Write non-NUL-terminated payload followed by sentinel 'Z's to prove exact Length slicing
                padded = nt_sample + ("Z" * 16)
                raw = (ctypes.c_wchar * len(padded)).from_address(info_obj.ImageName.Buffer)
                for idx, ch in enumerate(padded):
                    raw[idx] = ch
                info_obj.ImageName.Length = len(nt_sample) * ctypes.sizeof(ctypes.c_wchar)
                ret_len_ref._obj.value = info_len
                return 0

        orig_windll = win32_net_mod.ctypes.WinDLL

        def fake_windll(name: str, *args, **kwargs):  # type: ignore[no-untyped-def]
            if name.lower() == "ntdll":
                return _FakeNtdll()
            return orig_windll(name, *args, **kwargs)

        monkeypatch.setattr(win32_net_mod.ctypes, "WinDLL", fake_windll)

        resolved = _query_process_image_nt(28440)
        assert seen_max_lengths == [2048, 4096]
        assert resolved == Path(f"{sys_drive}\\Program Files\\OpenVPN\\bin\\openvpn.exe")

    def test_protected_system_service_pid_resolves_when_openprocess_denied(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        candidate_services = (
            "OpenVPNService",
            "RpcSs",
            "DcomLaunch",
            "LSM",
            "SamSs",
            "EventLog",
            "Schedule",
            "BFE",
        )
        running_service_pids: list[int] = []
        denied_service_pid: int | None = None

        for svc_name in candidate_services:
            _, pid = query_service_status(svc_name)
            if pid <= 4:
                continue
            running_service_pids.append(pid)
            h_proc = kernel32.OpenProcess(0x1000, False, pid)
            if h_proc:
                kernel32.CloseHandle(h_proc)
            elif denied_service_pid is None:
                denied_service_pid = pid

        # Also inspect read-only TCP listener table on standard Windows RPC port 135 (zero network packets sent)
        rpc_listeners = list_port_listeners(135, "tcp")
        for item in rpc_listeners:
            if item.pid > 4:
                assert item.exe_path is not None and item.exe_path.is_file()
                assert item.exe_path.suffix.lower() == ".exe"
                running_service_pids.append(item.pid)
                if denied_service_pid is None:
                    h_proc = kernel32.OpenProcess(0x1000, False, item.pid)
                    if h_proc:
                        kernel32.CloseHandle(h_proc)
                    else:
                        denied_service_pid = item.pid

        assert running_service_pids, "Expected at least one running Windows system service PID"

        # 1) If OS naturally denies OpenProcess(0x1000) (e.g. OpenVPNService / RpcSs / SamSs), verify live fallback
        if denied_service_pid is not None:
            nt_img = _query_process_image_nt(denied_service_pid)
            pub_img = get_process_image_path(denied_service_pid)
            assert nt_img is not None and nt_img.is_file()
            assert nt_img.suffix.lower() == ".exe"
            assert pub_img == nt_img

        # 2) Unconditionally verify forced OpenProcess==NULL fallback on a live system service PID
        target_pid = denied_service_pid or running_service_pids[0]
        expected_nt = _query_process_image_nt(target_pid)
        assert expected_nt is not None and expected_nt.is_file()
        assert expected_nt.suffix.lower() == ".exe"

        orig_windll = win32_net_mod.ctypes.WinDLL
        real_k32 = orig_windll("kernel32", use_last_error=True)

        class _FakeFn:
            def __init__(self, fn):  # type: ignore[no-untyped-def]
                self._fn = fn
                self.argtypes = None
                self.restype = None

            def __call__(self, *args):  # type: ignore[no-untyped-def]
                return self._fn(*args)

        class _DeniedOpenProcessKernel32:
            def __init__(self) -> None:
                self.OpenProcess = _FakeFn(lambda *_a: None)
                self.QueryFullProcessImageNameW = real_k32.QueryFullProcessImageNameW
                self.CloseHandle = real_k32.CloseHandle
                self.QueryDosDeviceW = real_k32.QueryDosDeviceW

        def fake_windll_deny_open(name: str, *args, **kwargs):  # type: ignore[no-untyped-def]
            if name.lower() == "kernel32":
                return _DeniedOpenProcessKernel32()
            return orig_windll(name, *args, **kwargs)

        monkeypatch.setattr(win32_net_mod.ctypes, "WinDLL", fake_windll_deny_open)
        fallback_img = get_process_image_path(target_pid)
        assert fallback_img == expected_nt
        assert fallback_img is not None and fallback_img.is_file()

    def test_is_ipv4_forwarding_enabled_readonly_registry_probe(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import winreg

        live_val = is_ipv4_forwarding_enabled()
        assert isinstance(live_val, bool)

        class _DummyKey:
            def __init__(self, val: object) -> None:
                self._val = val

            def __enter__(self) -> _DummyKey:
                return self

            def __exit__(self, *_: object) -> None:
                return None

        monkeypatch.setattr(winreg, "OpenKey", lambda *_a, **_kw: _DummyKey(1))
        monkeypatch.setattr(winreg, "QueryValueEx", lambda key, _name: (key._val, winreg.REG_DWORD))
        assert is_ipv4_forwarding_enabled() is True

        monkeypatch.setattr(winreg, "OpenKey", lambda *_a, **_kw: _DummyKey(0))
        assert is_ipv4_forwarding_enabled() is False

        monkeypatch.setattr(winreg, "OpenKey", lambda *_a, **_kw: _DummyKey(True))
        assert is_ipv4_forwarding_enabled() is False

        def _raise_oserror(*_a: object, **_kw: object) -> None:
            raise OSError("registry key unavailable")

        monkeypatch.setattr(winreg, "OpenKey", _raise_oserror)
        assert is_ipv4_forwarding_enabled() is False
