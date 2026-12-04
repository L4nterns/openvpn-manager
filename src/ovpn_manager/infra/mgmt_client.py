from __future__ import annotations

from collections.abc import Callable
import os
from pathlib import Path
import socket
import threading
import time

from ovpn_manager import MGMT_HOST, MGMT_PORT
from ovpn_manager.domain.config_codec import parse_status_v3
from ovpn_manager.domain.errors import ManagementError, ValidationError
from ovpn_manager.domain.models import OnlineSession, ServiceState
from ovpn_manager.domain.validation import validate_username
from ovpn_manager.infra.fs import check_not_reparse_point
from ovpn_manager.infra.service_ctl import ServiceController

MAX_BUFFER_BYTES = 1_048_576
_MULTILINE_VERBS = frozenset({"status", "version", "help", "state", "net"})
_LOOPBACK_BINDINGS = frozenset({"127.0.0.1", "0.0.0.0", "::1", "::"})


def _resolve_owner_exe(
    source: Path | Callable[[], Path | None] | None,
) -> Path | None:
    if source is None:
        return None
    if callable(source):
        return source()
    return source


class ManagementClient:
    """线程串行化、防端口抢占且严格流协议校验的 OpenVPN 管理接口客户端。"""

    def __init__(
        self,
        host: str = MGMT_HOST,
        port: int = MGMT_PORT,
        *,
        timeout: float = 5.0,
        verify_owner_exe: Path | Callable[[], Path | None] | None = None,
        service_ctl: ServiceController | None = None,
    ) -> None:
        self._host = host
        self._port = port
        self._timeout = timeout
        self._verify_owner_exe = verify_owner_exe
        self._service_ctl = service_ctl
        self._lock = threading.Lock()

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int:
        return self._port

    def _verify_listener_identity(self) -> None:
        expected_exe = _resolve_owner_exe(self._verify_owner_exe)
        if expected_exe is None and self._service_ctl is None:
            return

        if self._service_ctl is not None:
            svc_state = self._service_ctl.query_state()
            if svc_state != ServiceState.RUNNING:
                raise ManagementError(
                    f"OpenVPNService 当前未运行（{svc_state.value}），已拒绝连接管理接口。"
                )

        if expected_exe is not None and self._service_ctl is not None:
            listeners = self._service_ctl.find_port_listeners(self._port, "tcp")
            relevant = [
                item
                for item in listeners
                if item.local_ip in _LOOPBACK_BINDINGS or item.local_ip == self._host
            ]
            if not relevant:
                raise ManagementError(
                    f"未检测到管理端口 {self._host}:{self._port} 监听，已拒绝发送管理口令。"
                )
            expected_norm = os.path.normcase(os.path.realpath(expected_exe))
            for item in relevant:
                if item.exe_path is None:
                    raise ManagementError(
                        "无法核验管理端口监听进程可执行文件身份（需管理员权限），已拒绝发送管理口令。"
                    )
                actual_norm = os.path.normcase(os.path.realpath(item.exe_path))
                if actual_norm != expected_norm:
                    raise ManagementError(
                        f"管理端口 {self._port} 被非预期进程占用（{item.exe_path}），已拒绝发送管理口令。"
                    )

    @staticmethod
    def _read_password_file(pw_file: Path) -> str:
        check_not_reparse_point(pw_file)
        try:
            with open(pw_file, "r", encoding="utf-8", errors="strict") as f:
                raw = f.read(4096)
        except (OSError, UnicodeDecodeError) as exc:
            raise ManagementError(f"无法读取管理接口口令文件 {pw_file}：{exc}") from exc

        first_line = raw.splitlines()[0].strip() if raw else ""
        if not first_line:
            raise ManagementError(f"管理接口口令文件为空：{pw_file}")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in first_line):
            raise ManagementError("管理接口口令包含非法控制字符。")
        return first_line

    def execute(
        self,
        cmd: str,
        pw_file: Path,
        *,
        expect_multiline: bool | None = None,
        timeout: float | None = None,
    ) -> list[str]:
        if not isinstance(cmd, str) or not cmd.strip():
            raise ManagementError("管理接口命令不能为空。")
        if any(ch in cmd for ch in ("\r", "\n", "\x00")):
            raise ManagementError("管理接口命令包含非法控制字符。")

        effective_timeout = self._timeout if timeout is None else timeout
        if effective_timeout <= 0:
            raise ManagementError("管理接口超时时间必须大于 0。")

        if expect_multiline is None:
            verb = cmd.strip().split()[0].lower()
            multiline = verb in _MULTILINE_VERBS
        else:
            multiline = expect_multiline

        with self._lock:
            return self._execute_locked(
                cmd=cmd.strip(),
                pw_file=Path(pw_file),
                multiline=multiline,
                timeout=effective_timeout,
            )

    def _execute_locked(
        self,
        *,
        cmd: str,
        pw_file: Path,
        multiline: bool,
        timeout: float,
    ) -> list[str]:
        self._verify_listener_identity()
        password = self._read_password_file(pw_file)

        deadline = time.monotonic() + timeout
        buf = bytearray()
        total_received = 0

        def _remaining() -> float:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise ManagementError(f"管理接口操作超时（>{timeout:g}s）。")
            return rem

        def _recv_more(sock: socket.socket) -> bool:
            nonlocal total_received
            sock.settimeout(_remaining())
            try:
                chunk = sock.recv(4096)
            except socket.timeout as exc:
                raise ManagementError(f"管理接口响应超时（>{timeout:g}s）。") from exc
            except OSError as exc:
                raise ManagementError(f"管理接口套接字读取失败：{exc}") from exc

            if not chunk:
                return False

            total_received += len(chunk)
            if total_received > MAX_BUFFER_BYTES or len(buf) + len(chunk) > MAX_BUFFER_BYTES:
                raise ManagementError("管理接口响应超出 1MB 安全缓冲上限。")

            buf.extend(chunk)
            return True

        def _read_line(sock: socket.socket) -> str | None:
            while True:
                nl_idx = buf.find(b"\n")
                if nl_idx != -1:
                    raw_line = bytes(buf[:nl_idx])
                    del buf[: nl_idx + 1]
                    if raw_line.endswith(b"\r"):
                        raw_line = raw_line[:-1]
                    return raw_line.decode("utf-8", errors="replace")

                if not _recv_more(sock):
                    if buf:
                        # 连接在未以换行结尾时提前关闭，属于残缺帧 EOF
                        buf.clear()
                    return None

        try:
            conn_timeout = _remaining()
            sock = socket.create_connection((self._host, self._port), timeout=conn_timeout)
        except ManagementError:
            raise
        except OSError as exc:
            raise ManagementError(
                f"无法连接管理接口 {self._host}:{self._port}：{exc}"
            ) from exc

        try:
            # 再次确认建连后的监听者身份未发生竞态切换
            self._verify_listener_identity()

            # 1. 循环读取握手直至看到 ENTER PASSWORD:（兼容 >INFO Banner 分包到达）
            prompt_token = b"ENTER PASSWORD:"
            while True:
                while True:
                    nl_idx = buf.find(b"\n")
                    if nl_idx == -1:
                        break
                    line_bytes = bytes(buf[:nl_idx]).rstrip(b"\r")
                    # 若整行内包含 ENTER PASSWORD: 提示则保留处理
                    if prompt_token in line_bytes.upper():
                        break
                    del buf[: nl_idx + 1]
                    decoded = line_bytes.decode("utf-8", errors="replace")
                    if not decoded or decoded.startswith(">"):
                        continue
                    raise ManagementError(
                        f"管理接口未请求密码即返回非预期响应：{decoded[:200]}"
                    )

                upper_buf = bytes(buf).upper()
                pos = upper_buf.find(prompt_token)
                if pos != -1:
                    after = pos + len(prompt_token)
                    del buf[:after]
                    # 清理紧随冒号后的可选空格或换行
                    while buf and buf[0:1] in (b" ", b"\r", b"\n"):
                        if buf[0:1] == b"\n":
                            del buf[:1]
                            break
                        del buf[:1]
                    break

                if not _recv_more(sock):
                    raise ManagementError("管理接口在发送密码提示前断开了连接。")

            # 2. 发送管理口令并等待 SUCCESS:（过滤穿插的异步 >STATE / >INFO 通知行及空行）
            sock.settimeout(_remaining())
            sock.sendall((password + "\r\n").encode("utf-8"))

            while True:
                auth_line = _read_line(sock)
                if auth_line is None:
                    raise ManagementError("管理接口在密码认证期间意外断开连接。")
                if auth_line == "" or auth_line.startswith(">"):
                    continue
                if auth_line.startswith("SUCCESS:"):
                    break
                raise ManagementError(f"管理接口密码认证失败：{auth_line}")

            # 3. 发送业务命令并严格校验完整终结符
            sock.settimeout(_remaining())
            sock.sendall((cmd + "\r\n").encode("utf-8"))

            lines: list[str] = []
            while True:
                line = _read_line(sock)
                if line is None:
                    raise ManagementError(
                        f"管理接口执行命令 {cmd!r} 期间连接中途断开（响应未完整结束）。"
                    )
                if line.startswith(">"):
                    continue
                if line.startswith("ERROR:"):
                    raise ManagementError(line)
                if multiline:
                    if line == "END":
                        break
                    # 严格保留空行 ""，绝不把空行误判为 EOF！
                    lines.append(line)
                else:
                    if line == "":
                        continue
                    if line.startswith("SUCCESS:"):
                        lines.append(line)
                        break
                    lines.append(line)

            try:
                sock.settimeout(0.5)
                sock.sendall(b"quit\r\n")
            except OSError:
                pass
            return lines
        except ManagementError:
            raise
        except socket.timeout as exc:
            raise ManagementError(f"管理接口通信超时（>{timeout:g}s）。") from exc
        except OSError as exc:
            raise ManagementError(f"管理接口通信失败：{exc}") from exc
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def read_online_sessions(self, pw_file: Path) -> list[OnlineSession]:
        raw_lines = self.execute("status 3", pw_file, expect_multiline=True)
        return parse_status_v3(raw_lines)

    def kick_client(self, cn: str, pw_file: Path) -> None:
        try:
            validated_cn = validate_username(cn)
        except ValidationError as exc:
            raise ManagementError(f"拒绝踢出非法会话名 {cn!r}：{exc}") from exc
        self.execute(f"kill {validated_cn}", pw_file, expect_multiline=False)


__all__ = [
    "MAX_BUFFER_BYTES",
    "ManagementClient",
]
