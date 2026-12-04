from __future__ import annotations

import os
from pathlib import Path
import time
from typing import Protocol, runtime_checkable

from ovpn_manager import SERVICE_NAME
from ovpn_manager.domain.errors import ServiceControlError
from ovpn_manager.domain.models import Proto, ServiceState
from ovpn_manager.infra.process import ProcessRunner
from ovpn_manager.infra.win32_net import (
    PortListener,
    list_port_listeners,
    query_service_status,
)


def _same_exe_path(actual: Path, expected: Path) -> bool:
    return os.path.normcase(os.path.realpath(actual)) == os.path.normcase(
        os.path.realpath(expected)
    )


@runtime_checkable
class ServiceController(Protocol):
    """系统服务与端口监听探测控制协议。"""

    def query_state(self) -> ServiceState: ...

    def ensure_auto_start(self) -> None: ...

    def start(self, *, timeout: float = 25.0) -> ServiceState: ...

    def stop(self, *, timeout: float = 20.0) -> ServiceState: ...

    def restart(
        self,
        *,
        stop_timeout: float = 20.0,
        start_timeout: float = 25.0,
    ) -> ServiceState: ...

    def find_port_listeners(self, port: int, proto: Proto) -> list[PortListener]: ...

    def is_port_listening(
        self,
        port: int,
        proto: Proto,
        *,
        expected_exe: Path | None = None,
        strict_owner: bool = False,
    ) -> bool: ...


class Win32ServiceController:
    """基于 Win32 SCM/iphlpapi 原生探测 + sc.exe 启停控制的适配器。"""

    def __init__(
        self,
        service_name: str = SERVICE_NAME,
        runner: ProcessRunner | None = None,
    ) -> None:
        self._service_name = service_name
        self._runner = runner or ProcessRunner()

    @property
    def service_name(self) -> str:
        return self._service_name

    def query_state(self) -> ServiceState:
        state, _ = query_service_status(self._service_name)
        return state

    def ensure_auto_start(self) -> None:
        self._runner.run_checked(
            ["sc.exe", "config", self._service_name, "start=", "auto"],
            action=f"配置服务 {self._service_name} 开机自启",
            error_cls=ServiceControlError,
            encoding="oem",
            timeout=30.0,
        )

    def stop(self, *, timeout: float = 20.0) -> ServiceState:
        current = self.query_state()
        if current == ServiceState.NOT_INSTALLED:
            raise ServiceControlError(
                f"系统未安装 {self._service_name} 服务，请在安装 OpenVPN 时勾选服务组件。"
            )
        if current == ServiceState.STOPPED:
            return ServiceState.STOPPED

        # 1062 = ERROR_SERVICE_NOT_ACTIVE
        self._runner.run_checked(
            ["sc.exe", "stop", self._service_name],
            action=f"停止 {self._service_name}",
            error_cls=ServiceControlError,
            ok_codes=(0, 1062),
            encoding="oem",
            timeout=30.0,
        )

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            state = self.query_state()
            if state == ServiceState.STOPPED:
                return ServiceState.STOPPED
            time.sleep(0.25)

        final_state = self.query_state()
        if final_state == ServiceState.STOPPED:
            return ServiceState.STOPPED
        raise ServiceControlError(
            f"服务 {self._service_name} 未在 {timeout:g}s 内停止（当前状态：{final_state.value}）。"
        )

    def start(self, *, timeout: float = 25.0) -> ServiceState:
        current = self.query_state()
        if current == ServiceState.NOT_INSTALLED:
            raise ServiceControlError(
                f"系统未安装 {self._service_name} 服务，请在安装 OpenVPN 时勾选服务组件。"
            )
        if current == ServiceState.STOP_PENDING:
            self.stop(timeout=min(15.0, timeout))
        elif current == ServiceState.RUNNING:
            return ServiceState.RUNNING

        # 1056 = ERROR_SERVICE_ALREADY_RUNNING
        self._runner.run_checked(
            ["sc.exe", "start", self._service_name],
            action=f"启动 {self._service_name}",
            error_cls=ServiceControlError,
            ok_codes=(0, 1056),
            encoding="oem",
            timeout=30.0,
        )

        deadline = time.monotonic() + timeout
        saw_pending = False
        while time.monotonic() < deadline:
            state = self.query_state()
            if state == ServiceState.RUNNING:
                return ServiceState.RUNNING
            if state == ServiceState.START_PENDING:
                saw_pending = True
            elif saw_pending and state == ServiceState.STOPPED:
                raise ServiceControlError(
                    f"服务 {self._service_name} 启动后立即退出，请检查服务端运行日志。"
                )
            time.sleep(0.25)

        final_state = self.query_state()
        if final_state == ServiceState.RUNNING:
            return ServiceState.RUNNING
        raise ServiceControlError(
            f"服务 {self._service_name} 未在 {timeout:g}s 内进入运行状态（当前状态：{final_state.value}）。"
        )

    def restart(
        self,
        *,
        stop_timeout: float = 20.0,
        start_timeout: float = 25.0,
    ) -> ServiceState:
        self.stop(timeout=stop_timeout)
        return self.start(timeout=start_timeout)

    def find_port_listeners(self, port: int, proto: Proto) -> list[PortListener]:
        return list_port_listeners(port, proto)

    def is_port_listening(
        self,
        port: int,
        proto: Proto,
        *,
        expected_exe: Path | None = None,
        strict_owner: bool = False,
    ) -> bool:
        listeners = self.find_port_listeners(port, proto)
        if not listeners:
            return False
        if expected_exe is None:
            return True

        svc_running = self.query_state() == ServiceState.RUNNING
        for item in listeners:
            if item.exe_path is not None:
                if _same_exe_path(item.exe_path, expected_exe):
                    return True
            elif not strict_owner and svc_running:
                # 非提权只读状态下若系统限制读取高完整性进程映像路径，结合服务运行态判定
                return True
        return False


__all__ = [
    "ServiceController",
    "Win32ServiceController",
]
