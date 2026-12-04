from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
import os
from pathlib import Path
import socket
import struct

from ovpn_manager import SERVICE_NAME
from ovpn_manager.domain.models import Proto, ServiceState

AF_INET = 2
AF_INET6 = 23

_SC_MANAGER_CONNECT = 0x0001
_SERVICE_QUERY_STATUS = 0x0004
_SC_STATUS_PROCESS_INFO = 0
_ERROR_SERVICE_DOES_NOT_EXIST = 1060
_ERROR_INSUFFICIENT_BUFFER = 122
_NO_ERROR = 0

_TCP_TABLE_OWNER_PID_LISTENER = 3
_UDP_TABLE_OWNER_PID = 1
_MIB_TCP_STATE_LISTEN = 2

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_SYSTEM_PROCESS_ID_INFORMATION_CLASS = 88
_STATUS_SUCCESS = 0
_STATUS_INFO_LENGTH_MISMATCH = -1073741820  # 0xC0000004 (NTSTATUS signed 32-bit)
_MAX_UNICODE_STRING_BYTES = 65534

_SERVICE_STATE_MAP: dict[int, ServiceState] = {
    1: ServiceState.STOPPED,
    2: ServiceState.START_PENDING,
    3: ServiceState.STOP_PENDING,
    4: ServiceState.RUNNING,
    5: ServiceState.START_PENDING,
    6: ServiceState.PAUSED,
    7: ServiceState.PAUSED,
}


class _SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
        ("dwProcessId", wintypes.DWORD),
        ("dwServiceFlags", wintypes.DWORD),
    ]


class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class _MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwState", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class _MIB_UDPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class _MIB_UDP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", ctypes.c_void_p),
    ]


class _SYSTEM_PROCESS_ID_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("ProcessId", ctypes.c_void_p),
        ("ImageName", _UNICODE_STRING),
    ]


@dataclass(frozen=True, slots=True)
class PortListener:
    proto: Proto
    family: int
    local_ip: str
    port: int
    pid: int
    exe_path: Path | None


def query_service_status(service_name: str = SERVICE_NAME) -> tuple[ServiceState, int]:
    if os.name != "nt":
        return ServiceState.NOT_INSTALLED, 0

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenSCManagerW.restype = wintypes.HANDLE
    advapi32.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenServiceW.restype = wintypes.HANDLE
    advapi32.QueryServiceStatusEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.QueryServiceStatusEx.restype = wintypes.BOOL
    advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    advapi32.CloseServiceHandle.restype = wintypes.BOOL

    scm = advapi32.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
    if not scm:
        return ServiceState.UNKNOWN, 0

    try:
        svc = advapi32.OpenServiceW(scm, service_name, _SERVICE_QUERY_STATUS)
        if not svc:
            err = ctypes.get_last_error()
            if err == _ERROR_SERVICE_DOES_NOT_EXIST:
                return ServiceState.NOT_INSTALLED, 0
            return ServiceState.UNKNOWN, 0

        try:
            status = _SERVICE_STATUS_PROCESS()
            needed = wintypes.DWORD(0)
            ok = advapi32.QueryServiceStatusEx(
                svc,
                _SC_STATUS_PROCESS_INFO,
                ctypes.byref(status),
                ctypes.sizeof(status),
                ctypes.byref(needed),
            )
            if not ok:
                return ServiceState.UNKNOWN, 0
            state = _SERVICE_STATE_MAP.get(int(status.dwCurrentState), ServiceState.UNKNOWN)
            return state, int(status.dwProcessId)
        finally:
            advapi32.CloseServiceHandle(svc)
    finally:
        advapi32.CloseServiceHandle(scm)


def _nt_device_path_to_dos_path(nt_path: str) -> Path | None:
    if os.name != "nt" or not nt_path:
        return None

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.QueryDosDeviceW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.DWORD,
    ]
    kernel32.QueryDosDeviceW.restype = wintypes.DWORD

    nt_lower = nt_path.lower()
    buf_len = 4096
    buf = ctypes.create_unicode_buffer(buf_len)

    for code in range(ord("A"), ord("Z") + 1):
        drive = f"{chr(code)}:"
        chars = int(kernel32.QueryDosDeviceW(drive, buf, buf_len))
        if chars == 0 and ctypes.get_last_error() == _ERROR_INSUFFICIENT_BUFFER:
            buf_len = 32768
            buf = ctypes.create_unicode_buffer(buf_len)
            chars = int(kernel32.QueryDosDeviceW(drive, buf, buf_len))
        if chars <= 0:
            continue

        raw_targets = ctypes.wstring_at(buf, min(chars, buf_len)).split("\x00")
        for target in raw_targets:
            dev = target.rstrip("\\")
            if not dev:
                continue
            dev_lower = dev.lower()
            if len(nt_path) == len(dev) and nt_lower == dev_lower:
                return Path(f"{drive}\\")
            if (
                len(nt_path) > len(dev)
                and nt_path[len(dev)] == "\\"
                and nt_path[: len(dev)].lower() == dev_lower
            ):
                return Path(f"{drive}{nt_path[len(dev):]}")

    return None


def _query_process_image_nt(pid: int) -> Path | None:
    if os.name != "nt" or pid <= 4 or pid > 0xFFFFFFFF:
        return None

    ntdll = ctypes.WinDLL("ntdll")
    ntdll.NtQuerySystemInformation.argtypes = [
        ctypes.c_ulong,
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.POINTER(wintypes.ULONG),
    ]
    ntdll.NtQuerySystemInformation.restype = ctypes.c_long

    wchar_size = ctypes.sizeof(ctypes.c_wchar)
    init_bytes = 2048
    raw_buf = ctypes.create_unicode_buffer(init_bytes // wchar_size)

    info = _SYSTEM_PROCESS_ID_INFORMATION()
    info.ProcessId = pid
    info.ImageName.Length = 0
    info.ImageName.MaximumLength = init_bytes
    info.ImageName.Buffer = ctypes.addressof(raw_buf)
    ret_len = wintypes.ULONG(0)

    status = ntdll.NtQuerySystemInformation(
        _SYSTEM_PROCESS_ID_INFORMATION_CLASS,
        ctypes.byref(info),
        ctypes.sizeof(info),
        ctypes.byref(ret_len),
    )
    if (
        status == _STATUS_INFO_LENGTH_MISMATCH
        and 0 < info.ImageName.MaximumLength <= _MAX_UNICODE_STRING_BYTES
    ):
        retry_chars = (int(info.ImageName.MaximumLength) + wchar_size - 1) // wchar_size
        retry_bytes = min(retry_chars * wchar_size, _MAX_UNICODE_STRING_BYTES)
        raw_buf = ctypes.create_unicode_buffer(retry_bytes // wchar_size)
        info.ProcessId = pid
        info.ImageName.Length = 0
        info.ImageName.MaximumLength = retry_bytes
        info.ImageName.Buffer = ctypes.addressof(raw_buf)
        ret_len = wintypes.ULONG(0)
        status = ntdll.NtQuerySystemInformation(
            _SYSTEM_PROCESS_ID_INFORMATION_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
            ctypes.byref(ret_len),
        )

    if status != _STATUS_SUCCESS or info.ImageName.Length == 0 or not info.ImageName.Buffer:
        return None

    byte_len = int(info.ImageName.Length)
    if info.ImageName.Buffer == ctypes.addressof(raw_buf) and byte_len > ctypes.sizeof(raw_buf):
        return None

    char_len = byte_len // wchar_size
    if char_len <= 0:
        return None

    nt_path = ctypes.wstring_at(info.ImageName.Buffer, char_len)
    if "\x00" in nt_path:
        nt_path = nt_path.split("\x00", 1)[0]
    if not nt_path:
        return None
    return _nt_device_path_to_dos_path(nt_path)


def get_process_image_path(pid: int) -> Path | None:
    if os.name != "nt" or pid <= 4 or pid > 0xFFFFFFFF:
        return None

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    h_proc = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if h_proc:
        try:
            buf_len = 4096
            buf = ctypes.create_unicode_buffer(buf_len)
            size = wintypes.DWORD(buf_len)
            if kernel32.QueryFullProcessImageNameW(h_proc, 0, buf, ctypes.byref(size)):
                val = buf.value
                if val:
                    return Path(val)
        finally:
            kernel32.CloseHandle(h_proc)

    return _query_process_image_nt(pid)


def _fetch_iphlpapi_table(fn, family: int, table_class: int) -> bytes:
    size = wintypes.DWORD(0)
    rc = fn(None, ctypes.byref(size), False, family, table_class, 0)
    if rc not in (_ERROR_INSUFFICIENT_BUFFER, _NO_ERROR) or size.value == 0:
        return b""

    for _ in range(6):
        alloc_size = max(size.value, 256)
        buf = ctypes.create_string_buffer(alloc_size)
        size = wintypes.DWORD(alloc_size)
        rc = fn(buf, ctypes.byref(size), False, family, table_class, 0)
        if rc == _NO_ERROR:
            return buf.raw[: size.value]
        if rc != _ERROR_INSUFFICIENT_BUFFER:
            return b""
    return b""


def list_port_listeners(port: int, proto: Proto) -> list[PortListener]:
    if os.name != "nt" or not (1 <= port <= 65535):
        return []

    iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    pid_cache: dict[int, Path | None] = {}

    def _resolve_pid(pid: int) -> Path | None:
        if pid not in pid_cache:
            pid_cache[pid] = get_process_image_path(pid)
        return pid_cache[pid]

    listeners: list[PortListener] = []

    if proto == "tcp":
        iphlpapi.GetExtendedTcpTable.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.BOOL,
            wintypes.ULONG,
            ctypes.c_int,
            wintypes.ULONG,
        ]
        iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

        raw4 = _fetch_iphlpapi_table(
            iphlpapi.GetExtendedTcpTable, AF_INET, _TCP_TABLE_OWNER_PID_LISTENER
        )
        if len(raw4) >= 4:
            count = struct.unpack_from("<I", raw4, 0)[0]
            row_size = ctypes.sizeof(_MIB_TCPROW_OWNER_PID)
            max_rows = min(count, (len(raw4) - 4) // row_size)
            for idx in range(max_rows):
                row = _MIB_TCPROW_OWNER_PID.from_buffer_copy(raw4, 4 + idx * row_size)
                local_port = socket.ntohs(row.dwLocalPort & 0xFFFF)
                if local_port != port or row.dwState != _MIB_TCP_STATE_LISTEN:
                    continue
                ip_str = str(IPv4Address(struct.pack("<I", row.dwLocalAddr)))
                pid = int(row.dwOwningPid)
                listeners.append(
                    PortListener(
                        proto="tcp",
                        family=AF_INET,
                        local_ip=ip_str,
                        port=local_port,
                        pid=pid,
                        exe_path=_resolve_pid(pid),
                    )
                )

        raw6 = _fetch_iphlpapi_table(
            iphlpapi.GetExtendedTcpTable, AF_INET6, _TCP_TABLE_OWNER_PID_LISTENER
        )
        if len(raw6) >= 4:
            count = struct.unpack_from("<I", raw6, 0)[0]
            row_size = ctypes.sizeof(_MIB_TCP6ROW_OWNER_PID)
            max_rows = min(count, (len(raw6) - 4) // row_size)
            for idx in range(max_rows):
                row = _MIB_TCP6ROW_OWNER_PID.from_buffer_copy(raw6, 4 + idx * row_size)
                local_port = socket.ntohs(row.dwLocalPort & 0xFFFF)
                if local_port != port or row.dwState != _MIB_TCP_STATE_LISTEN:
                    continue
                ip_str = str(IPv6Address(bytes(row.ucLocalAddr)))
                pid = int(row.dwOwningPid)
                listeners.append(
                    PortListener(
                        proto="tcp",
                        family=AF_INET6,
                        local_ip=ip_str,
                        port=local_port,
                        pid=pid,
                        exe_path=_resolve_pid(pid),
                    )
                )
    else:
        iphlpapi.GetExtendedUdpTable.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.BOOL,
            wintypes.ULONG,
            ctypes.c_int,
            wintypes.ULONG,
        ]
        iphlpapi.GetExtendedUdpTable.restype = wintypes.DWORD

        raw4 = _fetch_iphlpapi_table(
            iphlpapi.GetExtendedUdpTable, AF_INET, _UDP_TABLE_OWNER_PID
        )
        if len(raw4) >= 4:
            count = struct.unpack_from("<I", raw4, 0)[0]
            row_size = ctypes.sizeof(_MIB_UDPROW_OWNER_PID)
            max_rows = min(count, (len(raw4) - 4) // row_size)
            for idx in range(max_rows):
                row = _MIB_UDPROW_OWNER_PID.from_buffer_copy(raw4, 4 + idx * row_size)
                local_port = socket.ntohs(row.dwLocalPort & 0xFFFF)
                if local_port != port:
                    continue
                ip_str = str(IPv4Address(struct.pack("<I", row.dwLocalAddr)))
                pid = int(row.dwOwningPid)
                listeners.append(
                    PortListener(
                        proto="udp",
                        family=AF_INET,
                        local_ip=ip_str,
                        port=local_port,
                        pid=pid,
                        exe_path=_resolve_pid(pid),
                    )
                )

        raw6 = _fetch_iphlpapi_table(
            iphlpapi.GetExtendedUdpTable, AF_INET6, _UDP_TABLE_OWNER_PID
        )
        if len(raw6) >= 4:
            count = struct.unpack_from("<I", raw6, 0)[0]
            row_size = ctypes.sizeof(_MIB_UDP6ROW_OWNER_PID)
            max_rows = min(count, (len(raw6) - 4) // row_size)
            for idx in range(max_rows):
                row = _MIB_UDP6ROW_OWNER_PID.from_buffer_copy(raw6, 4 + idx * row_size)
                local_port = socket.ntohs(row.dwLocalPort & 0xFFFF)
                if local_port != port:
                    continue
                ip_str = str(IPv6Address(bytes(row.ucLocalAddr)))
                pid = int(row.dwOwningPid)
                listeners.append(
                    PortListener(
                        proto="udp",
                        family=AF_INET6,
                        local_ip=ip_str,
                        port=local_port,
                        pid=pid,
                        exe_path=_resolve_pid(pid),
                    )
                )

    return listeners


__all__ = [
    "AF_INET",
    "AF_INET6",
    "PortListener",
    "get_process_image_path",
    "list_port_listeners",
    "query_service_status",
]
