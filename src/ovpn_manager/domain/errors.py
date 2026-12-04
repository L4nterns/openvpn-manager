from __future__ import annotations


class OvpnManagerError(Exception):
    """领域层与应用层统一异常基类。"""


class ValidationError(OvpnManagerError):
    """输入字段或配置参数校验失败。"""

    def __init__(self, message: str, field: str = "") -> None:
        super().__init__(message)
        self.field = field


class ConfigDriftError(OvpnManagerError):
    """当前配置未部署或存在未应用草稿/证书漂移，阻止导出客户端配置。"""


class AccountStoreError(OvpnManagerError):
    """账号存储（users.csv）结构非法、编码异常或内容损坏。"""


class EnvironmentCheckError(OvpnManagerError):
    """系统运行环境检查未通过（权限、目录安全边界、组件缺失等）。"""


class PkiError(OvpnManagerError):
    """PKI 证书或密钥生成、续签、匹配校验异常。"""


class ServiceControlError(OvpnManagerError):
    """系统服务控制、初始化序列或监听端口校验失败。"""


class ManagementError(OvpnManagerError):
    """OpenVPN 管理接口握手、认证或命令执行失败。"""


__all__ = [
    "AccountStoreError",
    "ConfigDriftError",
    "EnvironmentCheckError",
    "ManagementError",
    "OvpnManagerError",
    "PkiError",
    "ServiceControlError",
    "ValidationError",
]
