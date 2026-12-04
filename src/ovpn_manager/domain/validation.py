from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from datetime import date
import ipaddress
from ipaddress import IPv4Address, IPv4Network, IPv6Address
import re

from ovpn_manager import (
    DEFAULT_AUTH_TOKEN_SECONDS,
    DEFAULT_MAX_CLIENTS,
    DEFAULT_MSSFIX,
    MGMT_PORT,
    STATIC_HOST_MAX,
    STATIC_HOST_MIN,
)
from ovpn_manager.domain.errors import ValidationError
from ovpn_manager.domain.models import (
    Account,
    Proto,
    ServerNetworkConfig,
    SubnetChangeStrategy,
    SubnetConflict,
)
from ovpn_manager.domain.password import (
    generate_strong_password,
    validate_password_strength,
)

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9\u4e00-\u9fff][A-Za-z0-9\u4e00-\u9fff._-]{0,47}\Z")
DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
EXPIRES_AT_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
_LIST_SPLIT_RE = re.compile(r"[,;\s]+")

OPENVPN_RESERVED_NAMES: frozenset[str] = frozenset(
    {"default", "undef", "server", "ca", "client", "all"}
)
WINDOWS_DEVICE_NAMES: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)

RFC1918_NETWORKS: tuple[IPv4Network, ...] = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
)

_FORBIDDEN_UNICAST_IPV4_BLOCKS: tuple[tuple[IPv4Network, str], ...] = (
    (IPv4Network("0.0.0.0/8"), "未指定/保留本网段（0.0.0.0/8）"),
    (IPv4Network("127.0.0.0/8"), "本机回环网段（127.0.0.0/8）"),
    (IPv4Network("169.254.0.0/16"), "链路本地网段（169.254.0.0/16）"),
    (IPv4Network("224.0.0.0/4"), "组播地址段（224.0.0.0/4）"),
    (IPv4Network("240.0.0.0/4"), "保留或广播地址段（240.0.0.0/4）"),
)


def _has_control_or_space_or_quote(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code <= 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
            return True
        if ch.isspace() or ch in ('"', "'", "\\"):
            return True
    return False


def validate_username(username: str) -> str:
    if not isinstance(username, str) or not username:
        raise ValidationError("请输入用户名。", field="username")
    if not USERNAME_RE.fullmatch(username):
        raise ValidationError(
            "用户名仅允许小写字母、数字及 ._-，须以小写字母或数字开头，长度 1–64 位，且不含空格。",
            field="username",
        )
    if username.endswith("."):
        raise ValidationError("用户名不能以点号（.）结尾。", field="username")

    lowered = username.lower()
    if lowered in OPENVPN_RESERVED_NAMES:
        raise ValidationError(
            f"用户名 {username} 为 OpenVPN 协议保留词，请更换其他名称。",
            field="username",
        )
    stem = lowered.split(".", 1)[0]
    if stem in WINDOWS_DEVICE_NAMES:
        raise ValidationError(
            f"用户名 {username} 与 Windows 系统保留设备名冲突，请更换其他名称。",
            field="username",
        )
    return username


def validate_profile_name(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValidationError("配置名称参数类型无效。", field="profile_name")
    cleaned = raw.strip()
    if not cleaned:
        raise ValidationError("请填写客户端配置名称。", field="profile_name")
    if not PROFILE_NAME_RE.fullmatch(cleaned):
        raise ValidationError(
            "配置名称仅允许中文、字母、数字及 ._-，须以中文、字母或数字开头，长度 1–48 位。",
            field="profile_name",
        )
    if cleaned.endswith("."):
        raise ValidationError("配置名称不能以点号（.）结尾。", field="profile_name")

    lowered = cleaned.lower()
    if lowered == "server":
        raise ValidationError(
            "配置名称不能为 server（避免与服务端主配置 server.ovpn 重名混淆）。",
            field="profile_name",
        )
    stem = lowered.split(".", 1)[0]
    if stem in WINDOWS_DEVICE_NAMES:
        raise ValidationError(
            f"配置名称 {cleaned} 与 Windows 系统保留设备名冲突，请更换其他名称。",
            field="profile_name",
        )
    return cleaned


def _validate_ip_host(addr: IPv4Address | IPv6Address) -> str:
    if addr.is_unspecified:
        raise ValidationError("客户端连接地址不能使用未指定地址（0.0.0.0 或 ::）。", field="public_host")
    if addr.is_loopback:
        raise ValidationError("客户端连接地址不能使用本机回环地址。", field="public_host")
    if addr.is_multicast:
        raise ValidationError("客户端连接地址不能使用组播地址。", field="public_host")
    if addr.is_link_local:
        raise ValidationError("客户端连接地址不能使用链路本地地址。", field="public_host")
    if isinstance(addr, IPv4Address) and addr == IPv4Address("255.255.255.255"):
        raise ValidationError("客户端连接地址不能使用受限广播地址。", field="public_host")
    return str(addr)


def validate_public_host(host: str) -> str:
    if not isinstance(host, str) or not host:
        raise ValidationError("请填写客户端连接地址（公网 IP 或域名）。", field="public_host")
    if _has_control_or_space_or_quote(host):
        raise ValidationError(
            "客户端连接地址不能包含空格、引号或控制字符。",
            field="public_host",
        )
    if "%" in host:
        raise ValidationError("IPv6 连接地址不支持附加网卡作用域（%zone）。", field="public_host")

    if host.startswith("[") and host.endswith("]"):
        inner = host[1:-1]
        try:
            ipv6_addr = IPv6Address(inner)
        except ValueError as exc:
            raise ValidationError("方括号内的 IPv6 地址格式无效。", field="public_host") from exc
        return _validate_ip_host(ipv6_addr)

    if ":" in host:
        try:
            ipv6_addr = IPv6Address(host)
        except ValueError as exc:
            raise ValidationError(
                "客户端连接地址格式无效（请填写不带端口的 IPv4、IPv6 或域名）。",
                field="public_host",
            ) from exc
        return _validate_ip_host(ipv6_addr)

    try:
        ipv4_addr = IPv4Address(host)
    except ValueError:
        ipv4_addr = None

    if ipv4_addr is not None:
        return _validate_ip_host(ipv4_addr)

    if len(host) > 253 or host.startswith(".") or host.endswith(".") or ".." in host:
        raise ValidationError("域名格式无效，请检查长度与点号位置。", field="public_host")

    labels = host.split(".")
    if any(not DNS_LABEL_RE.fullmatch(label) for label in labels):
        raise ValidationError(
            "域名仅允许字母、数字与连字符（RFC 1123），且各段首尾须为字母或数字。",
            field="public_host",
        )
    if labels[-1].isdigit():
        raise ValidationError(
            "域名顶级域不能为纯数字（若是 IPv4 地址，请检查四段数值是否在 0–255 之间）。",
            field="public_host",
        )
    normalized = host.lower()
    if normalized == "localhost" or normalized.endswith(".localhost"):
        raise ValidationError("客户端连接地址不能使用本机回环域名 localhost。", field="public_host")
    return normalized


def validate_bind_ip(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValidationError("绑定监听 IP 参数类型无效。", field="bind_ip")
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if _has_control_or_space_or_quote(cleaned):
        raise ValidationError("绑定监听 IP 不能包含空白、引号或控制字符。", field="bind_ip")
    if "%" in cleaned:
        raise ValidationError("绑定监听 IP 不支持附加网卡作用域（%zone）。", field="bind_ip")

    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]

    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValidationError(
            "绑定监听 IP 格式无效（请填写合法 IPv4 或 IPv6 地址，留空代表监听全部网卡）。",
            field="bind_ip",
        ) from exc

    if addr.is_unspecified:
        raise ValidationError(
            "无需填写 0.0.0.0 或 ::，留空即代表监听全部网卡。",
            field="bind_ip",
        )
    if addr.is_multicast:
        raise ValidationError("绑定监听 IP 不能使用组播地址。", field="bind_ip")
    if isinstance(addr, IPv4Address) and addr == IPv4Address("255.255.255.255"):
        raise ValidationError("绑定监听 IP 不能使用受限广播地址（255.255.255.255）。", field="bind_ip")

    return str(addr)


def is_rfc1918_slash24(subnet: IPv4Network) -> bool:
    return subnet.prefixlen == 24 and any(subnet.subnet_of(priv) for priv in RFC1918_NETWORKS)


def parse_rfc1918_subnet(raw: str | IPv4Network) -> IPv4Network:
    if isinstance(raw, IPv4Network):
        net = raw
    elif isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            raise ValidationError("请填写虚拟网段（如 10.8.0.0/24 或 10.8.0.0/22）。", field="subnet")
        try:
            if "/" in cleaned:
                net = IPv4Network(cleaned, strict=True)
            else:
                net = IPv4Network(f"{cleaned}/24", strict=True)
        except ValueError as exc:
            raise ValidationError(
                "虚拟网段必须是主机位归零的合法 IPv4 网络地址（如 10.8.0.0/24 或 10.8.0.0/22）。",
                field="subnet",
            ) from exc
    else:
        raise ValidationError("虚拟网段参数类型无效。", field="subnet")

    if not (16 <= net.prefixlen <= 24):
        raise ValidationError("虚拟网段掩码长度必须在 /16 到 /24 之间。", field="subnet")
    if not any(net.subnet_of(priv) for priv in RFC1918_NETWORKS):
        raise ValidationError(
            "虚拟网段必须属于 RFC 1918 私有地址段（10.0.0.0/8、172.16.0.0/12 或 192.168.0.0/16）。",
            field="subnet",
        )
    return net


def static_max_offset(subnet: IPv4Network) -> int:
    net = parse_rfc1918_subnet(subnet)
    if net.prefixlen == 24:
        return STATIC_HOST_MAX
    return min(max(STATIC_HOST_MAX, net.num_addresses // 4 - 1), 4095)


def _split_string_tokens(raw: str) -> list[str]:
    stripped = raw.strip()
    if not stripped:
        return []
    return [tok for tok in _LIST_SPLIT_RE.split(stripped) if tok]


def validate_push_routes(
    raw: str | Sequence[str | IPv4Network],
    vpn_subnet: IPv4Network,
) -> tuple[IPv4Network, ...]:
    vpn_net = parse_rfc1918_subnet(vpn_subnet)

    items: list[str | IPv4Network] = []
    if isinstance(raw, str):
        items.extend(_split_string_tokens(raw))
    elif isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
        for elem in raw:
            if isinstance(elem, IPv4Network):
                items.append(elem)
            elif isinstance(elem, str):
                items.extend(_split_string_tokens(elem))
            else:
                raise ValidationError("推送内网路由包含无效元素类型。", field="push_routes")
    else:
        raise ValidationError("推送内网路由参数类型无效。", field="push_routes")

    result: list[IPv4Network] = []
    seen: set[IPv4Network] = set()

    for item in items:
        if isinstance(item, IPv4Network):
            net = item
        else:
            if "/" not in item:
                raise ValidationError(
                    f"推送路由 {item!r} 缺少掩码前缀（请填写 CIDR 格式，如 172.16.0.0/16 或主机路由 x.x.x.x/32）。",
                    field="push_routes",
                )
            try:
                net = IPv4Network(item, strict=True)
            except ValueError as exc:
                raise ValidationError(
                    f"推送路由 {item!r} 不是主机位归零的合法 IPv4 CIDR 网段。",
                    field="push_routes",
                ) from exc

        if net.prefixlen == 0:
            raise ValidationError(
                "请勿在推送路由中填写 0.0.0.0/0，请直接勾选“接管客户端全局流量 (redirect-gateway)”。",
                field="push_routes",
            )
        if not (8 <= net.prefixlen <= 32):
            raise ValidationError(
                f"推送路由 {net} 掩码长度必须在 /8 到 /32 之间。",
                field="push_routes",
            )
        for forbidden_net, desc in _FORBIDDEN_UNICAST_IPV4_BLOCKS:
            if net.overlaps(forbidden_net):
                raise ValidationError(
                    f"推送路由 {net} 不能包含{desc}。",
                    field="push_routes",
                )
        if net.overlaps(vpn_net):
            raise ValidationError(
                f"推送路由 {net} 不能与当前 VPN 虚拟网段 {vpn_net} 重叠。",
                field="push_routes",
            )

        if net not in seen:
            seen.add(net)
            result.append(net)

    if len(result) > 32:
        raise ValidationError("推送内网路由最多支持 32 条。", field="push_routes")

    return tuple(result)


def validate_dns_servers(raw: str | Sequence[str]) -> tuple[str, ...]:
    tokens: list[str] = []
    if isinstance(raw, str):
        tokens.extend(_split_string_tokens(raw))
    elif isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
        for elem in raw:
            if isinstance(elem, str):
                tokens.extend(_split_string_tokens(elem))
            elif isinstance(elem, IPv4Address):
                tokens.append(str(elem))
            else:
                raise ValidationError("推送 DNS 参数包含无效元素类型。", field="dns_servers")
    else:
        raise ValidationError("推送 DNS 参数类型无效。", field="dns_servers")

    result: list[str] = []
    seen: set[str] = set()

    for tok in tokens:
        try:
            addr = IPv4Address(tok)
        except ValueError as exc:
            raise ValidationError(
                f"推送 DNS 地址无效（须为合法单播 IPv4 地址）：{tok!r}",
                field="dns_servers",
            ) from exc

        for forbidden_net, desc in _FORBIDDEN_UNICAST_IPV4_BLOCKS:
            if addr in forbidden_net:
                raise ValidationError(
                    f"推送 DNS 地址 {addr} 不能使用{desc}。",
                    field="dns_servers",
                )

        normalized = str(addr)
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)

    if len(result) > 4:
        raise ValidationError("推送 DNS 服务器最多支持 4 个。", field="dns_servers")

    return tuple(result)


def validate_dns_domain(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValidationError("内网搜索域参数类型无效。", field="dns_domain")
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if _has_control_or_space_or_quote(cleaned):
        raise ValidationError("内网搜索域不能包含空白、引号或控制字符。", field="dns_domain")
    if len(cleaned) > 128 or cleaned.startswith(".") or cleaned.endswith(".") or ".." in cleaned:
        raise ValidationError("内网搜索域格式无效（须为不超过 128 字符的 RFC 1123 域名）。", field="dns_domain")
    if ":" in cleaned:
        raise ValidationError("内网搜索域不能填写 IPv6 地址。", field="dns_domain")

    labels = cleaned.split(".")
    if any(not DNS_LABEL_RE.fullmatch(label) for label in labels):
        raise ValidationError(
            "内网搜索域仅允许字母、数字与连字符（RFC 1123），且各段首尾须为字母或数字。",
            field="dns_domain",
        )
    if labels[-1].isdigit():
        raise ValidationError("内网搜索域顶级标签不能为纯数字。", field="dns_domain")

    normalized = cleaned.lower()
    if normalized == "localhost" or normalized.endswith(".localhost"):
        raise ValidationError("内网搜索域不能使用保留回环域名 localhost。", field="dns_domain")
    return normalized


def validate_expires_at(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValidationError("到期日参数类型无效。", field="expires_at")
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if len(cleaned) != 10 or not EXPIRES_AT_RE.fullmatch(cleaned):
        raise ValidationError("到期日必须严格为 YYYY-MM-DD 格式（如 2026-12-31）。", field="expires_at")
    try:
        parsed = date.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValidationError(f"到期日不是合法日历日期：{cleaned}", field="expires_at") from exc
    if parsed.isoformat() != cleaned:
        raise ValidationError(f"到期日格式无效：{cleaned}", field="expires_at")
    return cleaned


def validate_iroutes(
    raw: str | Sequence[str],
    *,
    username: str,
    vpn_subnet: IPv4Network,
    push_routes: Sequence[IPv4Network] = (),
    existing_accounts: Sequence[Account] = (),
) -> tuple[str, ...]:
    vpn_net = parse_rfc1918_subnet(vpn_subnet)

    tokens: list[str] = []
    if isinstance(raw, str):
        tokens.extend(_split_string_tokens(raw))
    elif isinstance(raw, Sequence) and not isinstance(raw, (bytes, bytearray)):
        for elem in raw:
            if isinstance(elem, IPv4Network):
                tokens.append(str(elem))
            elif isinstance(elem, str):
                tokens.extend(_split_string_tokens(elem))
            else:
                raise ValidationError("节点子网 iroute 包含无效元素类型。", field="iroutes")
    else:
        raise ValidationError("节点子网 iroute 参数类型无效。", field="iroutes")

    if not tokens:
        return ()

    push_nets: list[IPv4Network] = []
    for pr in push_routes:
        push_nets.append(pr if isinstance(pr, IPv4Network) else IPv4Network(str(pr), strict=True))

    uname_lower = username.strip().lower()
    parsed_nets: list[IPv4Network] = []
    seen_nets: set[IPv4Network] = set()

    for tok in tokens:
        if "/" not in tok:
            raise ValidationError(
                f"节点子网 iroute {tok!r} 缺少掩码前缀（请填写如 192.168.20.0/24）。",
                field="iroutes",
            )
        try:
            net = IPv4Network(tok, strict=True)
        except ValueError as exc:
            raise ValidationError(
                f"节点子网 iroute {tok!r} 必须是主机位归零的合法 IPv4 网段（如 192.168.20.0/24）。",
                field="iroutes",
            ) from exc

        if not (8 <= net.prefixlen <= 30):
            raise ValidationError(
                f"节点子网 iroute {net} 掩码长度必须在 /8 到 /30 之间。",
                field="iroutes",
            )
        if not any(net.subnet_of(priv) for priv in RFC1918_NETWORKS):
            raise ValidationError(
                f"节点子网 iroute {net} 必须属于 RFC 1918 私有地址段（10.0.0.0/8、172.16.0.0/12 或 192.168.0.0/16）。",
                field="iroutes",
            )
        if net.overlaps(vpn_net):
            raise ValidationError(
                f"节点子网 iroute {net} 不能与 VPN 虚拟网段 {vpn_net} 重叠。",
                field="iroutes",
            )
        for p_net in push_nets:
            if net.overlaps(p_net):
                raise ValidationError(
                    f"节点子网 iroute {net} 与服务端推送内网路由 {p_net} 重叠。",
                    field="iroutes",
                )

        if net in seen_nets:
            continue
        for prev in parsed_nets:
            if net.overlaps(prev):
                raise ValidationError(
                    f"同一账号配置的节点子网 iroute 之间存在重叠（{prev} 与 {net}）。",
                    field="iroutes",
                )

        for acct in existing_accounts:
            if acct.username.lower() == uname_lower:
                continue
            for other_raw in acct.iroutes:
                try:
                    other_net = IPv4Network(other_raw, strict=True)
                except ValueError:
                    continue
                if net.overlaps(other_net):
                    raise ValidationError(
                        f"节点子网 iroute {net} 与账号 {acct.username} 已绑定的子网 {other_net} 重叠。",
                        field="iroutes",
                    )

        seen_nets.add(net)
        parsed_nets.append(net)

    if len(parsed_nets) > 16:
        raise ValidationError("单个账号最多支持配置 16 条节点子网 iroute。", field="iroutes")

    return tuple(str(n) for n in parsed_nets)


def _parse_int_field(
    raw: str | int,
    *,
    field: str,
    label: str,
) -> int:
    if isinstance(raw, bool):
        raise ValidationError(f"{label}必须是整数。", field=field)
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if not s or not s.isascii():
            raise ValidationError(f"{label}必须是整数。", field=field)
        if s.startswith("-"):
            if len(s) == 1 or not s[1:].isdigit():
                raise ValidationError(f"{label}必须是整数。", field=field)
        elif not s.isdigit():
            raise ValidationError(f"{label}必须是整数。", field=field)
        return int(s)
    raise ValidationError(f"{label}参数类型无效。", field=field)


def validate_network_config(
    port_raw: str | int,
    proto_raw: str,
    subnet_raw: str | IPv4Network,
    client_to_client: bool = False,
    *,
    bind_ip: str = "",
    push_routes: str | Sequence[str | IPv4Network] = (),
    redirect_gateway: bool = False,
    dns_servers: str | Sequence[str] = (),
    dns_domain: str = "",
    duplicate_cn: bool = False,
    mssfix: str | int = DEFAULT_MSSFIX,
    max_clients: str | int = DEFAULT_MAX_CLIENTS,
    auth_token_seconds: str | int = DEFAULT_AUTH_TOKEN_SECONDS,
    log_verb: str | int = 3,
) -> ServerNetworkConfig:
    port = _parse_int_field(port_raw, field="port", label="监听端口")
    if not (1 <= port <= 65535):
        raise ValidationError("监听端口必须在 1–65535 之间。", field="port")
    if port == MGMT_PORT:
        raise ValidationError(
            f"监听端口不能占用本地管理接口保留端口 {MGMT_PORT}。",
            field="port",
        )

    if not isinstance(proto_raw, str):
        raise ValidationError("传输协议只能是 udp 或 tcp。", field="proto")
    proto_clean = proto_raw.strip().lower()
    if proto_clean not in ("udp", "tcp"):
        raise ValidationError("传输协议只能是 udp 或 tcp。", field="proto")
    proto: Proto = "udp" if proto_clean == "udp" else "tcp"

    subnet = parse_rfc1918_subnet(subnet_raw)
    validated_bind_ip = validate_bind_ip(bind_ip)
    validated_push_routes = validate_push_routes(push_routes, subnet)
    validated_dns_servers = validate_dns_servers(dns_servers)
    validated_dns_domain = validate_dns_domain(dns_domain)

    if isinstance(mssfix, bool) or not isinstance(mssfix, (int, str)):
        raise ValidationError("UDP 分片钳制 mssfix 参数类型无效。", field="mssfix")

    if proto == "tcp":
        validated_mssfix = 0
    else:
        parsed_mssfix = _parse_int_field(mssfix, field="mssfix", label="UDP 分片钳制 mssfix")
        if parsed_mssfix != 0 and not (1200 <= parsed_mssfix <= 1472):
            raise ValidationError(
                "UDP 分片钳制 mssfix 必须为 0（关闭）或介于 1200–1472 之间。",
                field="mssfix",
            )
        validated_mssfix = parsed_mssfix

    max_clients_cap = min(4096, subnet.num_addresses - 2)
    validated_max_clients = _parse_int_field(
        max_clients, field="max_clients", label="最大并发连接数"
    )
    if not (1 <= validated_max_clients <= max_clients_cap):
        raise ValidationError(
            f"最大并发连接数必须在 1–{max_clients_cap} 之间（受当前网段容量约束）。",
            field="max_clients",
        )

    validated_auth_token = _parse_int_field(
        auth_token_seconds, field="auth_token_seconds", label="免重登令牌时长"
    )
    if not (3600 <= validated_auth_token <= 604800):
        raise ValidationError(
            "免重登令牌时长必须在 3600–604800 秒（1–168 小时）之间。",
            field="auth_token_seconds",
        )

    validated_verb = _parse_int_field(log_verb, field="log_verb", label="运行日志级别")
    if not (1 <= validated_verb <= 4):
        raise ValidationError("运行日志级别必须在 1–4 之间。", field="log_verb")

    return ServerNetworkConfig(
        port=port,
        proto=proto,
        subnet=subnet,
        client_to_client=bool(client_to_client),
        bind_ip=validated_bind_ip,
        push_routes=validated_push_routes,
        redirect_gateway=bool(redirect_gateway),
        dns_servers=validated_dns_servers,
        dns_domain=validated_dns_domain,
        duplicate_cn=bool(duplicate_cn),
        mssfix=validated_mssfix,
        max_clients=validated_max_clients,
        auth_token_seconds=validated_auth_token,
        log_verb=validated_verb,
    )


def validate_server_network_config(cfg: ServerNetworkConfig) -> ServerNetworkConfig:
    return validate_network_config(
        port_raw=cfg.port,
        proto_raw=cfg.proto,
        subnet_raw=cfg.subnet,
        client_to_client=cfg.client_to_client,
        bind_ip=cfg.bind_ip,
        push_routes=cfg.push_routes,
        redirect_gateway=cfg.redirect_gateway,
        dns_servers=cfg.dns_servers,
        dns_domain=cfg.dns_domain,
        duplicate_cn=cfg.duplicate_cn,
        mssfix=cfg.mssfix,
        max_clients=cfg.max_clients,
        auth_token_seconds=cfg.auth_token_seconds,
        log_verb=cfg.log_verb,
    )


def validate_fixed_ip(
    ip_raw: str,
    username: str,
    subnet: IPv4Network,
    existing_accounts: Sequence[Account],
) -> str:
    if not isinstance(ip_raw, str):
        raise ValidationError("固定虚拟 IP 参数类型无效。", field="fixed_ip")
    cleaned = ip_raw.strip()
    if not cleaned:
        return ""

    net = parse_rfc1918_subnet(subnet)
    try:
        addr = IPv4Address(cleaned)
    except ValueError as exc:
        raise ValidationError("固定虚拟 IP 格式不正确。", field="fixed_ip") from exc

    if addr not in net:
        raise ValidationError(f"固定虚拟 IP 必须属于网段 {net}。", field="fixed_ip")
    if addr in (net.network_address, net.broadcast_address):
        raise ValidationError("不能使用网络地址或广播地址。", field="fixed_ip")
    if addr == net.network_address + 1:
        raise ValidationError(f"不能占用服务端网关地址 {net.network_address + 1}。", field="fixed_ip")

    max_off = static_max_offset(net)
    min_static = net.network_address + STATIC_HOST_MIN
    max_static = net.network_address + max_off
    dyn_min = net.network_address + (max_off + 1)
    dyn_max = net.network_address + (net.num_addresses - 2)
    if not (min_static <= addr <= max_static):
        raise ValidationError(
            f"固定虚拟 IP 必须位于静态保留区间 {min_static} – {max_static}"
            f"（{dyn_min} – {dyn_max} 为动态分配池）。",
            field="fixed_ip",
        )

    uname_lower = username.lower()
    for acct in existing_accounts:
        if acct.username.lower() == uname_lower or not acct.fixed_ip:
            continue
        try:
            existing_addr = IPv4Address(acct.fixed_ip)
        except ValueError:
            continue
        if existing_addr == addr:
            raise ValidationError(
                f"固定虚拟 IP {addr} 已分配给账号 {acct.username}。",
                field="fixed_ip",
            )

    return str(addr)


def _infer_old_subnet_for_accounts(accounts: Sequence[Account]) -> IPv4Network | None:
    addrs: list[IPv4Address] = []
    for acct in accounts:
        if not acct.fixed_ip:
            continue
        try:
            addr = IPv4Address(acct.fixed_ip)
        except ValueError:
            continue
        if any(addr in priv for priv in RFC1918_NETWORKS):
            addrs.append(addr)

    if not addrs:
        return None

    first = addrs[0]
    for prefixlen in range(24, 15, -1):
        cand = IPv4Network(f"{first}/{prefixlen}", strict=False)
        if not any(cand.subnet_of(priv) for priv in RFC1918_NETWORKS):
            continue
        if all(
            a in cand and (int(a) - int(cand.network_address)) >= STATIC_HOST_MIN
            for a in addrs
        ):
            return cand
    return None


def compute_subnet_conflicts(
    accounts: Sequence[Account],
    target_subnet: IPv4Network,
    old_subnet: IPv4Network | None = None,
) -> list[SubnetConflict]:
    net = parse_rfc1918_subnet(target_subnet)
    resolved_old = (
        parse_rfc1918_subnet(old_subnet)
        if old_subnet is not None
        else _infer_old_subnet_for_accounts(accounts)
    )
    target_max_off = static_max_offset(net)
    min_static = net.network_address + STATIC_HOST_MIN
    max_static = net.network_address + target_max_off

    conflicts: list[SubnetConflict] = []
    for acct in accounts:
        if not acct.fixed_ip:
            continue
        try:
            old_addr = IPv4Address(acct.fixed_ip)
        except ValueError:
            conflicts.append(
                SubnetConflict(username=acct.username, old_ip=acct.fixed_ip, remapped_ip="")
            )
            continue

        if min_static <= old_addr <= max_static:
            continue

        if resolved_old is not None and old_addr in resolved_old:
            offset = int(old_addr) - int(resolved_old.network_address)
        else:
            fallback_old = IPv4Network(f"{old_addr}/24", strict=False)
            offset = int(old_addr) - int(fallback_old.network_address)

        if STATIC_HOST_MIN <= offset <= target_max_off:
            remapped = str(net.network_address + offset)
        else:
            remapped = ""
        conflicts.append(
            SubnetConflict(
                username=acct.username,
                old_ip=acct.fixed_ip,
                remapped_ip=remapped,
            )
        )
    return conflicts


def apply_subnet_migration(
    accounts: Sequence[Account],
    target_subnet: IPv4Network,
    strategy: SubnetChangeStrategy,
    old_subnet: IPv4Network | None = None,
) -> list[Account]:
    net = parse_rfc1918_subnet(target_subnet)
    conflicts = compute_subnet_conflicts(accounts, net, old_subnet=old_subnet)
    if not conflicts:
        return list(accounts)

    if strategy == SubnetChangeStrategy.ABORT:
        sample = "、".join(f"{c.username}({c.old_ip})" for c in conflicts[:10])
        raise ValidationError(
            f"以下账号的固定虚拟 IP 与目标网段 {net} 不兼容：{sample}。",
            field="subnet",
        )

    min_static = net.network_address + STATIC_HOST_MIN
    max_static = net.network_address + static_max_offset(net)
    conflict_map = {c.username: c for c in conflicts}
    migrated: list[Account] = []
    for acct in accounts:
        conflict = conflict_map.get(acct.username)
        if conflict is None:
            migrated.append(acct)
            continue
        if strategy == SubnetChangeStrategy.CLEAR_CONFLICTS:
            migrated.append(replace(acct, fixed_ip=""))
        elif strategy == SubnetChangeStrategy.REMAP_OFFSET:
            if not conflict.remapped_ip:
                raise ValidationError(
                    f"账号 {acct.username} 的原固定 IP（{acct.fixed_ip}）相对偏移超出目标网段静态保留池区间 "
                    f"{min_static} – {max_static}，无法自动平移，请选择清空冲突固定 IP 或扩大目标网段。",
                    field="subnet",
                )
            migrated.append(replace(acct, fixed_ip=conflict.remapped_ip))
        else:
            raise ValidationError(f"未知的网段迁移策略：{strategy}。", field="subnet")

    # 校验平移后无固定 IP 碰撞且全部合法
    for acct in migrated:
        if acct.fixed_ip:
            validate_fixed_ip(acct.fixed_ip, acct.username, net, migrated)

    return migrated


def format_bytes(num_bytes: int) -> str:
    try:
        val = max(0, int(num_bytes))
    except (TypeError, ValueError):
        return "0 B"

    if val < 1024:
        return f"{val} B"

    scaled = float(val)
    for unit in ("KB", "MB", "GB", "TB"):
        scaled /= 1024.0
        if scaled < 1024.0 or unit == "TB":
            return f"{scaled:.1f} {unit}"
    return f"{val} B"


def build_firewall_commands(
    cfg: ServerNetworkConfig,
    *,
    has_iroutes: bool = False,
) -> str:
    proto_upper = cfg.proto.upper()
    inbound_rule = (
        f'netsh advfirewall firewall add rule name="OpenVPN-Service-{proto_upper}-{cfg.port}" '
        f"dir=in action=allow protocol={proto_upper} localport={cfg.port}"
    )
    if not (cfg.push_routes or cfg.redirect_gateway or has_iroutes):
        return inbound_rule

    lines = [
        "# 1. 放行 OpenVPN 服务端入站端口（管理员 CMD / PowerShell 执行）",
        inbound_rule,
        "",
        "# 2. 开启 Windows IPv4 内核转发（跨网段路由 / 全局流量接管 / 节点 iroute 必需，管理员 PowerShell 执行）",
        "Set-NetIPInterface -AddressFamily IPv4 -Forwarding Enabled",
        r'Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -Name "IPEnableRouter" -Value 1',
        "",
        "# 3. 按需开启源地址转换 NAT（若内网目标设备未配置指向本机的回程路由，或开启了全局流量接管）",
        f'New-NetNat -Name "OpenVPN-NAT" -InternalIPInterfaceAddressPrefix "{cfg.subnet}"',
    ]
    return "\n".join(lines)


__all__ = [
    "OPENVPN_RESERVED_NAMES",
    "PROFILE_NAME_RE",
    "RFC1918_NETWORKS",
    "WINDOWS_DEVICE_NAMES",
    "apply_subnet_migration",
    "build_firewall_commands",
    "compute_subnet_conflicts",
    "format_bytes",
    "generate_strong_password",
    "is_rfc1918_slash24",
    "parse_rfc1918_subnet",
    "static_max_offset",
    "validate_bind_ip",
    "validate_dns_domain",
    "validate_dns_servers",
    "validate_expires_at",
    "validate_fixed_ip",
    "validate_iroutes",
    "validate_network_config",
    "validate_password_strength",
    "validate_profile_name",
    "validate_public_host",
    "validate_push_routes",
    "validate_server_network_config",
    "validate_username",
]
