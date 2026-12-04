from __future__ import annotations

from collections.abc import Sequence
import ipaddress
from ipaddress import IPv4Network, IPv6Address
from pathlib import Path

from ovpn_manager import (
    DEFAULT_AUTH_TOKEN_SECONDS,
    DEFAULT_MAX_CLIENTS,
    MGMT_HOST,
    MGMT_PORT,
)
from ovpn_manager.domain.errors import ConfigDriftError, PkiError, ValidationError
from ovpn_manager.domain.models import (
    OnlineSession,
    ParsedServerConfig,
    RuntimePaths,
    ServerNetworkConfig,
)
from ovpn_manager.domain.validation import (
    RFC1918_NETWORKS,
    validate_network_config,
    validate_public_host,
    validate_server_network_config,
)

DATA_CIPHERS = "AES-256-GCM:AES-128-GCM"

_DEFAULT_STATUS_V3_COLUMNS: dict[str, int] = {
    "Common Name": 0,
    "Real Address": 1,
    "Virtual Address": 2,
    "Virtual IPv6 Address": 3,
    "Bytes Received": 4,
    "Bytes Sent": 5,
    "Connected Since": 6,
}


def _escape_ovpn_path(path: Path | str) -> str:
    raw = str(path)
    if not raw:
        raise ValidationError("OpenVPN 配置引用路径不能为空。", field="path")
    for ch in raw:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F) or ch == '"':
            raise ValidationError(
                f"OpenVPN 配置路径包含非法引号或控制字符：{raw!r}",
                field="path",
            )
    return raw.replace("\\", "\\\\")


def _validate_simple_filename(name: str, field: str) -> str:
    cleaned = name.strip()
    if not cleaned:
        raise ValidationError("配置文件名不能为空。", field=field)
    for ch in cleaned:
        code = ord(ch)
        if (
            code <= 0x20
            or code == 0x7F
            or (0x80 <= code <= 0x9F)
            or ch in ('"', "'", "\\", "/", ":")
            or ch.isspace()
        ):
            raise ValidationError(f"配置文件名包含非法字符：{cleaned!r}", field=field)
    return cleaned


def _normalize_client_iroutes(
    client_iroutes: Sequence[IPv4Network | str],
    *,
    vpn_subnet: IPv4Network,
    push_routes: Sequence[IPv4Network],
) -> tuple[IPv4Network, ...]:
    iroute_set: set[IPv4Network] = set()
    for raw_item in client_iroutes:
        if isinstance(raw_item, IPv4Network):
            net = raw_item
        elif isinstance(raw_item, str):
            cleaned = raw_item.strip()
            if not cleaned:
                continue
            if "/" not in cleaned:
                raise ValidationError(
                    f"节点子网 iroute {cleaned!r} 缺少掩码前缀。",
                    field="iroutes",
                )
            try:
                net = IPv4Network(cleaned, strict=True)
            except ValueError as exc:
                raise ValidationError(
                    f"节点子网 iroute {cleaned!r} 不是合法严格归零 IPv4 网段。",
                    field="iroutes",
                ) from exc
        else:
            raise ValidationError("client_iroutes 包含无效元素类型。", field="iroutes")

        if not (8 <= net.prefixlen <= 30):
            raise ValidationError(
                f"节点子网 iroute {net} 掩码长度必须在 /8 到 /30 之间。",
                field="iroutes",
            )
        if not any(net.subnet_of(priv) for priv in RFC1918_NETWORKS):
            raise ValidationError(
                f"节点子网 iroute {net} 必须属于 RFC 1918 私有地址段。",
                field="iroutes",
            )
        if net.overlaps(vpn_subnet):
            raise ValidationError(
                f"节点子网 iroute {net} 与 VPN 虚拟网段 {vpn_subnet} 重叠。",
                field="iroutes",
            )
        for p_net in push_routes:
            if net.overlaps(p_net):
                raise ValidationError(
                    f"节点子网 iroute {net} 与推送内网路由 {p_net} 重叠。",
                    field="push_routes",
                )
        iroute_set.add(net)

    return tuple(sorted(iroute_set, key=lambda n: (int(n.network_address), n.prefixlen)))


def build_server_config(
    paths: RuntimePaths,
    cfg: ServerNetworkConfig,
    mgmt_port: int = MGMT_PORT,
    *,
    client_iroutes: Sequence[IPv4Network | str] = (),
) -> str:
    validated = validate_server_network_config(cfg)
    if (
        isinstance(mgmt_port, bool)
        or not isinstance(mgmt_port, int)
        or not (1 <= mgmt_port <= 65535)
        or mgmt_port == validated.port
    ):
        raise ValidationError("管理接口端口配置无效或与业务端口冲突。", field="mgmt_port")

    if (
        paths.config_dir is None
        or paths.log_dir is None
        or paths.ccd_dir is None
        or paths.server_log is None
        or paths.status_log is None
    ):
        raise ValidationError("OpenVPN 目录路径未就绪，无法生成服务端配置。", field="openvpn_dir")

    sorted_iroutes = _normalize_client_iroutes(
        client_iroutes,
        vpn_subnet=validated.subnet,
        push_routes=validated.push_routes,
    )

    net_addr = validated.subnet.network_address
    netmask = validated.subnet.netmask
    pool_start, pool_end = validated.dynamic_range_bounds

    bind_is_ipv6 = False
    if validated.bind_ip:
        bind_is_ipv6 = isinstance(ipaddress.ip_address(validated.bind_ip), IPv6Address)

    if bind_is_ipv6:
        server_proto = "udp6" if validated.proto == "udp" else "tcp6-server"
    else:
        server_proto = validated.proto

    ca_crt = _escape_ovpn_path(paths.config_dir / "ca.crt")
    srv_crt = _escape_ovpn_path(paths.config_dir / "server.crt")
    srv_key = _escape_ovpn_path(paths.config_dir / "server.key")
    ta_key = _escape_ovpn_path(paths.config_dir / "ta.key")
    tmp_dir = _escape_ovpn_path(paths.tmp_dir)
    auth_exe = _escape_ovpn_path(paths.auth_exe)
    ccd_dir = _escape_ovpn_path(paths.ccd_dir)
    status_log = _escape_ovpn_path(paths.status_log)
    server_log = _escape_ovpn_path(paths.server_log)
    mgmt_pw = _escape_ovpn_path(paths.mgmt_pw_file)

    lines: list[str] = []
    if validated.bind_ip:
        lines.append(f"local {validated.bind_ip}")
    lines.extend(
        [
            f"port {validated.port}",
            f"proto {server_proto}",
            "dev tun",
            "topology subnet",
            f"server {net_addr} {netmask} nopool",
            f"ifconfig-pool {pool_start} {pool_end} {netmask}",
            "",
            f'ca "{ca_crt}"',
            f'cert "{srv_crt}"',
            f'key "{srv_key}"',
            "dh none",
            "tls-groups X25519:secp256r1",
            f'tls-crypt "{ta_key}"',
            "tls-version-min 1.3",
            f"data-ciphers {DATA_CIPHERS}",
            "",
            "verify-client-cert none",
            "username-as-common-name",
            "script-security 2",
            f'tmp-dir "{tmp_dir}"',
            f'auth-user-pass-verify "{auth_exe}" via-file',
            f"auth-gen-token {validated.auth_token_seconds} external-auth",
            "",
            f'client-config-dir "{ccd_dir}"',
        ]
    )
    if validated.client_to_client:
        lines.append("client-to-client")
        lines.append("disable-dco")
    if validated.duplicate_cn:
        lines.append("duplicate-cn")

    for ir_net in sorted_iroutes:
        lines.append(f"route {ir_net.network_address} {ir_net.netmask}")
        lines.append(f'push "route {ir_net.network_address} {ir_net.netmask}"')

    for p_net in validated.push_routes:
        lines.append(f'push "route {p_net.network_address} {p_net.netmask}"')

    if validated.redirect_gateway:
        lines.append('push "redirect-gateway def1"')
        if validated.dns_servers:
            lines.append('push "block-outside-dns"')

    for dns_ip in validated.dns_servers:
        lines.append(f'push "dhcp-option DNS {dns_ip}"')

    if validated.dns_domain:
        lines.append(f'push "dhcp-option DOMAIN {validated.dns_domain}"')

    lines.append("keepalive 10 60")
    if validated.proto == "udp":
        lines.append("explicit-exit-notify 1")
        lines.append("connect-freq 10 10")
        if validated.mssfix > 0:
            lines.append(f"mssfix {validated.mssfix}")

    lines.extend(
        [
            f"max-clients {validated.max_clients}",
            "persist-tun",
            "",
            f'status "{status_log}"',
            "status-version 3",
            f'log-append "{server_log}"',
            f'management {MGMT_HOST} {mgmt_port} "{mgmt_pw}"',
            f"verb {validated.log_verb}",
            "",
        ]
    )
    return "\n".join(lines)


def _tokenize_ovpn_line(line: str) -> list[str]:
    tokens: list[str] = []
    current: list[str] = []
    in_quotes = False
    escape = False

    for ch in line:
        if escape:
            current.append(ch)
            escape = False
            continue

        if ch == "\\":
            escape = True
            continue

        if ch == '"':
            in_quotes = not in_quotes
            continue

        if not in_quotes and ch in ("#", ";"):
            break

        if not in_quotes and ch.isspace():
            if current:
                tokens.append("".join(current))
                current.clear()
            continue

        current.append(ch)

    if escape:
        current.append("\\")
    if in_quotes:
        raise ConfigDriftError("server.ovpn 包含未闭合的双引号字符串。")
    if current:
        tokens.append("".join(current))
    return tokens


def _parse_route_tokens(net_tok: str, mask_tok: str | None) -> IPv4Network:
    raw = f"{net_tok}/{mask_tok}" if mask_tok is not None else f"{net_tok}/32"
    try:
        return IPv4Network(raw, strict=True)
    except ValueError as exc:
        raise ConfigDriftError(f"server.ovpn 路由网段参数无效：{raw!r}") from exc


def parse_applied_server_config(text: str) -> ParsedServerConfig:
    if not isinstance(text, str) or not text.strip():
        raise ConfigDriftError("server.ovpn 内容为空。")

    port_raw: str | None = None
    proto_raw: str | None = None
    subnet_raw: str | None = None
    client_to_client = False
    bind_ip_raw = ""
    redirect_gateway = False
    dns_servers_raw: list[str] = []
    dns_domain_raw = ""
    duplicate_cn = False
    mssfix_raw: str | int = 0
    max_clients_raw: str | int = DEFAULT_MAX_CLIENTS
    auth_token_seconds_raw: str | int = DEFAULT_AUTH_TOKEN_SECONDS
    log_verb_raw: str | int = 3

    top_routes: list[IPv4Network] = []
    pushed_routes_all: list[IPv4Network] = []

    auth_exe = ""
    mgmt_host = ""
    mgmt_port: int | None = None
    mgmt_pw = ""
    ccd_dir = ""
    tmp_dir = ""
    ca_crt = ""
    server_crt = ""
    server_key = ""
    ta_key = ""
    status_log = ""
    server_log = ""

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        tokens = _tokenize_ovpn_line(raw_line)
        if not tokens:
            continue

        directive = tokens[0].lower()
        if directive == "local" and len(tokens) >= 2:
            bind_ip_raw = tokens[1]
        elif directive == "port" and len(tokens) >= 2:
            port_raw = tokens[1]
        elif directive == "proto" and len(tokens) >= 2:
            p_val = tokens[1].lower()
            if p_val in ("udp", "udp4", "udp6"):
                proto_raw = "udp"
            elif p_val in ("tcp", "tcp4", "tcp6", "tcp-server", "tcp4-server", "tcp6-server"):
                proto_raw = "tcp"
            else:
                proto_raw = p_val
        elif directive == "server" and len(tokens) >= 3:
            subnet_raw = f"{tokens[1]}/{tokens[2]}"
        elif directive == "client-to-client":
            client_to_client = True
        elif directive == "duplicate-cn":
            duplicate_cn = True
        elif directive == "mssfix" and len(tokens) >= 2:
            mssfix_raw = tokens[1]
        elif directive == "max-clients" and len(tokens) >= 2:
            max_clients_raw = tokens[1]
        elif directive == "auth-gen-token" and len(tokens) >= 2:
            auth_token_seconds_raw = tokens[1]
        elif directive == "verb" and len(tokens) >= 2:
            log_verb_raw = tokens[1]
        elif directive == "route" and len(tokens) >= 2:
            mask_tok = tokens[2] if len(tokens) >= 3 else None
            top_routes.append(_parse_route_tokens(tokens[1], mask_tok))
        elif directive == "push" and len(tokens) >= 2:
            inner = _tokenize_ovpn_line(tokens[1])
            if not inner:
                continue
            sub_dir = inner[0].lower()
            if sub_dir == "route" and len(inner) >= 2:
                mask_tok = inner[2] if len(inner) >= 3 else None
                pushed_routes_all.append(_parse_route_tokens(inner[1], mask_tok))
            elif sub_dir == "redirect-gateway":
                redirect_gateway = True
            elif sub_dir == "dhcp-option" and len(inner) >= 3:
                opt_type = inner[1].upper()
                if opt_type == "DNS":
                    dns_servers_raw.append(inner[2])
                elif opt_type == "DOMAIN":
                    dns_domain_raw = inner[2]
        elif directive == "auth-user-pass-verify" and len(tokens) >= 2:
            auth_exe = tokens[1]
        elif directive == "management" and len(tokens) >= 3:
            mgmt_host = tokens[1]
            try:
                mgmt_port = int(tokens[2])
            except ValueError as exc:
                raise ConfigDriftError(f"server.ovpn 中 management 端口无效：{tokens[2]!r}") from exc
            if len(tokens) >= 4:
                mgmt_pw = tokens[3]
        elif directive == "client-config-dir" and len(tokens) >= 2:
            ccd_dir = tokens[1]
        elif directive == "tmp-dir" and len(tokens) >= 2:
            tmp_dir = tokens[1]
        elif directive == "ca" and len(tokens) >= 2:
            ca_crt = tokens[1]
        elif directive == "cert" and len(tokens) >= 2:
            server_crt = tokens[1]
        elif directive == "key" and len(tokens) >= 2:
            server_key = tokens[1]
        elif directive == "tls-crypt" and len(tokens) >= 2:
            ta_key = tokens[1]
        elif directive == "status" and len(tokens) >= 2:
            status_log = tokens[1]
        elif directive in ("log-append", "log") and len(tokens) >= 2:
            server_log = tokens[1]

    if port_raw is None or proto_raw is None or subnet_raw is None:
        raise ConfigDriftError("server.ovpn 缺少关键网络指令（port / proto / server）。")

    applied_iroutes_set = set(top_routes)
    applied_iroutes = tuple(
        sorted(applied_iroutes_set, key=lambda n: (int(n.network_address), n.prefixlen))
    )
    own_push_routes = [n for n in pushed_routes_all if n not in applied_iroutes_set]

    try:
        network = validate_network_config(
            port_raw=port_raw,
            proto_raw=proto_raw,
            subnet_raw=subnet_raw,
            client_to_client=client_to_client,
            bind_ip=bind_ip_raw,
            push_routes=own_push_routes,
            redirect_gateway=redirect_gateway,
            dns_servers=dns_servers_raw,
            dns_domain=dns_domain_raw,
            duplicate_cn=duplicate_cn,
            mssfix=mssfix_raw,
            max_clients=max_clients_raw,
            auth_token_seconds=auth_token_seconds_raw,
            log_verb=log_verb_raw,
        )
        _normalize_client_iroutes(
            applied_iroutes,
            vpn_subnet=network.subnet,
            push_routes=network.push_routes,
        )
    except ValidationError as exc:
        raise ConfigDriftError(f"server.ovpn 网络参数无效：{exc}") from exc

    return ParsedServerConfig(
        network=network,
        auth_exe=auth_exe,
        mgmt_host=mgmt_host,
        mgmt_port=mgmt_port,
        mgmt_pw=mgmt_pw,
        ccd_dir=ccd_dir,
        tmp_dir=tmp_dir,
        ca_crt=ca_crt,
        server_crt=server_crt,
        server_key=server_key,
        ta_key=ta_key,
        status_log=status_log,
        server_log=server_log,
        applied_iroutes=applied_iroutes,
    )


def _validate_inline_pem(pem_text: str, label: str, close_tag: str) -> str:
    if not isinstance(pem_text, str):
        raise PkiError(f"{label} 内容类型无效。")
    cleaned = pem_text.strip()
    if not cleaned or "-----BEGIN " not in cleaned or "-----END " not in cleaned:
        raise PkiError(f"{label} 内容为空或不是有效的 PEM 格式。")
    if close_tag.lower() in cleaned.lower():
        raise PkiError(f"{label} 内容包含非法内嵌闭合标签 {close_tag}。")
    return cleaned


def build_client_config(
    public_host: str,
    cfg: ServerNetworkConfig,
    ca_pem: str,
    ta_key_pem: str,
    *,
    unattended_node: bool = False,
    pass_filename: str = "",
) -> str:
    host = validate_public_host(public_host)
    validated_cfg = validate_server_network_config(cfg)
    ca_block = _validate_inline_pem(ca_pem, "CA 证书", "</ca>")
    ta_block = _validate_inline_pem(ta_key_pem, "tls-crypt 密钥", "</tls-crypt>")

    is_ipv6 = False
    try:
        is_ipv6 = isinstance(ipaddress.ip_address(host), IPv6Address)
    except ValueError:
        is_ipv6 = False

    if validated_cfg.proto == "tcp":
        client_proto = "tcp6-client" if is_ipv6 else "tcp-client"
    else:
        client_proto = "udp6" if is_ipv6 else "udp"

    if unattended_node:
        cred_file = (
            _validate_simple_filename(pass_filename, "pass_filename")
            if pass_filename.strip()
            else "pass.txt"
        )
        auth_lines = [f"auth-user-pass {cred_file}"]
    else:
        auth_lines = ["auth-user-pass", "auth-nocache"]

    lines = [
        "client",
        "dev tun",
        f"proto {client_proto}",
        f"remote {host} {validated_cfg.port}",
        "resolv-retry infinite",
        "nobind",
        "persist-tun",
        "remote-cert-tls server",
        "verify-x509-name server name",
        "tls-version-min 1.3",
        f"data-ciphers {DATA_CIPHERS}",
        *auth_lines,
        "verb 3",
        "",
        "<ca>",
        ca_block,
        "</ca>",
        "",
        "<tls-crypt>",
        ta_block,
        "</tls-crypt>",
        "",
    ]
    return "\n".join(lines)


def build_node_readme(
    username: str,
    fixed_ip: str,
    public_host: str,
    cfg: ServerNetworkConfig,
    ovpn_file: str = "",
    pass_file: str = "",
) -> str:
    resolved_ovpn = (
        _validate_simple_filename(ovpn_file, "ovpn_file")
        if ovpn_file.strip()
        else f"{username}.ovpn"
    )
    resolved_pass = (
        _validate_simple_filename(pass_file, "pass_file")
        if pass_file.strip()
        else f"{username}.pass"
    )
    linux_unit = Path(resolved_ovpn).stem or username
    ip_display = fixed_ip if fixed_ip else f"自动分配（动态池 {cfg.dynamic_range_text}）"
    return (
        "OpenVPN 服务器节点无人值守接入说明\n"
        "========================================\n\n"
        f"节点账号：{username}\n"
        f"虚拟 IP：{ip_display}\n"
        f"中心地址：{public_host}:{cfg.port} ({cfg.proto.upper()})\n"
        f"虚拟网段：{cfg.subnet}\n\n"
        "【Windows 服务器部署步骤】\n"
        "1. 安装 OpenVPN 2.6 / 2.7（勾选 OpenVPN Service 组件）。\n"
        f"2. 将 {resolved_ovpn} 与 {resolved_pass} 复制到 OpenVPN 的 config-auto 目录\n"
        "   （默认路径：C:\\Program Files\\OpenVPN\\config-auto\\）。\n"
        f"3. 编辑 {resolved_ovpn} 中的 auth-user-pass 行为绝对路径：\n"
        f'   auth-user-pass "C:\\\\Program Files\\\\OpenVPN\\\\config-auto\\\\{resolved_pass}"\n'
        "4. 若节点与中心服务器位于同一内网/VPC，可将 remote 地址改为中心服务器内网 IP。\n"
        "5. 以管理员身份打开命令提示符（CMD），收紧凭据文件权限并启动服务：\n"
        f'   icacls "C:\\Program Files\\OpenVPN\\config-auto\\{resolved_pass}" /L /inheritance:r '
        '/grant:r "*S-1-5-18:R" "*S-1-5-32-544:F" "NT SERVICE\\OpenVPNService:R"\n'
        "   sc.exe config OpenVPNService start= auto\n"
        "   sc.exe start OpenVPNService\n"
        "6. 防火墙按需最小放行提示（切勿对整个虚拟网段开放全部端口，仅放行具体业务协议与端口）：\n"
        '   netsh advfirewall firewall add rule name="OpenVPN-Node-Service" '
        f"dir=in action=allow protocol=TCP localport=<业务端口> remoteip={cfg.subnet}\n\n"
        "【Linux 服务器部署步骤】\n"
        "1. 安装 OpenVPN（apt install -y openvpn 或 dnf install -y openvpn）。\n"
        f"2. 将 {resolved_ovpn} 复制为 /etc/openvpn/client/{linux_unit}.conf，并将 auth-user-pass 改为：\n"
        f"   auth-user-pass /etc/openvpn/client/{resolved_pass}\n"
        f"3. 将 {resolved_pass} 放入 /etc/openvpn/client/{resolved_pass} 并收紧权限：\n"
        f"   chown root:root /etc/openvpn/client/{resolved_pass} && chmod 600 /etc/openvpn/client/{resolved_pass}\n"
        "4. 启动并设为开机自启：\n"
        f"   systemctl enable --now openvpn-client@{linux_unit}\n"
        "5. 防火墙同样遵循最小权限原则，仅针对具体业务端口放行来源网段。\n\n"
        f"安全提醒：{resolved_pass} 内含节点登录明文密码，请仅通过加密渠道传输并在落盘后立即收紧权限。\n"
    )


def _get_col(values: Sequence[str], col_map: dict[str, int], name: str) -> str:
    idx = col_map.get(name)
    if idx is None or idx < 0 or idx >= len(values):
        return ""
    return values[idx]


def _parse_nonneg_int(raw: str) -> int:
    cleaned = raw.strip()
    if not cleaned:
        return 0
    try:
        return max(0, int(cleaned))
    except ValueError:
        return 0


def parse_status_v3(lines: Sequence[str]) -> list[OnlineSession]:
    col_map = dict(_DEFAULT_STATUS_V3_COLUMNS)
    sessions: list[OnlineSession] = []

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0] == "HEADER" and parts[1] == "CLIENT_LIST":
            col_map = {col_name.strip(): idx for idx, col_name in enumerate(parts[2:])}
            continue

        if parts[0] != "CLIENT_LIST":
            continue

        values = parts[1:]
        cn = _get_col(values, col_map, "Common Name")
        if not cn:
            cn = _get_col(values, col_map, "Username")
        real_addr = _get_col(values, col_map, "Real Address")
        vip = _get_col(values, col_map, "Virtual Address")
        if not vip:
            vip = _get_col(values, col_map, "Virtual IPv6 Address")
        rx = _parse_nonneg_int(_get_col(values, col_map, "Bytes Received"))
        tx = _parse_nonneg_int(_get_col(values, col_map, "Bytes Sent"))
        since = _get_col(values, col_map, "Connected Since")

        sessions.append(
            OnlineSession(
                cn=cn,
                real_addr=real_addr,
                virtual_ip=vip or "-",
                bytes_rx=rx,
                bytes_tx=tx,
                connected_since=since,
            )
        )

    return sessions


__all__ = [
    "DATA_CIPHERS",
    "ParsedServerConfig",
    "build_client_config",
    "build_node_readme",
    "build_server_config",
    "parse_applied_server_config",
    "parse_status_v3",
]
