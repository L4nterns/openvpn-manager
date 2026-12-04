"""Tab 3: Runtime environment inspection, PKI management, and dirty-aware server deployment."""

from __future__ import annotations

import datetime as dt
import os
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from ovpn_manager import (
    DEFAULT_AUTH_TOKEN_SECONDS,
    DEFAULT_MAX_CLIENTS,
    DEFAULT_MSSFIX,
)
from ovpn_manager.app.services import AppServices
from ovpn_manager.domain.errors import OvpnManagerError, ValidationError
from ovpn_manager.domain.models import (
    CertSummary,
    DriftFlag,
    HealthSnapshot,
    ServerNetworkConfig,
    ServiceState,
    SubnetChangeStrategy,
)
from ovpn_manager.domain.validation import (
    build_firewall_commands,
    parse_rfc1918_subnet,
    validate_bind_ip,
    validate_dns_domain,
    validate_dns_servers,
    validate_network_config,
    validate_push_routes,
)
from ovpn_manager.ui.dialogs import ask_subnet_migration_strategy
from ovpn_manager.ui.task_runner import UiTaskRunner
from ovpn_manager.ui.theme import FONT_FAMILY_MONO, PALETTE, BadgeVariant, DpiScaler
from ovpn_manager.ui.widgets import (
    AlertBanner,
    AutoWrapLabel,
    Badge,
    PlaceholderEntryController,
    ScrollableFrame,
)

IPV4_FORWARDING_PROMPT_TEXT = (
    "当前启用了跨网段路由或全局网关，但检测到 Windows 系统 IPv4 转发尚未开启；"
    "应用后可点击下方‘复制防火墙与转发命令’在管理员终端开启系统转发与 NAT"
)

IROUTE_SYNC_PROMPT_TEXT = (
    "检测到节点子网路由（iroute）变更尚未写入服务端主配置，"
    "请点击下方“应用配置并重启服务”同步服务端回程路由。"
)

ADVANCED_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "bind_ip",
        "mssfix",
        "max_clients",
        "auth_token_seconds",
        "log_verb",
        "client_to_client",
        "duplicate_cn",
    }
)


def _safe_is_file(path: Path | None) -> bool:
    if path is None:
        return False
    try:
        return path.is_file()
    except OSError:
        return False


def _safe_is_dir(path: Path | None) -> bool:
    if path is None:
        return False
    try:
        return path.is_dir()
    except OSError:
        return False


def _has_non_default_advanced(cfg: ServerNetworkConfig) -> bool:
    default_hours_sec = DEFAULT_AUTH_TOKEN_SECONDS
    return bool(
        cfg.bind_ip
        or (cfg.proto == "udp" and cfg.mssfix != DEFAULT_MSSFIX)
        or cfg.max_clients != DEFAULT_MAX_CLIENTS
        or cfg.auth_token_seconds != default_hours_sec
        or cfg.log_verb != 3
        or cfg.client_to_client
        or cfg.duplicate_cn
    )


class DeployTab(ttk.Frame):
    """Infrastructure deployment tab wrapped in a non-jittering High-DPI ScrollableFrame."""

    def __init__(
        self,
        master: tk.Misc,
        *,
        services: AppServices,
        scaler: DpiScaler,
        surface_bg: str,
        runner: UiTaskRunner,
        set_status: Callable[[str], None],
        on_snapshot_updated: Callable[[HealthSnapshot], None],
        on_refresh_requested: Callable[[], None],
        on_draft_changed: Callable[[], None],
        on_accounts_changed: Callable[[], None],
    ) -> None:
        super().__init__(master)
        self._services = services
        self._scaler = scaler
        self._runner = runner
        self._set_status = set_status
        self._on_snapshot_updated = on_snapshot_updated
        self._on_refresh_requested = on_refresh_requested
        self._on_draft_changed = on_draft_changed
        self._on_accounts_changed = on_accounts_changed

        self._snapshot: HealthSnapshot | None = None
        self._hydrated_network = False
        self._suppress_trace = False
        self._advanced_expanded = False
        self._last_udp_mssfix = str(DEFAULT_MSSFIX)
        self._cached_has_iroutes = False
        self._env_banners: list[AlertBanner] = []

        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)

        self._scroll = ScrollableFrame(self, scaler, surface_bg=surface_bg)
        self._scroll.grid(row=0, column=0, sticky="nsew")

        self._body = ttk.Frame(
            self._scroll.content,
            padding=scaler.pad(12, 10, 12, 14),
        )
        self._body.pack(fill=tk.BOTH, expand=True)
        self._body.columnconfigure(0, weight=1)

        self._build_onboarding_banner()
        self._build_env_card()
        self._build_pki_card()
        self._build_network_card()
        self._build_exec_log_card()

    # ------------------------------------------------------------------ #
    # UI Construction
    # ------------------------------------------------------------------ #
    def _build_onboarding_banner(self) -> None:
        self._guide_banner = AlertBanner(
            self._body,
            self._scaler,
            text=(
                "首次上线向导： ① 确认下方 OpenVPN 运行环境就绪  ·  "
                "② 点击“初始化 PKI 证书与密钥”  ·  "
                "③ 核对参数并点击“应用配置并重启服务”（完成后前往“账号与客户端分发”创建账号并导出配置）"
            ),
            variant="info",
        )
        self._guide_banner.grid(
            row=0, column=0, sticky="ew", pady=(0, self._scaler.px(10))
        )
        self._guide_banner.grid_remove()

    def _build_env_card(self) -> None:
        px = self._scaler.px
        card = ttk.Labelframe(self._body, text="运行环境与目录")
        card.grid(row=1, column=0, sticky="ew", pady=(0, px(10)))
        card.columnconfigure(0, weight=1)

        self._env_alerts_box = ttk.Frame(card)
        self._env_alerts_box.grid(row=0, column=0, sticky="ew", pady=(0, px(8)))
        self._env_alerts_box.columnconfigure(0, weight=1)
        self._env_alerts_box.grid_remove()

        grid = ttk.Frame(card)
        grid.grid(row=1, column=0, sticky="ew")
        grid.columnconfigure(1, weight=1)

        self._lbl_path_ovpn = self._add_kv_row(grid, 0, "OpenVPN 安装目录")
        self._lbl_path_cfg = self._add_kv_row(grid, 1, "服务端配置目录")
        self._lbl_path_data = self._add_kv_row(grid, 2, "自有数据目录")
        self._lbl_path_bins = self._add_kv_row(grid, 3, "组件与服务检测")

        btn_row = ttk.Frame(card)
        btn_row.grid(row=2, column=0, sticky="w", pady=(px(8), 0))

        self.btn_redetect = ttk.Button(
            btn_row,
            text="重新检测",
            command=self._on_refresh_requested,
        )
        self.btn_redetect.pack(side=tk.LEFT, padx=(0, px(6)))

        self.btn_pick_ovpn = ttk.Button(
            btn_row,
            text="选择安装目录…",
            command=self._on_select_openvpn_dir,
        )
        self.btn_pick_ovpn.pack(side=tk.LEFT, padx=(0, px(6)))

        self.btn_open_data = ttk.Button(
            btn_row,
            text="打开数据目录",
            command=self._on_open_data_dir,
        )
        self.btn_open_data.pack(side=tk.LEFT, padx=(0, px(6)))

        self.btn_open_cfg = ttk.Button(
            btn_row,
            text="打开配置目录",
            command=self._on_open_config_dir,
        )
        self.btn_open_cfg.pack(side=tk.LEFT)

    def _add_kv_row(self, parent: ttk.Frame, row_idx: int, label_text: str) -> AutoWrapLabel:
        px = self._scaler.px
        ttk.Label(parent, text=label_text, style="Strong.TLabel").grid(
            row=row_idx,
            column=0,
            sticky="nw",
            padx=(0, px(12)),
            pady=(0, px(4)),
        )
        val_lbl = AutoWrapLabel(parent, self._scaler, text="—")
        val_lbl.grid(row=row_idx, column=1, sticky="ew", pady=(0, px(4)))
        return val_lbl

    def _build_pki_card(self) -> None:
        px = self._scaler.px
        card = ttk.Labelframe(self._body, text="PKI 证书与密钥")
        card.grid(row=2, column=0, sticky="ew", pady=(0, px(10)))
        card.columnconfigure(0, weight=1)

        badge_row = ttk.Frame(card)
        badge_row.grid(row=0, column=0, sticky="w", pady=(0, px(6)))

        self._badge_srv_cert = Badge(badge_row, self._scaler, "服务端证书：检测中…", "neutral")
        self._badge_srv_cert.pack(side=tk.LEFT, padx=(0, px(8)))

        self._badge_ca_cert = Badge(
            badge_row, self._scaler, "CA 根证书：检测中…", "neutral", bold=False
        )
        self._badge_ca_cert.pack(side=tk.LEFT)

        meta_grid = ttk.Frame(card)
        meta_grid.grid(row=1, column=0, sticky="ew")
        meta_grid.columnconfigure(1, weight=1)

        self._lbl_ca_meta = self._add_kv_row(meta_grid, 0, "CA 根证书")
        self._lbl_srv_meta = self._add_kv_row(meta_grid, 1, "服务端证书")

        AutoWrapLabel(
            card,
            self._scaler,
            text="采用 ECDSA P-256 与 tls-crypt 控制通道加密。客户端无需重新导入配置文件；续签后需重启服务生效。",
            style="Muted.TLabel",
        ).grid(row=2, column=0, sticky="ew", pady=(px(4), px(8)))

        btn_row = ttk.Frame(card)
        btn_row.grid(row=3, column=0, sticky="w")

        self.btn_init_pki = ttk.Button(
            btn_row,
            text="初始化 PKI 证书与密钥",
            command=self._on_initialize_pki,
        )
        self.btn_init_pki.pack(side=tk.LEFT, padx=(0, px(8)))

        self.btn_renew_cert = ttk.Button(
            btn_row,
            text="续签服务端证书（825 天）",
            command=self._on_renew_server_cert,
        )
        self.btn_renew_cert.pack(side=tk.LEFT)

    def _build_network_card(self) -> None:
        px = self._scaler.px
        card = ttk.Labelframe(self._body, text="服务端网络配置")
        card.grid(row=3, column=0, sticky="ew", pady=(0, px(10)))
        card.columnconfigure(0, weight=1)

        # Row 0: Applied baseline summary + Dirty badge
        top_bar = ttk.Frame(card)
        top_bar.grid(row=0, column=0, sticky="ew", pady=(0, px(8)))
        top_bar.columnconfigure(0, weight=1)

        self._lbl_applied_summary = AutoWrapLabel(
            top_bar,
            self._scaler,
            text="当前已生效配置：尚未部署",
            style="Muted.TLabel",
        )
        self._lbl_applied_summary.grid(row=0, column=0, sticky="ew")

        self._badge_dirty = Badge(top_bar, self._scaler, "● 有未应用的更改", "warn")
        self._badge_dirty.grid(row=0, column=1, padx=(px(8), 0), sticky="ne")
        self._badge_dirty.grid_remove()

        # State variables for 14-field ServerNetworkConfig
        default_cfg = ServerNetworkConfig()
        self._var_port = tk.StringVar(value=str(default_cfg.port))
        self._var_proto = tk.StringVar(value=default_cfg.proto)
        self._var_subnet = tk.StringVar(value=str(default_cfg.subnet))
        self._var_redirect_gw = tk.BooleanVar(value=default_cfg.redirect_gateway)
        self._var_mssfix = tk.StringVar(value=str(DEFAULT_MSSFIX))
        self._var_max_clients = tk.StringVar(value=str(default_cfg.max_clients))
        self._var_auth_hours = tk.StringVar(
            value=str(default_cfg.auth_token_seconds // 3600)
        )
        self._var_log_verb = tk.StringVar(value=str(default_cfg.log_verb))
        self._var_c2c = tk.BooleanVar(value=default_cfg.client_to_client)
        self._var_dup_cn = tk.BooleanVar(value=default_cfg.duplicate_cn)

        # ---------------- Basic Network & Routing Section ---------------- #
        # Basic Row 1: Port | Proto | Virtual Subnet (/16–/24) + live pool range hint
        basic_r1 = ttk.Frame(card)
        basic_r1.grid(row=1, column=0, sticky="ew")
        basic_r1.columnconfigure(5, weight=1)

        ttk.Label(basic_r1, text="监听端口").grid(
            row=0, column=0, sticky="w", padx=(0, px(5))
        )
        self.ent_port = ttk.Entry(basic_r1, textvariable=self._var_port, width=8)
        self.ent_port.grid(row=0, column=1, sticky="w", padx=(0, px(14)))

        ttk.Label(basic_r1, text="传输协议").grid(
            row=0, column=2, sticky="w", padx=(0, px(5))
        )
        self.cmb_proto = ttk.Combobox(
            basic_r1,
            textvariable=self._var_proto,
            values=("udp", "tcp"),
            state="readonly",
            width=6,
        )
        self.cmb_proto.grid(row=0, column=3, sticky="w", padx=(0, px(14)))

        ttk.Label(basic_r1, text="虚拟网段 (/16–/24)").grid(
            row=0, column=4, sticky="w", padx=(0, px(6))
        )
        subnet_cell = ttk.Frame(basic_r1)
        subnet_cell.grid(row=0, column=5, sticky="ew")
        subnet_cell.columnconfigure(1, weight=1)

        self.ent_subnet = ttk.Entry(subnet_cell, textvariable=self._var_subnet, width=15)
        self.ent_subnet.grid(row=0, column=0, sticky="w", padx=(0, px(8)))

        self._lbl_subnet_pool_hint = AutoWrapLabel(
            subnet_cell,
            self._scaler,
            text=f"静态池 {default_cfg.static_range_text} · 动态池 {default_cfg.dynamic_range_text}",
            style="Muted.TLabel",
            wraplength=px(280),
        )
        self._lbl_subnet_pool_hint.grid(row=0, column=1, sticky="ew")

        # Basic Row 2: Push LAN Routes + Redirect Gateway checkbox
        basic_r2 = ttk.Frame(card)
        basic_r2.grid(row=2, column=0, sticky="ew", pady=(px(7), 0))
        basic_r2.columnconfigure(1, weight=1)

        ttk.Label(basic_r2, text="推送内网路由").grid(
            row=0, column=0, sticky="w", padx=(0, px(6))
        )
        self.ent_push_routes = ttk.Entry(basic_r2, width=32)
        self.ent_push_routes.grid(row=0, column=1, sticky="ew", padx=(0, px(12)))
        self._push_routes_ctrl = PlaceholderEntryController(
            self.ent_push_routes,
            "选填，逗号分隔如 172.16.0.0/16, 192.168.10.0/24",
            on_change=self._on_network_field_modified,
        )

        self.chk_redirect_gw = ttk.Checkbutton(
            basic_r2,
            text="接管客户端全局流量 (redirect-gateway)",
            variable=self._var_redirect_gw,
            command=self._on_network_field_modified,
        )
        self.chk_redirect_gw.grid(row=0, column=2, sticky="e")

        # Basic Row 3: Push DNS | Internal Search Domain (w=18)
        basic_r3 = ttk.Frame(card)
        basic_r3.grid(row=3, column=0, sticky="ew", pady=(px(7), 0))
        basic_r3.columnconfigure(1, weight=1)

        ttk.Label(basic_r3, text="推送 DNS", width=11, anchor="w").grid(
            row=0, column=0, sticky="w", padx=(0, px(6))
        )
        self.ent_dns_servers = ttk.Entry(basic_r3, width=28)
        self.ent_dns_servers.grid(row=0, column=1, sticky="ew", padx=(0, px(14)))
        self._dns_servers_ctrl = PlaceholderEntryController(
            self.ent_dns_servers,
            "选填，如 223.5.5.5, 114.114.114.114",
            on_change=self._on_network_field_modified,
        )

        ttk.Label(basic_r3, text="内网搜索域").grid(
            row=0, column=2, sticky="w", padx=(0, px(6))
        )
        self.ent_dns_domain = ttk.Entry(basic_r3, width=20)
        self.ent_dns_domain.grid(row=0, column=3, sticky="e")
        self._dns_domain_ctrl = PlaceholderEntryController(
            self.ent_dns_domain,
            "选填 corp.internal",
            on_change=self._on_network_field_modified,
        )

        # ---------------- Collapsible Advanced Policy Section ---------------- #
        adv_bar = ttk.Frame(card)
        adv_bar.grid(row=4, column=0, sticky="ew", pady=(px(9), 0))
        adv_bar.columnconfigure(1, weight=1)

        self.btn_toggle_advanced = ttk.Button(
            adv_bar,
            text="▸ 高级网络与会话策略",
            style="Compact.TButton",
            command=self.toggle_advanced_section,
        )
        self.btn_toggle_advanced.grid(row=0, column=0, sticky="w")

        self._badge_adv_summary = Badge(
            adv_bar,
            self._scaler,
            "mssfix 1400 · 最大 150 · 免密 24h · 终端隔离",
            "neutral",
            bold=False,
        )
        self._badge_adv_summary.grid(row=0, column=1, padx=(px(10), 0), sticky="e")

        self._adv_frame = ttk.Frame(card)
        self._adv_frame.grid(row=5, column=0, sticky="ew", pady=(px(6), 0))
        self._adv_frame.columnconfigure(0, weight=1)
        self._adv_frame.grid_remove()

        ttk.Separator(self._adv_frame, orient=tk.HORIZONTAL).grid(
            row=0, column=0, sticky="ew", pady=(0, px(6))
        )

        adv_inner = ttk.Frame(self._adv_frame, padding=self._scaler.pad(4, 0, 4, 2))
        adv_inner.grid(row=1, column=0, sticky="ew")
        adv_inner.columnconfigure(0, weight=1)

        # Advanced Row 1: Bind IP (w=16) | UDP mssfix (w=8) | Max Clients (w=8)
        adv_r1 = ttk.Frame(adv_inner)
        adv_r1.grid(row=0, column=0, sticky="ew")
        adv_r1.columnconfigure(7, weight=1)

        ttk.Label(adv_r1, text="绑定监听 IP").grid(
            row=0, column=0, sticky="w", padx=(0, px(5))
        )
        self.ent_bind_ip = ttk.Entry(adv_r1, width=16)
        self.ent_bind_ip.grid(row=0, column=1, sticky="w", padx=(0, px(14)))
        self._bind_ip_ctrl = PlaceholderEntryController(
            self.ent_bind_ip,
            "留空全网卡",
            on_change=self._on_network_field_modified,
        )

        ttk.Label(adv_r1, text="UDP 分片钳制 mssfix").grid(
            row=0, column=2, sticky="w", padx=(0, px(5))
        )
        self.ent_mssfix = ttk.Entry(adv_r1, textvariable=self._var_mssfix, width=8)
        self.ent_mssfix.grid(row=0, column=3, sticky="w", padx=(0, px(5)))
        self._lbl_mssfix_hint = ttk.Label(adv_r1, text="0 关闭", style="Muted.TLabel")
        self._lbl_mssfix_hint.grid(row=0, column=4, sticky="w", padx=(0, px(14)))

        ttk.Label(adv_r1, text="最大并发连接").grid(
            row=0, column=5, sticky="w", padx=(0, px(5))
        )
        self.ent_max_clients = ttk.Entry(
            adv_r1, textvariable=self._var_max_clients, width=8
        )
        self.ent_max_clients.grid(row=0, column=6, sticky="w")

        # Advanced Row 2: Re-auth Hours (w=8) | Log Verbosity (1..4)
        adv_r2 = ttk.Frame(adv_inner)
        adv_r2.grid(row=1, column=0, sticky="ew", pady=(px(6), 0))
        adv_r2.columnconfigure(6, weight=1)

        ttk.Label(adv_r2, text="免重登时长 (小时)").grid(
            row=0, column=0, sticky="w", padx=(0, px(5))
        )
        self.ent_auth_hours = ttk.Entry(
            adv_r2, textvariable=self._var_auth_hours, width=8
        )
        self.ent_auth_hours.grid(row=0, column=1, sticky="w", padx=(0, px(5)))
        ttk.Label(adv_r2, text="范围 1–168 小时", style="Muted.TLabel").grid(
            row=0, column=2, sticky="w", padx=(0, px(18))
        )

        ttk.Label(adv_r2, text="运行日志级别 (verb)").grid(
            row=0, column=3, sticky="w", padx=(0, px(5))
        )
        self.cmb_log_verb = ttk.Combobox(
            adv_r2,
            textvariable=self._var_log_verb,
            values=("1", "2", "3", "4"),
            state="readonly",
            width=6,
        )
        self.cmb_log_verb.grid(row=0, column=4, sticky="w", padx=(0, px(6)))
        ttk.Label(adv_r2, text="默认 3", style="Muted.TLabel").grid(
            row=0, column=5, sticky="w"
        )

        # Advanced Row 3: Dual policy checkboxes + crisp boundary notes
        adv_r3 = ttk.Frame(adv_inner)
        adv_r3.grid(row=2, column=0, sticky="ew", pady=(px(6), 0))
        adv_r3.columnconfigure(1, weight=1)

        self.chk_c2c = ttk.Checkbutton(
            adv_r3,
            text="允许客户端间直接互通 (client-to-client)",
            variable=self._var_c2c,
            command=self._on_network_field_modified,
        )
        self.chk_c2c.grid(row=0, column=0, sticky="w", padx=(0, px(10)))
        AutoWrapLabel(
            adv_r3,
            self._scaler,
            text="开启时自动配对 disable-dco 交由用户态转发",
            style="Muted.TLabel",
        ).grid(row=0, column=1, sticky="ew")

        self.chk_dup_cn = ttk.Checkbutton(
            adv_r3,
            text="允许同一账号多设备同时在线 (duplicate-cn)",
            variable=self._var_dup_cn,
            command=self._on_network_field_modified,
        )
        self.chk_dup_cn.grid(
            row=1, column=0, sticky="w", padx=(0, px(10)), pady=(px(3), 0)
        )
        AutoWrapLabel(
            adv_r3,
            self._scaler,
            text="已配置固定 IP 或 iroute 的节点账号请勿多端复用",
            style="Muted.TLabel",
        ).grid(row=1, column=1, sticky="ew", pady=(px(3), 0))

        # ---------------- Banners, Hints, Errors & Action Bar ---------------- #
        self._iroute_sync_banner = AlertBanner(
            card,
            self._scaler,
            text=IROUTE_SYNC_PROMPT_TEXT,
            variant="warn",
            compact=True,
        )
        self._iroute_sync_banner.grid(row=6, column=0, sticky="ew", pady=(px(8), 0))
        self._iroute_sync_banner.grid_remove()

        self._forwarding_banner = AlertBanner(
            card,
            self._scaler,
            text=IPV4_FORWARDING_PROMPT_TEXT,
            variant="warn",
            compact=True,
        )
        self._forwarding_banner.grid(row=7, column=0, sticky="ew", pady=(px(8), 0))
        self._forwarding_banner.grid_remove()

        self._lbl_fw_hint = AutoWrapLabel(
            card,
            self._scaler,
            text="请在 Windows 防火墙及云安全组入方向放行 UDP 1194 端口。",
            style="Muted.TLabel",
        )
        self._lbl_fw_hint.grid(row=8, column=0, sticky="ew", pady=(px(6), 0))

        self._var_net_error = tk.StringVar(value="")
        self._lbl_net_error = AutoWrapLabel(
            card,
            self._scaler,
            textvariable=self._var_net_error,
            style="Danger.TLabel",
        )
        self._lbl_net_error.grid(row=9, column=0, sticky="ew", pady=(px(4), 0))
        self._lbl_net_error.grid_remove()

        btn_row = ttk.Frame(card)
        btn_row.grid(row=10, column=0, sticky="w", pady=(px(10), 0))

        self.btn_apply_config = ttk.Button(
            btn_row,
            text="应用配置并重启服务",
            style="Primary.TButton",
            command=self.submit_network_config,
        )
        self.btn_apply_config.pack(side=tk.LEFT, padx=(0, px(8)))

        self.btn_revert_config = ttk.Button(
            btn_row,
            text="还原已生效值",
            command=self.revert_to_applied_config,
        )
        self.btn_revert_config.pack(side=tk.LEFT, padx=(0, px(8)))

        self.btn_copy_fw = ttk.Button(
            btn_row,
            text="复制防火墙与转发命令",
            command=self._on_copy_firewall_commands,
        )
        self.btn_copy_fw.pack(side=tk.LEFT)

        # Variable traces
        self._var_port.trace_add("write", lambda *_: self._on_network_field_modified())
        self._var_proto.trace_add("write", lambda *_: self._on_proto_changed())
        self._var_subnet.trace_add("write", lambda *_: self._on_subnet_changed())
        self._var_mssfix.trace_add("write", lambda *_: self._on_mssfix_changed())
        self._var_max_clients.trace_add(
            "write", lambda *_: self._on_network_field_modified()
        )
        self._var_auth_hours.trace_add(
            "write", lambda *_: self._on_network_field_modified()
        )
        self._var_log_verb.trace_add(
            "write", lambda *_: self._on_network_field_modified()
        )

    def _build_exec_log_card(self) -> None:
        px = self._scaler.px
        card = ttk.Labelframe(self._body, text="部署与证书执行记录")
        card.grid(row=4, column=0, sticky="ew")
        card.columnconfigure(0, weight=1)

        log_box = ttk.Frame(card)
        log_box.grid(row=0, column=0, sticky="ew")
        log_box.columnconfigure(0, weight=1)

        self.txt_exec_log = tk.Text(
            log_box,
            wrap="none",
            font=(FONT_FAMILY_MONO, 9),
            bg=PALETTE.bg_log,
            fg=PALETTE.fg_log,
            relief=tk.SOLID,
            bd=1,
            highlightthickness=0,
            padx=px(8),
            pady=px(6),
            height=5,
            state=tk.DISABLED,
        )
        vsb = ttk.Scrollbar(log_box, orient=tk.VERTICAL, command=self.txt_exec_log.yview)
        hsb = ttk.Scrollbar(log_box, orient=tk.HORIZONTAL, command=self.txt_exec_log.xview)
        self.txt_exec_log.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.txt_exec_log.grid(row=0, column=0, sticky="ew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")

        foot = ttk.Frame(card)
        foot.grid(row=1, column=0, sticky="e", pady=(px(6), 0))
        ttk.Button(
            foot,
            text="清空记录",
            style="Compact.TButton",
            command=self._clear_exec_log,
        ).pack(side=tk.RIGHT)

    def network_input_widgets(self) -> tuple[tk.Misc, ...]:
        return (
            self.ent_port,
            self.cmb_proto,
            self.ent_subnet,
            self.ent_push_routes,
            self.ent_dns_servers,
            self.ent_dns_domain,
            self.ent_bind_ip,
            self.ent_mssfix,
            self.ent_max_clients,
            self.ent_auth_hours,
            self.cmb_log_verb,
        )

    # ------------------------------------------------------------------ #
    # Collapsible Advanced Section & Dynamic Field Reactions
    # ------------------------------------------------------------------ #
    def toggle_advanced_section(self) -> None:
        self.set_advanced_expanded(not self._advanced_expanded)

    def set_advanced_expanded(self, expanded: bool) -> None:
        self._advanced_expanded = bool(expanded)
        if self._advanced_expanded:
            self.btn_toggle_advanced.configure(text="▾ 高级网络与会话策略")
            self._badge_adv_summary.grid_remove()
            self._adv_frame.grid()
        else:
            self.btn_toggle_advanced.configure(text="▸ 高级网络与会话策略")
            self._adv_frame.grid_remove()
            self._badge_adv_summary.grid()
        self.after_idle(self._scroll._sync_scrollregion)

    def _sync_mssfix_proto_ui(self) -> None:
        proto = self._var_proto.get().strip().lower()
        if proto == "tcp":
            cur = self._var_mssfix.get().strip()
            if cur and cur != "0":
                self._last_udp_mssfix = cur
            self.ent_mssfix.configure(state=tk.DISABLED)
            self._lbl_mssfix_hint.configure(text="TCP 无需 mssfix")
        else:
            self.ent_mssfix.configure(state=tk.NORMAL)
            if not self._var_mssfix.get().strip():
                self._suppress_trace = True
                try:
                    self._var_mssfix.set(self._last_udp_mssfix or str(DEFAULT_MSSFIX))
                finally:
                    self._suppress_trace = False
            self._lbl_mssfix_hint.configure(text="0 关闭")

    def _on_proto_changed(self) -> None:
        self._sync_mssfix_proto_ui()
        if not self._suppress_trace:
            self._on_network_field_modified()

    def _on_mssfix_changed(self) -> None:
        if self._var_proto.get().strip().lower() == "udp":
            cur = self._var_mssfix.get().strip()
            if cur:
                self._last_udp_mssfix = cur
        if not self._suppress_trace:
            self._on_network_field_modified()

    def _update_subnet_pool_hint(self) -> None:
        raw_sub = self._var_subnet.get().strip()
        try:
            net = parse_rfc1918_subnet(raw_sub)
            preview_cfg = ServerNetworkConfig(subnet=net)
            self._lbl_subnet_pool_hint.configure(
                text=f"静态池 {preview_cfg.static_range_text} · 动态池 {preview_cfg.dynamic_range_text}"
            )
        except ValidationError:
            self._lbl_subnet_pool_hint.configure(
                text="请输入 RFC 1918 私网 /16–/24（如 10.8.0.0/24）"
            )

    def _on_subnet_changed(self) -> None:
        self._update_subnet_pool_hint()
        if not self._suppress_trace:
            self._on_network_field_modified()

    def _update_advanced_summary_badge(self) -> None:
        proto = self._var_proto.get().strip().lower()
        parts: list[str] = []

        bind_ip = self._bind_ip_ctrl.get_value().strip()
        if bind_ip:
            parts.append(f"绑定 {bind_ip}")

        if proto == "tcp":
            parts.append("TCP 无 mssfix")
        else:
            raw_m = self._var_mssfix.get().strip() or str(DEFAULT_MSSFIX)
            parts.append("mssfix 关闭" if raw_m == "0" else f"mssfix {raw_m}")

        raw_max = self._var_max_clients.get().strip() or str(DEFAULT_MAX_CLIENTS)
        parts.append(f"最大 {raw_max}")

        raw_h = self._var_auth_hours.get().strip() or str(
            DEFAULT_AUTH_TOKEN_SECONDS // 3600
        )
        parts.append(f"免密 {raw_h}h")

        parts.append("客户端互通" if self._var_c2c.get() else "终端隔离")

        if self._var_dup_cn.get():
            parts.append("多端在线")

        verb = self._var_log_verb.get().strip()
        if verb and verb != "3":
            parts.append(f"verb {verb}")

        self._badge_adv_summary.set_badge(" · ".join(parts), "neutral")

    # ------------------------------------------------------------------ #
    # Draft & Dirty State Calculation (14-field full coverage)
    # ------------------------------------------------------------------ #
    @staticmethod
    def _parse_auth_hours_to_seconds(raw_hours: str) -> int:
        cleaned = raw_hours.strip()
        if not cleaned or not cleaned.isascii() or not cleaned.isdigit():
            raise ValidationError(
                "免重登时长必须是 1–168 之间的整数（小时）。",
                field="auth_token_seconds",
            )
        hours = int(cleaned)
        if not (1 <= hours <= 168):
            raise ValidationError(
                "免重登时长必须在 1–168 小时之间。",
                field="auth_token_seconds",
            )
        return hours * 3600

    def _parse_draft_config(self) -> ServerNetworkConfig:
        port_raw = self._var_port.get().strip()
        proto_raw = self._var_proto.get().strip()
        subnet_raw = self._var_subnet.get().strip()

        # First validate core port/proto/subnet so error order follows top-to-bottom layout
        base_cfg = validate_network_config(port_raw, proto_raw, subnet_raw)

        raw_push = self._push_routes_ctrl.get_value().strip()
        push_routes = validate_push_routes(raw_push, base_cfg.subnet) if raw_push else ()

        raw_dns = self._dns_servers_ctrl.get_value().strip()
        dns_servers = validate_dns_servers(raw_dns) if raw_dns else ()

        raw_domain = self._dns_domain_ctrl.get_value().strip()
        dns_domain = validate_dns_domain(raw_domain)

        raw_bind = self._bind_ip_ctrl.get_value().strip()
        bind_ip = validate_bind_ip(raw_bind)

        if base_cfg.proto == "tcp":
            mssfix_val = 0
        else:
            raw_m = self._var_mssfix.get().strip()
            if not raw_m or not raw_m.isascii() or not raw_m.isdigit():
                raise ValidationError(
                    "UDP 分片钳制 mssfix 必须是 0（关闭）或 1200–1472 之间的整数。",
                    field="mssfix",
                )
            mssfix_val = int(raw_m)

        raw_mc = self._var_max_clients.get().strip()
        if not raw_mc or not raw_mc.isascii() or not raw_mc.isdigit():
            raise ValidationError(
                "最大并发连接必须是正整数。",
                field="max_clients",
            )
        max_clients_val = int(raw_mc)

        auth_token_seconds = self._parse_auth_hours_to_seconds(
            self._var_auth_hours.get()
        )

        raw_verb = self._var_log_verb.get().strip()
        if not raw_verb or not raw_verb.isascii() or not raw_verb.isdigit():
            raise ValidationError(
                "运行日志级别必须是 1–4 之间的整数。",
                field="log_verb",
            )
        log_verb_val = int(raw_verb)

        return validate_network_config(
            base_cfg.port,
            base_cfg.proto,
            str(base_cfg.subnet),
            bool(self._var_c2c.get()),
            bind_ip=bind_ip,
            push_routes=push_routes,
            redirect_gateway=bool(self._var_redirect_gw.get()),
            dns_servers=dns_servers,
            dns_domain=dns_domain,
            duplicate_cn=bool(self._var_dup_cn.get()),
            mssfix=mssfix_val,
            max_clients=max_clients_val,
            auth_token_seconds=auth_token_seconds,
            log_verb=log_verb_val,
        )

    def parse_draft_silent(self) -> ServerNetworkConfig | None:
        try:
            return self._parse_draft_config()
        except ValidationError:
            return None

    @property
    def is_dirty(self) -> bool:
        applied = self._snapshot.applied_config if self._snapshot else None
        if applied is None:
            return False
        draft = self.parse_draft_silent()
        if draft is None:
            return True
        return draft != applied

    def get_draft_state(self) -> tuple[ServerNetworkConfig | None, bool]:
        draft = self.parse_draft_silent()
        return (draft, self.is_dirty)

    def _detect_has_iroutes(self) -> bool:
        try:
            accounts = self._services.list_accounts()
        except Exception:  # noqa: BLE001
            return False
        return any(bool(getattr(acc, "iroutes", ())) for acc in accounts)

    def refresh_iroutes_state(self) -> None:
        self._cached_has_iroutes = self._detect_has_iroutes()
        self._refresh_dirty_and_firewall_ui()

    def _on_network_field_modified(self) -> None:
        if self._suppress_trace:
            return
        self._clear_net_error()
        self._update_advanced_summary_badge()
        self._refresh_dirty_and_firewall_ui()
        self._on_draft_changed()

    def _refresh_dirty_and_firewall_ui(self) -> None:
        snap = self._snapshot
        draft = self.parse_draft_silent()
        applied = snap.applied_config if snap else None

        active_for_hint = draft or applied
        iroute_flag = getattr(DriftFlag, "IROUTE_UNAPPLIED", None)
        has_iroute_drift = bool(
            snap is not None and iroute_flag is not None and iroute_flag in snap.drift_flags
        )

        # 1. Dirty / iroute-unapplied badge & banner
        if self.is_dirty:
            self._badge_dirty.set_badge("● 有未应用的更改", "warn")
            self._badge_dirty.grid()
        elif has_iroute_drift:
            self._badge_dirty.set_badge("● 节点路由待同步", "warn")
            self._badge_dirty.grid()
        else:
            self._badge_dirty.grid_remove()

        if has_iroute_drift:
            self._iroute_sync_banner.grid()
        else:
            self._iroute_sync_banner.grid_remove()

        # 2. Host IPv4 forwarding smart prompt
        draft_wants_routing = (
            bool(draft.push_routes or draft.redirect_gateway)
            if draft is not None
            else bool(
                self._push_routes_ctrl.get_value().strip()
                or self._var_redirect_gw.get()
            )
        )
        applied_wants_routing = bool(
            applied and (applied.push_routes or applied.redirect_gateway)
        )
        needs_forwarding = (
            draft_wants_routing or applied_wants_routing or self._cached_has_iroutes
        )
        ipv4_fwd_on = bool(
            getattr(snap, "ipv4_forwarding_enabled", True) if snap is not None else True
        )

        if snap is not None and needs_forwarding and not ipv4_fwd_on:
            self._forwarding_banner.grid()
        else:
            self._forwarding_banner.grid_remove()

        # 3. Firewall & NAT hint line
        if active_for_hint is not None:
            proto_u = active_for_hint.proto.upper()
            port_n = active_for_hint.port
            if needs_forwarding:
                self._lbl_fw_hint.configure(
                    text=(
                        f"请在防火墙及云安全组入方向放行 {proto_u} {port_n} 端口；"
                        "跨网段路由或全局流量可点击下方“复制防火墙与转发命令”在管理员终端开启转发与 NAT。"
                    )
                )
            else:
                self._lbl_fw_hint.configure(
                    text=f"请在 Windows 防火墙及云安全组入方向放行 {proto_u} {port_n} 端口。"
                )

        self.update_interactive_states()

    # ------------------------------------------------------------------ #
    # Snapshot Hydration & UI Refresh
    # ------------------------------------------------------------------ #
    @staticmethod
    def _format_applied_summary(cfg: ServerNetworkConfig) -> str:
        proto_part = (
            f"{cfg.proto.upper()} ({cfg.bind_ip}) {cfg.port}"
            if cfg.bind_ip
            else f"{cfg.proto.upper()} {cfg.port}"
        )
        parts = [proto_part, f"网段 {cfg.subnet}"]
        if cfg.push_routes:
            parts.append(f"推送路由 {len(cfg.push_routes)} 条")
        if cfg.redirect_gateway:
            parts.append("全局网关")
        parts.append("客户端互通" if cfg.client_to_client else "终端隔离")
        return " · ".join(parts)

    def apply_snapshot(self, snapshot: HealthSnapshot) -> None:
        was_dirty = self.is_dirty
        self._snapshot = snapshot
        self._cached_has_iroutes = self._detect_has_iroutes()

        # Onboarding banner visibility
        needs_onboarding = (
            DriftFlag.UNCONFIGURED in snapshot.drift_flags
            or DriftFlag.PKI_MISSING in snapshot.drift_flags
        )
        if needs_onboarding:
            self._guide_banner.grid()
        else:
            self._guide_banner.grid_remove()

        self._render_env_section(snapshot)
        self._render_pki_section(snapshot.cert, snapshot.drift_flags)

        applied = snapshot.applied_config
        if applied is not None and DriftFlag.UNCONFIGURED in snapshot.drift_flags:
            self._lbl_applied_summary.configure(
                text=(
                    f"检测到残留配置：{self._format_applied_summary(applied)}"
                    "（数据目录组件待部署，请点击下方“应用配置并重启服务”）"
                )
            )
        elif applied is not None:
            self._lbl_applied_summary.configure(
                text=f"当前已生效：{self._format_applied_summary(applied)}"
            )
        else:
            self._lbl_applied_summary.configure(text="当前已生效：尚未部署 server.ovpn")

        if not self._hydrated_network:
            self._hydrated_network = True
            if applied is not None:
                self._populate_network_fields(applied)
                if _has_non_default_advanced(applied):
                    self.set_advanced_expanded(True)
        elif applied is not None and not was_dirty:
            self._populate_network_fields(applied)
            if _has_non_default_advanced(applied) and not self._advanced_expanded:
                self.set_advanced_expanded(True)

        self._update_advanced_summary_badge()
        self._refresh_dirty_and_firewall_ui()

    def _populate_network_fields(self, cfg: ServerNetworkConfig) -> None:
        self._suppress_trace = True
        try:
            self._var_port.set(str(cfg.port))
            self._var_proto.set(cfg.proto)
            self._var_subnet.set(str(cfg.subnet))

            self._push_routes_ctrl.set_value(
                ", ".join(str(r) for r in cfg.push_routes)
            )
            self._var_redirect_gw.set(cfg.redirect_gateway)
            self._dns_servers_ctrl.set_value(", ".join(cfg.dns_servers))
            self._dns_domain_ctrl.set_value(cfg.dns_domain)

            self._bind_ip_ctrl.set_value(cfg.bind_ip)
            if cfg.proto == "udp":
                self._last_udp_mssfix = str(cfg.mssfix)
                self._var_mssfix.set(str(cfg.mssfix))
            else:
                self._var_mssfix.set(self._last_udp_mssfix or str(DEFAULT_MSSFIX))

            self._var_max_clients.set(str(cfg.max_clients))
            hours = max(1, min(168, round(cfg.auth_token_seconds / 3600)))
            self._var_auth_hours.set(str(hours))
            self._var_log_verb.set(str(cfg.log_verb))
            self._var_c2c.set(cfg.client_to_client)
            self._var_dup_cn.set(cfg.duplicate_cn)

            self._sync_mssfix_proto_ui()
            self._update_subnet_pool_hint()
            self._update_advanced_summary_badge()
        finally:
            self._suppress_trace = False

    def revert_to_applied_config(self) -> None:
        if self._snapshot is None or self._snapshot.applied_config is None:
            return
        self._populate_network_fields(self._snapshot.applied_config)
        self._clear_net_error()
        self._refresh_dirty_and_firewall_ui()
        self._on_draft_changed()
        self._set_status("已还原为当前正在运行的服务端网络配置")

    def _render_env_section(self, snapshot: HealthSnapshot) -> None:
        paths = snapshot.paths
        flags = snapshot.drift_flags

        self._lbl_path_ovpn.configure(
            text=str(paths.openvpn_dir) if paths.openvpn_dir else "未检测到"
        )
        self._lbl_path_cfg.configure(
            text=str(paths.config_dir) if paths.config_dir else "—"
        )
        self._lbl_path_data.configure(text=str(paths.data_dir))

        ovpn_ok = _safe_is_file(paths.openvpn_exe)
        ossl_ok = _safe_is_file(paths.openssl_exe)
        svc_txt = (
            "OpenVPNService 未安装"
            if snapshot.service_state == ServiceState.NOT_INSTALLED
            else f"OpenVPNService ({snapshot.service_state.value})"
        )
        bins_summary = (
            f"openvpn.exe {'已就绪' if ovpn_ok else '缺失'}  ·  "
            f"openssl.exe {'已就绪' if ossl_ok else '缺失'}  ·  {svc_txt}"
        )
        self._lbl_path_bins.configure(text=bins_summary)

        for b in self._env_banners:
            b.destroy()
        self._env_banners.clear()

        alerts: list[tuple[str, BadgeVariant]] = []
        if DriftFlag.USER_PROFILE_DIR in flags or paths.under_user_profile:
            alerts.append(
                (
                    f"数据目录位于个人用户配置目录内（{paths.data_dir}），系统服务账户 NT SERVICE\\OpenVPNService 无法可靠访问认证组件。"
                    "请将整个程序目录移至机器级路径（如 C:\\OpenVPN-Manager），或通过 --data-dir 指定机器级目录。",
                    "danger",
                )
            )
        if paths.has_reparse_point:
            alerts.append(
                (
                    "检测到安装目录或数据目录包含符号链接 / 重解析点（Reparse Point），安全策略已禁止写入。",
                    "danger",
                )
            )
        if DriftFlag.CONFLICTING_OVPN in flags and snapshot.conflicting_ovpn_files:
            names = "、".join(snapshot.conflicting_ovpn_files)
            alerts.append(
                (
                    f"配置目录 config-auto 中存在其他配置文件（{names}）。OpenVPNService 会同时加载该目录下所有 .ovpn 文件，建议移出无关文件避免冲突。",
                    "warn",
                )
            )
        if DriftFlag.PATH_MISMATCH in flags:
            alerts.append(
                (
                    "检测到当前程序或数据目录路径与已生效 server.ovpn 中的路径不一致（便携目录已移动）。请点击下方“应用配置并重启服务”同步路径。",
                    "warn",
                )
            )
        if not ovpn_ok or not ossl_ok or snapshot.service_state == ServiceState.NOT_INSTALLED:
            missing_parts: list[str] = []
            if not ovpn_ok:
                missing_parts.append("openvpn.exe")
            if not ossl_ok:
                missing_parts.append("openssl.exe（安装时需勾选 OpenSSL Utilities）")
            if snapshot.service_state == ServiceState.NOT_INSTALLED:
                missing_parts.append("OpenVPNService（安装时需勾选 OpenVPN Service）")
            alerts.append(
                (
                    f"运行环境组件缺失：{'、'.join(missing_parts)}。请安装官方 OpenVPN 2.6+ 或手动选择正确的安装目录。",
                    "warn",
                )
            )

        if alerts:
            self._env_alerts_box.grid()
            for idx, (msg, variant) in enumerate(alerts):
                banner = AlertBanner(
                    self._env_alerts_box, self._scaler, text=msg, variant=variant
                )
                banner.grid(
                    row=idx,
                    column=0,
                    sticky="ew",
                    pady=(0, self._scaler.px(6) if idx + 1 < len(alerts) else 0),
                )
                self._env_banners.append(banner)
        else:
            self._env_alerts_box.grid_remove()

    def _render_pki_section(self, cert: CertSummary, flags: frozenset[DriftFlag]) -> None:
        if not cert.present or DriftFlag.PKI_MISSING in flags:
            if (
                self._snapshot is not None
                and not self._snapshot.is_admin
                and "管理员" in cert.detail
            ):
                self._badge_srv_cert.set_badge("服务端证书：需提权查看", "warn")
                self._badge_ca_cert.set_badge("CA 根证书：需提权查看", "neutral")
                self._lbl_ca_meta.configure(text=cert.detail)
                self._lbl_srv_meta.configure(
                    text="请点击右上角“以管理员身份重新启动”查看与管理 PKI 证书"
                )
                return
            self._badge_srv_cert.set_badge("服务端证书：未初始化", "warn")
            self._badge_ca_cert.set_badge("CA 根证书：未初始化", "neutral")
            ca_hint = (
                cert.detail
                if not cert.present and "config-auto" in cert.detail
                else "尚未生成（首次部署请点击下方“初始化 PKI 证书与密钥”）"
            )
            self._lbl_ca_meta.configure(text=ca_hint)
            self._lbl_srv_meta.configure(text="尚未生成")
            return

        if not cert.valid or DriftFlag.PKI_MISMATCH in flags:
            self._badge_srv_cert.set_badge("证书状态：异常 / 失配", "danger")
            self._badge_ca_cert.set_badge("需检查修复", "danger")
            detail = cert.detail or "PKI 目录与 config-auto 证书不一致或公私钥失配"
            self._lbl_ca_meta.configure(text=cert.ca_subject or "—")
            self._lbl_srv_meta.configure(text=f"异常详情：{detail}")
            return

        s_days = cert.server_days_left
        if s_days > 30:
            self._badge_srv_cert.set_badge(f"服务端证书：有效 · 剩余 {s_days} 天", "ok")
        elif s_days > 0:
            self._badge_srv_cert.set_badge(
                f"服务端证书：即将到期 · 剩余 {s_days} 天", "warn"
            )
        else:
            self._badge_srv_cert.set_badge("服务端证书：已到期", "danger")

        ca_days = cert.ca_days_left
        if ca_days > 90:
            self._badge_ca_cert.set_badge(f"CA 根证书：剩余 {ca_days} 天", "ok")
        elif ca_days > 0:
            self._badge_ca_cert.set_badge(f"CA 根证书：剩余 {ca_days} 天", "warn")
        elif cert.ca_not_after:
            self._badge_ca_cert.set_badge("CA 根证书：已到期", "danger")
        else:
            self._badge_ca_cert.set_badge("CA 根证书：就绪", "neutral")

        ca_exp = f"（到期：{cert.ca_not_after}）" if cert.ca_not_after else ""
        self._lbl_ca_meta.configure(
            text=f"{cert.ca_subject or 'OpenVPN-Internal-CA'} {ca_exp}".strip()
        )
        self._lbl_srv_meta.configure(
            text=(
                f"{cert.server_subject or 'CN=server'}  "
                f"（有效期：{cert.server_not_before or '—'} → {cert.server_not_after or '—'}）"
            )
        )

    def update_interactive_states(self) -> None:
        busy = self._runner.is_busy
        snap = self._snapshot
        is_admin = bool(snap and snap.is_admin)
        paths = snap.paths if snap else None

        has_ossl = _safe_is_file(paths.openssl_exe) if paths else False
        has_ovpn = _safe_is_file(paths.openvpn_exe) if paths else False
        cert_present = bool(snap and snap.cert.present)

        self.btn_redetect.configure(state=tk.DISABLED if busy else tk.NORMAL)
        self.btn_pick_ovpn.configure(state=tk.DISABLED if busy else tk.NORMAL)
        self.btn_open_data.configure(
            state=tk.NORMAL if (paths is not None and not busy) else tk.DISABLED
        )
        self.btn_open_cfg.configure(
            state=tk.NORMAL
            if (paths is not None and _safe_is_dir(paths.config_dir) and not busy)
            else tk.DISABLED
        )

        self.btn_init_pki.configure(
            state=tk.NORMAL if (is_admin and has_ossl and not busy) else tk.DISABLED
        )
        self.btn_renew_cert.configure(
            state=tk.NORMAL
            if (is_admin and has_ossl and cert_present and not busy)
            else tk.DISABLED
        )

        self.btn_apply_config.configure(
            state=tk.NORMAL if (is_admin and has_ovpn and not busy) else tk.DISABLED
        )
        self.btn_revert_config.configure(
            state=tk.NORMAL
            if (
                not busy
                and snap is not None
                and snap.applied_config is not None
                and self.is_dirty
            )
            else tk.DISABLED
        )
        self.btn_copy_fw.configure(state=tk.DISABLED if busy else tk.NORMAL)

    # ------------------------------------------------------------------ #
    # Actions: Environment, PKI & Server Config Application
    # ------------------------------------------------------------------ #
    def _on_select_openvpn_dir(self) -> None:
        if self._runner.is_busy:
            return
        initial = (
            str(self._snapshot.paths.openvpn_dir)
            if self._snapshot and self._snapshot.paths.openvpn_dir
            else r"C:\Program Files\OpenVPN"
        )
        chosen = filedialog.askdirectory(
            parent=self,
            title="选择 OpenVPN 安装根目录（包含 bin 与 config-auto）",
            initialdir=initial if os.path.isdir(initial) else "C:\\",
        )
        if not chosen:
            return

        def _work() -> HealthSnapshot:
            return self._services.set_openvpn_dir(chosen)

        def _done(new_snap: HealthSnapshot) -> None:
            self._on_snapshot_updated(new_snap)
            self._set_status(f"已更新 OpenVPN 安装目录：{chosen}")

        def _err(exc: Exception) -> None:
            self._set_status(f"设置安装目录失败：{exc}")
            messagebox.showerror("无效的 OpenVPN 目录", str(exc), parent=self)

        self._runner.run_exclusive("设置 OpenVPN 目录", _work, _done, _err)

    def _refresh_health_silent(self) -> None:
        if self._runner.is_closed:
            return
        self._runner.run_deduped(
            "health",
            self._services.inspect_health,
            self._on_snapshot_updated,
            None,
            rerun_if_inflight=True,
        )

    def _on_open_data_dir(self) -> None:
        if self._snapshot is None:
            return
        target = self._snapshot.paths.data_dir
        open_dir = target if _safe_is_dir(target) else target.parent
        if _safe_is_dir(open_dir):
            try:
                os.startfile(str(open_dir))  # type: ignore[attr-defined]
            except OSError as exc:
                messagebox.showerror("打开目录失败", str(exc), parent=self)

    def _on_open_config_dir(self) -> None:
        cfg_dir = self._snapshot.paths.config_dir if self._snapshot else None
        if not _safe_is_dir(cfg_dir):
            return
        try:
            os.startfile(str(cfg_dir))  # type: ignore[attr-defined]
        except OSError as exc:
            messagebox.showerror("打开目录失败", str(exc), parent=self)

    def _on_initialize_pki(self) -> None:
        if self._runner.is_busy or self._snapshot is None:
            return
        cert_present = self._snapshot.cert.present
        any_existing = cert_present or self._services.has_existing_pki_files()
        if any_existing:
            if cert_present:
                confirm_title = "确认覆盖现有 PKI 证书"
                confirm_msg = (
                    "检测到已存在 CA 根证书或服务端证书。\n\n"
                    "重新初始化将签发全新的 CA 与 tls-crypt 密钥，此前分发的所有客户端配置文件将全部失效"
                    "（原证书文件会自动备份至 data\\backup）。\n\n"
                    "确定要覆盖并重新生成吗？"
                )
            else:
                confirm_title = "确认覆盖残留 PKI 证书"
                confirm_msg = (
                    "检测到 OpenVPN 配置目录（config-auto）中存在残留证书或密钥文件。\n\n"
                    "继续初始化将把旧文件自动备份至 data\\backup，并签发全新的证书与密钥"
                    "（基于旧证书分发的客户端配置将失效）。\n\n"
                    "确定要覆盖并初始化吗？"
                )
            confirmed = messagebox.askyesno(
                confirm_title,
                confirm_msg,
                icon="warning",
                default=messagebox.NO,
                parent=self,
            )
            if not confirmed:
                return

        overwrite = any_existing

        self.append_log("开始初始化 ECDSA P-256 PKI 证书与 tls-crypt 密钥…")
        log_cb = self._runner.make_log_callback(self.append_log)

        def _work() -> tuple[CertSummary, HealthSnapshot]:
            try:
                summary = self._services.initialize_pki(overwrite=overwrite, log_cb=log_cb)
                snap = self._services.inspect_health()
                return (summary, snap)
            except Exception:
                try:
                    latest = self._services.inspect_health()
                    self._runner.post_to_ui(lambda s=latest: self._on_snapshot_updated(s))
                except Exception:  # noqa: BLE001
                    pass
                raise

        def _done(payload: tuple[CertSummary, HealthSnapshot]) -> None:
            _summary, new_snap = payload
            self.append_log("PKI 证书与密钥初始化完成。")
            self._on_snapshot_updated(new_snap)
            self._set_status("PKI 证书与密钥初始化完成，请核对下方网络参数后应用配置")

        def _err(exc: Exception) -> None:
            self.append_log(f"PKI 初始化失败：{exc}")
            self._set_status(f"PKI 初始化失败：{exc}")
            self._refresh_health_silent()
            messagebox.showerror("PKI 初始化失败", str(exc), parent=self)

        self._runner.run_exclusive("初始化 PKI 证书", _work, _done, _err)

    def _on_renew_server_cert(self) -> None:
        if self._runner.is_busy or self._snapshot is None:
            return
        confirmed = messagebox.askyesno(
            "确认续签服务端证书",
            (
                "续签将重新生成服务端密钥与 825 天证书（现有客户端无需更换配置文件）。\n\n"
                "若 OpenVPN 服务正在运行，续签后将自动重启服务以加载新证书，当前在线连接会短暂重连。是否继续？"
            ),
            icon="warning",
            default=messagebox.NO,
            parent=self,
        )
        if not confirmed:
            return

        self.append_log("开始续签服务端证书（825 天）…")
        log_cb = self._runner.make_log_callback(self.append_log)

        def _work() -> tuple[CertSummary, HealthSnapshot]:
            try:
                summary = self._services.renew_server_cert(
                    restart_if_running=True, log_cb=log_cb
                )
                snap = self._services.inspect_health()
                return (summary, snap)
            except Exception:
                try:
                    latest = self._services.inspect_health()
                    self._runner.post_to_ui(lambda s=latest: self._on_snapshot_updated(s))
                except Exception:  # noqa: BLE001
                    pass
                raise

        def _done(payload: tuple[CertSummary, HealthSnapshot]) -> None:
            summary, new_snap = payload
            self.append_log(f"服务端证书续签完成，新到期时间：{summary.server_not_after}")
            self._on_snapshot_updated(new_snap)
            self._set_status(f"服务端证书已续签，到期时间：{summary.server_not_after}")

        def _err(exc: Exception) -> None:
            self.append_log(f"续签失败：{exc}")
            self._set_status(f"续签服务端证书失败：{exc}")
            self._refresh_health_silent()
            messagebox.showerror("续签服务端证书失败", str(exc), parent=self)

        self._runner.run_exclusive("续签服务端证书", _work, _done, _err)

    def submit_network_config(self) -> None:
        if self._runner.is_busy or self._snapshot is None:
            return
        self._clear_net_error()

        try:
            cfg = self._parse_draft_config()
        except ValidationError as exc:
            self._show_net_error(str(exc), field=exc.field)
            return

        # Normalize form inputs cleanly (e.g. 10.8.0.0 -> 10.8.0.0/24, route/DNS spacing)
        self._populate_network_fields(cfg)

        try:
            conflicts = self._services.preview_subnet_conflicts(cfg.subnet)
        except OvpnManagerError as exc:
            messagebox.showerror("网段冲突预检失败", str(exc), parent=self)
            return

        strategy = SubnetChangeStrategy.ABORT
        if conflicts:
            strategy = ask_subnet_migration_strategy(
                self,
                self._scaler,
                target_subnet=cfg.subnet,
                conflicts=conflicts,
            )
            if strategy == SubnetChangeStrategy.ABORT:
                return
        else:
            confirmed = messagebox.askyesno(
                "确认应用服务端配置",
                (
                    f"即将写入 server.ovpn（{self._format_applied_summary(cfg)}）"
                    "并重启 OpenVPN 服务。\n\n"
                    "重启期间当前所有在线连接会短暂重连，是否继续？"
                ),
                icon="warning",
                default=messagebox.NO,
                parent=self,
            )
            if not confirmed:
                return

        self.append_log(
            f"开始应用服务端配置：{self._format_applied_summary(cfg)}…"
        )
        log_cb = self._runner.make_log_callback(self.append_log)

        def _work() -> HealthSnapshot:
            try:
                return self._services.apply_server_config(
                    cfg,
                    subnet_strategy=strategy,
                    log_cb=log_cb,
                )
            except Exception:
                try:
                    latest = self._services.inspect_health()
                    self._runner.post_to_ui(lambda s=latest: self._on_snapshot_updated(s))
                except Exception:  # noqa: BLE001
                    pass
                raise

        def _done(new_snap: HealthSnapshot) -> None:
            self._populate_network_fields(cfg)
            self._on_snapshot_updated(new_snap)
            self._on_draft_changed()
            if conflicts:
                self._on_accounts_changed()
            self.append_log(f"配置已生效：{cfg.proto.upper()} {cfg.port} 服务运行正常。")
            self._set_status(
                f"服务端配置已应用并生效：{cfg.proto.upper()} {cfg.port} · 网段 {cfg.subnet}"
            )

        def _err(exc: Exception) -> None:
            self.append_log(f"应用服务端配置失败：{exc}")
            self._set_status(f"应用配置失败：{exc}")
            if isinstance(exc, ValidationError):
                self._show_net_error(str(exc), field=exc.field)
            self._refresh_health_silent()
            messagebox.showerror("应用服务端配置失败", str(exc), parent=self)

        self._runner.run_exclusive("应用服务端配置", _work, _done, _err)

    def _on_copy_firewall_commands(self) -> None:
        try:
            cfg = self._parse_draft_config()
        except ValidationError as exc:
            if self._snapshot and self._snapshot.applied_config is not None:
                cfg = self._snapshot.applied_config
            else:
                self._show_net_error(str(exc), field=exc.field)
                return

        has_iroutes = self._detect_has_iroutes()
        cmds = build_firewall_commands(cfg, has_iroutes=has_iroutes)
        self.clipboard_clear()
        self.clipboard_append(cmds)
        self.update_idletasks()
        self._set_status(
            f"已复制 {cfg.proto.upper()} {cfg.port} 防火墙与转发命令至剪贴板（请在管理员终端执行）"
        )

    # ------------------------------------------------------------------ #
    # Log & Validation Helpers
    # ------------------------------------------------------------------ #
    def append_log(self, line: str) -> None:
        stamp = dt.datetime.now().strftime("%H:%M:%S")
        self.txt_exec_log.configure(state=tk.NORMAL)
        self.txt_exec_log.insert(tk.END, f"[{stamp}] {line.rstrip()}\n")
        self.txt_exec_log.configure(state=tk.DISABLED)
        self.txt_exec_log.yview_moveto(1.0)
        self.txt_exec_log.xview_moveto(0.0)

    def _clear_exec_log(self) -> None:
        self.txt_exec_log.configure(state=tk.NORMAL)
        self.txt_exec_log.delete("1.0", tk.END)
        self.txt_exec_log.configure(state=tk.DISABLED)

    def _reset_net_field_styles(self) -> None:
        self.ent_port.configure(style="TEntry")
        self.ent_subnet.configure(style="TEntry")
        self._push_routes_ctrl.set_invalid(False)
        self._dns_servers_ctrl.set_invalid(False)
        self._dns_domain_ctrl.set_invalid(False)
        self._bind_ip_ctrl.set_invalid(False)
        self.ent_mssfix.configure(style="TEntry")
        self.ent_max_clients.configure(style="TEntry")
        self.ent_auth_hours.configure(style="TEntry")

    def _show_net_error(self, message: str, *, field: str = "") -> None:
        if field in ADVANCED_FIELD_NAMES and not self._advanced_expanded:
            self.set_advanced_expanded(True)

        self._var_net_error.set(message)
        self._lbl_net_error.grid()
        self._reset_net_field_styles()

        if field == "port":
            self.ent_port.configure(style="Invalid.TEntry")
            self.ent_port.focus_set()
        elif field == "proto":
            self.cmb_proto.focus_set()
        elif field == "subnet":
            self.ent_subnet.configure(style="Invalid.TEntry")
            self.ent_subnet.focus_set()
        elif field == "push_routes":
            self._push_routes_ctrl.set_invalid(True)
            self.ent_push_routes.focus_set()
        elif field == "dns_servers":
            self._dns_servers_ctrl.set_invalid(True)
            self.ent_dns_servers.focus_set()
        elif field == "dns_domain":
            self._dns_domain_ctrl.set_invalid(True)
            self.ent_dns_domain.focus_set()
        elif field == "bind_ip":
            self._bind_ip_ctrl.set_invalid(True)
            self.ent_bind_ip.focus_set()
        elif field == "mssfix":
            self.ent_mssfix.configure(style="Invalid.TEntry")
            if str(self.ent_mssfix.cget("state")) != str(tk.DISABLED):
                self.ent_mssfix.focus_set()
        elif field == "max_clients":
            self.ent_max_clients.configure(style="Invalid.TEntry")
            self.ent_max_clients.focus_set()
        elif field == "auth_token_seconds":
            self.ent_auth_hours.configure(style="Invalid.TEntry")
            self.ent_auth_hours.focus_set()
        elif field == "log_verb":
            self.cmb_log_verb.focus_set()

    def clear_inline_error(self) -> None:
        self._clear_net_error()

    def _clear_net_error(self) -> None:
        if self._var_net_error.get():
            self._var_net_error.set("")
            self._lbl_net_error.grid_remove()
            self._reset_net_field_styles()
