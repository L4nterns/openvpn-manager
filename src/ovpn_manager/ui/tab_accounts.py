"""Tab 1: Account CRUD, fixed-IP/expiry/iroute policy management, and profile distribution."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable
from ipaddress import IPv4Network
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from ovpn_manager import DEFAULT_PROFILE_NAME
from ovpn_manager.app.services import AppServices
from ovpn_manager.domain.errors import OvpnManagerError, ValidationError
from ovpn_manager.domain.models import (
    Account,
    DriftFlag,
    GuiSettings,
    HealthSnapshot,
    MutationResult,
    ServerNetworkConfig,
)
from ovpn_manager.domain.validation import (
    generate_strong_password,
    validate_expires_at,
    validate_fixed_ip,
    validate_iroutes,
    validate_password_strength,
    validate_profile_name,
    validate_public_host,
    validate_username,
)
from ovpn_manager.ui.dialogs import ask_node_export_password
from ovpn_manager.ui.task_runner import UiTaskRunner
from ovpn_manager.ui.theme import DpiScaler
from ovpn_manager.ui.widgets import (
    AlertBanner,
    AutoWrapLabel,
    Badge,
    ColumnSpec,
    DataTable,
    PasswordEntryController,
    PlaceholderEntryController,
    TableRow,
)

IROUTE_UNAPPLIED_ALERT_TEXT = (
    "检测到节点子网路由（iroute）变更尚未写入服务端主配置，"
    "请前往‘服务部署与证书’点击应用配置生效"
)


def _format_account_policy(acc: Account) -> str:
    exp_part = f"至 {acc.expires_at}" if acc.expires_at else "长期"
    if acc.iroutes:
        return f"{exp_part} · iroute: {', '.join(acc.iroutes)}"
    return exp_part


class AccountsTab(ttk.Frame):
    """High-frequency daily workspace: client profile distribution and account management."""

    def __init__(
        self,
        master: tk.Misc,
        *,
        services: AppServices,
        scaler: DpiScaler,
        runner: UiTaskRunner,
        set_status: Callable[[str], None],
        navigate_to_deploy: Callable[[], None],
        get_network_draft_state: Callable[[], tuple[ServerNetworkConfig | None, bool]],
        on_accounts_mutated: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(master, padding=scaler.pad(10, 4, 10, 4))
        self._services = services
        self._scaler = scaler
        self._runner = runner
        self._set_status = set_status
        self._navigate_to_deploy = navigate_to_deploy
        self._get_network_draft_state = get_network_draft_state
        self._on_accounts_mutated = on_accounts_mutated

        self._snapshot: HealthSnapshot | None = None
        self._hydrated_settings = False
        self._saved_public_host = ""
        self._saved_profile_name = DEFAULT_PROFILE_NAME

        self._accounts: list[Account] = []
        self._accounts_by_name: dict[str, Account] = {}
        self._editing_username: str | None = None

        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)

        self._build_iroute_banner()
        self._build_distribution_card()
        self._build_account_form_card()
        self._build_account_table_card()
        self._build_context_menu()

    # ------------------------------------------------------------------ #
    # UI Construction
    # ------------------------------------------------------------------ #
    def _build_iroute_banner(self) -> None:
        self._iroute_banner = AlertBanner(
            self,
            self._scaler,
            text=IROUTE_UNAPPLIED_ALERT_TEXT,
            variant="warn",
            action_text="前往应用配置",
            action_cmd=self._navigate_to_deploy,
            compact=True,
        )
        self._iroute_banner.grid(
            row=0, column=0, sticky="ew", pady=(0, self._scaler.px(4))
        )
        self._iroute_banner.grid_remove()

    def _build_distribution_card(self) -> None:
        px = self._scaler.px
        card = ttk.Labelframe(self, text="客户端配置分发")
        card.grid(row=1, column=0, sticky="ew", pady=(0, px(4)))
        card.columnconfigure(1, weight=1)

        ttk.Label(card, text="客户端连接地址（公网 IP / 域名）").grid(
            row=0, column=0, sticky="w", padx=(0, px(6))
        )

        self._var_public_host = tk.StringVar()
        self.ent_public_host = ttk.Entry(card, textvariable=self._var_public_host, width=20)
        self.ent_public_host.grid(row=0, column=1, sticky="ew", padx=(0, px(10)))
        self.ent_public_host.bind("<KeyRelease>", self._clear_host_error, add="+")

        ttk.Label(card, text="配置名称").grid(
            row=0, column=2, sticky="w", padx=(0, px(6))
        )

        self._var_profile_name = tk.StringVar(value=DEFAULT_PROFILE_NAME)
        self.ent_profile_name = ttk.Entry(
            card, textvariable=self._var_profile_name, width=16
        )
        self.ent_profile_name.grid(row=0, column=3, sticky="w", padx=(0, px(8)))
        self.ent_profile_name.bind("<KeyRelease>", self._clear_host_error, add="+")

        self.btn_save_host = ttk.Button(
            card, text="保存设置", command=self.save_client_settings
        )
        self.btn_save_host.grid(row=0, column=4, padx=(0, px(6)))
        self.btn_save_settings = self.btn_save_host

        self.btn_export_emp = ttk.Button(
            card,
            text="导出员工通用配置 (.ovpn)",
            style="Primary.TButton",
            command=self.export_employee_profile,
        )
        self.btn_export_emp.grid(row=0, column=5)

        summary_row = ttk.Frame(card)
        summary_row.grid(row=1, column=0, columnspan=6, sticky="ew", pady=(px(2), 0))
        summary_row.columnconfigure(0, weight=1)

        self._lbl_server_summary = AutoWrapLabel(
            summary_row,
            self._scaler,
            text="当前生效服务端：检测中…",
            style="Muted.TLabel",
        )
        self._lbl_server_summary.grid(row=0, column=0, sticky="ew")

        self._btn_goto_deploy = ttk.Button(
            summary_row,
            text="前往完成服务部署",
            style="Compact.TButton",
            command=self._navigate_to_deploy,
        )
        self._btn_goto_deploy.grid(row=0, column=1, padx=(px(8), 0), sticky="e")
        self._btn_goto_deploy.grid_remove()

        self._var_host_error = tk.StringVar(value="")
        self._lbl_host_error = AutoWrapLabel(
            card,
            self._scaler,
            textvariable=self._var_host_error,
            style="Danger.TLabel",
        )
        self._lbl_host_error.grid(
            row=2, column=0, columnspan=6, sticky="ew", pady=(px(3), 0)
        )
        self._lbl_host_error.grid_remove()

    def _build_account_form_card(self) -> None:
        px = self._scaler.px
        self._form_card = ttk.Labelframe(self, text="新建账号")
        self._form_card.grid(row=2, column=0, sticky="ew", pady=(0, px(4)))
        self._form_card.columnconfigure(0, weight=1)

        # Row 1: Username + [Cancel Edit] + Password + [Show] + [Random] + [Copy]
        row1 = ttk.Frame(self._form_card)
        row1.grid(row=0, column=0, sticky="ew")
        row1.columnconfigure(4, weight=1)

        ttk.Label(row1, text="用户名").grid(row=0, column=0, sticky="w", padx=(0, px(5)))

        self._var_username = tk.StringVar()
        self.ent_username = ttk.Entry(row1, textvariable=self._var_username, width=15)
        self.ent_username.grid(row=0, column=1, sticky="w", padx=(0, px(6)))
        self.ent_username.bind("<KeyRelease>", self._clear_form_error, add="+")

        self.btn_cancel_edit = ttk.Button(
            row1,
            text="取消编辑",
            style="Compact.TButton",
            command=lambda: self.exit_edit_mode(clear_selection=True),
        )
        self.btn_cancel_edit.grid(row=0, column=2, padx=(0, px(8)))
        self.btn_cancel_edit.grid_remove()

        ttk.Label(row1, text="密码").grid(row=0, column=3, sticky="w", padx=(px(4), px(5)))

        self.ent_password = ttk.Entry(row1, show="*", width=18)
        self.ent_password.grid(row=0, column=4, sticky="ew", padx=(0, px(8)))
        self._pw_ctrl = PasswordEntryController(self.ent_password)
        self.ent_password.bind("<KeyRelease>", self._clear_form_error, add="+")

        self._var_show_pw = tk.BooleanVar(value=False)
        self.chk_show_pw = ttk.Checkbutton(
            row1,
            text="显示",
            variable=self._var_show_pw,
            command=lambda: self._pw_ctrl.set_show_plain(self._var_show_pw.get()),
        )
        self.chk_show_pw.grid(row=0, column=5, padx=(0, px(6)))

        self.btn_gen_pw = ttk.Button(
            row1,
            text="随机强密码",
            command=self._on_generate_password,
        )
        self.btn_gen_pw.grid(row=0, column=6, padx=(0, px(6)))

        self.btn_copy_cred = ttk.Button(
            row1,
            text="复制账密",
            command=self._on_copy_credentials,
        )
        self.btn_copy_cred.grid(row=0, column=7)

        # Row 2: Fixed IP (w=15) + Expiry (w=12) + Node iroute (w=18) + Primary Button
        row2 = ttk.Frame(self._form_card)
        row2.grid(row=1, column=0, sticky="ew", pady=(px(3), 0))
        row2.columnconfigure(5, weight=1)

        ttk.Label(row2, text="固定虚拟 IP").grid(
            row=0, column=0, sticky="w", padx=(0, px(5))
        )
        self._var_fixed_ip = tk.StringVar()
        self.ent_fixed_ip = ttk.Entry(row2, textvariable=self._var_fixed_ip, width=15)
        self.ent_fixed_ip.grid(row=0, column=1, sticky="w", padx=(0, px(10)))
        self.ent_fixed_ip.bind("<KeyRelease>", self._clear_form_error, add="+")

        ttk.Label(row2, text="到期日").grid(
            row=0, column=2, sticky="w", padx=(0, px(5))
        )
        self.ent_expires_at = ttk.Entry(row2, width=19)
        self.ent_expires_at.grid(row=0, column=3, sticky="w", padx=(0, px(10)))
        self._exp_ctrl = PlaceholderEntryController(
            self.ent_expires_at, "选填 YYYY-MM-DD"
        )
        self.ent_expires_at.bind("<KeyRelease>", self._clear_form_error, add="+")

        ttk.Label(row2, text="节点子网 iroute").grid(
            row=0, column=4, sticky="w", padx=(0, px(5))
        )
        self.ent_iroutes = ttk.Entry(row2, width=18)
        self.ent_iroutes.grid(row=0, column=5, sticky="ew", padx=(0, px(10)))
        self._iroutes_ctrl = PlaceholderEntryController(
            self.ent_iroutes, "选填 CIDR"
        )
        self.ent_iroutes.bind("<KeyRelease>", self._clear_form_error, add="+")

        self.btn_submit_account = ttk.Button(
            row2,
            text="创建账号",
            style="Primary.TButton",
            command=self.submit_account_form,
        )
        self.btn_submit_account.grid(row=0, column=6, sticky="e")

        # Concise single-line dynamic pool range hint below form
        default_cfg = ServerNetworkConfig()
        self._lbl_ip_hint = AutoWrapLabel(
            self._form_card,
            self._scaler,
            text=(
                f"静态保留池：{default_cfg.static_range_text}  ·  "
                f"动态分配池（留空固定 IP 自动分配）：{default_cfg.dynamic_range_text}"
            ),
            style="Muted.TLabel",
        )
        self._lbl_ip_hint.grid(row=2, column=0, sticky="ew", pady=(px(2), 0))

        # Inline form validation message
        self._var_form_error = tk.StringVar(value="")
        self._lbl_form_error = AutoWrapLabel(
            self._form_card,
            self._scaler,
            textvariable=self._var_form_error,
            style="Danger.TLabel",
        )
        self._lbl_form_error.grid(row=3, column=0, sticky="ew", pady=(px(3), 0))
        self._lbl_form_error.grid_remove()

    def _build_account_table_card(self) -> None:
        px = self._scaler.px
        card = ttk.Labelframe(self, text="账号列表")
        card.grid(row=3, column=0, sticky="nsew")
        card.columnconfigure(0, weight=1)
        card.rowconfigure(1, weight=1)

        # Toolbar: Search + Stats Badge + Refresh
        toolbar = ttk.Frame(card)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, px(3)))
        toolbar.columnconfigure(3, weight=1)

        ttk.Label(toolbar, text="搜索").grid(row=0, column=0, sticky="w", padx=(0, px(6)))
        self._var_search = tk.StringVar()
        self._var_search.trace_add("write", lambda *_: self._apply_table_filter())
        self.ent_search = ttk.Entry(toolbar, textvariable=self._var_search, width=20)
        self.ent_search.grid(row=0, column=1, sticky="w", padx=(0, px(10)))

        self._badge_stats = Badge(
            toolbar, self._scaler, "共 0 个 · 启用 0 · 禁用 0", "neutral", bold=False
        )
        self._badge_stats.grid(row=0, column=2, sticky="w", padx=(0, px(10)))

        self.btn_refresh_accounts = ttk.Button(
            toolbar,
            text="刷新",
            command=self.reload_accounts,
        )
        self.btn_refresh_accounts.grid(row=0, column=4, sticky="e")

        # Main 4-Column DataTable
        columns = (
            ColumnSpec(
                "username",
                "用户名",
                width_dip=170,
                minwidth_dip=100,
                stretch=True,
                sort_mode="str",
            ),
            ColumnSpec(
                "status",
                "状态",
                width_dip=90,
                minwidth_dip=72,
                anchor="center",
                sort_mode="str",
            ),
            ColumnSpec(
                "fixed_ip",
                "虚拟 IP 分配",
                width_dip=150,
                minwidth_dip=110,
                sort_mode="ip",
            ),
            ColumnSpec(
                "policy",
                "有效期与子网路由",
                width_dip=360,
                minwidth_dip=180,
                stretch=True,
                sort_mode="str",
            ),
        )
        self.table = DataTable(
            card,
            self._scaler,
            columns,
            height=3,
            empty_title="尚未创建任何 VPN 账号",
            empty_hint="请在上方“新建账号”面板填写用户名与强密码后点击“创建账号”",
            on_select=self._on_table_select,
            on_right_click=self._on_table_right_click,
        )
        self.table.grid(row=1, column=0, sticky="nsew")

        # Context Action Bar
        actions = ttk.Frame(card)
        actions.grid(row=2, column=0, sticky="ew", pady=(px(4), 0))
        actions.columnconfigure(5, weight=1)

        self.btn_enable = ttk.Button(
            actions, text="启用", command=lambda: self._toggle_selected_enabled(True)
        )
        self.btn_enable.grid(row=0, column=0, padx=(0, px(6)))

        self.btn_disable = ttk.Button(
            actions, text="禁用并下线", command=lambda: self._toggle_selected_enabled(False)
        )
        self.btn_disable.grid(row=0, column=1, padx=(0, px(6)))

        self.btn_clear_ip = ttk.Button(
            actions, text="清除固定 IP", command=self._clear_selected_ip
        )
        self.btn_clear_ip.grid(row=0, column=2, padx=(0, px(6)))

        self.btn_export_node = ttk.Button(
            actions, text="导出节点接入包…", command=self.export_selected_node_bundle
        )
        self.btn_export_node.grid(row=0, column=3, padx=(0, px(6)))

        self.btn_delete = ttk.Button(
            actions,
            text="删除",
            style="Danger.TButton",
            command=self.delete_selected_account,
        )
        self.btn_delete.grid(row=0, column=4)

        self._lbl_action_hint = ttk.Label(
            actions,
            text="固定 IP 与子网策略变更自下次连接起生效",
            style="Muted.TLabel",
        )
        self._lbl_action_hint.grid(row=0, column=5, padx=(px(10), 0), sticky="e")

    def _build_context_menu(self) -> None:
        self._ctx_menu = tk.Menu(self, tearoff=False)

    # ------------------------------------------------------------------ #
    # State Sync & Refresh
    # ------------------------------------------------------------------ #
    def apply_snapshot(self, snapshot: HealthSnapshot) -> None:
        prev_host = self._saved_public_host
        prev_profile = self._saved_profile_name
        self._snapshot = snapshot

        new_host = snapshot.settings.public_host
        new_profile = (
            getattr(snapshot.settings, "profile_name", DEFAULT_PROFILE_NAME)
            or DEFAULT_PROFILE_NAME
        )

        if not self._hydrated_settings:
            self._hydrated_settings = True
            self._saved_public_host = new_host
            self._saved_profile_name = new_profile
            self._var_public_host.set(new_host)
            self._var_profile_name.set(new_profile)
        else:
            if self._var_public_host.get() == prev_host and new_host != prev_host:
                self._var_public_host.set(new_host)
            self._saved_public_host = new_host

            if self._var_profile_name.get() == prev_profile and new_profile != prev_profile:
                self._var_profile_name.set(new_profile)
            self._saved_profile_name = new_profile

        active_cfg = snapshot.applied_config or ServerNetworkConfig()
        self._lbl_ip_hint.configure(
            text=(
                f"静态保留池：{active_cfg.static_range_text}  ·  "
                f"动态分配池（留空固定 IP 自动分配）：{active_cfg.dynamic_range_text}"
            )
        )
        self.refresh_distribution_banner()
        self.update_interactive_states()

    def refresh_distribution_banner(self) -> None:
        snap = self._snapshot
        if snap is None:
            return

        iroute_flag = getattr(DriftFlag, "IROUTE_UNAPPLIED", None)
        if iroute_flag is not None and iroute_flag in snap.drift_flags:
            self._iroute_banner.grid()
        else:
            self._iroute_banner.grid_remove()

        draft_cfg, has_unapplied_draft = self._get_network_draft_state()
        is_deployed = (
            snap.applied_config is not None
            and DriftFlag.UNCONFIGURED not in snap.drift_flags
            and DriftFlag.PKI_MISSING not in snap.drift_flags
        )
        pki_ok = (
            snap.cert.present
            and snap.cert.valid
            and DriftFlag.PKI_MISMATCH not in snap.drift_flags
        )

        if not snap.is_admin and "管理员" in snap.cert.detail:
            self._lbl_server_summary.configure(
                text="数据目录已启用管理员访问保护；请点击右上角“以管理员身份重新启动”查看证书、管理账号并导出客户端配置。",
                style="Warn.TLabel",
            )
            self._btn_goto_deploy.grid_remove()
            self.update_interactive_states()
            return

        if not is_deployed or snap.applied_config is None:
            self._lbl_server_summary.configure(
                text="当前服务端尚未完成初始化部署，请先完成证书初始化与网络配置应用。",
                style="Warn.TLabel",
            )
            self._btn_goto_deploy.configure(text="前往完成服务部署")
            self._btn_goto_deploy.grid()
        elif not pki_ok:
            self._lbl_server_summary.configure(
                text="检测到 PKI 证书缺失或公私钥不匹配，请先前往“服务部署与证书”修复。",
                style="Danger.TLabel",
            )
            self._btn_goto_deploy.configure(text="前往修复证书")
            self._btn_goto_deploy.grid()
        elif has_unapplied_draft or draft_cfg is None:
            cfg = snap.applied_config
            self._lbl_server_summary.configure(
                text=(
                    f"当前生效服务端：{cfg.proto.upper()} {cfg.port} · 网段 {cfg.subnet}"
                    "  —  “服务部署与证书”页有未应用的更改，请先应用或还原草稿后再导出配置。"
                ),
                style="Warn.TLabel",
            )
            self._btn_goto_deploy.configure(text="前往应用或还原")
            self._btn_goto_deploy.grid()
        else:
            cfg = snap.applied_config
            self._lbl_server_summary.configure(
                text=f"当前生效服务端：{cfg.proto.upper()} {cfg.port} · 网段 {cfg.subnet}",
                style="Muted.TLabel",
            )
            self._btn_goto_deploy.grid_remove()

        self.update_interactive_states()

    def reload_accounts(self, *, quiet: bool = False) -> None:
        try:
            accounts = self._services.list_accounts()
        except OvpnManagerError as exc:
            self._set_status(f"账号表读取失败：{exc}")
            if not quiet:
                messagebox.showerror("读取账号表失败", str(exc), parent=self)
            return
        except Exception as exc:  # noqa: BLE001
            self._set_status(f"账号表读取异常：{exc}")
            if not quiet:
                messagebox.showerror("读取账号表异常", str(exc), parent=self)
            return

        self._accounts = list(accounts)
        self._accounts_by_name = {a.username: a for a in self._accounts}

        total = len(self._accounts)
        disabled_count = sum(1 for a in self._accounts if not a.enabled)
        expired_count = sum(1 for a in self._accounts if a.enabled and a.is_expired())
        active_enabled = total - disabled_count - expired_count

        if expired_count > 0:
            self._badge_stats.set_badge(
                f"共 {total} 个 · 启用 {active_enabled} · 已过期 {expired_count} · 禁用 {disabled_count}",
                "warn",
            )
        else:
            self._badge_stats.set_badge(
                f"共 {total} 个 · 启用 {active_enabled} · 禁用 {disabled_count}",
                "neutral",
            )

        if self._editing_username and self._editing_username not in self._accounts_by_name:
            self.exit_edit_mode(clear_selection=False)

        self._apply_table_filter()
        if self._services.accounts_permission_denied:
            self._set_status(
                "数据目录受管理员权限保护，请点击右上角“以管理员身份重新启动”查看与管理账号"
            )
        elif not quiet:
            self._set_status(f"账号列表已刷新（共 {total} 个）")

    def _apply_table_filter(self) -> None:
        keyword = self._var_search.get().strip().lower()
        rows: list[TableRow] = []
        for acc in self._accounts:
            if not acc.enabled:
                status_text = "禁用"
                tags: tuple[str, ...] = ("disabled",)
            elif acc.is_expired():
                status_text = "已过期"
                tags = ("expired",)
            else:
                status_text = "启用"
                tags = ()

            ip_text = acc.fixed_ip if acc.fixed_ip else "自动分配"
            policy_text = _format_account_policy(acc)

            if keyword:
                haystack = (
                    f"{acc.username} {status_text} {ip_text} "
                    f"{acc.expires_at} {' '.join(acc.iroutes)} {policy_text}"
                ).lower()
                if keyword not in haystack:
                    continue

            rows.append(
                TableRow(
                    iid=acc.username,
                    values=(acc.username, status_text, ip_text, policy_text),
                    sort_keys={
                        "fixed_ip": acc.fixed_ip,
                        "policy": f"{acc.expires_at or '9999-99-99'}|{','.join(acc.iroutes)}",
                    },
                    tags=tags,
                )
            )

        if keyword and not rows and self._accounts:
            self.table.set_empty_message("未找到匹配的账号", "请调整搜索关键词或清空过滤条件")
        elif self._services.accounts_permission_denied and not rows:
            self.table.set_empty_message(
                "数据目录已启用管理员访问保护",
                "当前为普通权限，请点击右上角“以管理员身份重新启动”查看与管理 VPN 账号",
            )
        else:
            self.table.set_empty_message(
                "尚未创建任何 VPN 账号",
                "请在上方“新建账号”面板填写用户名与强密码后点击“创建账号”",
            )
        self.table.set_rows(rows, preserve_selection=True)
        self.update_interactive_states()

    def _can_export_profiles(self) -> bool:
        snap = self._snapshot
        if snap is None or self._runner.is_busy:
            return False
        draft_cfg, has_unapplied_draft = self._get_network_draft_state()
        is_deployed = (
            snap.applied_config is not None
            and DriftFlag.UNCONFIGURED not in snap.drift_flags
            and DriftFlag.PKI_MISSING not in snap.drift_flags
        )
        pki_ok = (
            snap.cert.present
            and snap.cert.valid
            and DriftFlag.PKI_MISMATCH not in snap.drift_flags
        )
        return is_deployed and pki_ok and not has_unapplied_draft and draft_cfg is not None

    def update_interactive_states(self) -> None:
        busy = self._runner.is_busy
        can_export = self._can_export_profiles()

        self.btn_save_host.configure(state=tk.DISABLED if busy else tk.NORMAL)
        self.btn_export_emp.configure(state=tk.NORMAL if can_export else tk.DISABLED)
        self.btn_submit_account.configure(state=tk.DISABLED if busy else tk.NORMAL)
        self.btn_gen_pw.configure(state=tk.DISABLED if busy else tk.NORMAL)
        self.btn_copy_cred.configure(state=tk.DISABLED if busy else tk.NORMAL)
        self.btn_refresh_accounts.configure(state=tk.DISABLED if busy else tk.NORMAL)

        sel_name = self.table.selected_iid()
        sel_acc = self._accounts_by_name.get(sel_name) if sel_name else None

        if busy or sel_acc is None:
            self.btn_enable.configure(state=tk.DISABLED)
            self.btn_disable.configure(state=tk.DISABLED)
            self.btn_clear_ip.configure(state=tk.DISABLED)
            self.btn_export_node.configure(state=tk.DISABLED)
            self.btn_delete.configure(state=tk.DISABLED)
            return

        self.btn_enable.configure(state=tk.NORMAL if not sel_acc.enabled else tk.DISABLED)
        self.btn_disable.configure(state=tk.NORMAL if sel_acc.enabled else tk.DISABLED)
        self.btn_clear_ip.configure(state=tk.NORMAL if bool(sel_acc.fixed_ip) else tk.DISABLED)
        self.btn_export_node.configure(
            state=tk.NORMAL if (sel_acc.enabled and can_export) else tk.DISABLED
        )
        self.btn_delete.configure(state=tk.NORMAL)

    def _notify_accounts_mutated(self) -> None:
        if self._on_accounts_mutated is not None:
            self._on_accounts_mutated()

    # ------------------------------------------------------------------ #
    # Dual-Mode Form Switching
    # ------------------------------------------------------------------ #
    def enter_edit_mode(self, acc: Account) -> None:
        self._editing_username = acc.username
        self._form_card.configure(text=f"编辑账号：{acc.username}")

        self.ent_username.configure(state=tk.NORMAL)
        self._var_username.set(acc.username)
        self.ent_username.configure(state="readonly")

        self.btn_cancel_edit.grid()
        self._pw_ctrl.set_placeholder("留空则保持原密码不变")
        self._pw_ctrl.set_password("")
        self._var_fixed_ip.set(acc.fixed_ip)
        self._exp_ctrl.set_value(acc.expires_at)
        self._iroutes_ctrl.set_value(", ".join(acc.iroutes))
        self.btn_submit_account.configure(text="保存修改")
        self._clear_form_error()

    def exit_edit_mode(self, *, clear_selection: bool = True) -> None:
        self._editing_username = None
        self._form_card.configure(text="新建账号")

        self.ent_username.configure(state=tk.NORMAL)
        self._var_username.set("")
        self.btn_cancel_edit.grid_remove()

        self._pw_ctrl.set_placeholder("")
        self._pw_ctrl.set_password("")
        self._var_fixed_ip.set("")
        self._exp_ctrl.set_value("")
        self._iroutes_ctrl.set_value("")
        self.btn_submit_account.configure(text="创建账号")
        self._clear_form_error()

        if clear_selection:
            self.table.clear_selection()
        self.update_interactive_states()

    def _on_table_select(self, iid: str | None) -> None:
        if iid is not None and iid in self._accounts_by_name:
            self.enter_edit_mode(self._accounts_by_name[iid])
        self.update_interactive_states()

    # ------------------------------------------------------------------ #
    # Actions: Public Host, Profile Name & Profile Exports
    # ------------------------------------------------------------------ #
    def _validate_host_input(self) -> str | None:
        raw = self._var_public_host.get().strip()
        if not raw:
            self._show_host_error(
                "请先填写客户端连接地址（公网 IP 或域名）。", field="public_host"
            )
            return None
        try:
            host = validate_public_host(raw)
        except ValidationError as exc:
            self._show_host_error(str(exc), field="public_host")
            return None
        self._var_public_host.set(host)
        self._clear_host_error()
        return host

    def _validate_client_settings_inputs(self) -> tuple[str, str] | None:
        raw_host = self._var_public_host.get().strip()
        if not raw_host:
            self._show_host_error(
                "请先填写客户端连接地址（公网 IP 或域名）。", field="public_host"
            )
            return None
        try:
            host = validate_public_host(raw_host)
        except ValidationError as exc:
            self._show_host_error(str(exc), field="public_host")
            return None

        raw_profile = self._var_profile_name.get().strip()
        if not raw_profile:
            self._show_host_error(
                f"请填写客户端配置名称（如 {DEFAULT_PROFILE_NAME}）。",
                field="profile_name",
            )
            return None
        try:
            profile_name = validate_profile_name(raw_profile)
        except ValidationError as exc:
            self._show_host_error(str(exc), field="profile_name")
            return None

        self._var_public_host.set(host)
        self._var_profile_name.set(profile_name)
        self._clear_host_error()
        return (host, profile_name)

    def save_client_settings(self) -> None:
        if self._runner.is_busy:
            return
        validated = self._validate_client_settings_inputs()
        if validated is None:
            return
        host, profile_name = validated

        def _work() -> GuiSettings:
            return self._services.save_client_settings(host, profile_name)

        def _done(settings: GuiSettings) -> None:
            self._saved_public_host = settings.public_host
            self._saved_profile_name = getattr(
                settings, "profile_name", profile_name
            )
            self._set_status(
                f"客户端分发设置已保存：{settings.public_host}（配置名称：{self._saved_profile_name}）"
            )

        def _err(exc: Exception) -> None:
            if isinstance(exc, ValidationError):
                self._show_host_error(str(exc), field=exc.field)
                return
            self._set_status(f"保存设置失败：{exc}")
            messagebox.showerror("保存设置失败", str(exc), parent=self)

        self._runner.run_exclusive("保存客户端分发设置", _work, _done, _err)

    def save_public_host(self) -> None:
        self.save_client_settings()

    def export_employee_profile(self) -> None:
        if self._runner.is_busy:
            return
        validated = self._validate_client_settings_inputs()
        if validated is None:
            return
        host, profile_name = validated

        draft_cfg, has_unapplied = self._get_network_draft_state()
        if has_unapplied or draft_cfg is None:
            messagebox.showwarning(
                "存在未应用的更改",
                "“服务部署与证书”页存在未应用的网络配置更改，请先应用或还原后再导出客户端配置。",
                parent=self,
            )
            return

        data_dir_ok = False
        if self._snapshot is not None:
            try:
                data_dir_ok = self._snapshot.paths.data_dir.is_dir()
            except OSError:
                data_dir_ok = False
        initial_dir = (
            str(self._snapshot.paths.data_dir)
            if self._snapshot and data_dir_ok
            else str(Path.home())
        )
        dest = filedialog.asksaveasfilename(
            parent=self,
            title="导出员工通用配置文件",
            initialdir=initial_dir,
            initialfile=f"{profile_name}.ovpn",
            defaultextension=".ovpn",
            filetypes=[("OpenVPN 配置文件", "*.ovpn"), ("所有文件", "*.*")],
        )
        if not dest:
            return
        dest_path = Path(dest)

        def _work() -> None:
            self._services.export_employee_profile(
                host,
                draft_cfg,
                dest_path,
                profile_name=profile_name,
            )

        def _done(_: None) -> None:
            self._saved_public_host = host
            self._saved_profile_name = profile_name
            self._set_status(f"员工通用配置文件已导出：{dest_path}")

        def _err(exc: Exception) -> None:
            self._set_status(f"导出配置失败：{exc}")
            messagebox.showerror("导出客户端配置失败", str(exc), parent=self)

        self._runner.run_exclusive("导出员工通用配置", _work, _done, _err)

    def export_selected_node_bundle(self) -> None:
        if self._runner.is_busy:
            return
        sel_name = self.table.selected_iid()
        acc = self._accounts_by_name.get(sel_name) if sel_name else None
        if acc is None:
            return
        if not acc.enabled:
            self._set_status(f"账号 [{acc.username}] 已禁用，启用后方可导出节点接入包")
            return

        host = self._validate_host_input()
        if host is None:
            return

        draft_cfg, has_unapplied = self._get_network_draft_state()
        if has_unapplied or draft_cfg is None:
            messagebox.showwarning(
                "存在未应用的更改",
                "“服务部署与证书”页存在未应用的网络配置更改，请先应用或还原后再导出节点接入包。",
                parent=self,
            )
            return

        password = ask_node_export_password(
            self,
            self._scaler,
            username=acc.username,
            fixed_ip=acc.fixed_ip,
        )
        if password is None:
            return

        dest = filedialog.asksaveasfilename(
            parent=self,
            title="保存节点接入包",
            initialdir=str(Path.home()),
            initialfile=f"{acc.username}-vpn-node.zip",
            defaultextension=".zip",
            filetypes=[("ZIP 压缩包", "*.zip")],
        )
        if not dest:
            return
        dest_zip = Path(dest)
        username = acc.username

        def _work() -> None:
            self._services.export_node_bundle(username, password, host, draft_cfg, dest_zip)

        def _done(_: None) -> None:
            self._saved_public_host = host
            self._set_status(f"节点 [{username}] 接入包已导出：{dest_zip}")

        def _err(exc: Exception) -> None:
            self._set_status(f"导出节点接入包失败：{exc}")
            messagebox.showerror("导出节点接入包失败", str(exc), parent=self)

        self._runner.run_exclusive("导出节点接入包", _work, _done, _err)

    # ------------------------------------------------------------------ #
    # Actions: Account CRUD & Password Utilities
    # ------------------------------------------------------------------ #
    def _on_generate_password(self) -> None:
        pw = generate_strong_password(20)
        self._var_show_pw.set(True)
        self._pw_ctrl.set_show_plain(True)
        self._pw_ctrl.set_password(pw)
        self._clear_form_error()
        self._set_status("已生成 20 位随机强密码，可点击“复制账密”复制后分发")

    def _on_copy_credentials(self) -> None:
        username = (
            self._editing_username
            if self._editing_username is not None
            else self._var_username.get().strip()
        )
        pw = self._pw_ctrl.get_password()
        if not username:
            self._show_form_error("请先填写用户名后再复制账密。", field="username")
            return
        if not pw:
            self._show_form_error(
                "请先输入或点击“随机强密码”生成密码后再复制。", field="password"
            )
            return
        payload = f"账号：{username}\n密码：{pw}"
        self.clipboard_clear()
        self.clipboard_append(payload)
        self.update_idletasks()
        self._set_status(f"已将 [{username}] 的账号与密码复制至剪贴板")

    def _active_subnet(self) -> IPv4Network:
        if self._snapshot is not None and self._snapshot.applied_config is not None:
            return self._snapshot.applied_config.subnet
        return ServerNetworkConfig().subnet

    def _active_push_routes(self) -> tuple[IPv4Network, ...]:
        if self._snapshot is not None and self._snapshot.applied_config is not None:
            return self._snapshot.applied_config.push_routes
        return ()

    def submit_account_form(self) -> None:
        if self._runner.is_busy:
            return
        self._clear_form_error()

        is_edit = self._editing_username is not None
        raw_username = self._editing_username if is_edit else self._var_username.get()
        raw_password = self._pw_ctrl.get_password()
        raw_ip = self._var_fixed_ip.get().strip()
        raw_expires = self._exp_ctrl.get_value().strip()
        raw_iroutes = self._iroutes_ctrl.get_value().strip()

        if not raw_username:
            self._show_form_error("请输入用户名。", field="username")
            return

        try:
            username = validate_username(raw_username)
        except ValidationError as exc:
            self._show_form_error(str(exc), field="username")
            return

        if not is_edit and any(a.username.lower() == username.lower() for a in self._accounts):
            self._show_form_error(
                f"账号 [{username}] 已存在；如需修改密码或策略，请在下方列表中点击该账号。",
                field="username",
            )
            return

        if not is_edit and not raw_password:
            self._show_form_error("新建账号必须填写密码（至少 12 位）。", field="password")
            return

        if raw_password:
            try:
                validate_password_strength(raw_password)
            except ValidationError as exc:
                self._show_form_error(str(exc), field="password")
                return

        subnet = self._active_subnet()
        try:
            fixed_ip = validate_fixed_ip(raw_ip, username, subnet, self._accounts)
        except ValidationError as exc:
            self._show_form_error(str(exc), field="fixed_ip")
            return

        try:
            expires_at = validate_expires_at(raw_expires)
        except ValidationError as exc:
            self._show_form_error(str(exc), field="expires_at")
            return

        try:
            iroutes = validate_iroutes(
                raw_iroutes,
                username=username,
                vpn_subnet=subnet,
                push_routes=self._active_push_routes(),
                existing_accounts=self._accounts,
            )
        except ValidationError as exc:
            self._show_form_error(str(exc), field="iroutes")
            return

        if is_edit:
            new_pw: str | None = raw_password if raw_password else None

            def _work_update() -> tuple[Account, MutationResult]:
                return self._services.update_account(
                    username,
                    new_pw,
                    fixed_ip,
                    expires_at=expires_at,
                    iroutes=iroutes,
                )

            def _done_update(res: tuple[Account, MutationResult]) -> None:
                acc, mut = res
                self._pw_ctrl.set_password("")
                self.reload_accounts(quiet=True)
                self.enter_edit_mode(acc)
                self._notify_accounts_mutated()
                self._set_status(f"账号 [{acc.username}] 修改已保存")
                if mut.warning:
                    self._set_status(f"账号 [{acc.username}] 已保存（告警：{mut.warning}）")
                    messagebox.showwarning("在线会话处理提示", mut.warning, parent=self)

            def _err_update(exc: Exception) -> None:
                if isinstance(exc, ValidationError):
                    self._show_form_error(str(exc), field=exc.field)
                else:
                    self._set_status(f"保存修改失败：{exc}")
                    messagebox.showerror("保存账号失败", str(exc), parent=self)

            self._runner.run_exclusive("保存账号修改", _work_update, _done_update, _err_update)
        else:

            def _work_create() -> Account:
                return self._services.create_account(
                    username,
                    raw_password,
                    fixed_ip,
                    expires_at=expires_at,
                    iroutes=iroutes,
                )

            def _done_create(acc: Account) -> None:
                self.exit_edit_mode(clear_selection=True)
                self.reload_accounts(quiet=True)
                self._notify_accounts_mutated()
                self.ent_username.focus_set()
                self._set_status(f"已创建账号：{acc.username}")

            def _err_create(exc: Exception) -> None:
                if isinstance(exc, ValidationError):
                    self._show_form_error(str(exc), field=exc.field)
                else:
                    self._set_status(f"创建账号失败：{exc}")
                    messagebox.showerror("创建账号失败", str(exc), parent=self)

            self._runner.run_exclusive("创建账号", _work_create, _done_create, _err_create)

    def _toggle_selected_enabled(self, enabled: bool) -> None:
        if self._runner.is_busy:
            return
        sel_name = self.table.selected_iid()
        acc = self._accounts_by_name.get(sel_name) if sel_name else None
        if acc is None or acc.enabled == enabled:
            return

        if not enabled:
            confirmed = messagebox.askyesno(
                "确认禁用账号",
                f"确定禁用账号 [{acc.username}] 并立即断开其在线会话吗？",
                icon="warning",
                default=messagebox.NO,
                parent=self,
            )
            if not confirmed:
                return

        username = acc.username
        action_word = "启用" if enabled else "禁用"

        def _work() -> MutationResult:
            return self._services.set_account_enabled(username, enabled)

        def _done(mut: MutationResult) -> None:
            self.reload_accounts(quiet=True)
            self._notify_accounts_mutated()
            self._set_status(f"账号 [{username}] 已{action_word}")
            if mut.warning:
                self._set_status(f"账号 [{username}] 已{action_word}（告警：{mut.warning}）")
                messagebox.showwarning("在线会话下线告警", mut.warning, parent=self)

        def _err(exc: Exception) -> None:
            self._set_status(f"{action_word}账号失败：{exc}")
            messagebox.showerror(f"{action_word}失败", str(exc), parent=self)

        self._runner.run_exclusive(f"{action_word}账号", _work, _done, _err)

    def _clear_selected_ip(self) -> None:
        if self._runner.is_busy:
            return
        sel_name = self.table.selected_iid()
        acc = self._accounts_by_name.get(sel_name) if sel_name else None
        if acc is None or not acc.fixed_ip:
            return

        username = acc.username

        def _work() -> Account:
            return self._services.clear_account_fixed_ip(username)

        def _done(updated: Account) -> None:
            self.reload_accounts(quiet=True)
            if self._editing_username == updated.username:
                self._var_fixed_ip.set("")
            self._notify_accounts_mutated()
            self._set_status(f"已清除 [{updated.username}] 的固定 IP，下次连接起自动分配")

        def _err(exc: Exception) -> None:
            self._set_status(f"清除固定 IP 失败：{exc}")
            messagebox.showerror("清除固定 IP 失败", str(exc), parent=self)

        self._runner.run_exclusive("清除固定 IP", _work, _done, _err)

    def delete_selected_account(self) -> None:
        if self._runner.is_busy:
            return
        sel_name = self.table.selected_iid()
        acc = self._accounts_by_name.get(sel_name) if sel_name else None
        if acc is None:
            return

        confirmed = messagebox.askyesno(
            "确认永久删除",
            f"确定永久删除账号 [{acc.username}] 及其固定 IP / 子网路由配置吗？\n\n若该账号当前在线将尝试强制下线，此操作不可恢复。",
            icon="warning",
            default=messagebox.NO,
            parent=self,
        )
        if not confirmed:
            return

        username = acc.username

        def _work() -> MutationResult:
            return self._services.delete_account(username)

        def _done(mut: MutationResult) -> None:
            if self._editing_username == username:
                self.exit_edit_mode(clear_selection=True)
            self.reload_accounts(quiet=True)
            self._notify_accounts_mutated()
            self._set_status(f"账号 [{username}] 已永久删除")
            if mut.warning:
                messagebox.showwarning("在线会话下线告警", mut.warning, parent=self)

        def _err(exc: Exception) -> None:
            self._set_status(f"删除账号失败：{exc}")
            messagebox.showerror("删除账号失败", str(exc), parent=self)

        self._runner.run_exclusive("删除账号", _work, _done, _err)

    # ------------------------------------------------------------------ #
    # Context Menu & Error Helpers
    # ------------------------------------------------------------------ #
    def _on_table_right_click(self, iid: str, event: tk.Event) -> None:  # type: ignore[type-arg]
        acc = self._accounts_by_name.get(iid)
        if acc is None:
            return

        self._ctx_menu.delete(0, tk.END)
        self._ctx_menu.add_command(
            label=f"复制用户名（{acc.username}）",
            command=lambda: self._copy_text(acc.username, f"已复制用户名：{acc.username}"),
        )
        if acc.fixed_ip:
            self._ctx_menu.add_command(
                label=f"复制固定 IP（{acc.fixed_ip}）",
                command=lambda: self._copy_text(
                    acc.fixed_ip, f"已复制固定 IP：{acc.fixed_ip}"
                ),
            )
        if acc.iroutes:
            iroute_str = ", ".join(acc.iroutes)
            self._ctx_menu.add_command(
                label=f"复制子网路由（{iroute_str}）",
                command=lambda: self._copy_text(
                    iroute_str, f"已复制子网路由：{iroute_str}"
                ),
            )
        self._ctx_menu.add_separator()

        busy = self._runner.is_busy
        if acc.enabled:
            self._ctx_menu.add_command(
                label="禁用并下线",
                state=tk.DISABLED if busy else tk.NORMAL,
                command=lambda: self._toggle_selected_enabled(False),
            )
        else:
            self._ctx_menu.add_command(
                label="启用账号",
                state=tk.DISABLED if busy else tk.NORMAL,
                command=lambda: self._toggle_selected_enabled(True),
            )

        self._ctx_menu.add_command(
            label="导出节点接入包…",
            state=tk.NORMAL if (acc.enabled and self._can_export_profiles()) else tk.DISABLED,
            command=self.export_selected_node_bundle,
        )
        if acc.fixed_ip:
            self._ctx_menu.add_command(
                label="清除固定 IP",
                state=tk.DISABLED if busy else tk.NORMAL,
                command=self._clear_selected_ip,
            )
        self._ctx_menu.add_separator()
        self._ctx_menu.add_command(
            label="删除账号",
            state=tk.DISABLED if busy else tk.NORMAL,
            command=self.delete_selected_account,
        )
        self._ctx_menu.tk_popup(event.x_root, event.y_root)

    def _copy_text(self, text: str, status_msg: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update_idletasks()
        self._set_status(status_msg)

    def _show_host_error(self, message: str, *, field: str = "public_host") -> None:
        self._var_host_error.set(message)
        self._lbl_host_error.grid()
        self.ent_public_host.configure(style="TEntry")
        self.ent_profile_name.configure(style="TEntry")
        if field == "profile_name":
            self.ent_profile_name.configure(style="Invalid.TEntry")
            self.ent_profile_name.focus_set()
        else:
            self.ent_public_host.configure(style="Invalid.TEntry")
            self.ent_public_host.focus_set()

    def _clear_host_error(self, _event: tk.Event | None = None) -> None:  # type: ignore[type-arg]
        if self._var_host_error.get():
            self._var_host_error.set("")
            self._lbl_host_error.grid_remove()
            self.ent_public_host.configure(style="TEntry")
            self.ent_profile_name.configure(style="TEntry")

    def _show_form_error(self, message: str, *, field: str = "") -> None:
        self._var_form_error.set(message)
        self._lbl_form_error.grid()

        self.ent_username.configure(style="TEntry")
        self._pw_ctrl.set_invalid(False)
        self.ent_fixed_ip.configure(style="TEntry")
        self._exp_ctrl.set_invalid(False)
        self._iroutes_ctrl.set_invalid(False)

        if field == "username" and self._editing_username is None:
            self.ent_username.configure(style="Invalid.TEntry")
            self.ent_username.focus_set()
        elif field == "password":
            self._pw_ctrl.set_invalid(True)
            self.ent_password.focus_set()
        elif field == "fixed_ip":
            self.ent_fixed_ip.configure(style="Invalid.TEntry")
            self.ent_fixed_ip.focus_set()
        elif field == "expires_at":
            self._exp_ctrl.set_invalid(True)
            self.ent_expires_at.focus_set()
        elif field == "iroutes":
            self._iroutes_ctrl.set_invalid(True)
            self.ent_iroutes.focus_set()

    def _clear_form_error(self, _event: tk.Event | None = None) -> None:  # type: ignore[type-arg]
        if self._var_form_error.get():
            self._var_form_error.set("")
            self._lbl_form_error.grid_remove()
            self.ent_username.configure(style="TEntry")
            self._pw_ctrl.set_invalid(False)
            self.ent_fixed_ip.configure(style="TEntry")
            self._exp_ctrl.set_invalid(False)
            self._iroutes_ctrl.set_invalid(False)
