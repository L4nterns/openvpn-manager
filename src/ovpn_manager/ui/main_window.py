"""Main desktop window: global service header, runtime health strip, 3-tab workbench, and persistent status bar."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk

from ovpn_manager import APP_NAME, APP_VERSION
from ovpn_manager.app.services import AppServices
from ovpn_manager.domain.models import DriftFlag, HealthSnapshot, ServiceState
from ovpn_manager.ui.tab_accounts import AccountsTab
from ovpn_manager.ui.tab_deploy import DeployTab
from ovpn_manager.ui.tab_monitor import MonitorTab
from ovpn_manager.ui.task_runner import UiTaskRunner
from ovpn_manager.ui.theme import DpiScaler, apply_theme
from ovpn_manager.ui.widgets import Badge


class MainWindow(tk.Tk):
    """High-DPI Windows console root window with guaranteed visible bottom status bar."""

    def __init__(
        self,
        services: AppServices,
        *,
        override_scale: float | None = None,
        auto_poll: bool = True,
    ) -> None:
        super().__init__()
        self._services = services
        self._auto_poll = auto_poll
        self._closing = False
        self._health_after_id: str | None = None
        self._snapshot: HealthSnapshot | None = None

        self.title(APP_NAME)
        self.scaler = DpiScaler(self, override_scale=override_scale)
        self.metrics = apply_theme(self, self.scaler)
        self.scaler.apply_window_geometry(
            self,
            logical_w=1120,
            logical_h=780,
            min_logical_w=960,
            min_logical_h=640,
        )

        self.runner = UiTaskRunner(self, on_busy_change=self._on_busy_change)

        # Strict 3-row root grid: Row 0 Header (weight=0), Row 1 Notebook (weight=1), Row 2 Status (weight=0)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=0)
        self.rowconfigure(1, weight=1)
        self.rowconfigure(2, weight=0)

        self._build_header_and_health_bar()
        self._build_notebook()
        self._build_status_bar()
        self._bind_shortcuts()

        self.protocol("WM_DELETE_WINDOW", self._on_close)

        # Initial synchronous state hydration for deterministic first paint
        initial_snap = self._services.inspect_health()
        self._apply_snapshot(initial_snap, initial=True)
        self.tab_accounts.reload_accounts(quiet=True)

        if DriftFlag.UNCONFIGURED not in initial_snap.drift_flags:
            self.notebook.select(0)
        else:
            self.notebook.select(2)

        if self._auto_poll:
            self._schedule_health_poll()

    # ------------------------------------------------------------------ #
    # UI Construction
    # ------------------------------------------------------------------ #
    def _build_header_and_health_bar(self) -> None:
        px = self.scaler.px
        header_wrap = ttk.Frame(self, padding=self.scaler.pad(14, 10, 14, 6))
        header_wrap.grid(row=0, column=0, sticky="ew")
        header_wrap.columnconfigure(0, weight=1)

        # Row 0: App Title + Version Badge on Left, Service Controls on Right
        top_row = ttk.Frame(header_wrap)
        top_row.grid(row=0, column=0, sticky="ew")
        top_row.columnconfigure(0, weight=1)

        title_cluster = ttk.Frame(top_row)
        title_cluster.grid(row=0, column=0, sticky="w")

        ttk.Label(title_cluster, text=APP_NAME, style="Title.TLabel").pack(side=tk.LEFT)
        Badge(
            title_cluster,
            self.scaler,
            f"v{APP_VERSION}",
            "neutral",
            bold=False,
        ).pack(side=tk.LEFT, padx=(px(10), 0), pady=(px(2), 0))

        svc_cluster = ttk.Frame(top_row)
        svc_cluster.grid(row=0, column=1, sticky="e")

        self.btn_start_svc = ttk.Button(
            svc_cluster,
            text="启动服务",
            command=lambda: self._run_service_action("start"),
        )
        self.btn_start_svc.pack(side=tk.LEFT, padx=(0, px(6)))

        self.btn_restart_svc = ttk.Button(
            svc_cluster,
            text="重启服务",
            command=lambda: self._run_service_action("restart"),
        )
        self.btn_restart_svc.pack(side=tk.LEFT, padx=(0, px(6)))

        self.btn_stop_svc = ttk.Button(
            svc_cluster,
            text="停止服务",
            style="Danger.TButton",
            command=lambda: self._run_service_action("stop"),
        )
        self.btn_stop_svc.pack(side=tk.LEFT)

        # Row 1: Runtime Health Strip with independent neutral '·' separators
        health_row = ttk.Frame(header_wrap)
        health_row.grid(row=1, column=0, sticky="ew", pady=(px(6), 0))
        health_row.columnconfigure(0, weight=1)

        indicators = ttk.Frame(health_row)
        indicators.grid(row=0, column=0, sticky="w")

        self.lbl_svc = ttk.Label(indicators, text="服务：检测中…")
        self.lbl_svc.pack(side=tk.LEFT)

        ttk.Label(indicators, text="  ·  ", style="Sep.TLabel").pack(side=tk.LEFT)
        self.lbl_port = ttk.Label(indicators, text="监听：检测中…")
        self.lbl_port.pack(side=tk.LEFT)

        ttk.Label(indicators, text="  ·  ", style="Sep.TLabel").pack(side=tk.LEFT)
        self.lbl_mgmt = ttk.Label(indicators, text="管理接口：检测中…")
        self.lbl_mgmt.pack(side=tk.LEFT)

        ttk.Label(indicators, text="  ·  ", style="Sep.TLabel").pack(side=tk.LEFT)
        self.lbl_cert = ttk.Label(indicators, text="证书：检测中…")
        self.lbl_cert.pack(side=tk.LEFT)

        # Non-admin elevation prompt: strictly left reason -> right action button
        self._admin_box = ttk.Frame(health_row)
        self._admin_box.grid(row=0, column=1, sticky="e")

        self.lbl_admin_reason = ttk.Label(
            self._admin_box,
            text="当前为普通权限（服务控制与配置部署需管理员）",
            style="Warn.TLabel",
        )
        self.lbl_admin_reason.grid(row=0, column=0, sticky="e")

        self.btn_elevate = ttk.Button(
            self._admin_box,
            text="以管理员身份重新启动",
            style="Compact.TButton",
            command=self._on_request_admin_relaunch,
        )
        self.btn_elevate.grid(row=0, column=1, padx=(px(8), 0), sticky="e")
        self._admin_box.grid_remove()

    def _build_notebook(self) -> None:
        px = self.scaler.px
        self.notebook = ttk.Notebook(self)
        self.notebook.grid(
            row=1,
            column=0,
            sticky="nsew",
            padx=px(12),
            pady=(px(2), px(4)),
        )

        # Instantiate DeployTab and AccountsTab with clean cross-tab callbacks
        self.tab_deploy = DeployTab(
            self.notebook,
            services=self._services,
            scaler=self.scaler,
            surface_bg=self.metrics.surface_bg,
            runner=self.runner,
            set_status=self.set_status,
            on_snapshot_updated=lambda snap: self._apply_snapshot(snap, initial=False),
            on_refresh_requested=lambda: self.refresh_health_async(user_initiated=True),
            on_draft_changed=self._on_deploy_draft_changed,
            on_accounts_changed=lambda: self.tab_accounts.reload_accounts(quiet=True),
        )
        self.tab_accounts = AccountsTab(
            self.notebook,
            services=self._services,
            scaler=self.scaler,
            runner=self.runner,
            set_status=self.set_status,
            navigate_to_deploy=lambda: self.notebook.select(2),
            get_network_draft_state=self.tab_deploy.get_draft_state,
            on_accounts_mutated=self._on_accounts_mutated,
        )
        self.tab_monitor = MonitorTab(
            self.notebook,
            services=self._services,
            scaler=self.scaler,
            runner=self.runner,
            set_status=self.set_status,
        )

        # Exact clean titles without numeric prefixes or space padding hacks
        self.notebook.add(self.tab_accounts, text="账号与客户端分发")
        self.notebook.add(self.tab_monitor, text="在线监控与日志")
        self.notebook.add(self.tab_deploy, text="服务部署与证书")

        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed, add="+")

    def _build_status_bar(self) -> None:
        px = self.scaler.px
        status_wrap = ttk.Frame(self)
        status_wrap.grid(row=2, column=0, sticky="ew")
        status_wrap.columnconfigure(0, weight=1)

        ttk.Separator(status_wrap, orient=tk.HORIZONTAL).grid(row=0, column=0, sticky="ew")

        bar = ttk.Frame(status_wrap, padding=self.scaler.pad(14, 5, 14, 6))
        bar.grid(row=1, column=0, sticky="ew")
        bar.columnconfigure(0, weight=1)
        bar.rowconfigure(0, minsize=px(20))

        self._var_status = tk.StringVar(value="就绪")
        self.lbl_status = ttk.Label(bar, textvariable=self._var_status, anchor="w")
        self.lbl_status.grid(row=0, column=0, sticky="ew")

        self.progressbar = ttk.Progressbar(
            bar,
            orient=tk.HORIZONTAL,
            mode="indeterminate",
            length=px(140),
        )
        self.progressbar.grid(row=0, column=1, padx=(px(12), 0), sticky="e")
        self.progressbar.grid_remove()

    def _bind_shortcuts(self) -> None:
        self.bind("<Return>", self._on_key_return, add="+")
        self.bind("<Escape>", self._on_key_escape, add="+")
        self.bind("<F5>", self._on_key_f5, add="+")
        self.bind("<Delete>", self._on_key_delete, add="+")

    # ------------------------------------------------------------------ #
    # State Propagation & Health Bar Updates
    # ------------------------------------------------------------------ #
    def set_status(self, message: str) -> None:
        clean = " ".join(str(message).splitlines()).strip()
        self._var_status.set(clean or "就绪")

    def _on_busy_change(self, busy: bool, label: str) -> None:
        if self._closing:
            return
        if busy:
            self.configure(cursor="watch")
            self.progressbar.grid()
            self.progressbar.start(12)
            if label:
                self.set_status(f"正在执行：{label}…")
        else:
            self.configure(cursor="")
            self.progressbar.stop()
            self.progressbar.grid_remove()

        self._update_header_buttons()
        self.tab_accounts.update_interactive_states()
        self.tab_monitor.update_interactive_states()
        self.tab_deploy.update_interactive_states()

    def _on_deploy_draft_changed(self) -> None:
        self.tab_accounts.refresh_distribution_banner()

    def _on_accounts_mutated(self) -> None:
        self.tab_deploy.refresh_iroutes_state()
        self.refresh_health_async(user_initiated=False)

    def _apply_snapshot(self, snapshot: HealthSnapshot, *, initial: bool = False) -> None:
        self._snapshot = snapshot
        self._render_health_strip(snapshot)
        self._update_header_buttons()

        self.tab_deploy.apply_snapshot(snapshot)
        self.tab_accounts.apply_snapshot(snapshot)
        self.tab_monitor.apply_snapshot(snapshot)

        if initial:
            self.set_status("就绪")

    def _render_health_strip(self, snapshot: HealthSnapshot) -> None:
        # 1. Service state
        st = snapshot.service_state
        if st == ServiceState.RUNNING:
            self.lbl_svc.configure(text="服务：运行中", style="Ok.TLabel")
        elif st == ServiceState.STOPPED:
            style = (
                "Muted.TLabel"
                if DriftFlag.UNCONFIGURED in snapshot.drift_flags
                else "Danger.TLabel"
            )
            self.lbl_svc.configure(text="服务：已停止", style=style)
        elif st == ServiceState.NOT_INSTALLED:
            self.lbl_svc.configure(text="服务：未安装", style="Danger.TLabel")
        elif st in (ServiceState.START_PENDING, ServiceState.STOP_PENDING):
            self.lbl_svc.configure(text="服务：状态切换中", style="Warn.TLabel")
        elif st == ServiceState.PAUSED:
            self.lbl_svc.configure(text="服务：已暂停", style="Warn.TLabel")
        else:
            self.lbl_svc.configure(text="服务：状态未知", style="Warn.TLabel")

        # 2. Port listening (strictly reflects applied server.ovpn, NEVER unapplied draft)
        cfg = snapshot.applied_config
        if cfg is None or DriftFlag.UNCONFIGURED in snapshot.drift_flags:
            self.lbl_port.configure(text="监听：未部署配置", style="Muted.TLabel")
        elif snapshot.port_listening:
            self.lbl_port.configure(
                text=f"监听：{cfg.proto.upper()} {cfg.port} 正常",
                style="Ok.TLabel",
            )
        else:
            port_style = "Danger.TLabel" if st == ServiceState.RUNNING else "Warn.TLabel"
            self.lbl_port.configure(
                text=f"监听：{cfg.proto.upper()} {cfg.port} 未监听",
                style=port_style,
            )

        # 3. Management port readiness
        if snapshot.mgmt_listening:
            self.lbl_mgmt.configure(text="管理接口：就绪", style="Ok.TLabel")
        elif st == ServiceState.RUNNING:
            self.lbl_mgmt.configure(text="管理接口：不可用", style="Danger.TLabel")
        else:
            self.lbl_mgmt.configure(text="管理接口：未连接", style="Muted.TLabel")

        # 4. Certificate summary
        cert = snapshot.cert
        if not cert.present or DriftFlag.PKI_MISSING in snapshot.drift_flags:
            if not snapshot.is_admin and "管理员" in cert.detail:
                self.lbl_cert.configure(text="证书：需提权查看", style="Warn.TLabel")
            else:
                self.lbl_cert.configure(text="证书：未初始化", style="Warn.TLabel")
        elif not cert.valid or DriftFlag.PKI_MISMATCH in snapshot.drift_flags:
            self.lbl_cert.configure(text="证书：异常", style="Danger.TLabel")
        elif cert.server_days_left > 30:
            self.lbl_cert.configure(
                text=f"证书：剩余 {cert.server_days_left} 天",
                style="Ok.TLabel",
            )
        elif cert.server_days_left > 0:
            self.lbl_cert.configure(
                text=f"证书：即将到期（{cert.server_days_left} 天）",
                style="Warn.TLabel",
            )
        else:
            self.lbl_cert.configure(text="证书：已到期", style="Danger.TLabel")

        # 5. Admin status strip
        if snapshot.is_admin:
            self._admin_box.grid_remove()
        else:
            self._admin_box.grid()

    def _update_header_buttons(self) -> None:
        busy = self.runner.is_busy
        snap = self._snapshot
        if busy or snap is None or not snap.is_admin:
            self.btn_start_svc.configure(state=tk.DISABLED)
            self.btn_restart_svc.configure(state=tk.DISABLED)
            self.btn_stop_svc.configure(state=tk.DISABLED)
            self.btn_elevate.configure(state=tk.DISABLED if busy else tk.NORMAL)
            return

        st = snap.service_state
        can_start = st in (ServiceState.STOPPED, ServiceState.PAUSED)
        can_restart = st == ServiceState.RUNNING
        can_stop = st in (ServiceState.RUNNING, ServiceState.PAUSED)

        self.btn_start_svc.configure(state=tk.NORMAL if can_start else tk.DISABLED)
        self.btn_restart_svc.configure(state=tk.NORMAL if can_restart else tk.DISABLED)
        self.btn_stop_svc.configure(state=tk.NORMAL if can_stop else tk.DISABLED)
        self.btn_elevate.configure(state=tk.NORMAL)

    # ------------------------------------------------------------------ #
    # Global Service Actions & Health Polling
    # ------------------------------------------------------------------ #
    def _run_service_action(self, action: str) -> None:
        if self.runner.is_busy or self._snapshot is None or not self._snapshot.is_admin:
            return

        if action == "stop":
            confirmed = messagebox.askyesno(
                "确认停止服务",
                "停止 OpenVPN 服务将立即断开当前所有员工与节点连接，且在重新启动前无法拨入。\n\n确定停止服务吗？",
                icon="warning",
                default=messagebox.NO,
                parent=self,
            )
            if not confirmed:
                return
            label = "停止 OpenVPN 服务"
            fn = self._services.stop_service
        elif action == "restart":
            confirmed = messagebox.askyesno(
                "确认重启服务",
                "重启 OpenVPN 服务将短暂中断当前所有在线连接（客户端随后会自动重连）。\n\n确定重启服务吗？",
                icon="warning",
                default=messagebox.NO,
                parent=self,
            )
            if not confirmed:
                return
            label = "重启 OpenVPN 服务"
            fn = self._services.restart_service
        else:
            label = "启动 OpenVPN 服务"
            fn = self._services.start_service

        def _work() -> HealthSnapshot:
            try:
                return fn()
            except Exception:
                try:
                    latest = self._services.inspect_health()
                    self.runner.post_to_ui(
                        lambda snap=latest: self._apply_snapshot(snap, initial=False)
                    )
                except Exception:  # noqa: BLE001
                    pass
                raise

        def _done(new_snap: HealthSnapshot) -> None:
            self._apply_snapshot(new_snap, initial=False)
            self.set_status(f"{label}已完成")
            if self._active_tab_index() == 1:
                self.tab_monitor.refresh_async(user_initiated=False)

        def _err(exc: Exception) -> None:
            self.set_status(f"{label}失败：{exc}")
            self.refresh_health_async(user_initiated=False)
            messagebox.showerror(f"{label}失败", str(exc), parent=self)

        self.runner.run_exclusive(label, _work, _done, _err)

    def _on_request_admin_relaunch(self) -> None:
        if self.runner.is_busy:
            return
        try:
            self._services.request_admin_relaunch()
        except Exception as exc:  # noqa: BLE001
            self.set_status(f"提权启动未完成：{exc}")
            messagebox.showwarning("提权未完成", str(exc), parent=self)
            return
        self._shutdown_and_destroy()

    def refresh_health_async(self, *, user_initiated: bool = False) -> None:
        if self._closing or self.runner.is_closed:
            return
        if user_initiated:
            self.set_status("正在检测服务与环境状态…")

        def _done(snap: HealthSnapshot) -> None:
            self._apply_snapshot(snap, initial=False)
            if user_initiated:
                self.set_status("服务与环境状态已刷新")

        def _err(exc: Exception) -> None:
            if user_initiated:
                self.set_status(f"状态检测失败：{exc}")

        self.runner.run_deduped(
            "health",
            self._services.inspect_health,
            _done,
            _err,
            rerun_if_inflight=user_initiated,
        )

    def _schedule_health_poll(self) -> None:
        if self._closing or not self._auto_poll:
            return
        try:
            self._health_after_id = self.after(8_000, self._on_health_tick)
        except tk.TclError:
            self._health_after_id = None

    def _on_health_tick(self) -> None:
        self._health_after_id = None
        if self._closing or self.runner.is_closed:
            return
        if not self.runner.is_busy:
            self.refresh_health_async(user_initiated=False)
        self._schedule_health_poll()

    # ------------------------------------------------------------------ #
    # Tab Navigation, Keyboard Shortcuts & Shutdown
    # ------------------------------------------------------------------ #
    def _active_tab_index(self) -> int:
        try:
            selected = self.notebook.select()
            return int(self.notebook.index(selected)) if selected else 0
        except tk.TclError:
            return 0

    def _on_tab_changed(self, _event: tk.Event) -> None:  # type: ignore[type-arg]
        idx = self._active_tab_index()
        self.tab_monitor.set_tab_active(idx == 1)
        if idx == 0:
            self.tab_accounts.refresh_distribution_banner()

    def _on_key_return(self, _event: tk.Event) -> None:  # type: ignore[type-arg]
        if self.runner.is_busy:
            return
        focus = self.focus_get()
        if focus is None or focus.winfo_toplevel() is not self:
            return

        idx = self._active_tab_index()
        if idx == 0:
            if focus in (
                self.tab_accounts.ent_public_host,
                self.tab_accounts.ent_profile_name,
            ):
                self.tab_accounts.save_client_settings()
            elif focus in (
                self.tab_accounts.ent_username,
                self.tab_accounts.ent_password,
                self.tab_accounts.ent_fixed_ip,
                self.tab_accounts.ent_expires_at,
                self.tab_accounts.ent_iroutes,
            ):
                self.tab_accounts.submit_account_form()
        elif idx == 2:
            if focus in self.tab_deploy.network_input_widgets():
                self.tab_deploy.submit_network_config()

    def _on_key_escape(self, _event: tk.Event) -> None:  # type: ignore[type-arg]
        focus = self.focus_get()
        if focus is not None and focus.winfo_toplevel() is not self:
            return
        idx = self._active_tab_index()
        if idx == 0:
            self.tab_accounts.exit_edit_mode(clear_selection=True)
        elif idx == 1:
            self.tab_monitor.table.clear_selection()
        elif idx == 2:
            self.tab_deploy.clear_inline_error()

    def _on_key_f5(self, _event: tk.Event) -> None:  # type: ignore[type-arg]
        if self.runner.is_busy:
            return
        focus = self.focus_get()
        if focus is not None and focus.winfo_toplevel() is not self:
            return
        self.refresh_health_async(user_initiated=True)
        idx = self._active_tab_index()
        if idx == 0:
            self.tab_accounts.reload_accounts(quiet=False)
        elif idx == 1:
            self.tab_monitor.refresh_async(user_initiated=True)

    def _on_key_delete(self, _event: tk.Event) -> None:  # type: ignore[type-arg]
        if self.runner.is_busy:
            return
        focus = self.focus_get()
        if focus is None or focus.winfo_toplevel() is not self:
            return
        if isinstance(focus, (tk.Entry, ttk.Entry, ttk.Combobox, tk.Text)):
            return
        if self._active_tab_index() == 0:
            self.tab_accounts.delete_selected_account()

    def _on_close(self) -> None:
        if self.runner.is_busy:
            confirmed = messagebox.askyesno(
                "后台操作进行中",
                f"当前正在执行“{self.runner.busy_label}”，强制关闭可能导致操作中断。\n\n确定立即退出程序吗？",
                icon="warning",
                default=messagebox.NO,
                parent=self,
            )
            if not confirmed:
                return
        self._shutdown_and_destroy()

    def _shutdown_and_destroy(self) -> None:
        self._closing = True
        if self._health_after_id is not None:
            try:
                self.after_cancel(self._health_after_id)
            except tk.TclError:
                pass
            self._health_after_id = None
        self.tab_monitor.shutdown()
        self.runner.shutdown()
        self.destroy()
