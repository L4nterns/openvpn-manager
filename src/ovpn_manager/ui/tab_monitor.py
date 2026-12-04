"""Tab 2: Real-time online session table, session kick control, and dual-scrollbar server log."""

from __future__ import annotations

import os
import tkinter as tk
import tkinter.font as tkfont
from collections.abc import Callable
from tkinter import messagebox, ttk

from ovpn_manager.app.services import AppServices
from ovpn_manager.domain.models import HealthSnapshot, OnlineSession
from ovpn_manager.domain.validation import format_bytes
from ovpn_manager.ui.task_runner import UiTaskRunner
from ovpn_manager.ui.theme import FONT_FAMILY_MONO, FONT_FAMILY_UI, PALETTE, DpiScaler
from ovpn_manager.ui.widgets import Badge, ColumnSpec, DataTable, TableRow


class MonitorTab(ttk.Frame):
    """Resizable vertical PanedWindow with online sessions (top) and server log (bottom)."""

    def __init__(
        self,
        master: tk.Misc,
        *,
        services: AppServices,
        scaler: DpiScaler,
        runner: UiTaskRunner,
        set_status: Callable[[str], None],
    ) -> None:
        super().__init__(master, padding=scaler.pad(12, 10, 12, 10))
        self._services = services
        self._scaler = scaler
        self._runner = runner
        self._set_status = set_status

        self._snapshot: HealthSnapshot | None = None
        self._sessions: list[OnlineSession] = []
        self._sessions_by_iid: dict[str, OnlineSession] = {}
        self._last_mgmt_error: str | None = None
        self._raw_log_text: str = ""
        self._full_log_label_text: str = "日志文件：检测中…"
        self._last_log_label_width: int = 0
        self._ui_font = tkfont.Font(root=self, family=FONT_FAMILY_UI, size=9)
        self._tab_active = False
        self._auto_after_id: str | None = None

        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)

        self.paned = ttk.PanedWindow(self, orient=tk.VERTICAL)
        self.paned.grid(row=0, column=0, sticky="nsew")

        self._build_sessions_pane()
        self._build_log_pane()
        self._build_context_menu()

    # ------------------------------------------------------------------ #
    # UI Construction
    # ------------------------------------------------------------------ #
    def _build_sessions_pane(self) -> None:
        px = self._scaler.px
        card = ttk.Labelframe(self.paned, text="在线客户端会话")
        card.columnconfigure(0, weight=1)
        card.rowconfigure(1, weight=1)
        self.paned.add(card, weight=3)

        toolbar = ttk.Frame(card)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, px(6)))
        toolbar.columnconfigure(3, weight=1)

        ttk.Label(toolbar, text="搜索").grid(row=0, column=0, sticky="w", padx=(0, px(6)))
        self._var_search = tk.StringVar()
        self._var_search.trace_add("write", lambda *_: self._apply_session_filter())
        self.ent_search = ttk.Entry(toolbar, textvariable=self._var_search, width=16)
        self.ent_search.grid(row=0, column=1, sticky="w", padx=(0, px(10)))

        self._badge_summary = Badge(
            toolbar,
            self._scaler,
            "在线 0 个会话 · 接收 0 B · 发送 0 B",
            "neutral",
            bold=False,
        )
        self._badge_summary.grid(row=0, column=2, sticky="w", padx=(0, px(10)))

        right_bar = ttk.Frame(toolbar)
        right_bar.grid(row=0, column=4, sticky="e")

        self._var_auto = tk.BooleanVar(value=True)
        self.chk_auto = ttk.Checkbutton(
            right_bar,
            text="每 10 秒自动刷新",
            variable=self._var_auto,
            command=self._sync_auto_timer,
        )
        self.chk_auto.pack(side=tk.LEFT, padx=(0, px(10)))

        self.btn_refresh = ttk.Button(
            right_bar,
            text="刷新",
            command=lambda: self.refresh_async(user_initiated=True),
        )
        self.btn_refresh.pack(side=tk.LEFT, padx=(0, px(6)))

        self.btn_kick = ttk.Button(
            right_bar,
            text="强制下线",
            style="Danger.TButton",
            command=self.kick_selected_session,
        )
        self.btn_kick.pack(side=tk.LEFT)

        columns = (
            ColumnSpec("cn", "账号 (CN)", width_dip=145, minwidth_dip=90, stretch=True, sort_mode="str"),
            ColumnSpec("virtual_ip", "虚拟 IP", width_dip=120, minwidth_dip=95, sort_mode="ip"),
            ColumnSpec("real_addr", "来源公网地址", width_dip=160, minwidth_dip=120, stretch=True, sort_mode="str"),
            ColumnSpec("bytes_rx", "接收流量", width_dip=100, minwidth_dip=80, anchor="e", sort_mode="int"),
            ColumnSpec("bytes_tx", "发送流量", width_dip=100, minwidth_dip=80, anchor="e", sort_mode="int"),
            ColumnSpec("connected_since", "接入时间", width_dip=195, minwidth_dip=185, anchor="center", stretch=True, sort_mode="str"),
        )
        self.table = DataTable(
            card,
            self._scaler,
            columns,
            height=5,
            empty_title="当前无在线会话",
            empty_hint="员工或节点拨入连接后将在此实时显示连接详情与收发流量",
            on_select=lambda _iid: self.update_interactive_states(),
            on_right_click=self._on_table_right_click,
        )
        self.table.grid(row=1, column=0, sticky="nsew")

    def _build_log_pane(self) -> None:
        px = self._scaler.px
        card = ttk.Labelframe(self.paned, text="服务端运行日志")
        card.columnconfigure(0, weight=1)
        card.rowconfigure(1, weight=1)
        self.paned.add(card, weight=2)

        toolbar = ttk.Frame(card)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, px(6)))
        toolbar.columnconfigure(0, weight=1)

        self._log_toolbar = toolbar
        self._lbl_log_path = ttk.Label(
            toolbar,
            text=self._full_log_label_text,
            style="Muted.TLabel",
            anchor="w",
        )
        self._lbl_log_path.grid(row=0, column=0, sticky="ew", padx=(0, px(12)))
        toolbar.bind("<Configure>", self._on_log_toolbar_configure, add="+")

        btn_group = ttk.Frame(toolbar)
        btn_group.grid(row=0, column=1, sticky="e")
        self._log_btn_group = btn_group

        self.btn_copy_log = ttk.Button(
            btn_group,
            text="复制日志",
            command=self._on_copy_log,
        )
        self.btn_copy_log.pack(side=tk.LEFT, padx=(0, px(6)))

        self.btn_open_log_dir = ttk.Button(
            btn_group,
            text="打开日志目录",
            command=self._on_open_log_dir,
        )
        self.btn_open_log_dir.pack(side=tk.LEFT)

        log_frame = ttk.Frame(card)
        log_frame.grid(row=1, column=0, sticky="nsew")
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)

        self.txt_log = tk.Text(
            log_frame,
            wrap="none",
            font=(FONT_FAMILY_MONO, 9),
            bg=PALETTE.bg_log,
            fg=PALETTE.fg_log,
            relief=tk.SOLID,
            bd=1,
            highlightthickness=0,
            padx=px(8),
            pady=px(6),
            height=8,
            state=tk.DISABLED,
        )
        self._vsb_log = ttk.Scrollbar(log_frame, orient=tk.VERTICAL, command=self.txt_log.yview)
        self._hsb_log = ttk.Scrollbar(log_frame, orient=tk.HORIZONTAL, command=self.txt_log.xview)
        self.txt_log.configure(
            yscrollcommand=self._vsb_log.set,
            xscrollcommand=self._hsb_log.set,
        )

        self.txt_log.grid(row=0, column=0, sticky="nsew")
        self._vsb_log.grid(row=0, column=1, sticky="ns")
        self._hsb_log.grid(row=1, column=0, sticky="ew")

    def _build_context_menu(self) -> None:
        self._ctx_menu = tk.Menu(self, tearoff=False)

    # ------------------------------------------------------------------ #
    # Lifecycle, Polling & State Updates
    # ------------------------------------------------------------------ #
    def set_tab_active(self, active: bool) -> None:
        self._tab_active = active
        self._sync_auto_timer()
        if active:
            self.refresh_async(user_initiated=False)

    def shutdown(self) -> None:
        self._tab_active = False
        self._cancel_auto_timer()

    def apply_snapshot(self, snapshot: HealthSnapshot) -> None:
        self._snapshot = snapshot
        server_log = snapshot.paths.server_log
        if server_log is not None:
            self._full_log_label_text = f"日志文件：{server_log}"
        else:
            self._full_log_label_text = "日志文件：未配置 OpenVPN 安装目录"
        self._refresh_log_path_ellipsis(force=True)
        self.update_interactive_states()

    def _on_log_toolbar_configure(self, event: tk.Event) -> None:  # type: ignore[type-arg]
        width = int(event.width)
        if width <= self._scaler.px(120):
            return
        if abs(width - self._last_log_label_width) >= 4:
            self._last_log_label_width = width
            self._refresh_log_path_ellipsis(force=False)

    def _refresh_log_path_ellipsis(self, *, force: bool) -> None:
        toolbar_w = self._log_toolbar.winfo_width()
        if toolbar_w <= self._scaler.px(120):
            if force:
                self._lbl_log_path.configure(text=self._full_log_label_text)
            return
        btn_w = self._log_btn_group.winfo_reqwidth()
        avail_px = max(self._scaler.px(100), toolbar_w - btn_w - self._scaler.px(24))
        fitted = self._ellipsize_middle(self._full_log_label_text, avail_px)
        if force or self._lbl_log_path.cget("text") != fitted:
            self._lbl_log_path.configure(text=fitted)

    def _ellipsize_middle(self, text: str, max_px: int) -> str:
        if self._ui_font.measure(text) <= max_px:
            return text
        prefix = "日志文件："
        body = text[len(prefix) :] if text.startswith(prefix) else text
        head_prefix = prefix if text.startswith(prefix) else ""
        if len(body) <= 12:
            return text

        # Binary search total retained characters of `body`, keeping ~35% head and ~65% tail (preserving filename)
        lo, hi = 8, len(body) - 1
        best = f"{head_prefix}{body[:4]}…{body[-6:]}"
        while lo <= hi:
            mid = (lo + hi) // 2
            head_len = max(3, int(mid * 0.35))
            tail_len = max(5, mid - head_len)
            candidate = f"{head_prefix}{body[:head_len]}…{body[-tail_len:]}"
            if self._ui_font.measure(candidate) <= max_px:
                best = candidate
                lo = mid + 1
            else:
                hi = mid - 1
        return best

    def update_interactive_states(self) -> None:
        busy = self._runner.is_busy
        is_admin = bool(self._snapshot and self._snapshot.is_admin)
        has_selection = self.table.selected_iid() is not None
        log_dir = self._snapshot.paths.log_dir if self._snapshot else None
        log_dir_ok = False
        if log_dir is not None:
            try:
                log_dir_ok = log_dir.is_dir()
            except OSError:
                log_dir_ok = False

        self.btn_refresh.configure(state=tk.DISABLED if busy else tk.NORMAL)
        self.btn_kick.configure(
            state=tk.NORMAL if (is_admin and has_selection and not busy) else tk.DISABLED
        )
        self.btn_copy_log.configure(state=tk.NORMAL if bool(self._raw_log_text) else tk.DISABLED)
        self.btn_open_log_dir.configure(
            state=tk.NORMAL if log_dir_ok else tk.DISABLED
        )

    def refresh_async(self, *, user_initiated: bool = False) -> None:
        if self._runner.is_closed:
            return
        if user_initiated:
            self._set_status("正在刷新在线会话与运行日志…")

        def _work() -> tuple[list[OnlineSession], str, str | None]:
            return self._services.poll_monitor(max_log_lines=200)

        def _done(payload: tuple[list[OnlineSession], str, str | None]) -> None:
            sessions, log_text, mgmt_error = payload
            self._sessions = list(sessions)
            self._last_mgmt_error = mgmt_error
            self._raw_log_text = log_text
            self._render_log_text(log_text)
            self._apply_session_filter()
            if user_initiated:
                self._set_status("在线会话与运行日志已刷新")

        def _err(exc: Exception) -> None:
            if user_initiated:
                self._set_status(f"监控刷新失败：{exc}")

        self._runner.run_deduped(
            "monitor",
            _work,
            _done,
            _err,
            rerun_if_inflight=user_initiated,
        )

    def _apply_session_filter(self) -> None:
        total_rx = sum(s.bytes_rx for s in self._sessions)
        total_tx = sum(s.bytes_tx for s in self._sessions)

        if self._last_mgmt_error:
            self._badge_summary.set_badge("管理接口未连接（服务未启动或暂不可达）", "warn")
        else:
            variant = "ok" if self._sessions else "neutral"
            self._badge_summary.set_badge(
                f"在线 {len(self._sessions)} 个会话 · 接收 {format_bytes(total_rx)} · 发送 {format_bytes(total_tx)}",
                variant,
            )

        keyword = self._var_search.get().strip().lower()
        rows: list[TableRow] = []
        by_iid: dict[str, OnlineSession] = {}

        for idx, s in enumerate(self._sessions):
            if keyword:
                haystack = f"{s.cn} {s.virtual_ip} {s.real_addr} {s.connected_since}".lower()
                if keyword not in haystack:
                    continue
            iid = f"{s.cn}@{s.real_addr or idx}"
            by_iid[iid] = s
            rows.append(
                TableRow(
                    iid=iid,
                    values=(
                        s.cn,
                        s.virtual_ip or "—",
                        s.real_addr,
                        format_bytes(s.bytes_rx),
                        format_bytes(s.bytes_tx),
                        s.connected_since,
                    ),
                    sort_keys={
                        "virtual_ip": s.virtual_ip,
                        "bytes_rx": s.bytes_rx,
                        "bytes_tx": s.bytes_tx,
                    },
                )
            )

        self._sessions_by_iid = by_iid
        if keyword and not rows and self._sessions:
            self.table.set_empty_message("未找到匹配的在线会话", "请调整搜索关键词或清空过滤框")
        elif self._last_mgmt_error and not rows:
            self.table.set_empty_message(
                "暂无法获取实时在线列表",
                "OpenVPN 服务尚未运行或本地管理接口暂不可达",
            )
        else:
            self.table.set_empty_message(
                "当前无在线会话",
                "员工或节点拨入连接后将在此实时显示连接详情与收发流量",
            )

        self.table.set_rows(rows, preserve_selection=True)
        self.update_interactive_states()

    def _render_log_text(self, log_text: str) -> None:
        self.txt_log.configure(state=tk.NORMAL)
        self.txt_log.delete("1.0", tk.END)
        if log_text:
            normalized = log_text if log_text.endswith("\n") else f"{log_text}\n"
            self.txt_log.insert("1.0", normalized)
        else:
            self.txt_log.insert("1.0", "暂无运行日志（服务尚未启动或尚未生成日志文件）。\n")
        self.txt_log.configure(state=tk.DISABLED)
        # Scroll vertically to bottom while keeping horizontal viewport pinned at column 0
        # so left-edge timestamps are NEVER pushed off-screen.
        self.txt_log.yview_moveto(1.0)
        self.txt_log.xview_moveto(0.0)

    # ------------------------------------------------------------------ #
    # Actions & Auto Timer
    # ------------------------------------------------------------------ #
    def kick_selected_session(self) -> None:
        if self._runner.is_busy:
            return
        if not (self._snapshot and self._snapshot.is_admin):
            return
        iid = self.table.selected_iid()
        session = self._sessions_by_iid.get(iid) if iid else None
        if session is None:
            return

        cn = session.cn
        confirmed = messagebox.askyesno(
            "确认强制下线",
            f"确定立即断开账号 [{cn}]（来源 {session.real_addr}）的当前连接吗？",
            icon="warning",
            default=messagebox.NO,
            parent=self,
        )
        if not confirmed:
            return

        def _work() -> None:
            self._services.kick_session(cn)

        def _done(_: None) -> None:
            self._set_status(f"已向管理接口发送下线指令：{cn}")
            self.refresh_async(user_initiated=False)

        def _err(exc: Exception) -> None:
            self._set_status(f"强制下线失败：{exc}")
            messagebox.showerror("强制下线失败", str(exc), parent=self)

        self._runner.run_exclusive(f"强制下线 {cn}", _work, _done, _err)

    def _on_copy_log(self) -> None:
        if not self._raw_log_text:
            return
        self.clipboard_clear()
        self.clipboard_append(self._raw_log_text)
        self.update_idletasks()
        self._set_status("服务端运行日志已复制至剪贴板")

    def _on_open_log_dir(self) -> None:
        log_dir = self._snapshot.paths.log_dir if self._snapshot else None
        try:
            exists = log_dir is not None and log_dir.is_dir()
        except OSError:
            exists = False
        if not exists or log_dir is None:
            self._set_status("日志目录不存在或无权访问")
            return
        try:
            os.startfile(str(log_dir))  # type: ignore[attr-defined]
        except OSError as exc:
            messagebox.showerror("打开目录失败", str(exc), parent=self)

    def _on_table_right_click(self, iid: str, event: tk.Event) -> None:  # type: ignore[type-arg]
        session = self._sessions_by_iid.get(iid)
        if session is None:
            return

        self._ctx_menu.delete(0, tk.END)
        self._ctx_menu.add_command(
            label=f"复制账号（{session.cn}）",
            command=lambda: self._copy_text(session.cn, f"已复制账号：{session.cn}"),
        )
        if session.virtual_ip:
            self._ctx_menu.add_command(
                label=f"复制虚拟 IP（{session.virtual_ip}）",
                command=lambda: self._copy_text(
                    session.virtual_ip, f"已复制虚拟 IP：{session.virtual_ip}"
                ),
            )
        self._ctx_menu.add_command(
            label=f"复制来源地址（{session.real_addr}）",
            command=lambda: self._copy_text(
                session.real_addr, f"已复制来源地址：{session.real_addr}"
            ),
        )
        self._ctx_menu.add_separator()

        can_kick = bool(
            self._snapshot and self._snapshot.is_admin and not self._runner.is_busy
        )
        self._ctx_menu.add_command(
            label="强制下线",
            state=tk.NORMAL if can_kick else tk.DISABLED,
            command=self.kick_selected_session,
        )
        self._ctx_menu.tk_popup(event.x_root, event.y_root)

    def _copy_text(self, text: str, status_msg: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update_idletasks()
        self._set_status(status_msg)

    def _sync_auto_timer(self) -> None:
        self._cancel_auto_timer()
        if self._tab_active and self._var_auto.get() and not self._runner.is_closed:
            try:
                self._auto_after_id = self.after(10_000, self._on_auto_tick)
            except tk.TclError:
                self._auto_after_id = None

    def _cancel_auto_timer(self) -> None:
        if self._auto_after_id is not None:
            try:
                self.after_cancel(self._auto_after_id)
            except tk.TclError:
                pass
            self._auto_after_id = None

    def _on_auto_tick(self) -> None:
        self._auto_after_id = None
        if not self._tab_active or not self._var_auto.get() or self._runner.is_closed:
            return
        if not self._runner.is_busy:
            self.refresh_async(user_initiated=False)
        self._sync_auto_timer()
