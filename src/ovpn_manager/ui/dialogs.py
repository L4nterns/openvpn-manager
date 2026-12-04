"""DPI-adaptive modal dialogs for node bundle export and subnet conflict migration."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Sequence
from ipaddress import IPv4Network
from tkinter import ttk

from ovpn_manager.domain.models import SubnetChangeStrategy, SubnetConflict
from ovpn_manager.ui.theme import DpiScaler
from ovpn_manager.ui.widgets import AutoWrapLabel, ColumnSpec, DataTable, TableRow


class NodeExportDialog(tk.Toplevel):
    """Modal dialog collecting and validating an account's password before exporting a node bundle."""

    def __init__(
        self,
        parent: tk.Misc,
        scaler: DpiScaler,
        username: str,
        fixed_ip: str,
    ) -> None:
        super().__init__(parent)
        self._scaler = scaler
        self.result: str | None = None

        self.title("导出节点接入包")
        self.transient(parent.winfo_toplevel())
        self.resizable(False, False)

        body = ttk.Frame(self, padding=scaler.pad(18, 16, 18, 16))
        body.grid(row=0, column=0, sticky="nsew")
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=1)

        ttk.Label(body, text="导出无人值守节点接入包", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w", pady=(0, scaler.px(8))
        )

        meta_frame = ttk.Frame(body)
        meta_frame.grid(row=1, column=0, sticky="ew", pady=(0, scaler.px(8)))
        ttk.Label(meta_frame, text=f"节点账号：{username}", style="Strong.TLabel").pack(
            side=tk.LEFT
        )
        ip_label = fixed_ip if fixed_ip else "自动分配"
        ttk.Label(
            meta_frame,
            text=f"    虚拟 IP：{ip_label}",
            style="Muted.TLabel",
        ).pack(side=tk.LEFT)

        AutoWrapLabel(
            body,
            scaler,
            text=(
                f"接入包内将生成专属命名的 {username}.ovpn、{username}.pass 与部署说明.txt，"
                "避免多节点配置同目录重名冲突。请输入该账号当前密码以完成核验并生成凭据文件："
            ),
        ).grid(row=2, column=0, sticky="ew", pady=(0, scaler.px(10)))

        input_row = ttk.Frame(body)
        input_row.grid(row=3, column=0, sticky="ew")
        input_row.columnconfigure(1, weight=1)

        ttk.Label(input_row, text="当前密码").grid(
            row=0, column=0, sticky="w", padx=(0, scaler.px(8))
        )
        self._var_password = tk.StringVar()
        self._ent_password = ttk.Entry(
            input_row, textvariable=self._var_password, show="*", width=28
        )
        self._ent_password.grid(row=0, column=1, sticky="ew")

        self._var_show = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            input_row,
            text="显示密码",
            variable=self._var_show,
            command=self._toggle_show,
        ).grid(row=0, column=2, padx=(scaler.px(8), 0), sticky="w")

        self._var_error = tk.StringVar(value="")
        self._lbl_error = ttk.Label(body, textvariable=self._var_error, style="Danger.TLabel")
        self._lbl_error.grid(row=4, column=0, sticky="w", pady=(scaler.px(6), scaler.px(6)))

        AutoWrapLabel(
            body,
            scaler,
            text=f"安全提示：ZIP 包内含明文凭据文件 {username}.pass，请仅通过加密渠道移交该节点管理员。",
            style="Muted.TLabel",
        ).grid(row=5, column=0, sticky="ew", pady=(0, scaler.px(14)))

        btn_row = ttk.Frame(body)
        btn_row.grid(row=6, column=0, sticky="e")
        ttk.Button(
            btn_row,
            text="继续并选择保存位置…",
            style="Primary.TButton",
            command=self._on_confirm,
        ).pack(side=tk.LEFT, padx=(0, scaler.px(8)))
        ttk.Button(btn_row, text="取消", command=self._on_cancel).pack(side=tk.LEFT)

        self._ent_password.bind("<KeyRelease>", self._clear_error, add="+")
        self.bind("<Return>", lambda _e: self._on_confirm())
        self.bind("<Escape>", lambda _e: self._on_cancel())
        self.protocol("WM_DELETE_WINDOW", self._on_cancel)

        scaler.center_dialog(self, parent, min_logical_w=480, min_logical_h=256)
        self.grab_set()
        self._ent_password.focus_set()

    def _toggle_show(self) -> None:
        self._ent_password.configure(show="" if self._var_show.get() else "*")

    def _clear_error(self, _event: tk.Event | None = None) -> None:  # type: ignore[type-arg]
        if self._var_error.get():
            self._var_error.set("")
            self._ent_password.configure(style="TEntry")

    def _on_confirm(self) -> None:
        pw = self._var_password.get()
        if not pw:
            self._var_error.set("请输入该账号当前密码。")
            self._ent_password.configure(style="Invalid.TEntry")
            self._ent_password.focus_set()
            return
        if len(pw.encode("utf-8")) > 1024 or any(
            ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or ch in ("\u2028", "\u2029")
            for ch in pw
        ):
            self._var_error.set("密码长度不能超过 1024 字节，且不能包含控制字符。")
            self._ent_password.configure(style="Invalid.TEntry")
            self._ent_password.focus_set()
            return
        self.result = pw
        self.grab_release()
        self.destroy()

    def _on_cancel(self) -> None:
        self.result = None
        self.grab_release()
        self.destroy()


class SubnetMigrationDialog(tk.Toplevel):
    """Modal dialog resolving fixed-IP conflicts when changing the server subnet."""

    def __init__(
        self,
        parent: tk.Misc,
        scaler: DpiScaler,
        target_subnet: IPv4Network,
        conflicts: Sequence[SubnetConflict],
    ) -> None:
        super().__init__(parent)
        self._scaler = scaler
        self.result: SubnetChangeStrategy = SubnetChangeStrategy.ABORT

        self.title("固定虚拟 IP 跨网段迁移策略")
        self.transient(parent.winfo_toplevel())
        self.resizable(True, True)

        body = ttk.Frame(self, padding=scaler.pad(18, 16, 18, 16))
        body.grid(row=0, column=0, sticky="nsew")
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(2, weight=1)

        ttk.Label(body, text="检测到跨网段固定虚拟 IP 冲突", style="CardTitle.TLabel").grid(
            row=0, column=0, sticky="w", pady=(0, scaler.px(6))
        )

        AutoWrapLabel(
            body,
            scaler,
            text=(
                f"当前有 {len(conflicts)} 个账号绑定了旧网段固定 IP，"
                f"无法直接用于新网段 {target_subnet}。请选择迁移策略："
            ),
        ).grid(row=1, column=0, sticky="ew", pady=(0, scaler.px(10)))

        columns = (
            ColumnSpec("username", "账号", width_dip=170, stretch=True, sort_mode="str"),
            ColumnSpec("old_ip", "当前固定 IP", width_dip=150, sort_mode="ip"),
            ColumnSpec("remapped_ip", "按偏移平移后 IP", width_dip=170, sort_mode="ip"),
        )
        visible_rows = min(6, max(3, len(conflicts)))
        table = DataTable(body, scaler, columns, height=visible_rows)
        table.grid(row=2, column=0, sticky="nsew", pady=(0, scaler.px(12)))
        table.set_rows(
            [
                TableRow(
                    iid=item.username,
                    values=(item.username, item.old_ip, item.remapped_ip),
                )
                for item in conflicts
            ],
            preserve_selection=False,
        )

        self._var_strategy = tk.StringVar(value=SubnetChangeStrategy.REMAP_OFFSET.value)

        opt_frame = ttk.Labelframe(body, text="选择迁移方式")
        opt_frame.grid(row=3, column=0, sticky="ew", pady=(0, scaler.px(10)))
        opt_frame.columnconfigure(0, weight=1)

        ttk.Radiobutton(
            opt_frame,
            text="自动按网段内偏移平移至新网段（推荐）",
            value=SubnetChangeStrategy.REMAP_OFFSET.value,
            variable=self._var_strategy,
        ).grid(row=0, column=0, sticky="w")
        AutoWrapLabel(
            opt_frame,
            scaler,
            text="保持各账号在网段内的相对主机偏移不变（如上方“按偏移平移后 IP”列所示），自动同步账号表与 CCD 文件。",
            style="Muted.TLabel",
        ).grid(row=1, column=0, sticky="ew", padx=(scaler.px(22), 0), pady=(scaler.px(2), scaler.px(8)))

        ttk.Radiobutton(
            opt_frame,
            text="清空冲突账号固定 IP",
            value=SubnetChangeStrategy.CLEAR_CONFLICTS.value,
            variable=self._var_strategy,
        ).grid(row=2, column=0, sticky="w")
        AutoWrapLabel(
            opt_frame,
            scaler,
            text=f"移除上述 {len(conflicts)} 个账号的固定 IP 绑定，恢复由动态地址池自动分配。",
            style="Muted.TLabel",
        ).grid(row=3, column=0, sticky="ew", padx=(scaler.px(22), 0), pady=(scaler.px(2), 0))

        AutoWrapLabel(
            body,
            scaler,
            text="确认后将写入 server.ovpn 并重启 OpenVPN 服务，当前在线连接会短暂重连。",
            style="Warn.TLabel",
        ).grid(row=4, column=0, sticky="ew", pady=(0, scaler.px(12)))

        btn_row = ttk.Frame(body)
        btn_row.grid(row=5, column=0, sticky="e")
        ttk.Button(
            btn_row,
            text="确认迁移并应用配置",
            style="Primary.TButton",
            command=self._on_confirm,
        ).pack(side=tk.LEFT, padx=(0, scaler.px(8)))
        ttk.Button(btn_row, text="取消", command=self._on_cancel).pack(side=tk.LEFT)

        self.bind("<Return>", lambda _e: self._on_confirm())
        self.bind("<Escape>", lambda _e: self._on_cancel())
        self.protocol("WM_DELETE_WINDOW", self._on_cancel)

        scaler.center_dialog(self, parent, min_logical_w=560, min_logical_h=420)
        self.grab_set()
        self.focus_set()

    def _on_confirm(self) -> None:
        chosen = self._var_strategy.get()
        if chosen == SubnetChangeStrategy.CLEAR_CONFLICTS.value:
            self.result = SubnetChangeStrategy.CLEAR_CONFLICTS
        else:
            self.result = SubnetChangeStrategy.REMAP_OFFSET
        self.grab_release()
        self.destroy()

    def _on_cancel(self) -> None:
        self.result = SubnetChangeStrategy.ABORT
        self.grab_release()
        self.destroy()


def ask_node_export_password(
    parent: tk.Misc,
    scaler: DpiScaler,
    username: str,
    fixed_ip: str,
) -> str | None:
    dlg = NodeExportDialog(parent, scaler, username=username, fixed_ip=fixed_ip)
    parent.wait_window(dlg)
    return dlg.result


def ask_subnet_migration_strategy(
    parent: tk.Misc,
    scaler: DpiScaler,
    target_subnet: IPv4Network,
    conflicts: Sequence[SubnetConflict],
) -> SubnetChangeStrategy:
    dlg = SubnetMigrationDialog(parent, scaler, target_subnet=target_subnet, conflicts=conflicts)
    parent.wait_window(dlg)
    return dlg.result
