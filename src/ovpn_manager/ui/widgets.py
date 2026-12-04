"""Reusable High-DPI Tkinter/ttk widgets: ScrollableFrame, AutoWrapLabel, Badge, AlertBanner, and DataTable."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from tkinter import ttk
from typing import Any, Literal

from ovpn_manager.ui.theme import (
    BADGE_STYLES,
    FONT_FAMILY_UI,
    PALETTE,
    BadgeVariant,
    DpiScaler,
)

SortMode = Literal["str", "int", "ip"]
AnchorMode = Literal["w", "center", "e"]


class AutoWrapLabel(ttk.Label):
    """Label that dynamically adjusts wraplength to its allocated container width."""

    def __init__(self, master: tk.Misc, scaler: DpiScaler, **kwargs: Any) -> None:
        kwargs.setdefault("justify", tk.LEFT)
        kwargs.setdefault("anchor", "w")
        super().__init__(master, **kwargs)
        self._scaler = scaler
        self._last_wrap = 0
        self.bind("<Configure>", self._on_configure, add="+")

    def _on_configure(self, event: tk.Event) -> None:  # type: ignore[type-arg]
        width = int(event.width)
        if width <= self._scaler.px(60):
            return
        new_wrap = max(self._scaler.px(160), width - self._scaler.px(8))
        if abs(new_wrap - self._last_wrap) >= 4:
            self._last_wrap = new_wrap
            self.configure(wraplength=new_wrap)


class Badge(tk.Frame):
    """Semantic status pill badge with crisp 1px border and DPI-aware padding."""

    def __init__(
        self,
        master: tk.Misc,
        scaler: DpiScaler,
        text: str = "",
        variant: BadgeVariant = "neutral",
        *,
        bold: bool = True,
    ) -> None:
        colors = BADGE_STYLES[variant]
        super().__init__(
            master,
            bg=colors.bg,
            highlightthickness=1,
            highlightbackground=colors.border,
            highlightcolor=colors.border,
            bd=0,
        )
        self._scaler = scaler
        font_spec = (FONT_FAMILY_UI, 9, "bold") if bold else (FONT_FAMILY_UI, 9)
        self._label = tk.Label(
            self,
            text=text,
            font=font_spec,
            bg=colors.bg,
            fg=colors.fg,
            padx=scaler.px(8),
            pady=scaler.px(2),
            bd=0,
        )
        self._label.pack(fill=tk.BOTH, expand=True)

    def set_badge(self, text: str, variant: BadgeVariant = "neutral") -> None:
        colors = BADGE_STYLES[variant]
        self.configure(
            bg=colors.bg,
            highlightbackground=colors.border,
            highlightcolor=colors.border,
        )
        self._label.configure(text=text, bg=colors.bg, fg=colors.fg)


class AlertBanner(tk.Frame):
    """Semantic callout banner with auto-wrapping message and optional action button."""

    def __init__(
        self,
        master: tk.Misc,
        scaler: DpiScaler,
        text: str = "",
        variant: BadgeVariant = "warn",
        *,
        action_text: str = "",
        action_cmd: Callable[[], None] | None = None,
        compact: bool = False,
    ) -> None:
        colors = BADGE_STYLES[variant]
        super().__init__(
            master,
            bg=colors.bg,
            highlightthickness=1,
            highlightbackground=colors.border,
            highlightcolor=colors.border,
            bd=0,
            padx=scaler.px(10 if compact else 12),
            pady=scaler.px(5 if compact else 8),
        )
        self._scaler = scaler
        self._last_wrap = 0
        self.columnconfigure(0, weight=1)

        self._label = tk.Label(
            self,
            text=text,
            font=(FONT_FAMILY_UI, 9),
            bg=colors.bg,
            fg=colors.fg,
            justify=tk.LEFT,
            anchor="w",
            bd=0,
        )
        self._label.grid(row=0, column=0, sticky="ew")

        self._action_btn = ttk.Button(self, text=action_text, style="Compact.TButton")
        if action_cmd is not None:
            self._action_btn.configure(command=action_cmd)
        if action_text:
            self._action_btn.grid(row=0, column=1, padx=(scaler.px(10), 0), sticky="e")

        self.bind("<Configure>", self._on_configure, add="+")

    def set_alert(
        self,
        text: str,
        variant: BadgeVariant = "warn",
        *,
        action_text: str = "",
        action_cmd: Callable[[], None] | None = None,
    ) -> None:
        colors = BADGE_STYLES[variant]
        self.configure(
            bg=colors.bg,
            highlightbackground=colors.border,
            highlightcolor=colors.border,
        )
        self._label.configure(text=text, bg=colors.bg, fg=colors.fg)
        if action_text:
            self._action_btn.configure(
                text=action_text,
                command=action_cmd if action_cmd is not None else lambda: None,
            )
            self._action_btn.grid(row=0, column=1, padx=(self._scaler.px(10), 0), sticky="e")
        else:
            self._action_btn.grid_remove()

    def _on_configure(self, event: tk.Event) -> None:  # type: ignore[type-arg]
        width = int(event.width)
        if width <= self._scaler.px(80):
            return
        btn_w = self._action_btn.winfo_reqwidth() + self._scaler.px(16) if self._action_btn.winfo_ismapped() else 0
        new_wrap = max(self._scaler.px(180), width - btn_w - self._scaler.px(32))
        if abs(new_wrap - self._last_wrap) >= 4:
            self._last_wrap = new_wrap
            self._label.configure(wraplength=new_wrap)


class PasswordEntryController:
    """Manages a password ttk.Entry with optional edit-mode placeholder without masking placeholder text."""

    def __init__(self, entry: ttk.Entry) -> None:
        self.entry = entry
        self._placeholder = ""
        self._showing_placeholder = False
        self._show_plain = False
        self._has_focus = False
        self._invalid = False

        self.entry.bind("<FocusIn>", self._on_focus_in, add="+")
        self.entry.bind("<FocusOut>", self._on_focus_out, add="+")

    def set_placeholder(self, placeholder: str) -> None:
        self._placeholder = placeholder
        if self._showing_placeholder:
            if not placeholder:
                self._clear_placeholder()
            else:
                self.entry.delete(0, tk.END)
                self.entry.insert(0, placeholder)
        elif not self._has_focus and self.entry.get() == "" and placeholder:
            self._apply_placeholder()

    def set_show_plain(self, show_plain: bool) -> None:
        self._show_plain = bool(show_plain)
        if not self._showing_placeholder:
            self.entry.configure(show="" if self._show_plain else "*")

    def get_password(self) -> str:
        if self._showing_placeholder:
            return ""
        return self.entry.get()

    def set_password(self, value: str) -> None:
        self._showing_placeholder = False
        self.entry.delete(0, tk.END)
        if value:
            self._restore_normal_appearance()
            self.entry.insert(0, value)
        elif not self._has_focus and self._placeholder:
            self._apply_placeholder()
        else:
            self._restore_normal_appearance()

    def set_invalid(self, invalid: bool) -> None:
        self._invalid = invalid
        if not self._showing_placeholder:
            self.entry.configure(style="Invalid.TEntry" if invalid else "TEntry")

    def _apply_placeholder(self) -> None:
        self._showing_placeholder = True
        self.entry.delete(0, tk.END)
        self.entry.configure(show="", foreground=PALETTE.fg_placeholder, style="Placeholder.TEntry")
        self.entry.insert(0, self._placeholder)

    def _clear_placeholder(self) -> None:
        if self._showing_placeholder:
            self._showing_placeholder = False
            self.entry.delete(0, tk.END)
        self._restore_normal_appearance()

    def _restore_normal_appearance(self) -> None:
        self.entry.configure(
            show="" if self._show_plain else "*",
            foreground=PALETTE.fg_danger if self._invalid else PALETTE.fg_primary,
            style="Invalid.TEntry" if self._invalid else "TEntry",
        )

    def _on_focus_in(self, _event: tk.Event) -> None:  # type: ignore[type-arg]
        self._has_focus = True
        if self._showing_placeholder:
            self._clear_placeholder()

    def _on_focus_out(self, _event: tk.Event) -> None:  # type: ignore[type-arg]
        self._has_focus = False
        if not self._showing_placeholder and self.entry.get() == "" and self._placeholder:
            self._apply_placeholder()


class PlaceholderEntryController:
    """Manages a standard ttk.Entry with muted placeholder text and validation styling."""

    def __init__(
        self,
        entry: ttk.Entry,
        placeholder: str = "",
        *,
        on_change: Callable[[], None] | None = None,
    ) -> None:
        self.entry = entry
        self._placeholder = placeholder
        self._on_change = on_change
        self._showing_placeholder = False
        self._has_focus = False
        self._invalid = False
        self._last_emitted_value = ""

        self.entry.bind("<FocusIn>", self._on_focus_in, add="+")
        self.entry.bind("<FocusOut>", self._on_focus_out, add="+")
        self.entry.bind("<KeyRelease>", self._check_change, add="+")
        self.entry.bind("<<Paste>>", lambda _e: self.entry.after_idle(self._check_change), add="+")
        self.entry.bind("<<Cut>>", lambda _e: self.entry.after_idle(self._check_change), add="+")

        if placeholder and self.entry.get() == "":
            self._apply_placeholder()

    def set_placeholder(self, placeholder: str) -> None:
        self._placeholder = placeholder
        if self._showing_placeholder:
            if not placeholder:
                self._clear_placeholder()
            else:
                self.entry.delete(0, tk.END)
                self.entry.insert(0, placeholder)
        elif not self._has_focus and self.entry.get() == "" and placeholder:
            self._apply_placeholder()

    def get_value(self) -> str:
        if self._showing_placeholder:
            return ""
        return self.entry.get()

    def set_value(self, value: str) -> None:
        self._showing_placeholder = False
        self.entry.delete(0, tk.END)
        self._last_emitted_value = value
        if value:
            self._restore_normal_appearance()
            self.entry.insert(0, value)
        elif not self._has_focus and self._placeholder:
            self._apply_placeholder()
        else:
            self._restore_normal_appearance()

    def set_invalid(self, invalid: bool) -> None:
        self._invalid = bool(invalid)
        if self._showing_placeholder:
            if self._invalid:
                self.entry.configure(foreground=PALETTE.fg_danger, style="Invalid.TEntry")
            else:
                self.entry.configure(foreground=PALETTE.fg_placeholder, style="Placeholder.TEntry")
        else:
            self._restore_normal_appearance()

    def _apply_placeholder(self) -> None:
        self._showing_placeholder = True
        self.entry.delete(0, tk.END)
        if self._invalid:
            self.entry.configure(foreground=PALETTE.fg_danger, style="Invalid.TEntry")
        else:
            self.entry.configure(foreground=PALETTE.fg_placeholder, style="Placeholder.TEntry")
        self.entry.insert(0, self._placeholder)

    def _clear_placeholder(self) -> None:
        if self._showing_placeholder:
            self._showing_placeholder = False
            self.entry.delete(0, tk.END)
        self._restore_normal_appearance()

    def _restore_normal_appearance(self) -> None:
        self.entry.configure(
            foreground=PALETTE.fg_danger if self._invalid else PALETTE.fg_primary,
            style="Invalid.TEntry" if self._invalid else "TEntry",
        )

    def _on_focus_in(self, _event: tk.Event) -> None:  # type: ignore[type-arg]
        self._has_focus = True
        if self._showing_placeholder:
            self._clear_placeholder()

    def _on_focus_out(self, _event: tk.Event) -> None:  # type: ignore[type-arg]
        self._has_focus = False
        if not self._showing_placeholder and self.entry.get() == "" and self._placeholder:
            self._apply_placeholder()
        self._check_change()

    def _check_change(self, _event: tk.Event | None = None) -> None:  # type: ignore[type-arg]
        cur = self.get_value()
        if cur != self._last_emitted_value:
            self._last_emitted_value = cur
            if self._on_change is not None:
                self._on_change()


class ScrollableFrame(ttk.Frame):
    """Vertically scrollable container that only scrolls on wheel when content exceeds viewport."""

    def __init__(self, master: tk.Misc, scaler: DpiScaler, surface_bg: str = "") -> None:
        super().__init__(master)
        self._scaler = scaler
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)

        if not surface_bg:
            surface_bg = str(ttk.Style(self).lookup("TFrame", "background") or "#F0F0F0")

        self.canvas = tk.Canvas(
            self,
            bd=0,
            highlightthickness=0,
            background=surface_bg,
            yscrollincrement=scaler.px(20),
        )
        self.vsb = ttk.Scrollbar(self, orient=tk.VERTICAL, command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.vsb.set)

        self.canvas.grid(row=0, column=0, sticky="nsew")
        self.vsb.grid(row=0, column=1, sticky="ns")

        self.content = ttk.Frame(self.canvas)
        self._window_id = self.canvas.create_window((0, 0), window=self.content, anchor="nw")

        self.canvas.bind("<Configure>", self._on_canvas_configure, add="+")
        self.content.bind("<Configure>", self._on_content_configure, add="+")
        self.bind("<Enter>", self._bind_wheel, add="+")
        self.bind("<Leave>", self._unbind_wheel, add="+")

    def _on_canvas_configure(self, event: tk.Event) -> None:  # type: ignore[type-arg]
        width = max(1, int(event.width))
        self.canvas.itemconfigure(self._window_id, width=width)
        self._sync_scrollregion()

    def _on_content_configure(self, _event: tk.Event) -> None:  # type: ignore[type-arg]
        self._sync_scrollregion()

    def _sync_scrollregion(self) -> None:
        canvas_w = max(1, self.canvas.winfo_width())
        canvas_h = max(1, self.canvas.winfo_height())
        content_h = max(1, self.content.winfo_reqheight())
        region_h = max(canvas_h, content_h)
        self.canvas.configure(scrollregion=(0, 0, canvas_w, region_h))
        if content_h <= canvas_h + 2:
            self.canvas.yview_moveto(0.0)

    def _can_scroll(self) -> bool:
        return self.content.winfo_reqheight() > self.canvas.winfo_height() + 2

    def _bind_wheel(self, _event: tk.Event) -> None:  # type: ignore[type-arg]
        self.winfo_toplevel().bind_all("<MouseWheel>", self._on_mousewheel)

    def _unbind_wheel(self, _event: tk.Event) -> None:  # type: ignore[type-arg]
        try:
            self.winfo_toplevel().unbind_all("<MouseWheel>")
        except tk.TclError:
            pass

    def _on_mousewheel(self, event: tk.Event) -> None:  # type: ignore[type-arg]
        if not self.winfo_ismapped() or not self._can_scroll():
            return
        target = self.winfo_containing(event.x_root, event.y_root)
        if target is None or not _is_descendant(target, self):
            return
        # Allow nested scrollable widgets (Text logs, Treeviews, Listboxes) to handle their own wheel.
        curr: tk.Misc | None = target
        while curr is not None and curr is not self:
            if isinstance(curr, (tk.Text, ttk.Treeview, tk.Listbox)):
                return
            curr = curr.master  # type: ignore[assignment]

        delta = int(getattr(event, "delta", 0))
        if delta == 0:
            return
        steps = -int(delta / 120) if abs(delta) >= 120 else (-1 if delta > 0 else 1)
        self.canvas.yview_scroll(steps * 2, "units")


@dataclass(frozen=True, slots=True)
class ColumnSpec:
    id: str
    title: str
    width_dip: int
    minwidth_dip: int = 64
    anchor: AnchorMode = "w"
    stretch: bool = False
    sort_mode: SortMode = "str"


@dataclass(frozen=True, slots=True)
class TableRow:
    iid: str
    values: tuple[str, ...]
    sort_keys: dict[str, Any] | None = None
    tags: tuple[str, ...] = ()


def _ip_sort_tuple(value: Any) -> tuple[int, tuple[int, ...], str]:
    text = str(value or "").strip()
    parts = text.split(".")
    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return (0, tuple(int(p) for p in parts), "")
    return (1, (999, 999, 999, 999), text.lower())


def _compute_sort_key(row: TableRow, col_idx: int, spec: ColumnSpec) -> Any:
    raw = row.sort_keys.get(spec.id) if row.sort_keys and spec.id in row.sort_keys else row.values[col_idx]
    if spec.sort_mode == "ip":
        return _ip_sort_tuple(raw)
    if spec.sort_mode == "int":
        try:
            return (0, int(raw))
        except (TypeError, ValueError):
            return (1, 0)
    return str(raw or "").lower()


class SortableTreeview(ttk.Treeview):
    """Treeview with DPI-scaled columns and click-to-sort headings."""

    def __init__(
        self,
        master: tk.Misc,
        scaler: DpiScaler,
        columns: Sequence[ColumnSpec],
        *,
        height: int = 8,
    ) -> None:
        col_ids = tuple(c.id for c in columns)
        super().__init__(
            master,
            columns=col_ids,
            show="headings",
            selectmode="browse",
            height=height,
        )
        self._scaler = scaler
        self._specs: tuple[ColumnSpec, ...] = tuple(columns)
        self._spec_by_id: dict[str, tuple[int, ColumnSpec]] = {
            spec.id: (idx, spec) for idx, spec in enumerate(self._specs)
        }
        self._rows: list[TableRow] = []
        self._sort_col: str | None = None
        self._sort_desc: bool = False

        for spec in self._specs:
            self.heading(
                spec.id,
                text=spec.title,
                anchor=spec.anchor,
                command=lambda cid=spec.id: self.sort_by_column(cid),
            )
            self.column(
                spec.id,
                width=scaler.px(spec.width_dip),
                minwidth=scaler.px(spec.minwidth_dip),
                anchor=spec.anchor,
                stretch=spec.stretch,
            )

        self.tag_configure("disabled", foreground=PALETTE.row_disabled_fg)
        self.tag_configure("expired", foreground=PALETTE.row_expired_fg)

    @property
    def row_count(self) -> int:
        return len(self._rows)

    def set_rows(self, rows: Sequence[TableRow], *, preserve_selection: bool = True) -> None:
        selected = self.selected_iid() if preserve_selection else None
        self._rows = list(rows)
        self._render_rows(selected_iid=selected)

    def selected_iid(self) -> str | None:
        sel = self.selection()
        return str(sel[0]) if sel else None

    def clear_selection(self) -> None:
        sel = self.selection()
        if sel:
            self.selection_remove(*sel)

    def sort_by_column(self, col_id: str, *, descending: bool | None = None) -> None:
        if col_id not in self._spec_by_id:
            return
        if descending is not None:
            self._sort_col = col_id
            self._sort_desc = descending
        elif self._sort_col == col_id:
            self._sort_desc = not self._sort_desc
        else:
            self._sort_col = col_id
            self._sort_desc = False

        for spec in self._specs:
            suffix = ""
            if spec.id == self._sort_col:
                suffix = " ▼" if self._sort_desc else " ▲"
            self.heading(spec.id, text=f"{spec.title}{suffix}")

        self._render_rows(selected_iid=self.selected_iid())

    def _render_rows(self, *, selected_iid: str | None = None) -> None:
        display_rows = list(self._rows)
        if self._sort_col is not None and self._sort_col in self._spec_by_id:
            col_idx, spec = self._spec_by_id[self._sort_col]
            display_rows.sort(
                key=lambda r: _compute_sort_key(r, col_idx, spec),
                reverse=self._sort_desc,
            )

        existing = self.get_children()
        if existing:
            self.delete(*existing)

        restored = False
        for row in display_rows:
            self.insert("", tk.END, iid=row.iid, values=row.values, tags=row.tags)
            if selected_iid is not None and row.iid == selected_iid:
                restored = True

        if restored and selected_iid is not None:
            self.selection_set(selected_iid)
            self.focus(selected_iid)


class DataTable(ttk.Frame):
    """Enhanced Treeview table with scrollbar, empty-state overlay, and right-click support."""

    def __init__(
        self,
        master: tk.Misc,
        scaler: DpiScaler,
        columns: Sequence[ColumnSpec],
        *,
        height: int = 8,
        empty_title: str = "暂无数据",
        empty_hint: str = "",
        on_select: Callable[[str | None], None] | None = None,
        on_right_click: Callable[[str, tk.Event], None] | None = None,  # type: ignore[type-arg]
    ) -> None:
        super().__init__(master)
        self._scaler = scaler
        self._on_select = on_select
        self._on_right_click = on_right_click

        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)

        self.tree = SortableTreeview(self, scaler, columns, height=height)
        self.vsb = ttk.Scrollbar(self, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=self.vsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        self.vsb.grid(row=0, column=1, sticky="ns")

        # Empty-state overlay placed inside the body region of the Treeview
        self._empty_box = tk.Frame(self.tree, bg="#FFFFFF", bd=0, highlightthickness=0)
        self._lbl_empty_title = tk.Label(
            self._empty_box,
            text=empty_title,
            font=(FONT_FAMILY_UI, 10, "bold"),
            fg=PALETTE.fg_secondary,
            bg="#FFFFFF",
        )
        self._lbl_empty_title.pack( pady=(0, scaler.px(4)))
        self._lbl_empty_hint = tk.Label(
            self._empty_box,
            text=empty_hint,
            font=(FONT_FAMILY_UI, 9),
            fg=PALETTE.fg_muted,
            bg="#FFFFFF",
            justify=tk.CENTER,
        )
        if empty_hint:
            self._lbl_empty_hint.pack()

        self.tree.bind("<<TreeviewSelect>>", self._handle_select, add="+")
        self.tree.bind("<Button-3>", self._handle_right_click, add="+")
        self._update_empty_overlay()

    def set_empty_message(self, title: str, hint: str = "") -> None:
        self._lbl_empty_title.configure(text=title)
        self._lbl_empty_hint.configure(text=hint)
        if hint:
            self._lbl_empty_hint.pack()
        else:
            self._lbl_empty_hint.pack_forget()
        self._update_empty_overlay()

    def set_rows(self, rows: Sequence[TableRow], *, preserve_selection: bool = True) -> None:
        prev_sel = self.tree.selected_iid()
        self.tree.set_rows(rows, preserve_selection=preserve_selection)
        self._update_empty_overlay()
        new_sel = self.tree.selected_iid()
        if prev_sel != new_sel and self._on_select is not None:
            self._on_select(new_sel)

    def selected_iid(self) -> str | None:
        return self.tree.selected_iid()

    def clear_selection(self) -> None:
        had_sel = self.tree.selected_iid() is not None
        self.tree.clear_selection()
        if had_sel and self._on_select is not None:
            self._on_select(None)

    def _update_empty_overlay(self) -> None:
        if self.tree.row_count == 0:
            self._empty_box.place(relx=0.5, rely=0.56, anchor="center")
        else:
            self._empty_box.place_forget()

    def _handle_select(self, _event: tk.Event) -> None:  # type: ignore[type-arg]
        if self._on_select is not None:
            self._on_select(self.tree.selected_iid())

    def _handle_right_click(self, event: tk.Event) -> None:  # type: ignore[type-arg]
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        if self.tree.selected_iid() != iid:
            self.tree.selection_set(iid)
            self.tree.focus(iid)
            if self._on_select is not None:
                self._on_select(iid)
        if self._on_right_click is not None:
            self._on_right_click(str(iid), event)


def _is_descendant(widget: tk.Misc, ancestor: tk.Misc) -> bool:
    curr: tk.Misc | None = widget
    while curr is not None:
        if curr is ancestor:
            return True
        curr = curr.master  # type: ignore[assignment]
    return False
