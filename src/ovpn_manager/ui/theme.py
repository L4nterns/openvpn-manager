"""DPI scaling, color palette, and dynamic font-metric ttk styling."""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import sys
import tkinter as tk
import tkinter.font as tkfont
from dataclasses import dataclass
from tkinter import ttk
from typing import Literal

BadgeVariant = Literal["neutral", "info", "ok", "warn", "danger"]

FONT_FAMILY_UI = "Microsoft YaHei UI"
FONT_FAMILY_MONO = "Consolas"

SPI_GETWORKAREA = 0x0030


@dataclass(frozen=True, slots=True)
class SemanticColors:
    bg: str
    border: str
    fg: str


@dataclass(frozen=True, slots=True)
class ThemePalette:
    fg_primary: str = "#0F172A"
    fg_secondary: str = "#334155"
    fg_muted: str = "#64748B"
    fg_placeholder: str = "#94A3B8"
    fg_sep: str = "#94A3B8"
    fg_ok: str = "#15803D"
    fg_warn: str = "#B45309"
    fg_danger: str = "#B91C1C"
    fg_info: str = "#1D4ED8"

    bg_log: str = "#F8FAFC"
    fg_log: str = "#1E293B"
    border_subtle: str = "#CBD5E1"
    row_disabled_fg: str = "#94A3B8"
    row_expired_fg: str = "#C2410C"


PALETTE = ThemePalette()

BADGE_STYLES: dict[BadgeVariant, SemanticColors] = {
    "neutral": SemanticColors(bg="#F1F5F9", border="#CBD5E1", fg="#475569"),
    "info": SemanticColors(bg="#EFF6FF", border="#93C5FD", fg="#1E40AF"),
    "ok": SemanticColors(bg="#DCFCE7", border="#86EFAC", fg="#166534"),
    "warn": SemanticColors(bg="#FEF3C7", border="#FCD34D", fg="#92400E"),
    "danger": SemanticColors(bg="#FEE2E2", border="#FCA5A5", fg="#991B1B"),
}


@dataclass(frozen=True, slots=True)
class ThemeMetrics:
    scale: float
    linespace: int
    treeview_rowheight: int
    surface_bg: str


class DpiScaler:
    """Logical-to-physical pixel converter and Windows workarea geometry helper."""

    def __init__(self, root: tk.Misc, override_scale: float | None = None) -> None:
        self._root = root
        if override_scale is not None:
            self.scale = max(0.75, float(override_scale))
            try:
                root.tk.call("tk", "scaling", (self.scale * 96.0) / 72.0)
            except tk.TclError:
                pass
        else:
            try:
                dpi = float(root.winfo_fpixels("1i"))
            except tk.TclError:
                dpi = 96.0
            self.scale = max(0.75, dpi / 96.0)

    def px(self, logical_px: float) -> int:
        if logical_px == 0:
            return 0
        scaled = int(round(abs(logical_px) * self.scale))
        val = max(1, scaled)
        return val if logical_px > 0 else -val

    def pad(self, *logical_values: float) -> tuple[int, ...]:
        return tuple(self.px(v) for v in logical_values)

    def get_workarea(self) -> tuple[int, int, int, int]:
        """Return usable desktop workarea (left, top, width, height) in physical pixels."""
        if sys.platform == "win32":
            rect = ctypes.wintypes.RECT()
            try:
                user32 = ctypes.WinDLL("user32", use_last_error=True)
                spi_fn = user32.SystemParametersInfoW
                spi_fn.argtypes = [
                    ctypes.wintypes.UINT,
                    ctypes.wintypes.UINT,
                    ctypes.c_void_p,
                    ctypes.wintypes.UINT,
                ]
                spi_fn.restype = ctypes.wintypes.BOOL
                ok = spi_fn(SPI_GETWORKAREA, 0, ctypes.byref(rect), 0)
                if ok and rect.right > rect.left and rect.bottom > rect.top:
                    return (
                        int(rect.left),
                        int(rect.top),
                        int(rect.right - rect.left),
                        int(rect.bottom - rect.top),
                    )
            except (AttributeError, OSError):
                pass
        sw = max(800, int(self._root.winfo_screenwidth()))
        sh = max(600, int(self._root.winfo_screenheight()))
        return (0, 0, sw, sh)

    def apply_window_geometry(
        self,
        win: tk.Wm,
        logical_w: int = 1120,
        logical_h: int = 780,
        min_logical_w: int = 960,
        min_logical_h: int = 640,
    ) -> None:
        wa_x, wa_y, wa_w, wa_h = self.get_workarea()
        margin = self.px(32)
        avail_w = max(640, wa_w - margin)
        avail_h = max(460, wa_h - margin)

        min_w = min(self.px(min_logical_w), avail_w)
        min_h = min(self.px(min_logical_h), avail_h)
        target_w = max(min_w, min(self.px(logical_w), avail_w))
        target_h = max(min_h, min(self.px(logical_h), avail_h))

        pos_x = wa_x + max(0, (wa_w - target_w) // 2)
        pos_y = wa_y + max(0, (wa_h - target_h) // 2)

        win.minsize(min_w, min_h)
        win.geometry(f"{target_w}x{target_h}+{pos_x}+{pos_y}")

    def center_dialog(
        self,
        dialog: tk.Toplevel,
        parent: tk.Misc,
        min_logical_w: int = 460,
        min_logical_h: int = 220,
    ) -> None:
        dialog.update_idletasks()
        wa_x, wa_y, wa_w, wa_h = self.get_workarea()
        margin = self.px(32)
        avail_w = max(360, wa_w - margin)
        avail_h = max(220, wa_h - margin)

        req_w = dialog.winfo_reqwidth()
        req_h = dialog.winfo_reqheight()
        w = min(avail_w, max(req_w, self.px(min_logical_w)))
        h = min(avail_h, max(req_h, self.px(min_logical_h)))

        try:
            px_left = parent.winfo_rootx()
            py_top = parent.winfo_rooty()
            pw = parent.winfo_width()
            ph = parent.winfo_height()
            pos_x = px_left + (pw - w) // 2
            pos_y = py_top + (ph - h) // 2
        except tk.TclError:
            pos_x = wa_x + (wa_w - w) // 2
            pos_y = wa_y + (wa_h - h) // 2

        pos_x = max(wa_x + self.px(8), min(pos_x, wa_x + wa_w - w - self.px(8)))
        pos_y = max(wa_y + self.px(8), min(pos_y, wa_y + wa_h - h - self.px(8)))

        dialog.minsize(min(w, avail_w), min(h, avail_h))
        dialog.geometry(f"{w}x{h}+{pos_x}+{pos_y}")


def apply_theme(root: tk.Misc, scaler: DpiScaler) -> ThemeMetrics:
    """Configure ttk styles using measured font metrics for zero High-DPI clipping."""
    style = ttk.Style(root)
    for candidate in ("vista", "xpnative", "clam"):
        if candidate in style.theme_names():
            try:
                style.theme_use(candidate)
                break
            except tk.TclError:
                continue

    for named_font in ("TkDefaultFont", "TkTextFont", "TkMenuFont"):
        try:
            tkfont.nametofont(named_font, root=root).configure(
                family=FONT_FAMILY_UI, size=9
            )
        except tk.TclError:
            pass

    body_font = tkfont.Font(root=root, family=FONT_FAMILY_UI, size=9)
    linespace = max(16, int(body_font.metrics("linespace")))
    rowheight = linespace + scaler.px(11)

    font_base = (FONT_FAMILY_UI, 9)
    font_bold = (FONT_FAMILY_UI, 9, "bold")
    font_card = (FONT_FAMILY_UI, 10, "bold")
    font_title = (FONT_FAMILY_UI, 14, "bold")

    style.configure(".", font=font_base)
    style.configure("Treeview", font=font_base, rowheight=rowheight)
    style.configure("Treeview.Heading", font=font_bold, padding=scaler.pad(8, 4))
    style.configure("TNotebook.Tab", font=font_base, padding=scaler.pad(15, 5))

    style.configure("TButton", padding=scaler.pad(10, 4))
    style.configure("Compact.TButton", padding=scaler.pad(8, 2))
    style.configure("Primary.TButton", font=font_bold, padding=scaler.pad(12, 4))
    style.configure("Danger.TButton", foreground=PALETTE.fg_danger, padding=scaler.pad(10, 4))

    style.configure("TLabelframe", padding=scaler.pad(10, 3, 10, 6))
    style.configure("TLabelframe.Label", font=font_card, foreground=PALETTE.fg_primary)

    style.configure("Title.TLabel", font=font_title, foreground=PALETTE.fg_primary)
    style.configure("CardTitle.TLabel", font=font_card, foreground=PALETTE.fg_primary)
    style.configure("Strong.TLabel", font=font_bold, foreground=PALETTE.fg_primary)
    style.configure("Muted.TLabel", foreground=PALETTE.fg_muted)
    style.configure("Sep.TLabel", foreground=PALETTE.fg_sep)
    style.configure("Ok.TLabel", foreground=PALETTE.fg_ok)
    style.configure("Warn.TLabel", foreground=PALETTE.fg_warn)
    style.configure("Danger.TLabel", foreground=PALETTE.fg_danger)
    style.configure("Info.TLabel", foreground=PALETTE.fg_info)

    style.configure("Invalid.TEntry", foreground=PALETTE.fg_danger)
    style.configure("Placeholder.TEntry", foreground=PALETTE.fg_placeholder)

    surface_bg = str(style.lookup("TFrame", "background") or "")
    if not surface_bg:
        try:
            surface_bg = str(root.cget("background"))
        except tk.TclError:
            surface_bg = "#F0F0F0"

    return ThemeMetrics(
        scale=scaler.scale,
        linespace=linespace,
        treeview_rowheight=rowheight,
        surface_bg=surface_bg,
    )
