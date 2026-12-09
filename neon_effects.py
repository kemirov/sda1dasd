from __future__ import annotations

import ctypes
import os
import time
from collections import deque
from typing import Any, Callable
import tkinter as tk
from tkinter import font as tkfont


def blend_hex(color_a: str, color_b: str, amount: float) -> str:
    """Blend color_a toward color_b; amount=0 returns a, amount=1 returns b."""
    amount = max(0.0, min(1.0, float(amount)))
    a = tuple(int(color_a[index:index + 2], 16) for index in (1, 3, 5))
    b = tuple(int(color_b[index:index + 2], 16) for index in (1, 3, 5))
    mixed = tuple(round(left + (right - left) * amount) for left, right in zip(a, b))
    return "#" + "".join(f"{channel:02X}" for channel in mixed)


def live_trail_points(points: list[tuple[float, float, float]], now: float, lifetime: float = 0.42):
    """Return only cursor points that have not faded out yet."""
    return [(x, y, stamp) for x, y, stamp in points if 0 <= now - stamp <= lifetime]


class GlassButton(tk.Canvas):
    """Canvas button with a faux-translucent glass surface and raised 3D bevel.

    Tk widgets do not support per-widget alpha on Windows. This control simulates
    glass with layered tint, stippled shine, bevels and neon edge lighting.
    """

    def __init__(
        self,
        master: tk.Misc,
        text: str,
        command: Callable[[], Any] | None,
        role: str,
        palette: dict[str, str],
        **kwargs: Any,
    ) -> None:
        self._text = str(text)
        self._command = command
        self._role = role
        self._state = str(kwargs.pop("state", "normal"))
        self._font_spec = kwargs.pop("font", ("Segoe UI", 9, "bold"))
        self._padx = int(kwargs.pop("padx", 13))
        self._pady = int(kwargs.pop("pady", 10))
        self._anchor = str(kwargs.pop("anchor", "center"))
        self._justify = str(kwargs.pop("justify", "center"))
        self._cursor = str(kwargs.pop("cursor", "hand2"))
        self._surface = palette.get("accent" if role == "primary" else "secondary", "#241139")
        self._fg = "#FFFFFF" if role == "primary" else palette.get("text", "#F6EEFF")
        self._active_surface = palette.get("accent_hover", "#9225D6")
        self._active_fg = "#FFFFFF"
        self._edge = str(kwargs.pop("highlightbackground", palette.get("border", "#54217D")))
        self._glow = str(kwargs.pop("highlightcolor", palette.get("nav_glow", "#D64BFF")))
        self._edge_width = int(kwargs.pop("highlightthickness", 1) or 0)
        self._update_requested_size_safe = False
        self._hover = False
        self._pressed = False
        self._focused = False
        self._destroyed = False
        self._canvas_bg = self._parent_background(master, palette.get("bg", "#080513"))
        self._font_obj: tkfont.Font | None = None

        super().__init__(
            master,
            bd=0,
            borderwidth=0,
            highlightthickness=0,
            relief="flat",
            background=self._canvas_bg,
            cursor=self._cursor,
            takefocus=True,
        )
        self._update_font()
        self._update_requested_size()
        self.bind("<Configure>", self._on_configure, add="+")
        self.bind("<Enter>", self._on_enter, add="+")
        self.bind("<Leave>", self._on_leave, add="+")
        self.bind("<ButtonPress-1>", self._on_press, add="+")
        self.bind("<ButtonRelease-1>", self._on_release, add="+")
        self.bind("<FocusIn>", self._on_focus_in, add="+")
        self.bind("<FocusOut>", self._on_focus_out, add="+")
        self.bind("<space>", self._on_key_invoke, add="+")
        self.bind("<Return>", self._on_key_invoke, add="+")
        self._draw()

    @staticmethod
    def _parent_background(parent: tk.Misc, fallback: str) -> str:
        try:
            return str(parent.cget("bg"))
        except (tk.TclError, TypeError):
            return fallback

    def _update_font(self) -> None:
        try:
            self._font_obj = tkfont.Font(self, font=self._font_spec)
        except tk.TclError:
            self._font_obj = tkfont.Font(self, family="Segoe UI", size=9, weight="bold")

    def _update_requested_size(self) -> None:
        if self._font_obj is None:
            return
        text_width = max(1, self._font_obj.measure(self._text))
        line_height = max(16, int(self._font_obj.metrics("linespace")))
        width = max(88, text_width + self._padx * 2 + 28)
        height = max(38, line_height + self._pady * 2 + 12)
        super().configure(width=width, height=height)

    def configure(self, cnf: Any = None, **kwargs: Any) -> Any:  # noqa: A003 - Tkinter API name
        if cnf:
            if isinstance(cnf, dict):
                kwargs = {**cnf, **kwargs}
            else:
                return super().configure(cnf, **kwargs)

        passthrough: dict[str, Any] = {}
        if "text" in kwargs:
            self._text = str(kwargs.pop("text"))
            self._update_requested_size_safe = True
        if "command" in kwargs:
            self._command = kwargs.pop("command")
        if "state" in kwargs:
            self._state = str(kwargs.pop("state"))
        if "bg" in kwargs or "background" in kwargs:
            surface_value = kwargs.pop("bg") if "bg" in kwargs else kwargs.pop("background")
            self._surface = str(surface_value)
            self._canvas_bg = self._parent_background(self.master, self._canvas_bg)
            passthrough["background"] = self._canvas_bg
        if "fg" in kwargs or "foreground" in kwargs:
            self._fg = str(kwargs.pop("fg", kwargs.pop("foreground", self._fg)))
        if "activebackground" in kwargs:
            self._active_surface = str(kwargs.pop("activebackground"))
        if "activeforeground" in kwargs:
            self._active_fg = str(kwargs.pop("activeforeground"))
        if "highlightbackground" in kwargs:
            self._edge = str(kwargs.pop("highlightbackground"))
        if "highlightcolor" in kwargs:
            self._glow = str(kwargs.pop("highlightcolor"))
        if "highlightthickness" in kwargs:
            try:
                self._edge_width = int(kwargs.pop("highlightthickness"))
            except (TypeError, ValueError):
                kwargs.pop("highlightthickness", None)
        if "font" in kwargs:
            self._font_spec = kwargs.pop("font")
            self._update_font()
            self._update_requested_size_safe = True
        if "padx" in kwargs:
            self._padx = int(kwargs.pop("padx"))
            self._update_requested_size_safe = True
        if "pady" in kwargs:
            self._pady = int(kwargs.pop("pady"))
            self._update_requested_size_safe = True
        if "anchor" in kwargs:
            self._anchor = str(kwargs.pop("anchor"))
        if "justify" in kwargs:
            self._justify = str(kwargs.pop("justify"))
        if "cursor" in kwargs:
            self._cursor = str(kwargs.pop("cursor"))
            passthrough["cursor"] = self._cursor
        for key in ("width", "height", "takefocus", "scrollregion", "xscrollincrement", "yscrollincrement"):
            if key in kwargs:
                passthrough[key] = kwargs.pop(key)
        passthrough.update(kwargs)
        if passthrough:
            super().configure(**passthrough)
        if getattr(self, "_update_requested_size_safe", False):
            self._update_requested_size_safe = False
            self._update_requested_size()
        if hasattr(self, "_hover"):
            self._draw()
        return None

    config = configure

    def _rounded_polygon(self, x1: float, y1: float, x2: float, y2: float, radius: float) -> list[float]:
        radius = max(3, min(radius, (x2 - x1) / 2, (y2 - y1) / 2))
        return [
            x1 + radius, y1, x2 - radius, y1,
            x2, y1 + radius, x2, y2 - radius,
            x2 - radius, y2, x1 + radius, y2,
            x1, y2 - radius, x1, y1 + radius,
        ]

    def _draw_round(self, x1: float, y1: float, x2: float, y2: float, radius: float, **options: Any) -> None:
        self.create_polygon(
            self._rounded_polygon(x1, y1, x2, y2, radius),
            smooth=True,
            splinesteps=16,
            **options,
        )

    def _draw(self) -> None:
        if self._destroyed:
            return
        try:
            self.delete("all")
            width = max(self.winfo_width(), self.winfo_reqwidth())
            height = max(self.winfo_height(), self.winfo_reqheight())
            if width < 8 or height < 8:
                return
            disabled = self._state == "disabled"
            hovered = self._hover and not disabled
            pressed = self._pressed and not disabled
            surface = self._active_surface if hovered else self._surface
            text_color = self._active_fg if hovered else self._fg
            parent_bg = self._parent_background(self.master, self._canvas_bg)
            self._canvas_bg = parent_bg
            super().configure(background=parent_bg)

            inset = 3
            bottom = 3 if not pressed else 1
            x1, y1, x2, y2 = inset, inset, width - inset, height - inset - bottom
            radius = min(14, max(8, height * 0.28))
            shadow = blend_hex(surface, "#02010A", 0.66)
            edge = self._glow if hovered or self._focused else self._edge
            edge_width = 3 if hovered else (2 if self._focused else 1)

            # Dark offset shadow creates depth beneath the glass surface.
            self._draw_round(x1 + 1, y1 + 4, x2 - 1, y2 + 2, radius, fill=shadow, outline=shadow, width=1)
            # Outer neon halo and tinted glass body.
            if hovered:
                self._draw_round(x1 - 1, y1 - 1, x2 + 1, y2, radius + 2, fill="", outline=blend_hex(edge, parent_bg, 0.18), width=5)
            body = blend_hex(surface, parent_bg, 0.10)
            if self._role == "nav" and not hovered:
                body = blend_hex(body, self._glow, 0.09)
            if disabled:
                body = blend_hex(body, parent_bg, 0.58)
                text_color = blend_hex(text_color, parent_bg, 0.42)
            self._draw_round(x1, y1, x2, y2, radius, fill=body, outline=edge, width=max(1, edge_width))
            # Layered sheen and darker lower bevel create a glass / 3D appearance.
            shine_y2 = y1 + max(5, (y2 - y1) * 0.42)
            shine = blend_hex(body, "#FFFFFF", 0.12 if not hovered else 0.20)
            self._draw_round(x1 + 3, y1 + 2, x2 - 3, shine_y2, max(5, radius - 3), fill=shine, outline="")
            lower_y1 = y2 - max(5, (y2 - y1) * 0.20)
            self._draw_round(x1 + 3, lower_y1, x2 - 3, y2 - 2, max(5, radius - 4), fill=blend_hex(body, "#02010A", 0.16), outline="")
            # Thin specular line along the upper bevel.
            self.create_line(x1 + radius, y1 + 2, x2 - radius, y1 + 2, fill=blend_hex(edge, "#FFFFFF", 0.68), width=1)
            self.create_line(x1 + radius, y2 - 1, x2 - radius, y2 - 1, fill=blend_hex(edge, "#000000", 0.48), width=1)

            if self._anchor in {"w", "nw", "sw"}:
                text_x = x1 + self._padx + 5
                text_anchor = "w"
            elif self._anchor in {"e", "ne", "se"}:
                text_x = x2 - self._padx - 5
                text_anchor = "e"
            else:
                text_x = (x1 + x2) / 2
                text_anchor = "center"
            text_y = (y1 + y2) / 2 + (2 if pressed else 0)
            self.create_text(text_x + 1, text_y + 1, text=self._text, fill=shadow, font=self._font_spec, anchor=text_anchor, justify=self._justify)
            self.create_text(text_x, text_y, text=self._text, fill=text_color, font=self._font_spec, anchor=text_anchor, justify=self._justify)
            if self._role == "primary" and not disabled:
                self.create_oval(x1 + 8, text_y - 2, x1 + 12, text_y + 2, fill=blend_hex(edge, "#FFFFFF", 0.2), outline="")
        except tk.TclError:
            pass

    def _on_configure(self, _event: tk.Event) -> None:
        self._draw()

    def _on_enter(self, _event: tk.Event) -> None:
        self._hover = True
        self._draw()

    def _on_leave(self, _event: tk.Event) -> None:
        self._hover = False
        self._pressed = False
        self._draw()

    def _on_press(self, _event: tk.Event) -> None:
        if self._state == "disabled":
            return
        self._pressed = True
        try:
            self.focus_set()
        except tk.TclError:
            pass
        self._draw()

    def _on_release(self, event: tk.Event) -> None:
        was_pressed = self._pressed
        self._pressed = False
        self._hover = 0 <= event.x <= self.winfo_width() and 0 <= event.y <= self.winfo_height()
        self._draw()
        if was_pressed and self._hover and self._state != "disabled":
            self.invoke()

    def _on_focus_in(self, _event: tk.Event) -> None:
        self._focused = True
        self._draw()

    def _on_focus_out(self, _event: tk.Event) -> None:
        self._focused = False
        self._draw()

    def _on_key_invoke(self, _event: tk.Event) -> str | None:
        if self._state != "disabled":
            self.invoke()
            return "break"
        return None

    def invoke(self) -> Any:
        if self._state == "disabled" or self._command is None:
            return None
        return self._command()

    def destroy(self) -> None:
        self._destroyed = True
        super().destroy()


class NeonCursorTrail:
    """Windows-only click-through transparent overlay for a short cursor trail."""

    TRANSPARENT_KEY = "#010203"
    LIFETIME_SECONDS = 0.42

    def __init__(self, root: tk.Tk, palette_getter: Callable[[], dict[str, str]], enabled: bool = True) -> None:
        self.root = root
        self.palette_getter = palette_getter
        self.enabled = bool(enabled and os.name == "nt")
        self.available = False
        self.visible = False
        self.points: deque[tuple[float, float, float]] = deque(maxlen=36)
        self.overlay: tk.Toplevel | None = None
        self.canvas: tk.Canvas | None = None
        self._after_id: str | None = None
        self._sync_after_id: str | None = None
        self._app_active = True
        if os.name != "nt":
            self.enabled = False
            return
        try:
            self.overlay = tk.Toplevel(root)
            self.overlay.withdraw()
            self.overlay.overrideredirect(True)
            self.overlay.transient(root)
            self.overlay.configure(bg=self.TRANSPARENT_KEY)
            self.overlay.wm_attributes("-transparentcolor", self.TRANSPARENT_KEY)
            self.overlay.attributes("-topmost", True)
            self.canvas = tk.Canvas(self.overlay, bg=self.TRANSPARENT_KEY, bd=0, highlightthickness=0)
            self.canvas.pack(fill="both", expand=True)
            self.root.bind_all("<Motion>", self._on_motion, add="+")
            self.root.bind("<Configure>", self._schedule_sync, add="+")
            self.root.bind("<FocusIn>", self._on_focus_in, add="+")
            self.root.bind("<FocusOut>", self._on_focus_out, add="+")
            self.root.after(100, self._apply_click_through)
            self.available = True
            if self.enabled:
                self.sync()
                self._schedule_tick()
        except (tk.TclError, OSError, AttributeError):
            self.enabled = False
            self.available = False
            if self.overlay is not None:
                try:
                    self.overlay.destroy()
                except tk.TclError:
                    pass
            self.overlay = None
            self.canvas = None

    def _apply_click_through(self) -> None:
        if not self.enabled or self.overlay is None:
            return
        try:
            user32 = ctypes.windll.user32
            hwnd = self.overlay.winfo_id()
            get_long = getattr(user32, "GetWindowLongPtrW", user32.GetWindowLongW)
            set_long = getattr(user32, "SetWindowLongPtrW", user32.SetWindowLongW)
            get_long.restype = ctypes.c_ssize_t
            get_long.argtypes = [ctypes.c_void_p, ctypes.c_int]
            set_long.restype = ctypes.c_ssize_t
            set_long.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_ssize_t]
            user32.SetWindowPos.restype = ctypes.c_int
            user32.SetWindowPos.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                ctypes.c_uint,
            ]
            exstyle = int(get_long(hwnd, -20))
            flags = 0x00080000 | 0x00000020 | 0x00000080 | 0x08000000
            set_long(hwnd, -20, exstyle | flags)
            user32.SetWindowPos(hwnd, None, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0004 | 0x0010)
        except Exception:
            # The trail is decorative; if click-through cannot be guaranteed,
            # disable it rather than risk intercepting clicks intended for controls.
            self.set_enabled(False)

    def _on_motion(self, event: tk.Event) -> None:
        if not self.enabled or not self.visible or not self._app_active:
            return
        self.points.append((float(event.x_root), float(event.y_root), time.monotonic()))

    def _on_root_focus_check(self) -> None:
        try:
            active = self.root.focus_displayof() is not None
        except tk.TclError:
            active = False
        self._app_active = bool(active)
        if self._app_active:
            self.sync()
        else:
            self._hide()

    def _on_focus_in(self, _event: tk.Event) -> None:
        self._app_active = True
        self.sync()

    def _on_focus_out(self, _event: tk.Event) -> None:
        if self._sync_after_id:
            try:
                self.root.after_cancel(self._sync_after_id)
            except tk.TclError:
                pass
        self._sync_after_id = self.root.after(180, self._on_root_focus_check)

    def _schedule_sync(self, event: tk.Event) -> None:
        if getattr(event, "widget", None) is not self.root:
            return
        if self._sync_after_id:
            try:
                self.root.after_cancel(self._sync_after_id)
            except tk.TclError:
                pass
        self._sync_after_id = self.root.after(30, self.sync)

    def sync(self) -> None:
        self._sync_after_id = None
        if not self.enabled or self.overlay is None:
            return
        try:
            if self.root.state() == "iconic" or not self.root.winfo_viewable() or not self._app_active:
                self._hide()
                return
            x = self.root.winfo_rootx()
            y = self.root.winfo_rooty()
            width = max(1, self.root.winfo_width())
            height = max(1, self.root.winfo_height())
            self.overlay.geometry(f"{width}x{height}+{x}+{y}")
            self.overlay.deiconify()
            self.overlay.lift()
            self.visible = True
        except tk.TclError:
            self.visible = False

    def _hide(self) -> None:
        self.visible = False
        if self.overlay is not None:
            try:
                self.overlay.withdraw()
            except tk.TclError:
                pass

    def _schedule_tick(self) -> None:
        if self.enabled and self.root.winfo_exists():
            self._after_id = self.root.after(33, self._tick)

    def _tick(self) -> None:
        self._after_id = None
        if not self.enabled or self.canvas is None:
            return
        now = time.monotonic()
        current = list(self.points)
        self.points = deque(live_trail_points(current, now, self.LIFETIME_SECONDS), maxlen=36)
        self.canvas.delete("trail")
        if self.visible and self.points:
            try:
                ox = self.overlay.winfo_rootx() if self.overlay else 0
                oy = self.overlay.winfo_rooty() if self.overlay else 0
                local = [(x - ox, y - oy, stamp) for x, y, stamp in self.points]
                colors = ("#FFFFFF", "#F0B5FF", "#D56AFF", "#9E42E6", "#632C9C")
                for first, second in zip(local, local[1:]):
                    mid_stamp = (first[2] + second[2]) / 2
                    age = max(0.0, now - mid_stamp)
                    fade = max(0.0, 1.0 - age / self.LIFETIME_SECONDS)
                    color_index = min(len(colors) - 1, int((1.0 - fade) * len(colors)))
                    width = max(1, int(1.5 + fade * 5.5))
                    self.canvas.create_line(
                        first[0], first[1], second[0], second[1],
                        fill=colors[color_index], width=width, smooth=True,
                        splinesteps=10, capstyle="round", joinstyle="round", tags="trail",
                    )
                for x, y, stamp in local:
                    age = max(0.0, now - stamp)
                    fade = max(0.0, 1.0 - age / self.LIFETIME_SECONDS)
                    color_index = min(len(colors) - 1, int((1.0 - fade) * len(colors)))
                    size = 2.0 + fade * 4.8
                    self.canvas.create_oval(
                        x - size, y - size, x + size, y + size,
                        fill=colors[color_index], outline="", tags="trail",
                    )
            except tk.TclError:
                pass
        self._schedule_tick()

    def set_enabled(self, enabled: bool) -> bool:
        self.enabled = bool(enabled and os.name == "nt" and self.available)
        if not self.enabled:
            self.points.clear()
            self._hide()
            if self._after_id:
                try:
                    self.root.after_cancel(self._after_id)
                except tk.TclError:
                    pass
                self._after_id = None
        else:
            self.sync()
            self._schedule_tick()
        return self.enabled

    def destroy(self) -> None:
        self.enabled = False
        for attr in ("_after_id", "_sync_after_id"):
            after_id = getattr(self, attr)
            if after_id:
                try:
                    self.root.after_cancel(after_id)
                except tk.TclError:
                    pass
                setattr(self, attr, None)
        if self.overlay is not None:
            try:
                self.overlay.destroy()
            except tk.TclError:
                pass
            self.overlay = None
            self.canvas = None
