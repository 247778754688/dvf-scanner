#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GUI window for ips_scanner.py (tkinter, no third-party libraries)."""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont

GUI_PRESETS: list[tuple[str, str]] = [
    ("common", "common — 35 common ports"),
    ("web", "web — web (80, 443, 8080, 8443, ...)"),
    ("db", "db — databases"),
    ("remote", "remote — remote access (22, 3389, ...)"),
    ("all", "all — all ports 1–65535"),
    ("custom", "custom port list"),
]
VERIFY_LABELS = {
    "auto": "Reliable: verify service response",
    "connect": "Fast: TCP handshake only",
}
GUI_SETTINGS_FILE = "scanner_ui.json"

# ---------------------------------------------------------------------------
# Themes: semantic colour tokens for the dark and the light palette. Every
# colour used by the interface is taken from here, so switching a theme is a
# single style reconfiguration (see ScannerApp._apply_theme).
# ---------------------------------------------------------------------------
THEMES: dict[str, dict[str, str]] = {
    "dark": {
        "bg": "#0F1319",             # window background
        "surface": "#161C24",        # cards, table, log
        "surface_alt": "#1C2430",    # inputs, tiles, rows
        "surface_hover": "#232D3B",
        "pressed": "#27364F",
        "border": "#2A3442",
        "border_soft": "#222B37",
        "fg": "#E8EDF4",
        "fg_muted": "#93A0B4",
        "fg_faint": "#64718A",
        "log_fg": "#C9D3E0",
        "accent": "#4D8DFF",
        "accent_hover": "#6BA0FF",
        "accent_active": "#3B78E6",
        "accent_fg": "#FFFFFF",
        "accent_soft": "#1B2A44",
        "success": "#3DD68C",
        "success_soft": "#132E22",
        "warning": "#F5B94A",
        "warning_soft": "#33270F",
        "danger": "#F87171",
        "danger_soft": "#35191B",
        "info": "#A78BFA",
        "info_soft": "#241E3D",
        # Chart marks (validated as a categorical set against the surface).
        "chart_open": "#1FAE6E",
        "chart_closed": "#4D8DFF",
        "chart_other": "#C98A22",
        "chart_track": "#121821",
        "disabled_bg": "#1A212B",
        "disabled_fg": "#566174",
        "select_bg": "#234070",
        "select_fg": "#FFFFFF",
        "tree_odd": "#1A212B",
        "scrollbar": "#33404F",
        "scrollbar_active": "#4A5A6E",
    },
    "light": {
        "bg": "#F1F4F8",
        "surface": "#FFFFFF",
        "surface_alt": "#F6F8FB",
        "surface_hover": "#EDF1F6",
        "pressed": "#DCE6F5",
        "border": "#DDE3EC",
        "border_soft": "#E8EDF3",
        "fg": "#101828",
        "fg_muted": "#5D6B82",
        "fg_faint": "#8A96A8",
        "log_fg": "#1F2937",
        "accent": "#2563EB",
        "accent_hover": "#1D4FD8",
        "accent_active": "#1A44BE",
        "accent_fg": "#FFFFFF",
        "accent_soft": "#E8F0FE",
        "success": "#0E9F6E",
        "success_soft": "#E3F6EE",
        "warning": "#D97706",
        "warning_soft": "#FDF3E1",
        "danger": "#DC2626",
        "danger_soft": "#FDECEC",
        "info": "#6D28D9",
        "info_soft": "#EFE9FD",
        "chart_open": "#0E9F6E",
        "chart_closed": "#2563EB",
        "chart_other": "#C2610A",
        "chart_track": "#E7ECF3",
        "disabled_bg": "#EEF1F5",
        "disabled_fg": "#A0AABB",
        "select_bg": "#DCE8FD",
        "select_fg": "#0B2A66",
        "tree_odd": "#F7F9FC",
        "scrollbar": "#C5CEDB",
        "scrollbar_active": "#9AA7B8",
    },
}
THEME_ORDER = ("dark", "light")
# Button caption shows the theme it switches TO (keyed by the current theme).
THEME_BUTTON_TEXT = {
    "dark": "☀  Light theme",
    "light": "☾  Dark theme",
}
LANGUAGE_TEXT = {"en": "Русский", "ru": "English"}

FONT = "Segoe UI"
FONT_SEMI = "Segoe UI Semibold"
FONT_MONO = "Consolas"

# Every static interface text is written in English and translated by lookup,
# so switching the language only re-applies captions (see _apply_language).
TRANSLATIONS: dict[str, str] = {
    # header
    "Open IP Address Scanner": "Сканер IP-адресов",
    "Asynchronous TCP port scanner with service verification": "Асинхронный TCP-сканер с проверкой сервисов",
    "☀  Light theme": "☀  Светлая тема",
    "☾  Dark theme": "☾  Тёмная тема",
    # sections
    "SCAN SETTINGS": "ПАРАМЕТРЫ СКАНИРОВАНИЯ",
    "PROGRESS": "ПРОГРЕСС",
    "OPEN IPs": "ОТКРЫТЫЕ IP",
    "MESSAGES": "СООБЩЕНИЯ",
    # settings
    "IP range file": "Файл диапазонов IP",
    "Browse...": "Обзор...",
    "Edit": "Изменить",
    "Formats: 192.168.1.0/24, 10.0.0.1-10.0.0.50, 8.8.8.8, 192.168.1.10-50; separate multiple entries with a comma or space; comments start with #": "Форматы: 192.168.1.0/24, 10.0.0.1-10.0.0.50, 8.8.8.8, 192.168.1.10-50; несколько записей разделяйте запятой или пробелом; комментарии начинаются с #",
    "Ports": "Порты",
    "Custom ports": "Свои порты",
    "Verification": "Проверка",
    "Output format": "Формат результата",
    "TCP timeout, s": "Тайм-аут TCP, с",
    "Verification timeout, s": "Тайм-аут проверки, с",
    "Threads": "Потоки",
    "Probe all ports on every IP (slower)": "Проверять все порты каждого IP (медленнее)",
    "common — 35 common ports": "common — 35 обычных портов",
    "web — web (80, 443, 8080, 8443, ...)": "web — веб (80, 443, 8080, 8443, ...)",
    "db — databases": "db — базы данных",
    "remote — remote access (22, 3389, ...)": "remote — удалённый доступ (22, 3389, ...)",
    "all — all ports 1–65535": "all — все порты 1–65535",
    "custom port list": "свой список портов",
    "Reliable: verify service response": "Надёжно: проверить ответ сервиса",
    "Fast: TCP handshake only": "Быстро: только TCP-подключение",
    "IP (open_ips.txt)": "IP (open_ips.txt)",
    "IP:port (open_ips_ports.txt)": "IP:порт (open_ips_ports.txt)",
    "Both": "Оба файла",
    # actions and status
    "▶  Start scan": "▶  Начать сканирование",
    "■  Stop": "■  Остановить",
    "Ready to start": "Готов к запуску",
    "Scanning...": "Сканирование...",
    "Stopping...": "Остановка...",
    "Done": "Готово",
    "Stopped": "Остановлено",
    "Error": "Ошибка",
    # stat tiles
    "Total IPs in ranges": "Всего IP в диапазонах",
    "IPs processed": "Обработано IP",
    "Open IPs": "Открытые IP",
    "Closed IPs": "Закрытые IP",
    "Port probes": "Проверки портов",
    "Open IP:port pairs": "Открытые пары IP:порт",
    "Closed ports (RST)": "Закрытые порты (RST)",
    "Timeouts": "Тайм-ауты",
    "Unverified": "Не подтверждено",
    "Errors": "Ошибки",
    "Skipped ports": "Пропущенные порты",
    "Speed (IP/s)": "Скорость (IP/с)",
    # table
    "IP ADDRESS": "IP-АДРЕС",
    "OPEN PORTS": "ОТКРЫТЫЕ ПОРТЫ",
    # open/closed chart
    "OPEN / CLOSED": "ОТКРЫТО / ЗАКРЫТО",
    "IPs": "IP-адреса",
    "Open": "Открыто",
    "Closed": "Закрыто",
    "No answer": "Нет ответа",
    # progress line
    "IPs processed: {done} of {total} ({percent})": "Обработано IP: {done} из {total} ({percent})",
    "Elapsed: {elapsed}   |   Remaining: ~{eta}": "Прошло: {elapsed}   |   Осталось: ~{eta}",
    # dialogs
    "Select the IP ranges file": "Выберите файл диапазонов IP",
    "File not found": "Файл не найден",
    "File not found:\n{path}": "Файл не найден:\n{path}",
    "Failed to open the file:\n{error}": "Не удалось открыть файл:\n{error}",
    "Failed to clear the result files:\n{error}": "Не удалось очистить файлы результатов:\n{error}",
    "Failed to prepare the scan:\n{error}": "Не удалось подготовить сканирование:\n{error}",
    "Failed to start the scan process:\n{error}": "Не удалось запустить процесс сканирования:\n{error}",
    "Scan completed": "Сканирование завершено",
    "Scan stopped": "Сканирование остановлено",
    "Scan in progress": "Сканирование выполняется",
    "A scan is in progress. Stop it and exit?": "Сканирование выполняется. Остановить его и выйти?",
    "IPs processed: {done} of {total}": "Обработано IP: {done} из {total}",
    "Open IPs: {n}": "Открытые IP: {n}",
    "Closed IPs: {n}": "Закрытые IP: {n}",
    "Open IP:port pairs: {n}": "Открытые пары IP:порт: {n}",
    "Time: {time}": "Время: {time}",
    "Result:": "Результат:",
    # message log
    "File: {path}": "Файл: {path}",
    "Unique IPs: {ips} | ports: {ports} ({label}) | probes: {probes}": "Уникальных IP: {ips} | портов: {ports} ({label}) | проверок: {probes}",
    "Verification: TCP handshake only (fast mode)": "Проверка: только TCP-подключение (быстрый режим)",
    "Verification: service response, timeout {timeout} s": "Проверка: ответ сервиса, тайм-аут {timeout} с",
    "Result: IP only → {path}": "Результат: только IP → {path}",
    "Result: IP:port → {path}": "Результат: IP:порт → {path}",
    "Result: IP → {ip_path}; IP:port → {port_path}": "Результат: IP → {ip_path}; IP:порт → {port_path}",
    "Warning: {text}": "Предупреждение: {text}",
    "Summary: IPs processed {done} of {total}; open IPs {open}; closed IPs {closed}; open IP:port pairs {pairs}; time {time} ({rate} IP/s)": "Итог: обработано IP {done} из {total}; открытых IP {open}; закрытых IP {closed}; открытых пар IP:порт {pairs}; время {time} ({rate} IP/с)",
    "Scan stopped — results are incomplete; everything found has been saved.": "Сканирование остановлено — результаты неполные; всё найденное сохранено.",
    "Error: {text}": "Ошибка: {text}",
}
# Status caption -> (text colour, fill, outline) colour tokens.
STATUS_STYLES = {
    "Ready to start": ("fg_muted", "surface_alt", "border"),
    "Scanning...": ("accent", "accent_soft", "accent"),
    "Stopping...": ("warning", "warning_soft", "warning"),
    "Done": ("success", "success_soft", "success"),
    "Stopped": ("warning", "warning_soft", "warning"),
    "Error": ("danger", "danger_soft", "danger"),
}
# Progress bar colour by scan state (status caption -> colour token).
PROGRESS_BAR_COLORS = {
    "Done": "success",
    "Stopped": "warning",
    "Stopping...": "warning",
    "Error": "danger",
}


def load_ui_settings(core) -> dict:
    path = core.app_dir() / GUI_SETTINGS_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_ui_settings(core, data: dict) -> None:
    try:
        (core.app_dir() / GUI_SETTINGS_FILE).write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    except Exception:
        pass


def _icon_candidates() -> list[Path]:
    """Locations of the window icon: bundled (frozen exe) and next to the script."""
    candidates: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / "ips_scanner.ico")
    candidates.append(Path(__file__).resolve().parent / "ips_scanner.ico")
    return candidates


def set_window_icon(root: tk.Tk) -> None:
    for path in _icon_candidates():
        if not path.is_file():
            continue
        try:
            root.iconbitmap(default=str(path))
            return
        except tk.TclError:
            try:
                image = tk.PhotoImage(file=str(path))
                root.iconphoto(True, image)
                root._icon_image = image  # type: ignore[attr-defined]
                return
            except Exception:
                continue


def gui_main(core) -> int:
    try:
        if os.name == "nt" and getattr(sys, "frozen", False) and core._launched_by_double_click():
            import ctypes

            hwnd = ctypes.windll.kernel32.GetConsoleWindow()
            if hwnd:
                ctypes.windll.user32.ShowWindow(hwnd, 0)
                ctypes.windll.kernel32.FreeConsole()
        root = tk.Tk()
    except Exception as exc:
        print(f"Failed to open the interface window: {exc}", file=sys.stderr)
        return 1
    app = ScannerApp(core, root, load_ui_settings(core))
    set_window_icon(root)
    root.mainloop()
    return 0


class StatusPill(tk.Canvas):
    """Rounded status badge: a coloured dot followed by a short caption."""

    def __init__(self, master: tk.Misc, font: tuple) -> None:
        super().__init__(master, width=110, height=28, highlightthickness=0, bd=0)
        self._font = font
        self._measure = tkfont.Font(font=font)
        self._text = ""
        self._fg = self._bg = self._border = "#000000"

    def set(self, text: str | None = None, colors: tuple[str, str, str] | None = None,
            canvas_bg: str | None = None) -> None:
        if text is not None:
            self._text = text
        if colors is not None:
            self._fg, self._bg, self._border = colors
        if canvas_bg is not None:
            self.configure(bg=canvas_bg)
        self.delete("all")
        text_w = self._measure.measure(self._text) if self._text else 0
        w, h = max(96, 42 + text_w), 28
        self.configure(width=w, height=h)
        r = h / 2 - 1
        pts = [1 + r, 1, w - 1 - r, 1, w - 1, 1, w - 1, 1 + r, w - 1, h - 1 - r, w - 1, h - 1,
               w - 1 - r, h - 1, 1 + r, h - 1, 1, h - 1, 1, h - 1 - r, 1, 1 + r, 1, 1]
        self.create_polygon(pts, smooth=True, splinesteps=24,
                            fill=self._bg, outline=self._border, width=1)
        cy = h / 2
        self.create_oval(13, cy - 3.5, 20, cy + 3.5, fill=self._fg, outline=self._fg)
        self.create_text(28, cy, text=self._text, anchor="w", fill=self._fg, font=self._font)


class OutcomeChart(tk.Canvas):
    """Live open/closed chart: a segmented bar per whole (IPs, ports).

    Each row splits its whole into open / closed / no answer: one horizontal
    segmented bar (the share is printed inside a block when it fits) plus a
    legend with the names and counts. The application supplies the rows and
    the theme, so the widget is theme- and language-agnostic.
    """

    BAR_H = 22
    GAP = 2
    RADIUS = 4
    LEGEND_H = 18

    def __init__(self, master: tk.Misc, font: tuple, bold_font: tuple, width: int = 300) -> None:
        super().__init__(master, width=width, height=100, highlightthickness=0, bd=0)
        self._font = font
        self._bold_font = bold_font
        self._measure = tkfont.Font(font=font)
        self._measure_bold = tkfont.Font(font=bold_font)
        self._rows: list[dict] = []
        self._theme: dict[str, str] | None = None
        self.bind("<Configure>", lambda _e: self._draw())

    def render(self, rows: list[dict], theme: dict[str, str]) -> None:
        """rows: [{"label": str, "parts": [(name, value, count_text, colour_key)]}]"""
        self._rows = rows
        self._theme = theme
        self.configure(bg=theme["surface_alt"])
        self._draw()

    def _draw(self) -> None:
        self.delete("all")
        t = self._theme
        if t is None or not self._rows:
            return
        width = self.winfo_width()
        if width <= 1:
            width = int(self.cget("width"))
        bar_x0 = max(self._measure_bold.measure(r["label"]) for r in self._rows) + 12
        bar_w = max(60, width - bar_x0)

        # First pass: wrap the legends and measure the total height.
        layout = []
        y = 0
        for row in self._rows:
            total = sum(p[1] for p in row["parts"])
            lines = self._legend_lines(row["parts"], bar_x0, width)
            layout.append((row, total, lines))
            y += self.BAR_H + 4 + len(lines) * self.LEGEND_H + 8
        height = max(1, y - 8)
        if int(self.cget("height")) != height:
            self.configure(height=height)

        # Second pass: paint.
        y = 0
        for row, total, lines in layout:
            cy = y + self.BAR_H / 2
            self.create_text(0, cy, text=row["label"], anchor="w",
                             fill=t["fg_muted"], font=self._bold_font)
            self._block(bar_x0, y, bar_x0 + bar_w, y + self.BAR_H, t["chart_track"])
            if total > 0:
                parts = [p for p in row["parts"] if p[1] > 0]
                usable = bar_w - self.GAP * (len(parts) - 1)
                widths = [max(2.0, usable * p[1] / total) for p in parts]
                over = sum(widths) - usable
                if over > 0:
                    room = sum(w - 2.0 for w in widths)
                    if room > 0:
                        widths = [w - (w - 2.0) * over / room for w in widths]
                x = bar_x0
                for (_name, value, _text, color_key), w in zip(parts, widths):
                    color = t[color_key]
                    self._block(x, y, x + w, y + self.BAR_H, color)
                    share = self._share_text(value, total)
                    if w >= self._measure_bold.measure(share) + 14:
                        self.create_text(x + 7, cy, text=share, anchor="w",
                                         fill=self._ink_on(color), font=self._bold_font)
                    x += w + self.GAP
            ly = y + self.BAR_H + 4
            for line in lines:
                self._draw_legend_line(line, ly, t)
                ly += self.LEGEND_H
            y += self.BAR_H + 4 + len(lines) * self.LEGEND_H + 8

    def _legend_lines(self, parts: list[tuple], x0: int, width: int) -> list[list[tuple]]:
        lines: list[list[tuple]] = []
        line: list[tuple] = []
        x = x0
        for name, value, text, color_key in parts:
            item_w = 13 + self._measure.measure(name) + 5 + self._measure_bold.measure(text)
            if line and x + item_w > width:
                lines.append(line)
                line, x = [], x0
            line.append((x, name, text, color_key, value > 0))
            x += item_w + 16
        if line:
            lines.append(line)
        return lines

    def _draw_legend_line(self, line: list[tuple], y: int, t: dict[str, str]) -> None:
        cy = y + self.LEGEND_H / 2
        for x, name, text, color_key, active in line:
            dot = t[color_key] if active else t["chart_track"]
            self.create_oval(x, cy - 4, x + 8, cy + 4, fill=dot, outline=dot)
            name_color = t["fg_muted"] if active else t["fg_faint"]
            text_color = t["fg"] if active else t["fg_faint"]
            self.create_text(x + 13, cy, text=name, anchor="w", fill=name_color, font=self._font)
            self.create_text(x + 13 + self._measure.measure(name) + 5, cy, text=text,
                             anchor="w", fill=text_color, font=self._bold_font)

    def _block(self, x0: float, y0: float, x1: float, y1: float, fill: str) -> None:
        r = min(self.RADIUS, (x1 - x0) / 2, (y1 - y0) / 2)
        pts = [x0 + r, y0, x1 - r, y0, x1, y0, x1, y0 + r, x1, y1 - r, x1, y1,
               x1 - r, y1, x0 + r, y1, x0, y1, x0, y1 - r, x0, y0 + r, x0, y0]
        self.create_polygon(pts, smooth=True, splinesteps=12, fill=fill, outline=fill)

    @staticmethod
    def _share_text(value: int, total: int) -> str:
        pct = value * 100.0 / total
        if value < total and pct < 1.0:
            return "<1%"
        if value < total and pct > 99.0:
            return ">99%"
        return f"{pct:.0f}%"

    @staticmethod
    def _ink_on(color: str) -> str:
        channels = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        lum = 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
        on_black = (lum + 0.05) / 0.05
        on_white = 1.05 / (lum + 0.05)
        return "#0B0B0B" if on_black > on_white else "#FFFFFF"


class ScannerApp:
    def __init__(self, core, root: tk.Tk, settings: dict) -> None:
        self.core = core
        self.root = root
        self.q: queue.Queue = queue.Queue()
        self.base_dir = core.app_dir()
        self.input_path = self.base_dir / core.DEFAULT_INPUT
        self.output_path = self.base_dir / core.DEFAULT_OUTPUT
        self.details_path = self.base_dir / core.DEFAULT_DETAILS
        self.running = False
        self.closing = False
        self.stop_requested = False
        self.worker: subprocess.Popen | None = None
        self.tree_items: dict[str, str] = {}
        self.host_ports: dict[str, set[int]] = {}
        self._ports_text: dict[str, str] = {}
        self._job_path: str | None = None
        self._stop_path: str | None = None
        self._worker_errors: list[str] = []
        self._close_deadline: float | None = None
        self.lock_widgets: list[tuple[tk.Widget, str]] = []
        # Registries used to recolour / retranslate the classic Tk widgets.
        self._tk_reg: list[tuple[tk.Widget, str | None, str | None, str | None]] = []
        self._i18n: list[tuple[tk.Widget, str, str]] = []
        self._status_key = "Ready to start"
        self.theme = self._initial_theme(settings)
        self.language = settings.get("language", "en")
        if self.language not in LANGUAGE_TEXT:
            self.language = "en"
        self._build_vars(settings)
        self._setup_style()
        self._build_ui()
        self._apply_language()
        self._apply_theme()
        self._update_ports_state()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(100, self._poll_queue)

    @staticmethod
    def _initial_theme(settings: dict) -> str:
        theme = str(settings.get("theme", "dark"))
        return theme if theme in THEMES else "dark"

    def _build_vars(self, settings: dict) -> None:
        self.input_var = tk.StringVar(value=str(settings.get("input") or self.input_path))
        preset = str(settings.get("preset", "common"))
        self.preset_var = tk.StringVar(value=dict(GUI_PRESETS).get(preset, GUI_PRESETS[0][1]))
        self.ports_var = tk.StringVar(value=str(settings.get("ports", "")))
        verify = str(settings.get("verify", "auto"))
        self.verify_var = tk.StringVar(value=VERIFY_LABELS.get(verify, VERIFY_LABELS["auto"]))
        fmt = str(settings.get("format", "both"))
        self.format_var = tk.StringVar(value=fmt if fmt in ("ip", "ip-port", "both") else "both")
        self.timeout_var = tk.StringVar(
            value=str(settings.get("timeout", self.core.DEFAULT_TIMEOUT))
        )
        self.concurrency_var = tk.StringVar(
            value=str(settings.get("concurrency", self.core.DEFAULT_CONCURRENCY))
        )
        self.verify_timeout_var = tk.StringVar(
            value=str(settings.get("verify_timeout", self.core.DEFAULT_VERIFY_TIMEOUT))
        )
        self.all_ports_var = tk.BooleanVar(value=bool(settings.get("all_ports", False)))
        names = (
            "var_total", "var_checked", "var_open", "var_closed", "var_probes",
            "var_open_ports", "var_refused", "var_timeouts", "var_unverified",
            "var_errors", "var_skipped", "var_speed",
        )
        for name in names:
            setattr(self, name, tk.StringVar(value="0"))
        self.found_var = tk.StringVar(value="0")
        self.progress_var = tk.DoubleVar(value=0.0)
        self.progress_title_var = tk.StringVar(value="")
        self.time_var = tk.StringVar(value="")
        self._last_snap: dict | None = None
        self._chart_state: tuple | None = None

    def _setup_style(self) -> None:
        """Pick the ttk base theme; colours live in _apply_theme."""
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        self.style = style

    # ---- small builders shared by the window sections ---------------------

    def _reg(self, widget, bg=None, border=None, fg=None):
        """Remember a classic Tk widget so _apply_theme can recolour it."""
        self._tk_reg.append((widget, bg, border, fg))
        return widget

    def _tr_widget(self, widget, key: str, mode: str = "text"):
        self._i18n.append((widget, key, mode))
        return widget

    def _card(self, parent: tk.Misc) -> tuple[tk.Frame, tk.Frame]:
        card = tk.Frame(parent, highlightthickness=1, bd=0)
        self._reg(card, bg="surface", border="border")
        inner = tk.Frame(card)
        self._reg(inner, bg="surface")
        inner.pack(fill="both", expand=True, padx=16, pady=(12, 12))
        return card, inner

    def _section(self, parent: tk.Misc, key: str, color: str = "accent",
                 bg: str = "surface") -> tk.Frame:
        row = tk.Frame(parent)
        self._reg(row, bg=bg)
        bar = tk.Frame(row, width=3, height=12)
        self._reg(bar, bg=color)
        bar.pack(side="left")
        bar.pack_propagate(False)
        label = tk.Label(row, font=(FONT_SEMI, 8), anchor="w")
        self._reg(label, bg=bg, fg="fg_muted")
        self._tr_widget(label, key, "upper")
        label.pack(side="left", padx=(7, 0))
        return row

    def _field_label(self, parent: tk.Misc, key: str) -> tk.Label:
        label = tk.Label(parent, font=(FONT, 8), anchor="w")
        self._reg(label, bg="surface", fg="fg_muted")
        self._tr_widget(label, key)
        return label

    # ---- window layout -----------------------------------------------------

    def _build_ui(self) -> None:
        root = self.root
        root.title("Open IP Address Scanner")
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        width = min(1200, max(980, sw - 160))
        height = min(900, max(700, sh - 160))
        root.geometry(f"{width}x{height}")
        root.minsize(980, 700)

        main = tk.Frame(root)
        self._reg(main, bg="bg")
        main.pack(fill="both", expand=True, padx=18, pady=14)

        self._build_header(main)
        self._build_settings(main)
        self._build_action_bar(main)
        self._build_progress(main)
        self._build_bottom(main)

    def _build_header(self, main: tk.Frame) -> None:
        header = tk.Frame(main)
        self._reg(header, bg="bg")
        header.pack(fill="x")

        self.brand_canvas = tk.Canvas(header, width=40, height=40, highlightthickness=0, bd=0)
        self._reg(self.brand_canvas, bg="bg")
        self.brand_canvas.pack(side="left")

        titles = tk.Frame(header)
        self._reg(titles, bg="bg")
        titles.pack(side="left", padx=(12, 0))
        title = tk.Label(titles, font=(FONT_SEMI, 16), anchor="w")
        self._reg(title, bg="bg", fg="fg")
        self._tr_widget(title, "Open IP Address Scanner")
        title.pack(anchor="w")
        subtitle = tk.Label(titles, font=(FONT, 9), anchor="w")
        self._reg(subtitle, bg="bg", fg="fg_muted")
        self._tr_widget(subtitle, "Asynchronous TCP port scanner with service verification")
        subtitle.pack(anchor="w")

        self.lang_btn = ttk.Button(
            header, text=LANGUAGE_TEXT[self.language], style="Ghost.TButton",
            command=self._toggle_language,
        )
        self.lang_btn.pack(side="right", anchor="center")
        self.theme_btn = ttk.Button(
            header, text=THEME_BUTTON_TEXT[self.theme], style="Ghost.TButton",
            command=self._toggle_theme,
        )
        self.theme_btn.pack(side="right", anchor="center", padx=(0, 8))

    def _build_settings(self, main: tk.Frame) -> None:
        card, inner = self._card(main)
        card.pack(fill="x", pady=(14, 0))
        self._section(inner, "SCAN SETTINGS").pack(anchor="w", pady=(0, 10))

        # Row 1: IP range file
        row1 = tk.Frame(inner)
        self._reg(row1, bg="surface")
        row1.pack(fill="x")
        self._field_label(row1, "IP range file").pack(anchor="w")
        line = tk.Frame(row1)
        self._reg(line, bg="surface")
        line.pack(fill="x", pady=(3, 0))
        self.input_entry = ttk.Entry(line, textvariable=self.input_var)
        self.input_entry.pack(side="left", fill="x", expand=True)
        self.btn_browse = ttk.Button(line, text="Browse...", command=self._browse_input)
        self.btn_browse.pack(side="left", padx=(8, 0))
        self._tr_widget(self.btn_browse, "Browse...")
        self.btn_edit = ttk.Button(line, text="Edit", command=self._edit_input)
        self.btn_edit.pack(side="left", padx=(6, 0))
        self._tr_widget(self.btn_edit, "Edit")

        # Row 2: ports preset, custom ports, verification
        row2 = tk.Frame(inner)
        self._reg(row2, bg="surface")
        row2.pack(fill="x", pady=(10, 0))
        for col, weight in ((0, 4), (1, 3), (2, 4)):
            row2.columnconfigure(col, weight=weight, uniform="r2")

        c0 = tk.Frame(row2)
        self._reg(c0, bg="surface")
        c0.grid(row=0, column=0, sticky="ew", padx=(0, 10))
        self._field_label(c0, "Ports").pack(anchor="w")
        self.preset_combo = ttk.Combobox(
            c0, textvariable=self.preset_var, state="readonly",
            values=[label for _, label in GUI_PRESETS],
        )
        self.preset_combo.pack(fill="x", pady=(3, 0))
        self.preset_combo.bind("<<ComboboxSelected>>", lambda _e: self._update_ports_state())

        c1 = tk.Frame(row2)
        self._reg(c1, bg="surface")
        c1.grid(row=0, column=1, sticky="ew", padx=(0, 10))
        self._field_label(c1, "Custom ports").pack(anchor="w")
        self.ports_entry = ttk.Entry(c1, textvariable=self.ports_var)
        self.ports_entry.pack(fill="x", pady=(3, 0))

        c2 = tk.Frame(row2)
        self._reg(c2, bg="surface")
        c2.grid(row=0, column=2, sticky="ew")
        self._field_label(c2, "Verification").pack(anchor="w")
        self.verify_combo = ttk.Combobox(
            c2, textvariable=self.verify_var, state="readonly",
            values=[VERIFY_LABELS["auto"], VERIFY_LABELS["connect"]],
        )
        self.verify_combo.pack(fill="x", pady=(3, 0))

        # Row 3: timeouts, threads, output format
        row3 = tk.Frame(inner)
        self._reg(row3, bg="surface")
        row3.pack(fill="x", pady=(10, 0))
        row3.columnconfigure(3, weight=1)

        def numeric_field(parent, col, key, var, width):
            box = tk.Frame(parent)
            self._reg(box, bg="surface")
            box.grid(row=0, column=col, sticky="w", padx=(0, 14))
            self._field_label(box, key).pack(anchor="w")
            entry = ttk.Entry(box, textvariable=var, width=width)
            entry.pack(anchor="w", pady=(3, 0))
            return entry

        self.timeout_entry = numeric_field(row3, 0, "TCP timeout, s", self.timeout_var, 5)
        self.verify_timeout_entry = numeric_field(
            row3, 1, "Verification timeout, s", self.verify_timeout_var, 5
        )
        self.concurrency_entry = numeric_field(row3, 2, "Threads", self.concurrency_var, 6)

        fmt_box = tk.Frame(row3)
        self._reg(fmt_box, bg="surface")
        fmt_box.grid(row=0, column=3, sticky="w", padx=(6, 0))
        self._field_label(fmt_box, "Output format").pack(anchor="w")
        fmt_line = tk.Frame(fmt_box)
        self._reg(fmt_line, bg="surface")
        fmt_line.pack(anchor="w", pady=(5, 0))
        for value, text in (
            ("ip", "IP (open_ips.txt)"),
            ("ip-port", "IP:port (open_ips_ports.txt)"),
            ("both", "Both"),
        ):
            rb = ttk.Radiobutton(fmt_line, text=text, value=value, variable=self.format_var)
            rb.pack(side="left", padx=(0, 12))
            self._tr_widget(rb, text)
            self.lock_widgets.append((rb, "normal"))

        # Row 4: all-ports option and the formats hint
        row4 = tk.Frame(inner)
        self._reg(row4, bg="surface")
        row4.pack(fill="x", pady=(10, 0))
        self.all_ports_check = ttk.Checkbutton(
            row4, text="Probe all ports on every IP (slower)", variable=self.all_ports_var,
        )
        self.all_ports_check.pack(side="left", anchor="n")
        self._tr_widget(self.all_ports_check, "Probe all ports on every IP (slower)")
        hint = tk.Label(row4, font=(FONT, 8), anchor="w", justify="left")
        self._reg(hint, bg="surface", fg="fg_faint")
        self._tr_widget(
            hint,
            "Formats: 192.168.1.0/24, 10.0.0.1-10.0.0.50, 8.8.8.8, 192.168.1.10-50; "
            "separate multiple entries with a comma or space; comments start with #",
        )
        hint.pack(side="left", fill="x", expand=True, padx=(16, 0))
        hint.bind("<Configure>", lambda e: hint.configure(wraplength=max(180, e.width - 4)))

        for widget, normal in (
            (self.input_entry, "normal"),
            (self.btn_browse, "normal"),
            (self.btn_edit, "normal"),
            (self.preset_combo, "readonly"),
            (self.ports_entry, "normal"),
            (self.verify_combo, "readonly"),
            (self.timeout_entry, "normal"),
            (self.verify_timeout_entry, "normal"),
            (self.concurrency_entry, "normal"),
            (self.all_ports_check, "normal"),
        ):
            self.lock_widgets.append((widget, normal))

    def _build_action_bar(self, main: tk.Frame) -> None:
        bar = tk.Frame(main)
        self._reg(bar, bg="bg")
        bar.pack(fill="x", pady=(12, 0))
        self.start_btn = ttk.Button(
            bar, text="▶  Start scan", style="Primary.TButton", command=self.start_scan,
        )
        self.start_btn.pack(side="left")
        self._tr_widget(self.start_btn, "▶  Start scan")
        self.stop_btn = ttk.Button(
            bar, text="■  Stop", style="Stop.TButton", command=self.stop_scan, state="disabled",
        )
        self.stop_btn.pack(side="left", padx=(8, 0))
        self._tr_widget(self.stop_btn, "■  Stop")
        self.pill = StatusPill(bar, (FONT, 9))
        self.pill.pack(side="right")

    def _build_progress(self, main: tk.Frame) -> None:
        card, inner = self._card(main)
        card.pack(fill="x", pady=(12, 0))
        head = tk.Frame(inner)
        self._reg(head, bg="surface")
        head.pack(fill="x")
        self._section(head, "PROGRESS").pack(side="left")
        time_lbl = tk.Label(head, textvariable=self.time_var, font=(FONT_MONO, 9), anchor="e")
        self._reg(time_lbl, bg="surface", fg="fg_muted")
        time_lbl.pack(side="right")

        title = tk.Label(inner, textvariable=self.progress_title_var, font=(FONT_SEMI, 13), anchor="w")
        self._reg(title, bg="surface", fg="fg")
        title.pack(anchor="w", pady=(8, 0))
        self.progress_bar = ttk.Progressbar(
            inner, variable=self.progress_var, maximum=100.0,
            style="Scan.Horizontal.TProgressbar",
        )
        self.progress_bar.pack(fill="x", pady=(8, 12))

        body = tk.Frame(inner)
        self._reg(body, bg="surface")
        body.pack(fill="x")
        body.columnconfigure(0, weight=1)
        left = tk.Frame(body)
        self._reg(left, bg="surface")
        left.grid(row=0, column=0, sticky="nsew")

        # Highlight tiles: the live outcome of the scan.
        hero = tk.Frame(left)
        self._reg(hero, bg="surface")
        hero.pack(fill="x")
        for col in range(4):
            hero.columnconfigure(col, weight=1, uniform="hero")
        for col, (title_key, var, bg_role, fg_role) in enumerate((
            ("Open IPs", self.var_open, "success_soft", "success"),
            ("Closed IPs", self.var_closed, "accent_soft", "accent"),
            ("Open IP:port pairs", self.var_open_ports, "info_soft", "info"),
            ("Speed (IP/s)", self.var_speed, "surface_alt", "fg"),
        )):
            tile = tk.Frame(hero, highlightthickness=1, bd=0)
            self._reg(tile, bg=bg_role, border="border_soft")
            tile.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 4, 0))
            name = tk.Label(tile, font=(FONT, 8), anchor="w")
            self._reg(name, bg=bg_role, fg="fg_muted")
            self._tr_widget(name, title_key, "upper")
            name.pack(anchor="w", padx=12, pady=(8, 0))
            value = tk.Label(tile, textvariable=var, font=(FONT_MONO, 14, "bold"), anchor="w")
            self._reg(value, bg=bg_role, fg=fg_role)
            value.pack(anchor="w", padx=12, pady=(1, 8))

        # Compact metrics: one line each, two rows of four.
        metrics = tk.Frame(left)
        self._reg(metrics, bg="surface")
        metrics.pack(fill="x", pady=(8, 0))
        for col in range(4):
            metrics.columnconfigure(col, weight=1, uniform="metric")
        items = (
            ("Total IPs in ranges", self.var_total, "fg"),
            ("IPs processed", self.var_checked, "fg"),
            ("Port probes", self.var_probes, "fg"),
            ("Closed ports (RST)", self.var_refused, "accent"),
            ("Timeouts", self.var_timeouts, "warning"),
            ("Unverified", self.var_unverified, "warning"),
            ("Errors", self.var_errors, "danger"),
            ("Skipped ports", self.var_skipped, "fg_muted"),
        )
        for index, (title_key, var, fg_role) in enumerate(items):
            row_no, col_no = divmod(index, 4)
            tile = tk.Frame(metrics, highlightthickness=1, bd=0)
            self._reg(tile, bg="surface_alt", border="border_soft")
            tile.grid(row=row_no, column=col_no, sticky="ew",
                      padx=(0 if col_no == 0 else 4, 0), pady=(0 if row_no == 0 else 4, 0))
            value = tk.Label(tile, textvariable=var, font=(FONT_MONO, 10, "bold"), anchor="e")
            self._reg(value, bg="surface_alt", fg=fg_role)
            value.pack(side="right", padx=(4, 10), pady=5)
            name = tk.Label(tile, font=(FONT, 8), anchor="w")
            self._reg(name, bg="surface_alt", fg="fg_muted")
            self._tr_widget(name, title_key)
            name.pack(side="left", padx=(10, 0), pady=5)

        # Open / closed chart beside the tiles.
        chart_card = tk.Frame(body, highlightthickness=1, bd=0)
        self._reg(chart_card, bg="surface_alt", border="border_soft")
        chart_card.grid(row=0, column=1, sticky="nsew", padx=(12, 0))
        chart_inner = tk.Frame(chart_card)
        self._reg(chart_inner, bg="surface_alt")
        chart_inner.pack(fill="both", expand=True, padx=12, pady=(10, 8))
        self._section(chart_inner, "OPEN / CLOSED", "success", bg="surface_alt").pack(
            anchor="w", pady=(0, 6)
        )
        self.chart = OutcomeChart(chart_inner, (FONT, 8), (FONT_SEMI, 8), width=300)
        self.chart.pack(fill="both", expand=True)

    def _build_bottom(self, main: tk.Frame) -> None:
        bottom = tk.Frame(main)
        self._reg(bottom, bg="bg")
        bottom.pack(fill="both", expand=True, pady=(12, 0))
        bottom.columnconfigure(0, weight=3, uniform="bottom")
        bottom.columnconfigure(1, weight=2, uniform="bottom")
        bottom.rowconfigure(0, weight=1)

        # Results table
        res_card, res_inner = self._card(bottom)
        res_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        res_inner.pack_configure(pady=(12, 12))
        res_head = tk.Frame(res_inner)
        self._reg(res_head, bg="surface")
        res_head.pack(fill="x")
        self._section(res_head, "OPEN IPs", "success").pack(side="left")
        badge = tk.Label(res_head, textvariable=self.found_var, font=(FONT_MONO, 8, "bold"),
                         padx=8, pady=1)
        self._reg(badge, bg="success_soft", fg="success")
        badge.pack(side="left", padx=(8, 0))

        tree_box = tk.Frame(res_inner)
        self._reg(tree_box, bg="surface")
        tree_box.pack(fill="both", expand=True, pady=(8, 0))
        self.tree = ttk.Treeview(tree_box, columns=("ip", "ports"), show="headings", height=4)
        self.tree.heading("ip", text="IP ADDRESS", anchor="w")
        self.tree.heading("ports", text="OPEN PORTS", anchor="w")
        self._heading_keys = {"ip": "IP ADDRESS", "ports": "OPEN PORTS"}
        self.tree.column("ip", width=190, anchor="w", stretch=False)
        self.tree.column("ports", width=300, anchor="w")
        tree_scroll = ttk.Scrollbar(tree_box, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        tree_scroll.pack(side="right", fill="y")

        # Message log
        log_card, log_inner = self._card(bottom)
        log_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        log_inner.pack_configure(pady=(12, 12))
        self._section(log_inner, "MESSAGES", "warning").pack(anchor="w")
        log_box = tk.Frame(log_inner)
        self._reg(log_box, bg="surface")
        log_box.pack(fill="both", expand=True, pady=(8, 0))
        self.log_text = tk.Text(log_box, height=4, width=20, wrap="word", state="disabled",
                                relief="flat", bd=0, highlightthickness=0)
        log_scroll = ttk.Scrollbar(log_box, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        log_scroll.pack(side="right", fill="y")

    def _update_ports_state(self) -> None:
        if self.running:
            return
        is_custom = self._preset_key(self.preset_var.get()) == "custom"
        self.ports_entry.configure(state="normal" if is_custom else "disabled")

    def _add_log(self, text: str, tag: str | None = None) -> None:
        if tag is None:
            low = text.lower()
            if low.startswith(("error", "ошибка")):
                tag = "error"
            elif low.startswith(("warning", "предупреждение", "scan stopped", "сканирование остановлено")):
                tag = "warn"
            elif low.startswith(("summary", "итог")):
                tag = "accent"
        self.log_text.configure(state="normal")
        if tag:
            self.log_text.insert("end", text + "\n", tag)
        else:
            self.log_text.insert("end", text + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _browse_input(self) -> None:
        path = filedialog.askopenfilename(
            title=self.tr("Select the IP ranges file"),
            initialdir=str(self.base_dir),
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
        )
        if path:
            self.input_var.set(path)

    def _edit_input(self) -> None:
        path = Path(self.input_var.get().strip() or str(self.input_path))
        if not path.is_absolute():
            path = self.base_dir / path
        if not path.is_file():
            messagebox.showwarning(
                self.tr("File not found"), self.tr("File not found:\n{path}").format(path=path)
            )
            return
        try:
            os.startfile(str(path))  # type: ignore[attr-defined]
        except Exception as exc:
            messagebox.showerror(
                self.tr("Error"), self.tr("Failed to open the file:\n{error}").format(error=exc)
            )

    def _current_settings(self) -> dict:
        return {
            "input": self.input_var.get().strip(),
            "preset": self._preset_key(self.preset_var.get()),
            "ports": self.ports_var.get().strip(),
            "verify": self._verify_key(self.verify_var.get()),
            "format": self.format_var.get(),
            "timeout": self.timeout_var.get().strip(),
            "concurrency": self.concurrency_var.get().strip(),
            "verify_timeout": self.verify_timeout_var.get().strip(),
            "all_ports": bool(self.all_ports_var.get()),
            "theme": self.theme,
            "language": self.language,
        }

    def tr(self, text: str) -> str:
        return TRANSLATIONS.get(text, text) if self.language == "ru" else text

    def _preset_key(self, label: str) -> str:
        for key, english in GUI_PRESETS:
            if label in (english, TRANSLATIONS.get(english, english)):
                return key
        return "common"

    def _verify_key(self, label: str) -> str:
        for key, english in VERIFY_LABELS.items():
            if label in (english, TRANSLATIONS.get(english, english)):
                return key
        return "auto"

    # ---- language, theme and small drawing helpers -------------------------

    def _apply_language(self) -> None:
        if not hasattr(self, "lang_btn"):
            return
        self.lang_btn.configure(text=LANGUAGE_TEXT[self.language])
        self.theme_btn.configure(text=self.tr(THEME_BUTTON_TEXT[self.theme]))
        for widget, key, mode in self._i18n:
            try:
                widget.configure(text=self.tr(key).upper() if mode == "upper" else self.tr(key))
            except tk.TclError:
                pass
        self.preset_combo.configure(values=[self.tr(label) for _, label in GUI_PRESETS])
        preset_key = self._preset_key(self.preset_var.get())
        self.preset_var.set(self.tr(dict(GUI_PRESETS)[preset_key]))
        self.verify_combo.configure(values=[self.tr(v) for v in VERIFY_LABELS.values()])
        verify_key = self._verify_key(self.verify_var.get())
        self.verify_var.set(self.tr(VERIFY_LABELS[verify_key]))
        self.tree.heading("ip", text=self.tr("IP ADDRESS"), anchor="w")
        self.tree.heading("ports", text=self.tr("OPEN PORTS"), anchor="w")
        self._refresh_pill()
        self._set_progress_texts(self._last_snap)
        self._render_chart()

    def _set_status(self, key: str) -> None:
        self._status_key = key
        self._refresh_pill()

    def _refresh_pill(self) -> None:
        t = THEMES[self.theme]
        fg, bg, border = STATUS_STYLES.get(self._status_key, STATUS_STYLES["Ready to start"])
        self.pill.set(
            text=self.tr(self._status_key),
            colors=(t[fg], t[bg], t[border]),
            canvas_bg=t["bg"],
        )
        # The progress bar picks up the state colour: accent, green, amber, red.
        bar = t[PROGRESS_BAR_COLORS.get(self._status_key, "accent")]
        self.style.configure(
            "Scan.Horizontal.TProgressbar", background=bar, troughcolor=t["surface_alt"],
            bordercolor=t["surface_alt"], lightcolor=bar, darkcolor=bar,
            thickness=8, borderwidth=0, relief="flat",
        )

    def _draw_brand(self) -> None:
        """Small reticle mark in the header, echoing the application icon."""
        t = THEMES[self.theme]
        c = self.brand_canvas
        c.delete("all")
        s, r = 40, 10
        pts = [1 + r, 1, s - 1 - r, 1, s - 1, 1, s - 1, 1 + r, s - 1, s - 1 - r, s - 1, s - 1,
               s - 1 - r, s - 1, 1 + r, s - 1, 1, s - 1, 1, s - 1 - r, 1, 1 + r, 1, 1]
        c.create_polygon(pts, smooth=True, splinesteps=24, fill=t["accent"], outline=t["accent"])
        cx = cy = s / 2
        col = t["accent_fg"]
        c.create_oval(cx - 9, cy - 9, cx + 9, cy + 9, outline=col, width=2.5)
        c.create_oval(cx - 2.6, cy - 2.6, cx + 2.6, cy + 2.6, fill=col, outline=col)
        for x1, y1, x2, y2 in ((cx, 4, cx, 10), (cx, 30, cx, 36), (4, cy, 10, cy), (30, cy, 36, cy)):
            c.create_line(x1, y1, x2, y2, fill=col, width=2.5, capstyle="round")

    @staticmethod
    def _zero_snapshot(total_hosts: int = 0) -> dict:
        return {
            "elapsed": 0.0, "total_hosts": total_hosts, "hosts_checked": 0, "open_hosts": 0,
            "closed_hosts": 0, "percent": 0.0, "total_probes": 0, "done": 0,
            "open_ports": 0, "refused": 0, "timeouts": 0, "unverified": 0,
            "errors": 0, "skipped": 0, "probe_rate": 0.0, "host_rate": 0.0, "eta": 0.0,
        }

    def _set_progress_texts(self, snap: dict | None) -> None:
        core = self.core
        fmt = core._fmt_int
        if snap is None:
            snap = self._zero_snapshot()
        percent = f"{snap['percent']:.1f}%"
        self._set_var(
            self.progress_title_var,
            self.tr("IPs processed: {done} of {total} ({percent})").format(
                done=fmt(snap["hosts_checked"]), total=fmt(snap["total_hosts"]), percent=percent
            ),
        )
        self._set_var(
            self.time_var,
            self.tr("Elapsed: {elapsed}   |   Remaining: ~{eta}").format(
                elapsed=core.format_duration(snap["elapsed"]),
                eta=core.format_duration(snap["eta"]),
            ),
        )

    def _chart_rows(self, snap: dict | None) -> list[dict]:
        fmt = self.core._fmt_int
        if snap is None:
            snap = self._zero_snapshot()
        no_answer = snap["timeouts"] + snap["unverified"] + snap["errors"]
        return [
            {
                "label": self.tr("IPs"),
                "parts": [
                    (self.tr("Open"), snap["open_hosts"], fmt(snap["open_hosts"]), "chart_open"),
                    (self.tr("Closed"), snap["closed_hosts"], fmt(snap["closed_hosts"]), "chart_closed"),
                ],
            },
            {
                "label": self.tr("Ports"),
                "parts": [
                    (self.tr("Open"), snap["open_ports"], fmt(snap["open_ports"]), "chart_open"),
                    (self.tr("Closed"), snap["refused"], fmt(snap["refused"]), "chart_closed"),
                    (self.tr("No answer"), no_answer, fmt(no_answer), "chart_other"),
                ],
            },
        ]

    def _render_chart(self) -> None:
        if not hasattr(self, "chart"):
            return
        snap = self._last_snap or self._zero_snapshot()
        state = (
            snap["open_hosts"], snap["closed_hosts"], snap["open_ports"],
            snap["refused"], snap["timeouts"] + snap["unverified"] + snap["errors"],
        )
        if state == self._chart_state and getattr(self, "_chart_theme", None) == self.theme \
                and getattr(self, "_chart_lang", None) == self.language:
            return
        self._chart_state, self._chart_theme, self._chart_lang = state, self.theme, self.language
        self.chart.render(self._chart_rows(snap), THEMES[self.theme])

    # ---- scan lifecycle ----------------------------------------------------

    def _collect_settings(self) -> dict:
        core = self.core
        input_text = self.input_var.get().strip() or str(self.input_path)
        input_path = Path(input_text).expanduser()
        if not input_path.is_absolute():
            input_path = self.base_dir / input_path
        input_path = input_path.resolve()
        preset = self._preset_key(self.preset_var.get())
        if preset == "custom":
            ports, ports_label = core.resolve_ports(None, self.ports_var.get().strip())
        else:
            ports, ports_label = core.resolve_ports(preset, None)
        try:
            timeout = float(self.timeout_var.get().replace(",", "."))
        except ValueError:
            raise core.ConfigError("invalid TCP timeout") from None
        try:
            verify_timeout = float(self.verify_timeout_var.get().replace(",", "."))
        except ValueError:
            raise core.ConfigError("invalid verification timeout") from None
        try:
            concurrency = int(self.concurrency_var.get().replace(" ", "").replace(",", "").replace("_", ""))
        except ValueError:
            raise core.ConfigError("invalid thread count") from None
        if not 0 < timeout <= 60:
            raise core.ConfigError("TCP timeout must be within (0; 60] seconds")
        if not 0.2 <= verify_timeout <= 15:
            raise core.ConfigError("verification timeout must be within 0.2–15 seconds")
        if concurrency < 1:
            raise core.ConfigError("thread count must be at least 1 (no upper limit)")
        verify = self._verify_key(self.verify_var.get())
        all_ports = bool(self.all_ports_var.get())
        if all_ports:
            ports = core.merge_ports(ports, list(range(1, 65536)))
            ports_label += " + all other ports 1-65535"
        fmt = self.format_var.get()
        if fmt not in ("ip", "ip-port", "both"):
            fmt = "both"
        parsed = core._read_ranges(input_path)
        return {
            "preset": preset,
            "ports": ports,
            "ports_label": ports_label,
            "timeout": timeout,
            "verify_timeout": verify_timeout,
            "concurrency": concurrency,
            "verify": verify,
            "all_ports": all_ports,
            "early_exit": not all_ports,
            "format": fmt,
            "input_path": input_path,
            "parsed": parsed,
            "input": str(input_path),
        }

    def start_scan(self) -> None:
        if self.running:
            return
        core = self.core
        try:
            s = self._collect_settings()
        except (core.ConfigError, OSError) as exc:
            messagebox.showerror(self.tr("Error"), str(exc))
            return
        save_ui_settings(core, self._current_settings())
        try:
            core._clear_file(self.output_path)
            core._clear_file(self.details_path)
        except OSError as exc:
            messagebox.showerror(
                self.tr("Error"),
                self.tr("Failed to clear the result files:\n{error}").format(error=exc),
            )
            return
        host_count = sum(item.count for item in s["parsed"].intervals)
        total_probes = host_count * len(s["ports"])
        self._reset_ui(host_count, total_probes, s)
        self.running = True
        self.stop_requested = False
        self.closing = False
        self._close_deadline = None
        self._set_running(True)
        self._set_status("Scanning...")
        if not self._start_worker(s, host_count, total_probes):
            self.running = False
            self._set_running(False)
            self._set_status("Error")

    def _start_worker(self, s: dict, host_count: int, total_probes: int) -> bool:
        """Run the scan in a separate process: the window never shares the GIL
        with the asyncio loop, so it stays responsive under any scan load."""
        core = self.core
        fmt = s["format"]
        if fmt == "ip-port":
            result_path, details_path = self.details_path, None
        elif fmt == "ip":
            result_path, details_path = self.output_path, None
        else:
            result_path, details_path = self.output_path, self.details_path
        try:
            fd, job_path = tempfile.mkstemp(prefix="ips_scanner_job_", suffix=".json")
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(
                    {
                        "intervals": [
                            (item.version, item.start, item.end)
                            for item in s["parsed"].intervals
                        ],
                        "ports": s["ports"],
                        "timeout": s["timeout"],
                        "retries": core.DEFAULT_RETRIES,
                        "verify_timeout": s["verify_timeout"],
                        "verify": s["verify"],
                        "concurrency": s["concurrency"],
                        "early_exit": s["early_exit"],
                        "format": fmt,
                        "total_probes": total_probes,
                        "host_count": host_count,
                        "result_path": str(result_path),
                        "details_path": str(details_path) if details_path is not None else None,
                        "stop_path": job_path + ".stop",
                        "parent_pid": os.getpid(),
                    },
                    handle,
                )
        except OSError as exc:
            messagebox.showerror(
                self.tr("Error"),
                self.tr("Failed to prepare the scan:\n{error}").format(error=exc),
            )
            return False
        self._job_path = job_path
        self._stop_path = job_path + ".stop"
        self._worker_errors = []
        self.q = queue.Queue()
        if getattr(sys, "frozen", False):
            cmd = [sys.executable, core.WORKER_ARG, job_path]
        else:
            cmd = [
                sys.executable,
                str(Path(__file__).with_name("scan_worker.py")),
                core.WORKER_ARG,
                job_path,
            ]
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=env,
                creationflags=creationflags,
            )
        except OSError as exc:
            self._cleanup_job_files()
            messagebox.showerror(
                self.tr("Error"),
                self.tr("Failed to start the scan process:\n{error}").format(error=exc),
            )
            return False
        self.worker = proc
        events = self.q
        threading.Thread(
            target=self._read_worker_output, args=(proc, events), daemon=True
        ).start()
        threading.Thread(
            target=self._read_worker_errors, args=(proc,), daemon=True
        ).start()
        return True

    def _read_worker_output(self, proc: subprocess.Popen, events: queue.Queue) -> None:
        """Pump the worker's JSON lines into the GUI event queue."""
        stream = proc.stdout
        try:
            if stream is not None:
                for line in stream:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        message = json.loads(line)
                    except ValueError:
                        continue
                    kind = message.get("t")
                    if kind == "open":
                        events.put(("open", message["ip"], message["port"]))
                    elif kind == "progress":
                        events.put(("progress", message["snap"]))
                    elif kind == "done":
                        events.put((
                            "done",
                            message["snap"],
                            bool(message.get("interrupted")),
                            message.get("error"),
                            message.get("ips") or [],
                        ))
        except Exception:
            pass
        finally:
            try:
                code = proc.wait(timeout=3.0)
            except Exception:
                code = None
            events.put(("eof", code))

    def _read_worker_errors(self, proc: subprocess.Popen) -> None:
        stream = proc.stderr
        if stream is None:
            return
        try:
            for line in stream:
                line = line.rstrip()
                if line:
                    self._worker_errors.append(line)
                    if len(self._worker_errors) > 10:
                        del self._worker_errors[0]
        except Exception:
            pass

    def _reset_ui(self, host_count: int, total_probes: int, s: dict) -> None:
        core = self.core
        fmt_count = core._fmt_int
        self.var_total.set(fmt_count(host_count))
        for var in (
            self.var_checked, self.var_open, self.var_closed, self.var_open_ports,
            self.var_refused, self.var_timeouts, self.var_unverified, self.var_errors,
            self.var_skipped,
        ):
            var.set("0")
        self.var_probes.set(f"0 / {fmt_count(total_probes)}")
        self.var_speed.set("0 IP/s")
        self.progress_var.set(0.0)
        children = self.tree.get_children()
        if children:
            self.tree.delete(*children)
        self.tree_items.clear()
        self.host_ports.clear()
        self._ports_text.clear()
        self.found_var.set("0")
        self._last_snap = None
        self._set_progress_texts(self._zero_snapshot(host_count))
        self._render_chart()
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")
        self._add_log(self.tr("File: {path}").format(path=s["input_path"]))
        self._add_log(
            self.tr("Unique IPs: {ips} | ports: {ports} ({label}) | probes: {probes}").format(
                ips=fmt_count(host_count),
                ports=len(s["ports"]),
                label=s["ports_label"],
                probes=fmt_count(total_probes),
            )
        )
        if s["verify"] == "connect":
            self._add_log(self.tr("Verification: TCP handshake only (fast mode)"))
        else:
            self._add_log(
                self.tr("Verification: service response, timeout {timeout} s").format(
                    timeout=f"{s['verify_timeout']:g}"
                )
            )
        if s["format"] == "ip":
            self._add_log(self.tr("Result: IP only → {path}").format(path=self.output_path))
        elif s["format"] == "ip-port":
            self._add_log(self.tr("Result: IP:port → {path}").format(path=self.details_path))
        else:
            self._add_log(
                self.tr("Result: IP → {ip_path}; IP:port → {port_path}").format(
                    ip_path=self.output_path, port_path=self.details_path
                )
            )
        for warning in s["parsed"].warnings:
            self._add_log(self.tr("Warning: {text}").format(text=warning), "warn")

    def _set_running(self, running: bool) -> None:
        for widget, normal in self.lock_widgets:
            try:
                widget.configure(state="disabled" if running else normal)
            except Exception:
                pass
        self.start_btn.configure(state="disabled" if running else "normal")
        self.stop_btn.configure(state="normal" if running else "disabled")
        if not running:
            self._update_ports_state()

    def _apply_theme(self, update_button: bool = True) -> None:
        """Recolour the whole window for the current dark/light theme."""
        t = THEMES[self.theme]
        style = self.style

        # Classic Tk widgets registered while building the window.
        for widget, bg, border, fg in self._tk_reg:
            try:
                if bg is not None:
                    widget.configure(bg=t[bg])
                if border is not None:
                    widget.configure(highlightbackground=t[border], highlightcolor=t[border])
                if fg is not None:
                    widget.configure(fg=t[fg])
            except tk.TclError:
                pass

        style.configure(
            ".", background=t["bg"], foreground=t["fg"], fieldbackground=t["surface_alt"],
            bordercolor=t["border"], troughcolor=t["surface"], focuscolor=t["accent"],
            selectbackground=t["select_bg"], selectforeground=t["select_fg"],
            insertcolor=t["fg"], font=(FONT, 10),
        )
        for name in ("TFrame", "TLabel", "TSizegrip"):
            style.configure(name, background=t["bg"], foreground=t["fg"])

        # Buttons: quiet ghost chips in the header, flat secondary buttons,
        # one solid accent button for the primary action.
        style.configure(
            "TButton", background=t["surface_alt"], foreground=t["fg"], font=(FONT, 9),
            bordercolor=t["border"], lightcolor=t["surface_alt"], darkcolor=t["surface_alt"],
            focuscolor=t["surface_alt"], padding=(14, 6), relief="solid", borderwidth=1,
        )
        style.map(
            "TButton",
            background=[("disabled", t["disabled_bg"]), ("pressed", t["pressed"]),
                        ("active", t["surface_hover"])],
            foreground=[("disabled", t["disabled_fg"])],
            lightcolor=[("disabled", t["disabled_bg"]), ("pressed", t["pressed"]),
                        ("active", t["surface_hover"])],
            darkcolor=[("disabled", t["disabled_bg"]), ("pressed", t["pressed"]),
                       ("active", t["surface_hover"])],
            bordercolor=[("disabled", t["border_soft"]), ("active", t["border"])],
        )
        style.configure(
            "Ghost.TButton", background=t["surface"], foreground=t["fg_muted"], font=(FONT, 9),
            bordercolor=t["border"], lightcolor=t["surface"], darkcolor=t["surface"],
            focuscolor=t["surface"], padding=(12, 5), relief="solid", borderwidth=1,
        )
        style.map(
            "Ghost.TButton",
            background=[("pressed", t["pressed"]), ("active", t["surface_hover"])],
            foreground=[("active", t["fg"])],
            lightcolor=[("pressed", t["pressed"]), ("active", t["surface_hover"])],
            darkcolor=[("pressed", t["pressed"]), ("active", t["surface_hover"])],
        )
        style.configure(
            "Primary.TButton", background=t["accent"], foreground=t["accent_fg"],
            font=(FONT_SEMI, 10), bordercolor=t["accent"], lightcolor=t["accent"],
            darkcolor=t["accent"], focuscolor=t["accent"], padding=(22, 9),
            relief="solid", borderwidth=1,
        )
        style.map(
            "Primary.TButton",
            background=[("disabled", t["disabled_bg"]), ("pressed", t["accent_active"]),
                        ("active", t["accent_hover"])],
            foreground=[("disabled", t["disabled_fg"])],
            lightcolor=[("disabled", t["disabled_bg"]), ("pressed", t["accent_active"]),
                        ("active", t["accent_hover"])],
            darkcolor=[("disabled", t["disabled_bg"]), ("pressed", t["accent_active"]),
                       ("active", t["accent_hover"])],
            bordercolor=[("disabled", t["border_soft"]), ("pressed", t["accent_active"]),
                         ("active", t["accent_hover"])],
        )
        style.configure(
            "Stop.TButton", background=t["surface_alt"], foreground=t["danger"], font=(FONT, 9),
            bordercolor=t["border"], lightcolor=t["surface_alt"], darkcolor=t["surface_alt"],
            focuscolor=t["surface_alt"], padding=(16, 10), relief="solid", borderwidth=1,
        )
        style.map(
            "Stop.TButton",
            background=[("disabled", t["disabled_bg"]), ("pressed", t["danger_soft"]),
                        ("active", t["danger_soft"])],
            foreground=[("disabled", t["disabled_fg"])],
            lightcolor=[("disabled", t["disabled_bg"]), ("pressed", t["danger_soft"]),
                        ("active", t["danger_soft"])],
            darkcolor=[("disabled", t["disabled_bg"]), ("pressed", t["danger_soft"]),
                       ("active", t["danger_soft"])],
            bordercolor=[("disabled", t["border_soft"]), ("active", t["danger"])],
        )

        # Inputs.
        style.configure(
            "TEntry", fieldbackground=t["surface_alt"], foreground=t["fg"],
            bordercolor=t["border"], lightcolor=t["border"], darkcolor=t["border"],
            insertcolor=t["fg"], padding=(8, 5), relief="flat", font=(FONT, 10),
        )
        style.map(
            "TEntry",
            fieldbackground=[("disabled", t["disabled_bg"]), ("readonly", t["surface"])],
            foreground=[("disabled", t["disabled_fg"])],
            bordercolor=[("focus", t["accent"])],
            lightcolor=[("focus", t["accent"])],
            darkcolor=[("focus", t["accent"])],
        )
        style.configure(
            "TCombobox", fieldbackground=t["surface_alt"], background=t["surface_alt"],
            foreground=t["fg"], arrowcolor=t["fg_muted"], bordercolor=t["border"],
            lightcolor=t["border"], darkcolor=t["border"], padding=(8, 5),
            selectbackground=t["surface_alt"], selectforeground=t["fg"],
            font=(FONT, 10), arrowsize=14,
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", t["surface_alt"]), ("disabled", t["disabled_bg"])],
            foreground=[("readonly", t["fg"]), ("disabled", t["disabled_fg"])],
            background=[("active", t["surface_hover"]), ("disabled", t["disabled_bg"])],
            arrowcolor=[("disabled", t["disabled_fg"]), ("active", t["fg"])],
            bordercolor=[("focus", t["accent"])],
            lightcolor=[("focus", t["accent"])],
            darkcolor=[("focus", t["accent"])],
        )

        # Check buttons / radio buttons (they sit on card surfaces).
        for name in ("TCheckbutton", "TRadiobutton"):
            style.configure(
                name, background=t["surface"], foreground=t["fg"], font=(FONT, 9),
                indicatorbackground=t["surface_alt"], indicatorforeground=t["accent_fg"],
                indicatorcolor=t["fg"], bordercolor=t["border"], lightcolor=t["border"],
                darkcolor=t["border"], focuscolor=t["surface"], padding=(0, 2),
            )
            style.map(
                name,
                background=[("active", t["surface"])],
                foreground=[("disabled", t["disabled_fg"])],
                indicatorbackground=[("selected", t["accent"]), ("disabled", t["disabled_bg"])],
                indicatorforeground=[("selected", t["accent_fg"])],
            )

        # Progress bar: slim accent line inside a soft track.
        style.configure(
            "Scan.Horizontal.TProgressbar", background=t["accent"], troughcolor=t["surface_alt"],
            bordercolor=t["surface_alt"], lightcolor=t["accent"], darkcolor=t["accent"],
            thickness=8, borderwidth=0, relief="flat",
        )

        # Result table.
        style.configure(
            "Treeview", background=t["surface"], fieldbackground=t["surface"],
            foreground=t["fg"], bordercolor=t["surface"], lightcolor=t["surface"],
            darkcolor=t["surface"], borderwidth=0, relief="flat", rowheight=28,
            font=(FONT, 9),
        )
        style.map(
            "Treeview",
            background=[("selected", t["select_bg"])],
            foreground=[("selected", t["select_fg"])],
        )
        style.configure(
            "Treeview.Heading", background=t["surface"], foreground=t["fg_muted"],
            bordercolor=t["surface"], lightcolor=t["surface"], darkcolor=t["surface"],
            relief="flat", borderwidth=0, font=(FONT_SEMI, 8), padding=(8, 7),
        )
        style.map(
            "Treeview.Heading",
            background=[("active", t["surface_hover"])],
            foreground=[("active", t["fg"])],
        )
        self.tree.tag_configure("odd", background=t["tree_odd"])
        self.tree.tag_configure("even", background=t["surface"])

        # Scrollbars: slim track, no arrow buttons.
        for orient, sticky in (("Vertical", "ns"), ("Horizontal", "ew")):
            style.layout(
                f"{orient}.TScrollbar",
                [(f"{orient}.Scrollbar.trough", {
                    "sticky": sticky,
                    "children": [(f"{orient}.Scrollbar.thumb", {"sticky": "nswe"})],
                })],
            )
        style.configure(
            "TScrollbar", background=t["scrollbar"], troughcolor=t["surface"],
            bordercolor=t["surface"], lightcolor=t["scrollbar"], darkcolor=t["scrollbar"],
            arrowcolor=t["fg_muted"], gripcount=0, relief="flat", arrowsize=12,
        )
        style.map(
            "TScrollbar",
            background=[("active", t["scrollbar_active"]), ("pressed", t["scrollbar_active"])],
        )

        self.root.configure(bg=t["bg"])
        self.log_text.configure(
            bg=t["surface"], fg=t["log_fg"], insertbackground=t["fg"],
            selectbackground=t["select_bg"], selectforeground=t["select_fg"],
            font=(FONT_MONO, 9), padx=0, pady=0, spacing1=2, spacing3=2,
        )
        self.log_text.tag_configure("warn", foreground=t["warning"])
        self.log_text.tag_configure("error", foreground=t["danger"])
        self.log_text.tag_configure("accent", foreground=t["accent"])
        # Dropdown lists of the comboboxes are classic Tk widgets.
        self.root.option_add("*TCombobox*Listbox.background", t["surface_alt"])
        self.root.option_add("*TCombobox*Listbox.foreground", t["fg"])
        self.root.option_add("*TCombobox*Listbox.selectBackground", t["select_bg"])
        self.root.option_add("*TCombobox*Listbox.selectForeground", t["select_fg"])
        self.root.option_add("*TCombobox*Listbox.font", (FONT, 10))
        self._draw_brand()
        self._refresh_pill()
        self._render_chart()
        if update_button:
            self.theme_btn.configure(text=self.tr(THEME_BUTTON_TEXT[self.theme]))

    def stop_scan(self) -> None:
        if not self.running or self.stop_requested:
            return
        self.stop_requested = True
        self._set_status("Stopping...")
        self.stop_btn.configure(state="disabled")
        self._request_stop()

    def _request_stop(self) -> None:
        """Ask the scan worker process to stop (it saves what it has found)."""
        path = self._stop_path
        if not path:
            return
        try:
            Path(path).write_text("stop", encoding="utf-8")
        except OSError:
            pass

    def _cleanup_job_files(self) -> None:
        for path in (self._job_path, self._stop_path):
            if not path:
                continue
            try:
                os.remove(path)
            except OSError:
                pass
        self._job_path = None
        self._stop_path = None

    def _cleanup_worker(self) -> None:
        """Detach the scan process without blocking the GUI thread and remove
        its temporary files. A background thread reaps the process: on Windows
        terminating a process with pending socket I/O can take a few seconds."""
        proc, self.worker = self.worker, None
        if proc is not None and proc.poll() is None:
            # The results have already been saved (that is why the "done"
            # message arrived), so the worker may be terminated shortly.
            threading.Thread(
                target=self._reap_worker, args=(proc,), daemon=True
            ).start()
        self._cleanup_job_files()

    @staticmethod
    def _reap_worker(proc: subprocess.Popen) -> None:
        try:
            proc.wait(timeout=0.5)
            return
        except Exception:
            pass
        try:
            proc.kill()
            proc.wait(timeout=5.0)
        except Exception:
            pass

    def _poll_queue(self) -> None:
        try:
            opened: dict[str, set[int]] = {}
            latest_progress = None
            done_event = None
            eof_code = None
            processed = 0
            while processed < 2000:
                try:
                    event = self.q.get_nowait()
                except queue.Empty:
                    break
                processed += 1
                kind = event[0]
                if kind == "open":
                    _, ip, port = event[:3]
                    self.host_ports.setdefault(ip, set()).add(port)
                    opened.setdefault(ip, set()).add(port)
                elif kind == "progress":
                    # Only the freshest snapshot matters; stale ones are dropped.
                    latest_progress = event[1]
                elif kind == "done":
                    done_event = event
                elif kind == "eof":
                    eof_code = event[1]
            if opened:
                self._apply_open_batch(opened)
            if latest_progress is not None and done_event is None:
                self._apply_snapshot(latest_progress)
            if done_event is not None:
                self._finish(done_event[1], done_event[2], done_event[3], done_event[4])
            elif self.running:
                self._check_worker(eof_code)
        except tk.TclError:
            return
        try:
            self.root.after(50, self._poll_queue)
        except Exception:
            pass

    def _apply_open_batch(self, opened: dict[str, set[int]]) -> None:
        """Update the results table once per host per poll, not once per port."""
        for ip in opened:
            ports = self.host_ports.get(ip, set())
            ports_text = ", ".join(str(p) for p in sorted(ports))
            if self._ports_text.get(ip) == ports_text:
                continue
            self._ports_text[ip] = ports_text
            iid = self.tree_items.get(ip)
            if iid is None:
                tag = "odd" if len(self.tree_items) % 2 else "even"
                self.tree_items[ip] = self.tree.insert(
                    "", "end", values=(ip, ports_text), tags=(tag,)
                )
            else:
                self.tree.set(iid, "ports", ports_text)
        self.found_var.set(str(len(self.tree_items)))

    def _check_worker(self, eof_code: int | None) -> None:
        """Recover if the scan process died or did not stop in time."""
        proc = self.worker
        if proc is None:
            return
        if eof_code is not None:
            detail = f"Scan process exited unexpectedly (code {eof_code})"
            if self._worker_errors:
                detail += f":\n{self._worker_errors[-1]}"
            self._finish(self._fallback_snapshot(), self.stop_requested, detail, [])
            return
        if (
            self.closing
            and self._close_deadline is not None
            and time.monotonic() >= self._close_deadline
        ):
            # _finish -> _cleanup_worker terminates the process in the background.
            self._finish(self._fallback_snapshot(), True, None, [])

    def _fallback_snapshot(self) -> dict:
        if self._last_snap is not None:
            return self._last_snap
        return self._zero_snapshot()

    @staticmethod
    def _set_var(var: tk.StringVar, value: str) -> None:
        """Assign only on change: Tk redraws the widget on every set()."""
        if var.get() != value:
            var.set(value)

    def _apply_snapshot(self, snap: dict) -> None:
        core = self.core
        fmt = core._fmt_int
        set_var = self._set_var
        set_var(self.var_total, fmt(snap["total_hosts"]))
        set_var(self.var_checked, fmt(snap["hosts_checked"]))
        set_var(self.var_open, fmt(snap["open_hosts"]))
        set_var(self.var_closed, fmt(snap["closed_hosts"]))
        set_var(self.var_probes, f"{fmt(snap['done'])} / {fmt(snap['total_probes'])}")
        set_var(self.var_open_ports, fmt(snap["open_ports"]))
        set_var(self.var_refused, fmt(snap["refused"]))
        set_var(self.var_timeouts, fmt(snap["timeouts"]))
        set_var(self.var_unverified, fmt(snap["unverified"]))
        set_var(self.var_errors, fmt(snap["errors"]))
        set_var(self.var_skipped, fmt(snap["skipped"]))
        set_var(self.var_speed, f"{core.format_rate(snap['host_rate'])} IP/s")
        percent = min(100.0, snap["percent"])
        if self.progress_var.get() != percent:
            self.progress_var.set(percent)
        self._last_snap = snap
        self._set_progress_texts(snap)
        self._render_chart()

    def _toggle_language(self) -> None:
        """Switch between English and Russian interface labels."""
        self.language = "ru" if self.language == "en" else "en"
        self._apply_language()
        save_ui_settings(self.core, self._current_settings())

    def _toggle_theme(self) -> None:
        """Switch between the dark and light themes."""
        self.theme = "light" if self.theme == "dark" else "dark"
        self._apply_theme()
        save_ui_settings(self.core, self._current_settings())

    def _reorder_tree(self, ips: list[str]) -> None:
        children = self.tree.get_children()
        if children:
            self.tree.delete(*children)
        self.tree_items.clear()
        self._ports_text.clear()
        for index, ip in enumerate(ips):
            ports = self.host_ports.get(ip, set())
            ports_text = ", ".join(str(p) for p in sorted(ports))
            self._ports_text[ip] = ports_text
            tag = "odd" if index % 2 else "even"
            self.tree_items[ip] = self.tree.insert("", "end", values=(ip, ports_text), tags=(tag,))
        self.found_var.set(str(len(self.tree_items)))

    def _finish(self, snap: dict, interrupted: bool, error: str | None, ips: list[str]) -> None:
        core = self.core
        self._cleanup_worker()
        self._apply_snapshot(snap)
        if not interrupted and snap["total_hosts"]:
            self.progress_var.set(100.0)
            done = dict(snap, percent=100.0, eta=0.0)
            self._last_snap = done
            self._set_progress_texts(done)
        self._reorder_tree(ips)
        self.running = False
        self._set_running(False)
        if error:
            self._set_status("Error")
        elif interrupted:
            self._set_status("Stopped")
        else:
            self._set_status("Done")
        fmt = core._fmt_int
        self._add_log(
            self.tr(
                "Summary: IPs processed {done} of {total}; open IPs {open}; closed IPs {closed}; "
                "open IP:port pairs {pairs}; time {time} ({rate} IP/s)"
            ).format(
                done=fmt(snap["hosts_checked"]),
                total=fmt(snap["total_hosts"]),
                open=fmt(snap["open_hosts"]),
                closed=fmt(snap["closed_hosts"]),
                pairs=fmt(snap["open_ports"]),
                time=core.format_duration(snap["elapsed"]),
                rate=core.format_rate(snap["host_rate"]),
            ),
            "accent",
        )
        if interrupted:
            self._add_log(
                self.tr("Scan stopped — results are incomplete; everything found has been saved."),
                "warn",
            )
        if error:
            self._add_log(self.tr("Error: {text}").format(text=error), "error")
        if self.closing:
            self.root.destroy()
            return
        if error:
            messagebox.showerror(self.tr("Error"), error)
            return
        output_format = self.format_var.get()
        if output_format == "ip":
            paths = str(self.output_path)
        elif output_format == "ip-port":
            paths = str(self.details_path)
        else:
            paths = f"{self.output_path}\n{self.details_path}"
        title = self.tr("Scan stopped" if interrupted else "Scan completed")
        messagebox.showinfo(
            title,
            "\n".join((
                self.tr("IPs processed: {done} of {total}").format(
                    done=fmt(snap["hosts_checked"]), total=fmt(snap["total_hosts"])
                ),
                self.tr("Open IPs: {n}").format(n=fmt(snap["open_hosts"])),
                self.tr("Closed IPs: {n}").format(n=fmt(snap["closed_hosts"])),
                self.tr("Open IP:port pairs: {n}").format(n=fmt(snap["open_ports"])),
                self.tr("Time: {time}").format(time=core.format_duration(snap["elapsed"])),
                "",
                self.tr("Result:"),
                paths,
            )),
        )

    def on_close(self) -> None:
        save_ui_settings(self.core, self._current_settings())
        if not self.running:
            self._cleanup_job_files()
            self.root.destroy()
            return
        if not messagebox.askyesno(
            self.tr("Scan in progress"),
            self.tr("A scan is in progress. Stop it and exit?"),
        ):
            return
        self.closing = True
        self._close_deadline = time.monotonic() + 5.0
        if not self.stop_requested:
            self.stop_requested = True
            self._set_status("Stopping...")
            self.stop_btn.configure(state="disabled")
            self._request_stop()
