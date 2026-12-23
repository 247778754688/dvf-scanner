#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GUI window for ips_scanner.py (tkinter, no third-party libraries)."""

from __future__ import annotations

import asyncio
import json
import os
import queue
import sys
import threading
import time
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

GUI_PRESETS: list[tuple[str, str]] = [
    ("common", "common — 35 common ports"),
    ("web", "web — web (80, 443, 8080, 8443, ...)"),
    ("db", "db — databases"),
    ("remote", "remote — remote access (22, 3389, ...)"),
    ("all", "all — all ports 1–65535"),
    ("custom", "custom port list"),
]
PRESET_BY_LABEL = {label: key for key, label in GUI_PRESETS}
VERIFY_LABELS = {
    "auto": "Reliable: verify service response",
    "connect": "Fast: TCP handshake only",
}
VERIFY_BY_LABEL = {label: key for key, label in VERIFY_LABELS.items()}
GUI_SETTINGS_FILE = "scanner_ui.json"

# ---------------------------------------------------------------------------
# Themes: one strict white and one strict black palette. Every colour used
# by the interface is taken from here, so switching a theme is a single
# style reconfiguration (see ScannerApp._apply_theme).
# ---------------------------------------------------------------------------
THEMES: dict[str, dict[str, str]] = {
    "dark": {
        # surfaces
        "bg": "#0B0C0E",            # window background
        "surface": "#121417",       # cards, log
        "surface_alt": "#16191D",   # inputs, tree, combobox list
        "border": "#2B3036",
        "border_light": "#20242A",
        # text
        "fg": "#F2F3F5",
        "fg_muted": "#8B919A",
        "fg_disabled": "#4E545C",
        "log_fg": "#D5D8DC",
        # accents
        "accent": "#F2F3F5",        # primary button / progress fill
        "accent_active": "#D5D8DC",
        "accent_fg": "#0B0C0E",
        "focus": "#8B919A",
        "disabled_bg": "#1A1D21",
        "disabled_fg": "#5A6069",
        "select_bg": "#E6E8EB",
        "select_fg": "#0B0C0E",
        "tree_odd": "#14171A",
        "tree_heading": "#1A1E22",
        "heading_active": "#242930",
        "scrollbar": "#343A41",
        "scrollbar_active": "#4E555E",
    },
    "light": {
        # surfaces
        "bg": "#FFFFFF",
        "surface": "#F7F8F9",
        "surface_alt": "#FFFFFF",
        "border": "#D5D8DC",
        "border_light": "#E6E8EB",
        # text
        "fg": "#111316",
        "fg_muted": "#6B7280",
        "fg_disabled": "#A6ACB3",
        "log_fg": "#1F2328",
        # accents
        "accent": "#111316",
        "accent_active": "#2B3036",
        "accent_fg": "#FFFFFF",
        "focus": "#6B7280",
        "disabled_bg": "#EDEFF1",
        "disabled_fg": "#9AA0A7",
        "select_bg": "#111316",
        "select_fg": "#FFFFFF",
        "tree_odd": "#F3F4F6",
        "tree_heading": "#F0F1F3",
        "heading_active": "#E3E6E9",
        "scrollbar": "#C7CBD1",
        "scrollbar_active": "#9AA0A7",
    },
}
THEME_ORDER = ("dark", "light")
# Button caption shows the theme it switches TO (keyed by the current theme).
THEME_BUTTON_TEXT = {
    "dark": "☀  Light theme",
    "light": "☾  Dark theme",
}
THEME_BUTTON_TIP = {
    "dark": "Switch to the light (white) theme",
    "light": "Switch to the dark (black) theme",
}
LANGUAGE_TEXT = {"en": "Русский", "ru": "English"}
TRANSLATIONS = {
    "OPEN IP ADDRESS SCANNER": "СКАНЕР IP-АДРЕСОВ",
    "Asynchronous TCP port scanner with service verification": "Асинхронный TCP-сканер с проверкой сервисов",
    " IP RANGE FILE ": " ФАЙЛ ДИАПАЗОНОВ IP ", "Browse...": "Обзор...", "Edit": "Изменить",
    " SETTINGS ": " НАСТРОЙКИ ", "Ports:": "Порты:", "Custom port list:": "Свои порты:",
    "Verification:": "Проверка:", "Output format:": "Формат результата:",
    "TCP timeout, s:": "Тайм-аут TCP, с:", "Verification timeout, s:": "Тайм-аут проверки, с:",
    "Threads:": "Потоки:", "Probe all ports on every IP (slower)": "Проверять все порты каждого IP (медленнее)",
    "▶  Start scan": "▶  Начать сканирование", "■  Stop": "■  Остановить", " PROGRESS ": " ПРОГРЕСС ",
    "Total IPs in ranges": "Всего IP в диапазонах", "IPs processed": "Обработано IP",
    "Open IPs": "Открытые IP", "Closed IPs": "Закрытые IP", "Port probes": "Проверки портов",
    "Open IP:port pairs": "Открытые пары IP:порт", "Closed ports (RST)": "Закрытые порты (RST)",
    "Timeouts": "Тайм-ауты", "Unverified": "Не подтверждено", "Errors": "Ошибки",
    "Skipped ports": "Пропущенные порты", "Speed (IP/s)": "Скорость (IP/с)",
    " OPEN IPs ": " ОТКРЫТЫЕ IP ", "IP ADDRESS": "IP-АДРЕС", "OPEN PORTS": "ОТКРЫТЫЕ ПОРТЫ",
    " MESSAGES ": " СООБЩЕНИЯ ", "Both": "Оба файла",
    "Reliable: verify service response": "Надёжно: проверить ответ сервиса",
    "Fast: TCP handshake only": "Быстро: только TCP-подключение",
    "Ready to start": "Готов к запуску", "Scanning...": "Сканирование...", "Stopping...": "Остановка...",
    "Done": "Готово", "Stopped": "Остановлено", "Error": "Ошибка",
    "Scan completed": "Сканирование завершено", "Scan stopped": "Сканирование остановлено",
    "Formats: 192.168.1.0/24, 10.0.0.1-10.0.0.50, 8.8.8.8, 192.168.1.10-50; separate multiple entries with a comma or space; comments start with #": "Форматы: 192.168.1.0/24, 10.0.0.1-10.0.0.50, 8.8.8.8, 192.168.1.10-50; несколько записей разделяйте запятой или пробелом; комментарии начинаются с #",
    "common — 35 common ports": "common — 35 обычных портов",
    "web — web (80, 443, 8080, 8443, ...)": "web — веб (80, 443, 8080, 8443, ...)",
    "db — databases": "db — базы данных",
    "remote — remote access (22, 3389, ...)": "remote — удалённый доступ (22, 3389, ...)",
    "all — all ports 1–65535": "all — все порты 1–65535",
    "custom port list": "свой список портов",
    "IP (open_ips.txt)": "IP (open_ips.txt)", "IP:port (open_ips_ports.txt)": "IP:порт (open_ips_ports.txt)",
    "IPs processed: 0 of 0 (0.0%)": "Обработано IP: 0 из 0 (0.0%)",
    "Elapsed: 00:00   |   Remaining: ~00:00": "Прошло: 00:00   |   Осталось: ~00:00",
}
TRANSLATIONS_REVERSE = {value: key for key, value in TRANSLATIONS.items()}
TRANSLATIONS_LOWER = {key.lower(): value for key, value in TRANSLATIONS.items()}
FONT = "Segoe UI"
FONT_MONO = "Consolas"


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
        self.loop = None
        self.task = None
        self.worker: threading.Thread | None = None
        self.tree_items: dict[str, str] = {}
        self.host_ports: dict[str, set[int]] = {}
        self.lock_widgets: list[tuple[tk.Widget, str]] = []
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
        tk = globals()["tk"]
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
        self.progress_var = tk.DoubleVar(value=0.0)
        self.progress_title_var = tk.StringVar(value="IPs processed: 0 of 0 (0.0%)")
        self.time_var = tk.StringVar(value="Elapsed: 00:00   |   Remaining: ~00:00")
        self.status_var = tk.StringVar(value="Ready to start")
        if self.language == "ru":
            self.progress_title_var.set("Обработано IP: 0 из 0 (0.0%)")
            self.time_var.set("Прошло: 00:00   |   Осталось: ~00:00")
            self.status_var.set("Готов к запуску")
        self._last_snap: dict | None = None

    def _setup_style(self) -> None:
        """Pick the ttk base theme and set fonts/spacing; colours live in _apply_theme."""
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Title.TLabel", font=(FONT, 15, "bold"))
        style.configure("Subtitle.TLabel", font=(FONT, 9))
        style.configure("Big.TLabel", font=(FONT_MONO, 10, "bold"))
        style.configure("Value.TLabel", font=(FONT_MONO, 13, "bold"))
        style.configure("Name.TLabel", font=(FONT, 8))
        style.configure("CardName.TLabel", font=(FONT, 8))
        style.configure("CardValue.TLabel", font=(FONT_MONO, 12, "bold"))
        style.configure("MonoMuted.TLabel", font=(FONT_MONO, 9))
        style.configure("Start.TButton", font=(FONT, 9, "bold"), padding=(18, 7))
        style.configure("Treeview", rowheight=25, font=(FONT, 9))
        style.configure("Treeview.Heading", font=(FONT, 9, "bold"))
        style.configure("TCombobox", arrowsize=14)
        style.configure("TScrollbar", arrowsize=13)
        self.style = style

    def _build_ui(self) -> None:
        root = self.root
        root.title("Open IP Address Scanner")
        root.geometry("1040x960")
        root.minsize(900, 820)
        main = ttk.Frame(root, padding=10)
        main.pack(fill="both", expand=True)

        header = ttk.Frame(main)
        header.pack(fill="x", pady=(0, 8))
        brand = ttk.Frame(header)
        brand.pack(side="left")
        ttk.Label(brand, text="OPEN IP ADDRESS SCANNER", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            brand,
            text="Asynchronous TCP port scanner with service verification",
            style="Subtitle.TLabel",
        ).pack(anchor="w", pady=(1, 0))
        self.lang_btn = ttk.Button(
            header, text=LANGUAGE_TEXT[self.language], width=10,
            command=self._toggle_language,
        )
        self.lang_btn.pack(side="right", anchor="n", padx=(6, 0))
        self.theme_btn = ttk.Button(
            header, text=THEME_BUTTON_TEXT[self.theme], width=15,
            command=self._toggle_theme,
        )
        self.theme_btn.pack(side="right", anchor="n")
        ttk.Separator(main, orient="horizontal").pack(fill="x", pady=(0, 8))

        frm_in = ttk.LabelFrame(main, text=" IP RANGE FILE ", padding=(10, 8))
        frm_in.pack(fill="x")
        row = ttk.Frame(frm_in)
        row.pack(fill="x")
        self.input_entry = ttk.Entry(row, textvariable=self.input_var)
        self.input_entry.pack(side="left", fill="x", expand=True)
        self.btn_browse = ttk.Button(row, text="Browse...", width=10, command=self._browse_input)
        self.btn_browse.pack(side="left", padx=(6, 0))
        self.btn_edit = ttk.Button(row, text="Edit", width=14, command=self._edit_input)
        self.btn_edit.pack(side="left", padx=(6, 0))
        ttk.Label(
            frm_in,
            text="Formats: 192.168.1.0/24, 10.0.0.1-10.0.0.50, 8.8.8.8, 192.168.1.10-50; "
            "separate multiple entries with a comma or space; comments start with #",
            style="Name.TLabel",
        ).pack(anchor="w", pady=(4, 0))
        for widget, normal in (
            (self.input_entry, "normal"),
            (self.btn_browse, "normal"),
            (self.btn_edit, "normal"),
        ):
            self.lock_widgets.append((widget, normal))

        frm_set = ttk.LabelFrame(main, text=" SETTINGS ", padding=(10, 8))
        frm_set.pack(fill="x", pady=(10, 0))
        frm_set.columnconfigure(1, weight=1)
        frm_set.columnconfigure(3, weight=1)

        ttk.Label(frm_set, text="Ports:").grid(row=0, column=0, sticky="w", padx=(0, 6), pady=2)
        self.preset_combo = ttk.Combobox(
            frm_set,
            textvariable=self.preset_var,
            values=[label for _, label in GUI_PRESETS],
            state="readonly",
            width=36,
        )
        self.preset_combo.grid(row=0, column=1, sticky="ew", pady=2)
        self.preset_combo.bind("<<ComboboxSelected>>", lambda _event: self._update_ports_state())
        ttk.Label(frm_set, text="Custom port list:").grid(
            row=0, column=2, sticky="w", padx=(12, 6), pady=2
        )
        self.ports_entry = ttk.Entry(frm_set, textvariable=self.ports_var)
        self.ports_entry.grid(row=0, column=3, sticky="ew", pady=2)

        ttk.Label(frm_set, text="Verification:").grid(row=1, column=0, sticky="w", padx=(0, 6), pady=2)
        self.verify_combo = ttk.Combobox(
            frm_set,
            textvariable=self.verify_var,
            values=[VERIFY_LABELS["auto"], VERIFY_LABELS["connect"]],
            state="readonly",
        )
        self.verify_combo.grid(row=1, column=1, sticky="ew", pady=2)
        ttk.Label(frm_set, text="Output format:").grid(
            row=1, column=2, sticky="w", padx=(12, 6), pady=2
        )
        fmt_frame = ttk.Frame(frm_set)
        fmt_frame.grid(row=1, column=3, sticky="w", pady=2)
        for value, text in (
            ("ip", "IP (open_ips.txt)"),
            ("ip-port", "IP:port (open_ips_ports.txt)"),
            ("both", "Both"),
        ):
            rb = ttk.Radiobutton(fmt_frame, text=text, value=value, variable=self.format_var)
            rb.pack(side="left", padx=(0, 8))
            self.lock_widgets.append((rb, "normal"))
        for widget, normal in (
            (self.preset_combo, "readonly"),
            (self.ports_entry, "normal"),
            (self.verify_combo, "readonly"),
        ):
            self.lock_widgets.append((widget, normal))

        opts = ttk.Frame(frm_set)
        opts.grid(row=2, column=0, columnspan=4, sticky="ew", pady=(6, 0))
        ttk.Label(opts, text="TCP timeout, s:").pack(side="left")
        self.timeout_entry = ttk.Entry(opts, textvariable=self.timeout_var, width=6)
        self.timeout_entry.pack(side="left", padx=(4, 12))
        ttk.Label(opts, text="Verification timeout, s:").pack(side="left")
        self.verify_timeout_entry = ttk.Entry(opts, textvariable=self.verify_timeout_var, width=6)
        self.verify_timeout_entry.pack(side="left", padx=(4, 12))
        ttk.Label(opts, text="Threads:").pack(side="left")
        self.concurrency_entry = ttk.Entry(opts, textvariable=self.concurrency_var, width=6)
        self.concurrency_entry.pack(side="left", padx=(4, 12))
        self.all_ports_check = ttk.Checkbutton(
            opts,
            text="Probe all ports on every IP (slower)",
            variable=self.all_ports_var,
        )
        self.all_ports_check.pack(side="left")
        for widget, normal in (
            (self.timeout_entry, "normal"),
            (self.verify_timeout_entry, "normal"),
            (self.concurrency_entry, "normal"),
            (self.all_ports_check, "normal"),
        ):
            self.lock_widgets.append((widget, normal))

        frm_btn = ttk.Frame(main)
        frm_btn.pack(fill="x", pady=(10, 0))
        self.start_btn = ttk.Button(
            frm_btn, text="▶  Start scan", style="Start.TButton", command=self.start_scan
        )
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(
            frm_btn, text="■  Stop", command=self.stop_scan, state="disabled"
        )
        self.stop_btn.pack(side="left", padx=(8, 0))
        ttk.Label(frm_btn, textvariable=self.status_var, style="MonoMuted.TLabel").pack(
            side="right", padx=(0, 2)
        )

        frm_prog = ttk.LabelFrame(main, text=" PROGRESS ", padding=(10, 8))
        frm_prog.pack(fill="x", pady=(8, 0))
        ttk.Label(frm_prog, textvariable=self.progress_title_var, style="Big.TLabel").pack(
            anchor="w"
        )
        self.progress_bar = ttk.Progressbar(frm_prog, variable=self.progress_var, maximum=100.0)
        self.progress_bar.pack(fill="x", pady=(5, 8))
        stats = ttk.Frame(frm_prog)
        stats.pack(fill="x")
        for col in range(4):
            stats.columnconfigure(col, weight=1, uniform="stat")
        cards = (
            ("Total IPs in ranges", self.var_total),
            ("IPs processed", self.var_checked),
            ("Open IPs", self.var_open),
            ("Closed IPs", self.var_closed),
            ("Port probes", self.var_probes),
            ("Open IP:port pairs", self.var_open_ports),
            ("Closed ports (RST)", self.var_refused),
            ("Timeouts", self.var_timeouts),
            ("Unverified", self.var_unverified),
            ("Errors", self.var_errors),
            ("Skipped ports", self.var_skipped),
            ("Speed (IP/s)", self.var_speed),
        )
        for index, (title, var) in enumerate(cards):
            row_no, col_no = divmod(index, 4)
            card = ttk.Frame(stats, padding=(10, 5), style="Card.TFrame")
            card.grid(row=row_no, column=col_no, sticky="ew", padx=(0 if col_no == 0 else 4, 0), pady=(0 if row_no == 0 else 4, 0))
            ttk.Label(card, text=title.upper(), style="CardName.TLabel").pack(anchor="w")
            ttk.Label(card, textvariable=var, style="CardValue.TLabel").pack(anchor="w")
        ttk.Label(frm_prog, textvariable=self.time_var, style="MonoMuted.TLabel").pack(
            anchor="w", pady=(6, 0)
        )

        frm_res = ttk.LabelFrame(main, text=" OPEN IPs ", padding=(10, 8))
        self.tree = ttk.Treeview(frm_res, columns=("ip", "ports"), show="headings", height=5)
        self.tree.heading("ip", text="IP ADDRESS", anchor="w")
        self.tree.heading("ports", text="OPEN PORTS", anchor="w")
        self.tree.column("ip", width=220, anchor="w", stretch=False)
        self.tree.column("ports", width=420, anchor="w")
        tree_scroll = ttk.Scrollbar(frm_res, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        tree_scroll.pack(side="right", fill="y")

        frm_log = ttk.LabelFrame(main, text=" MESSAGES ", padding=(10, 8))
        frm_log.pack(side="bottom", fill="x", pady=(8, 0))
        frm_res.pack(side="top", fill="both", expand=True, pady=(8, 0))
        self.log_text = tk.Text(frm_log, height=3, wrap="word", state="disabled", relief="flat")
        log_scroll = ttk.Scrollbar(frm_log, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        self.log_text.pack(side="left", fill="x", expand=True)
        log_scroll.pack(side="right", fill="y")

    def _update_ports_state(self) -> None:
        if self.running:
            return
        is_custom = self._preset_key(self.preset_var.get()) == "custom"
        self.ports_entry.configure(state="normal" if is_custom else "disabled")

    def _add_log(self, text: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _browse_input(self) -> None:
        path = filedialog.askopenfilename(
            title="Select the IP ranges file",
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
            messagebox.showwarning("File not found", f"File not found:\n{path}")
            return
        try:
            os.startfile(str(path))  # type: ignore[attr-defined]
        except Exception as exc:
            messagebox.showerror("Error", f"Failed to open the file:\n{exc}")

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

    def _apply_language(self) -> None:
        if not hasattr(self, "lang_btn"):
            return
        self.lang_btn.configure(text=LANGUAGE_TEXT[self.language])
        for widget in self.root.winfo_children():
            self._translate_widget_tree(widget)
        self.preset_combo.configure(values=[self.tr(label) for _, label in GUI_PRESETS])
        preset_key = self._preset_key(self.preset_var.get())
        self.preset_var.set(self.tr(dict(GUI_PRESETS)[preset_key]))
        self.verify_combo.configure(values=[self.tr(v) for v in VERIFY_LABELS.values()])
        verify_key = self._verify_key(self.verify_var.get())
        self.verify_var.set(self.tr(VERIFY_LABELS[verify_key]))
        self.status_var.set(self.tr(self.status_var.get()))
        if self._last_snap is not None:
            self._set_progress_texts(self._last_snap)

    def _translate_widget_tree(self, widget: tk.Widget) -> None:
        try:
            text = widget.cget("text")
        except (tk.TclError, TypeError):
            text = None
        if text:
            source = TRANSLATIONS_REVERSE.get(text, text)
            translated = self.tr(source)
            if translated == text:
                # Stat cards render headings in uppercase; match case-insensitively.
                translated = TRANSLATIONS_LOWER.get(text.lower(), text)
                if translated == text and self.language == "en":
                    for value, key in TRANSLATIONS_REVERSE.items():
                        if value.lower() == text.lower():
                            translated = key
                            break
            if translated != text:
                try:
                    widget.configure(text=translated)
                except tk.TclError:
                    pass
        try:
            for child in widget.winfo_children():
                self._translate_widget_tree(child)
        except tk.TclError:
            pass

    def _set_progress_texts(self, snap: dict) -> None:
        core = self.core
        fmt = core._fmt_int
        percent = f"{snap['percent']:.1f}%"
        if self.language == "ru":
            self.progress_title_var.set(
                f"Обработано IP: {fmt(snap['hosts_checked'])} из {fmt(snap['total_hosts'])} ({percent})"
            )
            self.time_var.set(
                f"Прошло: {core.format_duration(snap['elapsed'])}   |   "
                f"Осталось: ~{core.format_duration(snap['eta'])}"
            )
        else:
            self.progress_title_var.set(
                f"IPs processed: {fmt(snap['hosts_checked'])} of {fmt(snap['total_hosts'])} ({percent})"
            )
            self.time_var.set(
                f"Elapsed: {core.format_duration(snap['elapsed'])}   |   "
                f"Remaining: ~{core.format_duration(snap['eta'])}"
            )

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
            messagebox.showerror("Error", str(exc))
            return
        save_ui_settings(core, self._current_settings())
        try:
            core._clear_file(self.output_path)
            core._clear_file(self.details_path)
        except OSError as exc:
            messagebox.showerror("Error", f"Failed to clear the result files:\n{exc}")
            return
        host_count = sum(item.count for item in s["parsed"].intervals)
        total_probes = host_count * len(s["ports"])
        self._reset_ui(host_count, total_probes, s)
        self.running = True
        self.stop_requested = False
        self._set_running(True)
        self.status_var.set(self.tr("Scanning..."))
        title_tpl = (
            "Обработано IP: 0 из {n} (0.0%)" if self.language == "ru"
            else "IPs processed: 0 of {n} (0.0%)"
        )
        self.progress_title_var.set(title_tpl.format(n=core._fmt_int(host_count)))
        self.worker = threading.Thread(
            target=self._scan_thread, args=(s, host_count, total_probes), daemon=True
        )
        self.worker.start()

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
        self.time_var.set("Elapsed: 00:00   |   Remaining: ~00:00")
        self.progress_var.set(0.0)
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.tree_items.clear()
        self.host_ports.clear()
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")
        self._add_log(f"File: {s['input_path']}")
        self._add_log(
            f"Unique IPs: {fmt_count(host_count)} | ports: {len(s['ports'])} "
            f"({s['ports_label']}) | probes: {fmt_count(total_probes)}"
        )
        if s["verify"] == "connect":
            self._add_log("Verification: TCP handshake only (fast mode)")
        else:
            self._add_log(
                f"Verification: service response, timeout {s['verify_timeout']:g} s"
            )
        if s["format"] == "ip":
            self._add_log(f"Result: IP only → {self.output_path}")
        elif s["format"] == "ip-port":
            self._add_log(f"Result: IP:port → {self.details_path}")
        else:
            self._add_log(f"Result: IP → {self.output_path}; IP:port → {self.details_path}")
        for warning in s["parsed"].warnings:
            self._add_log(f"Warning: {warning}")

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
        style.configure(
            ".",
            background=t["bg"], foreground=t["fg"], fieldbackground=t["surface_alt"],
            bordercolor=t["border"], troughcolor=t["surface"], focuscolor=t["focus"],
            selectbackground=t["select_bg"], selectforeground=t["select_fg"],
            insertcolor=t["fg"],
        )
        for name in (
            "TFrame", "TLabelframe", "TSizegrip", "TLabel",
            "Title.TLabel", "Subtitle.TLabel", "Big.TLabel", "Value.TLabel",
            "Name.TLabel", "MonoMuted.TLabel",
        ):
            style.configure(name, background=t["bg"], foreground=t["fg"])
        style.configure("Subtitle.TLabel", foreground=t["fg_muted"])
        style.configure("Name.TLabel", foreground=t["fg_muted"])
        style.configure("MonoMuted.TLabel", foreground=t["fg_muted"])

        # Section frames: hairline 1px border, quiet uppercase caption.
        style.configure(
            "TLabelframe", background=t["bg"], bordercolor=t["border"],
            lightcolor=t["border"], darkcolor=t["border"], relief="solid", borderwidth=1,
        )
        style.configure(
            "TLabelframe.Label", background=t["bg"], foreground=t["fg_muted"],
            font=(FONT, 8, "bold"),
        )
        style.configure("TSeparator", background=t["border_light"])

        # Stat cards: flat tiles with a hairline outline.
        style.configure(
            "Card.TFrame", background=t["surface"], relief="solid", borderwidth=1,
            bordercolor=t["border_light"], lightcolor=t["border_light"],
            darkcolor=t["border_light"],
        )
        style.configure("CardName.TLabel", background=t["surface"], foreground=t["fg_muted"])
        style.configure("CardValue.TLabel", background=t["surface"], foreground=t["fg"])

        # Buttons: flat secondary, solid primary (Start / theme toggle).
        style.configure(
            "TButton", background=t["surface_alt"], foreground=t["fg"],
            bordercolor=t["border"], lightcolor=t["surface_alt"], darkcolor=t["surface_alt"],
            focuscolor=t["focus"], padding=(12, 5), relief="solid",
        )
        style.map(
            "TButton",
            background=[("disabled", t["disabled_bg"]), ("pressed", t["heading_active"]),
                        ("active", t["tree_heading"])],
            foreground=[("disabled", t["disabled_fg"])],
            bordercolor=[("focus", t["focus"])],
            lightcolor=[("disabled", t["disabled_bg"]), ("pressed", t["heading_active"]),
                        ("active", t["tree_heading"])],
            darkcolor=[("disabled", t["disabled_bg"]), ("pressed", t["heading_active"]),
                       ("active", t["tree_heading"])],
        )
        for name in ("Start.TButton",):
            style.configure(
                name, background=t["accent"], foreground=t["accent_fg"],
                bordercolor=t["accent"], lightcolor=t["accent"], darkcolor=t["accent"],
                focuscolor=t["accent_fg"], relief="solid",
            )
            style.map(
                name,
                background=[("disabled", t["disabled_bg"]), ("pressed", t["accent_active"]),
                            ("active", t["accent_active"])],
                foreground=[("disabled", t["disabled_fg"]), ("active", t["accent_fg"])],
                lightcolor=[("disabled", t["disabled_bg"]), ("pressed", t["accent_active"]),
                            ("active", t["accent_active"])],
                darkcolor=[("disabled", t["disabled_bg"]), ("pressed", t["accent_active"]),
                           ("active", t["accent_active"])],
            )

        # Inputs.
        style.configure(
            "TEntry", fieldbackground=t["surface_alt"], foreground=t["fg"],
            bordercolor=t["border"], lightcolor=t["border"], darkcolor=t["border"],
            insertcolor=t["fg"], padding=(6, 4), relief="flat",
        )
        style.map(
            "TEntry",
            fieldbackground=[("disabled", t["disabled_bg"]), ("readonly", t["surface"])],
            foreground=[("disabled", t["disabled_fg"])],
            bordercolor=[("focus", t["focus"])],
            lightcolor=[("focus", t["focus"])],
            darkcolor=[("focus", t["focus"])],
        )
        style.configure(
            "TCombobox", fieldbackground=t["surface_alt"], background=t["surface_alt"],
            foreground=t["fg"], arrowcolor=t["fg_muted"], bordercolor=t["border"],
            lightcolor=t["border"], darkcolor=t["border"], padding=(6, 4),
            selectbackground=t["surface_alt"], selectforeground=t["fg"],
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", t["surface_alt"]), ("disabled", t["disabled_bg"])],
            foreground=[("readonly", t["fg"]), ("disabled", t["disabled_fg"])],
            arrowcolor=[("disabled", t["disabled_fg"]), ("active", t["fg"])],
            bordercolor=[("focus", t["focus"])],
            lightcolor=[("focus", t["focus"])],
            darkcolor=[("focus", t["focus"])],
        )

        # Check buttons / radio buttons.
        for name in ("TCheckbutton", "TRadiobutton"):
            style.configure(
                name, background=t["bg"], foreground=t["fg"],
                indicatorbackground=t["surface_alt"], indicatorforeground=t["fg"],
                indicatorcolor=t["fg"], bordercolor=t["border"],
                lightcolor=t["border"], darkcolor=t["border"], focuscolor=t["bg"],
                padding=(0, 2),
            )
            style.map(
                name,
                background=[("active", t["bg"])],
                foreground=[("disabled", t["disabled_fg"])],
                indicatorbackground=[("selected", t["accent"]), ("disabled", t["disabled_bg"])],
                indicatorforeground=[("selected", t["accent_fg"])],
            )

        # Result table.
        style.configure(
            "Treeview", background=t["surface_alt"], fieldbackground=t["surface_alt"],
            foreground=t["fg"], bordercolor=t["border"], lightcolor=t["border"],
            darkcolor=t["border"], rowheight=25,
        )
        style.map(
            "Treeview",
            background=[("selected", t["select_bg"])],
            foreground=[("selected", t["select_fg"])],
        )
        style.configure(
            "Treeview.Heading", background=t["tree_heading"], foreground=t["fg_muted"],
            bordercolor=t["border"], lightcolor=t["tree_heading"], darkcolor=t["tree_heading"],
            relief="flat", font=(FONT, 8, "bold"), padding=(6, 4),
        )
        style.map(
            "Treeview.Heading",
            background=[("active", t["heading_active"])],
            foreground=[("active", t["fg"])],
        )
        self.tree.tag_configure("odd", background=t["tree_odd"])
        self.tree.tag_configure("even", background=t["surface_alt"])

        # Scrollbars: slim, no arrows clutter.
        style.configure(
            "TScrollbar", background=t["scrollbar"], troughcolor=t["surface"],
            bordercolor=t["surface"], lightcolor=t["scrollbar"], darkcolor=t["scrollbar"],
            arrowcolor=t["fg_muted"], gripcount=0, relief="flat",
        )
        style.map(
            "TScrollbar",
            background=[("active", t["scrollbar_active"]), ("pressed", t["scrollbar_active"])],
        )

        # Progress bar: thin solid line.
        style.configure(
            "Horizontal.TProgressbar", background=t["accent"], troughcolor=t["surface_alt"],
            bordercolor=t["border"], lightcolor=t["accent"], darkcolor=t["accent"],
            thickness=8,
        )

        self.root.configure(bg=t["bg"])
        self.log_text.configure(
            bg=t["surface"], fg=t["log_fg"], insertbackground=t["fg"],
            selectbackground=t["select_bg"], selectforeground=t["select_fg"],
            highlightthickness=1, highlightbackground=t["border_light"],
            highlightcolor=t["focus"], font=(FONT_MONO, 9), padx=8, pady=6,
            spacing1=1, spacing3=1,
        )
        # Dropdown lists of the comboboxes are classic Tk widgets.
        self.root.option_add("*TCombobox*Listbox.background", t["surface_alt"])
        self.root.option_add("*TCombobox*Listbox.foreground", t["fg"])
        self.root.option_add("*TCombobox*Listbox.selectBackground", t["select_bg"])
        self.root.option_add("*TCombobox*Listbox.selectForeground", t["select_fg"])
        if update_button:
            self.theme_btn.configure(text=THEME_BUTTON_TEXT[self.theme])

    def stop_scan(self) -> None:
        if not self.running or self.stop_requested:
            return
        self.stop_requested = True
        self.status_var.set(self.tr("Stopping..."))
        self.stop_btn.configure(state="disabled")
        loop, task = self.loop, self.task
        if loop is not None and task is not None:
            try:
                loop.call_soon_threadsafe(task.cancel)
            except Exception:
                pass

    def _scan_thread(self, s: dict, host_count: int, total_probes: int) -> None:
        core = self.core
        fmt = s["format"]
        if fmt == "ip-port":
            result_path, details_path = self.details_path, None
        elif fmt == "ip":
            result_path, details_path = self.output_path, None
        else:
            result_path, details_path = self.output_path, self.details_path
        main_sink = core.AppendSink(result_path)
        details_sink = core.AppendSink(details_path) if details_path is not None else None
        q = self.q

        def on_open(ip: str, port: int, is_new_host: bool) -> None:
            if fmt == "ip-port":
                main_sink.add(core.format_endpoint(ip, port))
            else:
                if is_new_host:
                    main_sink.add(ip)
                if details_sink is not None:
                    details_sink.add(core.format_endpoint(ip, port))
            q.put(("open", ip, port, is_new_host))

        state = core.ScanState(total_probes=total_probes, total_hosts=host_count)
        loop = None
        interrupted = False
        error = None
        started = time.monotonic()
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self.loop = loop
            task = loop.create_task(
                core.run_scan(
                    core.iter_hosts(s["parsed"].intervals),
                    total_probes,
                    s["ports"],
                    s["timeout"],
                    core.DEFAULT_RETRIES,
                    s["verify_timeout"],
                    s["verify"],
                    s["concurrency"],
                    s["early_exit"],
                    state,
                    on_open,
                    None,
                    False,
                    lambda snap: q.put(("progress", snap)),
                    0.2,
                )
            )
            self.task = task
            if self.stop_requested:
                task.cancel()
            loop.run_until_complete(task)
        except asyncio.CancelledError:
            interrupted = True
        except Exception as exc:
            error = str(exc)
        finally:
            elapsed = time.monotonic() - started
            try:
                main_sink.flush()
                if details_sink is not None:
                    details_sink.flush()
                core._rewrite_results(result_path, details_path, state.open_hosts, fmt)
            except OSError as exc:
                error = error or f"failed to write results: {exc}"
            snap = core.progress_snapshot(state, time.monotonic() - elapsed)
            snap["elapsed"] = elapsed
            ips = sorted(state.open_hosts, key=core.ip_sort_key)
            q.put(("done", snap, interrupted, error, ips))
            self.loop = None
            self.task = None
            if loop is not None:
                try:
                    loop.close()
                except Exception:
                    pass

    def _poll_queue(self) -> None:
        try:
            processed = 0
            while processed < 300:
                try:
                    event = self.q.get_nowait()
                except queue.Empty:
                    break
                processed += 1
                kind = event[0]
                if kind == "open":
                    _, ip, port, is_new_host = event
                    ports = self.host_ports.setdefault(ip, set())
                    ports.add(port)
                    ports_text = ", ".join(str(p) for p in sorted(ports))
                    if is_new_host and ip not in self.tree_items:
                        tag = "odd" if len(self.tree_items) % 2 else "even"
                        iid = self.tree.insert("", "end", values=(ip, ports_text), tags=(tag,))
                        self.tree_items[ip] = iid
                    else:
                        iid = self.tree_items.get(ip)
                        if iid is not None:
                            self.tree.set(iid, "ports", ports_text)
                elif kind == "progress":
                    self._apply_snapshot(event[1])
                elif kind == "done":
                    self._finish(event[1], event[2], event[3], event[4])
        except tk.TclError:
            return
        try:
            self.root.after(100, self._poll_queue)
        except Exception:
            pass

    def _apply_snapshot(self, snap: dict) -> None:
        core = self.core
        fmt = core._fmt_int
        self.var_total.set(fmt(snap["total_hosts"]))
        self.var_checked.set(fmt(snap["hosts_checked"]))
        self.var_open.set(fmt(snap["open_hosts"]))
        self.var_closed.set(fmt(snap["closed_hosts"]))
        self.var_probes.set(f"{fmt(snap['done'])} / {fmt(snap['total_probes'])}")
        self.var_open_ports.set(fmt(snap["open_ports"]))
        self.var_refused.set(fmt(snap["refused"]))
        self.var_timeouts.set(fmt(snap["timeouts"]))
        self.var_unverified.set(fmt(snap["unverified"]))
        self.var_errors.set(fmt(snap["errors"]))
        self.var_skipped.set(fmt(snap["skipped"]))
        self.var_speed.set(f"{core.format_rate(snap['host_rate'])} IP/s")
        self.progress_var.set(min(100.0, snap["percent"]))
        self._last_snap = snap
        self._set_progress_texts(snap)

    def _toggle_language(self) -> None:
        """Switch between English and Russian interface labels."""
        self.language = "ru" if self.language == "en" else "en"
        self._apply_language()
        save_ui_settings(self.core, self._current_settings())

    def _toggle_theme(self) -> None:
        """Switch between the dark (black) and light (white) themes."""
        self.theme = "light" if self.theme == "dark" else "dark"
        self._apply_theme()
        save_ui_settings(self.core, self._current_settings())

    def _reorder_tree(self, ips: list[str]) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.tree_items.clear()
        for ip in ips:
            ports = self.host_ports.get(ip, set())
            ports_text = ", ".join(str(p) for p in sorted(ports))
            tag = "odd" if len(self.tree_items) % 2 else "even"
            self.tree_items[ip] = self.tree.insert("", "end", values=(ip, ports_text), tags=(tag,))

    def _finish(self, snap: dict, interrupted: bool, error: str | None, ips: list[str]) -> None:
        core = self.core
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
            self.status_var.set(self.tr("Error"))
        elif interrupted:
            self.status_var.set(self.tr("Stopped"))
        else:
            self.status_var.set(self.tr("Done"))
        fmt = core._fmt_int
        self._add_log(
            f"Summary: IPs processed {fmt(snap['hosts_checked'])} of {fmt(snap['total_hosts'])}; "
            f"open IPs {fmt(snap['open_hosts'])}; closed IPs {fmt(snap['closed_hosts'])}; "
            f"open IP:port pairs {fmt(snap['open_ports'])}; "
            f"time {core.format_duration(snap['elapsed'])} "
            f"({core.format_rate(snap['host_rate'])} IP/s)"
        )
        if interrupted:
            self._add_log("Scan stopped — results are incomplete; everything found has been saved.")
        if error:
            self._add_log(f"Error: {error}")
        if self.closing:
            self.root.destroy()
            return
        if error:
            messagebox.showerror("Error", error)
            return
        output_format = self.format_var.get()
        if output_format == "ip":
            paths = str(self.output_path)
        elif output_format == "ip-port":
            paths = str(self.details_path)
        else:
            paths = f"{self.output_path}\n{self.details_path}"
        title = "Scan stopped" if interrupted else "Scan completed"
        messagebox.showinfo(
            title,
            f"IPs processed: {fmt(snap['hosts_checked'])} of {fmt(snap['total_hosts'])}\n"
            f"Open IPs: {fmt(snap['open_hosts'])}\n"
            f"Closed IPs: {fmt(snap['closed_hosts'])}\n"
            f"Open IP:port pairs: {fmt(snap['open_ports'])}\n"
            f"Time: {core.format_duration(snap['elapsed'])}\n\n"
            f"Result:\n{paths}",
        )

    def on_close(self) -> None:
        save_ui_settings(self.core, self._current_settings())
        if not self.running:
            self.root.destroy()
            return
        if not messagebox.askyesno(
            self.tr("Scan in progress"),
            "A scan is in progress. Stop it and exit?" if self.language == "en" else "Сканирование выполняется. Остановить его и выйти?",
        ):
            return
        self.closing = True
        if not self.stop_requested:
            self.stop_requested = True
            self.status_var.set(self.tr("Stopping..."))
            self.stop_btn.configure(state="disabled")
            loop, task = self.loop, self.task
            if loop is not None and task is not None:
                try:
                    loop.call_soon_threadsafe(task.cancel)
                except Exception:
                    pass







