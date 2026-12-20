#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Окно с интерфейсом для ips_scanner.py (tkinter, без сторонних библиотек)."""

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
    ("common", "common — 35 распространённых портов"),
    ("web", "web — веб (80, 443, 8080, 8443, ...)"),
    ("db", "db — базы данных"),
    ("remote", "remote — удалённый доступ (22, 3389, ...)"),
    ("all", "all — все порты 1–65535"),
    ("custom", "свой список портов"),
]
PRESET_BY_LABEL = {label: key for key, label in GUI_PRESETS}
VERIFY_LABELS = {
    "auto": "Надёжно: подтверждать ответ сервиса",
    "connect": "Быстро: только TCP-рукопожатие",
}
VERIFY_BY_LABEL = {label: key for key, label in VERIFY_LABELS.items()}
GUI_SETTINGS_FILE = "scanner_ui.json"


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
        print(f"Не удалось открыть окно интерфейса: {exc}", file=sys.stderr)
        return 1
    app = ScannerApp(core, root, load_ui_settings(core))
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
        self._build_vars(settings)
        self._build_ui()
        self._update_ports_state()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(100, self._poll_queue)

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
        self.progress_title_var = tk.StringVar(value="Обработано IP: 0 из 0 (0.0%)")
        self.time_var = tk.StringVar(value="Прошло: 00:00   |   Осталось: ~00:00")
        self.status_var = tk.StringVar(value="Готов к запуску")

    def _build_ui(self) -> None:
        root = self.root
        root.title("Сканер открытых IP-адресов")
        root.geometry("980x760")
        root.minsize(860, 660)
        style = ttk.Style(root)
        try:
            style.theme_use("vista")
        except Exception:
            pass
        style.configure("Big.TLabel", font=("Segoe UI", 11, "bold"))
        style.configure("Value.TLabel", font=("Segoe UI", 13, "bold"))
        style.configure("Name.TLabel", foreground="#555555")
        style.configure("Start.TButton", font=("Segoe UI", 10, "bold"))
        main = ttk.Frame(root, padding=10)
        main.pack(fill="both", expand=True)

        frm_in = ttk.LabelFrame(main, text=" Файл с IP-диапазонами ", padding=6)
        frm_in.pack(fill="x")
        row = ttk.Frame(frm_in)
        row.pack(fill="x")
        self.input_entry = ttk.Entry(row, textvariable=self.input_var)
        self.input_entry.pack(side="left", fill="x", expand=True)
        self.btn_browse = ttk.Button(row, text="Обзор...", width=10, command=self._browse_input)
        self.btn_browse.pack(side="left", padx=(6, 0))
        self.btn_edit = ttk.Button(row, text="Редактировать", width=14, command=self._edit_input)
        self.btn_edit.pack(side="left", padx=(6, 0))
        ttk.Label(
            frm_in,
            text="Форматы: 192.168.1.0/24, 10.0.0.1-10.0.0.50, 8.8.8.8, 192.168.1.10-50; "
            "несколько — через запятую или пробел; комментарии — с #",
            style="Name.TLabel",
        ).pack(anchor="w", pady=(4, 0))
        for widget, normal in (
            (self.input_entry, "normal"),
            (self.btn_browse, "normal"),
            (self.btn_edit, "normal"),
        ):
            self.lock_widgets.append((widget, normal))

        frm_set = ttk.LabelFrame(main, text=" Настройки ", padding=6)
        frm_set.pack(fill="x", pady=(8, 0))
        frm_set.columnconfigure(1, weight=1)
        frm_set.columnconfigure(3, weight=1)

        ttk.Label(frm_set, text="Порты:").grid(row=0, column=0, sticky="w", padx=(0, 6), pady=2)
        self.preset_combo = ttk.Combobox(
            frm_set,
            textvariable=self.preset_var,
            values=[label for _, label in GUI_PRESETS],
            state="readonly",
            width=36,
        )
        self.preset_combo.grid(row=0, column=1, sticky="ew", pady=2)
        self.preset_combo.bind("<<ComboboxSelected>>", lambda _event: self._update_ports_state())
        ttk.Label(frm_set, text="Свой список портов:").grid(
            row=0, column=2, sticky="w", padx=(12, 6), pady=2
        )
        self.ports_entry = ttk.Entry(frm_set, textvariable=self.ports_var)
        self.ports_entry.grid(row=0, column=3, sticky="ew", pady=2)

        ttk.Label(frm_set, text="Подтверждение:").grid(row=1, column=0, sticky="w", padx=(0, 6), pady=2)
        self.verify_combo = ttk.Combobox(
            frm_set,
            textvariable=self.verify_var,
            values=[VERIFY_LABELS["auto"], VERIFY_LABELS["connect"]],
            state="readonly",
        )
        self.verify_combo.grid(row=1, column=1, sticky="ew", pady=2)
        ttk.Label(frm_set, text="Формат результата:").grid(
            row=1, column=2, sticky="w", padx=(12, 6), pady=2
        )
        fmt_frame = ttk.Frame(frm_set)
        fmt_frame.grid(row=1, column=3, sticky="w", pady=2)
        for value, text in (
            ("ip", "IP (open_ips.txt)"),
            ("ip-port", "IP:порт (open_ips_ports.txt)"),
            ("both", "Оба файла"),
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
        ttk.Label(opts, text="Таймаут TCP, с:").pack(side="left")
        self.timeout_entry = ttk.Entry(opts, textvariable=self.timeout_var, width=6)
        self.timeout_entry.pack(side="left", padx=(4, 12))
        ttk.Label(opts, text="Таймаут проверки, с:").pack(side="left")
        self.verify_timeout_entry = ttk.Entry(opts, textvariable=self.verify_timeout_var, width=6)
        self.verify_timeout_entry.pack(side="left", padx=(4, 12))
        ttk.Label(opts, text="Потоков:").pack(side="left")
        self.concurrency_entry = ttk.Entry(opts, textvariable=self.concurrency_var, width=6)
        self.concurrency_entry.pack(side="left", padx=(4, 12))
        self.all_ports_check = ttk.Checkbutton(
            opts,
            text="Проверять все порты у каждого IP (медленнее)",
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
        frm_btn.pack(fill="x", pady=(8, 0))
        self.start_btn = ttk.Button(
            frm_btn, text="▶  Начать сканирование", style="Start.TButton", command=self.start_scan
        )
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(
            frm_btn, text="■  Остановить", command=self.stop_scan, state="disabled"
        )
        self.stop_btn.pack(side="left", padx=(8, 0))
        ttk.Label(frm_btn, textvariable=self.status_var).pack(side="left", padx=(14, 0))

        frm_prog = ttk.LabelFrame(main, text=" Прогресс ", padding=6)
        frm_prog.pack(fill="x", pady=(8, 0))
        ttk.Label(frm_prog, textvariable=self.progress_title_var, style="Big.TLabel").pack(
            anchor="w"
        )
        self.progress_bar = ttk.Progressbar(frm_prog, variable=self.progress_var, maximum=100.0)
        self.progress_bar.pack(fill="x", pady=(4, 8))
        stats = ttk.Frame(frm_prog)
        stats.pack(fill="x")
        for col in range(4):
            stats.columnconfigure(col, weight=1, uniform="stat")
        cards = (
            ("Всего IP в диапазонах", self.var_total),
            ("Обработано IP", self.var_checked),
            ("Открыто IP", self.var_open),
            ("Закрыто IP", self.var_closed),
            ("Проверок портов", self.var_probes),
            ("Открытых пар IP:порт", self.var_open_ports),
            ("Закрыто портов (RST)", self.var_refused),
            ("Таймаутов", self.var_timeouts),
            ("Не подтверждено", self.var_unverified),
            ("Ошибок", self.var_errors),
            ("Пропущено портов", self.var_skipped),
            ("Скорость", self.var_speed),
        )
        for index, (title, var) in enumerate(cards):
            row_no, col_no = divmod(index, 4)
            card = ttk.Frame(stats, padding=(4, 3))
            card.grid(row=row_no, column=col_no, sticky="ew", padx=2, pady=2)
            ttk.Label(card, text=title, style="Name.TLabel").pack(anchor="w")
            ttk.Label(card, textvariable=var, style="Value.TLabel").pack(anchor="w")
        ttk.Label(frm_prog, textvariable=self.time_var).pack(anchor="w", pady=(4, 0))

        frm_res = ttk.LabelFrame(main, text=" Открытые IP ", padding=6)
        self.tree = ttk.Treeview(frm_res, columns=("ip", "ports"), show="headings", height=5)
        self.tree.heading("ip", text="IP-адрес")
        self.tree.heading("ports", text="Открытые порты")
        self.tree.column("ip", width=220, anchor="w", stretch=False)
        self.tree.column("ports", width=420, anchor="w")
        tree_scroll = ttk.Scrollbar(frm_res, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        tree_scroll.pack(side="right", fill="y")

        frm_log = ttk.LabelFrame(main, text=" Сообщения ", padding=4)
        frm_log.pack(side="bottom", fill="x", pady=(8, 0))
        frm_res.pack(side="top", fill="both", expand=True, pady=(8, 0))
        self.log_text = tk.Text(frm_log, height=4, wrap="word", state="disabled", relief="flat")
        log_scroll = ttk.Scrollbar(frm_log, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        self.log_text.pack(side="left", fill="x", expand=True)
        log_scroll.pack(side="right", fill="y")

    def _update_ports_state(self) -> None:
        if self.running:
            return
        is_custom = PRESET_BY_LABEL.get(self.preset_var.get()) == "custom"
        self.ports_entry.configure(state="normal" if is_custom else "disabled")

    def _add_log(self, text: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _browse_input(self) -> None:
        path = filedialog.askopenfilename(
            title="Выберите файл с IP-диапазонами",
            initialdir=str(self.base_dir),
            filetypes=[("Текстовые файлы", "*.txt"), ("Все файлы", "*.*")],
        )
        if path:
            self.input_var.set(path)

    def _edit_input(self) -> None:
        path = Path(self.input_var.get().strip() or str(self.input_path))
        if not path.is_absolute():
            path = self.base_dir / path
        if not path.is_file():
            messagebox.showwarning("Файл не найден", f"Файл не найден:\n{path}")
            return
        try:
            os.startfile(str(path))  # type: ignore[attr-defined]
        except Exception as exc:
            messagebox.showerror("Ошибка", f"Не удалось открыть файл:\n{exc}")

    def _current_settings(self) -> dict:
        return {
            "input": self.input_var.get().strip(),
            "preset": PRESET_BY_LABEL.get(self.preset_var.get(), "common"),
            "ports": self.ports_var.get().strip(),
            "verify": VERIFY_BY_LABEL.get(self.verify_var.get(), "auto"),
            "format": self.format_var.get(),
            "timeout": self.timeout_var.get().strip(),
            "concurrency": self.concurrency_var.get().strip(),
            "verify_timeout": self.verify_timeout_var.get().strip(),
            "all_ports": bool(self.all_ports_var.get()),
        }

    def _collect_settings(self) -> dict:
        core = self.core
        input_text = self.input_var.get().strip() or str(self.input_path)
        input_path = Path(input_text).expanduser()
        if not input_path.is_absolute():
            input_path = self.base_dir / input_path
        input_path = input_path.resolve()
        preset = PRESET_BY_LABEL.get(self.preset_var.get(), "common")
        if preset == "custom":
            ports, ports_label = core.resolve_ports(None, self.ports_var.get().strip())
        else:
            ports, ports_label = core.resolve_ports(preset, None)
        try:
            timeout = float(self.timeout_var.get().replace(",", "."))
        except ValueError:
            raise core.ConfigError("некорректный таймаут TCP") from None
        try:
            verify_timeout = float(self.verify_timeout_var.get().replace(",", "."))
        except ValueError:
            raise core.ConfigError("некорректный таймаут проверки") from None
        try:
            concurrency = int(self.concurrency_var.get())
        except ValueError:
            raise core.ConfigError("некорректное число потоков") from None
        if not 0 < timeout <= 60:
            raise core.ConfigError("таймаут TCP должен быть в пределах (0; 60] секунд")
        if not 0.2 <= verify_timeout <= 15:
            raise core.ConfigError("таймаут проверки должен быть в пределах 0.2–15 секунд")
        if not 1 <= concurrency <= 5000:
            raise core.ConfigError("число потоков должно быть от 1 до 5000")
        verify = VERIFY_BY_LABEL.get(self.verify_var.get(), "auto")
        all_ports = bool(self.all_ports_var.get())
        if all_ports:
            ports = core.merge_ports(ports, list(range(1, 65536)))
            ports_label += " + все остальные порты 1-65535"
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
            messagebox.showerror("Ошибка", str(exc))
            return
        save_ui_settings(core, self._current_settings())
        try:
            core._clear_file(self.output_path)
            core._clear_file(self.details_path)
        except OSError as exc:
            messagebox.showerror("Ошибка", f"Не удалось очистить файлы результата:\n{exc}")
            return
        host_count = sum(item.count for item in s["parsed"].intervals)
        total_probes = host_count * len(s["ports"])
        self._reset_ui(host_count, total_probes, s)
        self.running = True
        self.stop_requested = False
        self._set_running(True)
        self.status_var.set("Сканирование...")
        self.progress_title_var.set(
            f"Обработано IP: 0 из {core._fmt_int(host_count)} (0.0%)"
        )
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
        self.var_speed.set("0 пров/с")
        self.time_var.set("Прошло: 00:00   |   Осталось: ~00:00")
        self.progress_var.set(0.0)
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.tree_items.clear()
        self.host_ports.clear()
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")
        self._add_log(f"Файл: {s['input_path']}")
        self._add_log(
            f"Уникальных IP: {fmt_count(host_count)} | портов: {len(s['ports'])} "
            f"({s['ports_label']}) | проверок: {fmt_count(total_probes)}"
        )
        if s["verify"] == "connect":
            self._add_log("Подтверждение: только TCP-рукопожатие (быстрый режим)")
        else:
            self._add_log(
                f"Подтверждение: ответ сервиса, таймаут {s['verify_timeout']:g} с"
            )
        if s["format"] == "ip":
            self._add_log(f"Результат: только IP → {self.output_path}")
        elif s["format"] == "ip-port":
            self._add_log(f"Результат: IP:порт → {self.details_path}")
        else:
            self._add_log(f"Результат: IP → {self.output_path}; IP:порт → {self.details_path}")
        for warning in s["parsed"].warnings:
            self._add_log(f"Предупреждение: {warning}")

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

    def stop_scan(self) -> None:
        if not self.running or self.stop_requested:
            return
        self.stop_requested = True
        self.status_var.set("Остановка...")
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
                main_sink.flush()
            else:
                if is_new_host:
                    main_sink.add(ip)
                    main_sink.flush()
                if details_sink is not None:
                    details_sink.add(core.format_endpoint(ip, port))
                    details_sink.flush()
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
                error = error or f"ошибка записи результата: {exc}"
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
                        iid = self.tree.insert("", "end", values=(ip, ports_text))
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
        self.var_speed.set(f"{fmt(int(round(snap['probe_rate'])))} пров/с")
        self.progress_var.set(min(100.0, snap["percent"]))
        self.progress_title_var.set(
            f"Обработано IP: {fmt(snap['hosts_checked'])} из {fmt(snap['total_hosts'])} "
            f"({snap['percent']:.1f}%)"
        )
        self.time_var.set(
            f"Прошло: {core.format_duration(snap['elapsed'])}   |   "
            f"Осталось: ~{core.format_duration(snap['eta'])}"
        )

    def _reorder_tree(self, ips: list[str]) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.tree_items.clear()
        for ip in ips:
            ports = self.host_ports.get(ip, set())
            ports_text = ", ".join(str(p) for p in sorted(ports))
            self.tree_items[ip] = self.tree.insert("", "end", values=(ip, ports_text))

    def _finish(self, snap: dict, interrupted: bool, error: str | None, ips: list[str]) -> None:
        core = self.core
        self._apply_snapshot(snap)
        if not interrupted and snap["total_hosts"]:
            self.progress_var.set(100.0)
            self.progress_title_var.set(
                f"Обработано IP: {core._fmt_int(snap['hosts_checked'])} из "
                f"{core._fmt_int(snap['total_hosts'])} (100.0%)"
            )
            self.time_var.set(
                f"Прошло: {core.format_duration(snap['elapsed'])}   |   Осталось: 00:00"
            )
        self._reorder_tree(ips)
        self.running = False
        self._set_running(False)
        if error:
            self.status_var.set("Ошибка")
        elif interrupted:
            self.status_var.set("Остановлено")
        else:
            self.status_var.set("Готово")
        fmt = core._fmt_int
        self._add_log(
            f"Итог: обработано IP {fmt(snap['hosts_checked'])} из {fmt(snap['total_hosts'])}; "
            f"открыто IP {fmt(snap['open_hosts'])}; закрыто IP {fmt(snap['closed_hosts'])}; "
            f"открытых пар IP:порт {fmt(snap['open_ports'])}; "
            f"время {core.format_duration(snap['elapsed'])}"
        )
        if interrupted:
            self._add_log("Сканирование остановлено — результаты неполные, найденное сохранено.")
        if error:
            self._add_log(f"Ошибка: {error}")
        if self.closing:
            self.root.destroy()
            return
        if error:
            messagebox.showerror("Ошибка", error)
            return
        output_format = self.format_var.get()
        if output_format == "ip":
            paths = str(self.output_path)
        elif output_format == "ip-port":
            paths = str(self.details_path)
        else:
            paths = f"{self.output_path}\n{self.details_path}"
        title = "Сканирование остановлено" if interrupted else "Сканирование завершено"
        messagebox.showinfo(
            title,
            f"Обработано IP: {fmt(snap['hosts_checked'])} из {fmt(snap['total_hosts'])}\n"
            f"Открыто IP: {fmt(snap['open_hosts'])}\n"
            f"Закрыто IP: {fmt(snap['closed_hosts'])}\n"
            f"Открытых пар IP:порт: {fmt(snap['open_ports'])}\n"
            f"Время: {core.format_duration(snap['elapsed'])}\n\n"
            f"Результат:\n{paths}",
        )

    def on_close(self) -> None:
        save_ui_settings(self.core, self._current_settings())
        if not self.running:
            self.root.destroy()
            return
        if not messagebox.askyesno(
            "Сканирование идёт", "Идёт сканирование. Остановить его и выйти?"
        ):
            return
        self.closing = True
        if not self.stop_requested:
            self.stop_requested = True
            self.status_var.set("Остановка...")
            self.stop_btn.configure(state="disabled")
            loop, task = self.loop, self.task
            if loop is not None and task is not None:
                try:
                    loop.call_soon_threadsafe(task.cancel)
                except Exception:
                    pass







