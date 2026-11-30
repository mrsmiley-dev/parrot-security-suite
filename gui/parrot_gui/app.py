"""Modern CustomTkinter desktop GUI for the Parrot security tool suite."""

from __future__ import annotations

import json
import os
import queue
import threading
import time
import tkinter as tk
from pathlib import Path
from typing import Any, Callable

import customtkinter as ctk
from PIL import Image

from . import __version__
from .assets import asset_path
from . import charts, hardening, i18n, notifications, reports, scheduler, storage, system_info
from .firewall import FirewallController, FirewallError, build_rule_args, ssh_lockout_warning
from .backend import (
    TOOLS,
    fim_check_args,
    fim_init_args,
    fim_status_args,
    fim_update_args,
    network_snapshot_args,
    password_analyze_args,
    password_generate_args,
    run_json,
    tool_directory,
    vulnerability_deps_args,
    vulnerability_system_args,
)

THEMES = {
    "dark": {
        "BG": "#0a0f1c", "SIDEBAR": "#0d1424", "CARD": "#111a2e", "CARD2": "#16233d",
        "BORDER": "#1f2b45", "TEXT": "#e6edf7", "MUTED": "#8b9bb4", "ACCENT": "#22d3ee",
        "ACCENT_HOVER": "#67e8f9", "DARK": "#04121a", "GREEN": "#34d399", "YELLOW": "#fbbf24",
        "RED": "#f87171", "ORANGE": "#fb923c", "PURPLE": "#a78bfa",
        "SEVERITY_PILL": {
            "CRITICAL": ("#3b1219", "#f87171"), "HIGH": ("#3b1d12", "#fb923c"),
            "MEDIUM": ("#3b2f12", "#fbbf24"), "LOW": ("#0e2f3a", "#22d3ee"), "INFO": ("#1f2937", "#8b9bb4"),
        },
    },
    "light": {
        "BG": "#f3f6fb", "SIDEBAR": "#ffffff", "CARD": "#ffffff", "CARD2": "#eef2f7",
        "BORDER": "#d7dee9", "TEXT": "#0f172a", "MUTED": "#5b6b82", "ACCENT": "#0891b2",
        "ACCENT_HOVER": "#06b6d4", "DARK": "#ffffff", "GREEN": "#059669", "YELLOW": "#b45309",
        "RED": "#dc2626", "ORANGE": "#ea580c", "PURPLE": "#7c3aed",
        "SEVERITY_PILL": {
            "CRITICAL": ("#fee2e2", "#b91c1c"), "HIGH": ("#ffedd5", "#c2410c"),
            "MEDIUM": ("#fef3c7", "#b45309"), "LOW": ("#cffafe", "#0e7490"), "INFO": ("#e2e8f0", "#475569"),
        },
    },
}

BG = SIDEBAR = CARD = CARD2 = BORDER = TEXT = MUTED = ACCENT = ACCENT_HOVER = DARK = GREEN = YELLOW = RED = ORANGE = PURPLE = ""
SEVERITY_TEXT: dict[str, str] = {}
SEVERITY_PILL: dict[str, tuple[str, str]] = {}
TOOL_SYMBOLS = {"vulnerability": "🛡", "password": "🔐", "network": "🌐", "fim": "🗂"}


def apply_palette(mode: str) -> None:
    global BG, SIDEBAR, CARD, CARD2, BORDER, TEXT, MUTED, ACCENT, ACCENT_HOVER, DARK, GREEN, YELLOW, RED, ORANGE, PURPLE, SEVERITY_TEXT, SEVERITY_PILL
    resolved = mode
    if mode == "system":
        try:
            import darkdetect
            resolved = "dark" if str(darkdetect.theme()).lower() == "dark" else "light"
        except Exception:
            resolved = "dark"
    palette = THEMES.get(resolved, THEMES["dark"])
    for key, value in palette.items():
        if key != "SEVERITY_PILL":
            globals()[key] = value
    SEVERITY_PILL = palette["SEVERITY_PILL"]
    SEVERITY_TEXT = {"CRITICAL": RED, "HIGH": ORANGE, "MEDIUM": YELLOW, "LOW": ACCENT, "INFO": MUTED}


apply_palette("dark")


def human_bytes(value: float) -> str:
    number = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if number < 1024 or unit == "TiB":
            return f"{number:.1f} {unit}"
        number /= 1024
    return f"{number:.1f} TiB"


class ParrotGUI:
    def __init__(self, root: ctk.CTk) -> None:
        self.root = root
        self.queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.vuln_findings: list[dict[str, Any]] = []
        self.firewall = FirewallController()
        self.firewall_status: dict[str, Any] = {}
        self._network_after_id: str | None = None
        self._images: list[Any] = []
        self._scheduler_stop = threading.Event()
        self.settings = storage.all_settings()
        self.lang = "en"
        self.anchor = "w"
        self.current_page = "dashboard"
        apply_palette(self.settings.get("appearance", "dark"))
        if self.settings.get("projects_root"):
            os.environ["PARROT_PROJECTS_ROOT"] = self.settings["projects_root"]
        try:
            ctk.set_widget_scaling(float(self.settings.get("scaling", "1.0")))
        except (TypeError, ValueError):
            pass
        self._build_root()
        self._build_sidebar()
        self._build_main()
        self.show_page("dashboard")
        self.root.after(100, self._process_queue)
        threading.Thread(target=self._scheduler_loop, daemon=True).start()

    def _build_root(self) -> None:
        ctk.set_appearance_mode(self.settings.get("appearance", "dark"))
        self.root.title("Parrot Security Suite")
        self.root.geometry("1240x800")
        self.root.minsize(1040, 680)
        self.root.configure(fg_color=BG)
        try:
            self.icon = tk.PhotoImage(file=str(asset_path("parrot-256.png")))
            self.root.iconphoto(True, self.icon)
        except tk.TclError:
            self.icon = None
        self.sidebar_column = 0
        self.main_column = 1
        self.root.grid_columnconfigure(self.main_column, weight=1)
        self.root.grid_rowconfigure(0, weight=1)
        self.font_title = ctk.CTkFont(size=22, weight="bold")
        self.font_subtitle = ctk.CTkFont(size=13)
        self.font_card = ctk.CTkFont(size=15, weight="bold")
        self.font_body = ctk.CTkFont(size=13)
        self.font_small = ctk.CTkFont(size=12)
        self.font_mono = ctk.CTkFont(family="Monospace", size=12)

    def _logo_image(self, size: int) -> ctk.CTkImage:
        image = ctk.CTkImage(light_image=Image.open(asset_path("parrot-256.png")), dark_image=Image.open(asset_path("parrot-256.png")), size=(size, size))
        self._images.append(image)
        return image

    def _build_sidebar(self) -> None:
        self.sidebar = ctk.CTkFrame(self.root, width=250, corner_radius=0, fg_color=SIDEBAR)
        self.sidebar.grid(row=0, column=self.sidebar_column, sticky="nsew")
        self.sidebar.grid_propagate(False)
        logo = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        logo.pack(fill="x", padx=18, pady=(22, 18))
        ctk.CTkLabel(logo, image=self._logo_image(56), text="").pack(side="left", padx=(0, 12))
        title_box = ctk.CTkFrame(logo, fg_color="transparent")
        title_box.pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(title_box, text="PARROT", font=ctk.CTkFont(size=18, weight="bold"), text_color=TEXT).pack(anchor="w")
        ctk.CTkLabel(title_box, text="Security Suite", font=self.font_small, text_color=ACCENT).pack(anchor="w")
        ctk.CTkLabel(self.sidebar, text="WORKSPACE", font=ctk.CTkFont(size=11, weight="bold"), text_color=MUTED).pack(anchor="w", padx=22, pady=(8, 8))
        self.nav_buttons: dict[str, ctk.CTkButton] = {}
        nav_items = [
            ("dashboard", self.tr("dashboard"), "▦"),
            ("vulnerability", self.tr("vulnerability"), "🛡"),
            ("password", self.tr("password"), "🔐"),
            ("network", self.tr("network"), "🌐"),
            ("fim", self.tr("fim"), "🗂"),
            ("firewall", self.tr("firewall"), "🧱"),
            ("hardening", self.tr("hardening"), "🧰"),
            ("history", self.tr("history"), "🕘"),
            ("schedules", self.tr("schedules"), "⏱"),
            ("reports", self.tr("reports"), "📄"),
            ("settings", self.tr("settings"), "⚙"),
            ("about", self.tr("about"), "ⓘ"),
        ]
        for key, label, symbol in nav_items:
            button = ctk.CTkButton(
                self.sidebar,
                text=f"  {symbol}   {label}",
                anchor=self.anchor,
                height=38,
                corner_radius=12,
                fg_color="transparent",
                hover_color=CARD2,
                text_color=TEXT,
                font=self.font_body,
                command=lambda name=key: self.show_page(name),
            )
            button.pack(fill="x", padx=12, pady=3)
            self.nav_buttons[key] = button
        spacer = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        spacer.pack(fill="both", expand=True)
        ctk.CTkLabel(self.sidebar, text=f"v{__version__}", font=self.font_small, text_color=MUTED).pack(anchor="w", padx=22, pady=(0, 6))
        ctk.CTkLabel(self.sidebar, text="Local-first • Authorized use only", font=ctk.CTkFont(size=11), text_color=MUTED, wraplength=210, justify="left").pack(anchor="w", padx=22, pady=(0, 18))

    def _build_main(self) -> None:
        self.main = ctk.CTkFrame(self.root, corner_radius=0, fg_color=BG)
        self.main.grid(row=0, column=self.main_column, sticky="nsew")
        self.main.grid_columnconfigure(0, weight=1)
        self.main.grid_rowconfigure(0, weight=1)
        self.pages: dict[str, ctk.CTkFrame] = {}
        self._build_dashboard()
        self._build_vulnerability()
        self._build_password()
        self._build_network()
        self._build_fim()
        self._build_firewall()
        self._build_history()
        self._build_schedules()
        self._build_settings()
        self._build_hardening()
        self._build_reports()
        self._build_about()
        for page in self.pages.values():
            page.grid(row=0, column=0, sticky="nsew", padx=22, pady=18)
        self.statusbar = ctk.CTkFrame(self.main, height=42, corner_radius=0, fg_color=SIDEBAR)
        self.statusbar.grid(row=1, column=0, sticky="ew")
        self.status_label = ctk.CTkLabel(self.statusbar, text="Ready", font=self.font_small, text_color=MUTED)
        self.status_label.pack(side="left", padx=18, pady=8)
        self.progress = ctk.CTkProgressBar(self.statusbar, mode="indeterminate", width=180, height=8, progress_color=ACCENT, fg_color=CARD2)
        self.progress.pack(side="right", padx=18, pady=12)
        self.progress.set(0)

    def new_page(self, key: str) -> ctk.CTkFrame:
        page = ctk.CTkFrame(self.main, fg_color="transparent")
        self.pages[key] = page
        return page

    def show_page(self, key: str) -> None:
        self.current_page = key
        for name, button in self.nav_buttons.items():
            if name == key:
                button.configure(fg_color=CARD2, text_color=ACCENT, hover_color=CARD2)
            else:
                button.configure(fg_color="transparent", text_color=TEXT, hover_color=CARD2)
        self.pages[key].tkraise()
        self.set_status(f"Viewing {key}")
        if key == "dashboard" and hasattr(self, "dashboard_metrics"):
            self.refresh_dashboard()

    def tr(self, key: str) -> str:
        return i18n.translate(key, self.lang)

    def set_status(self, text: str) -> None:
        self.status_label.configure(text=text)

    def rebuild_ui(self) -> None:
        self.sidebar_column = 0
        self.main_column = 1
        self.root.grid_columnconfigure(0, weight=1 if self.main_column == 0 else 0)
        self.root.grid_columnconfigure(1, weight=1 if self.main_column == 1 else 0)
        self.root.configure(fg_color=BG)
        for child in self.root.winfo_children():
            child.destroy()
        self.pages = {}
        self.nav_buttons = {}
        self._build_sidebar()
        self._build_main()
        self.show_page(self.current_page)

    def apply_theme(self, mode: str) -> None:
        apply_palette(mode)
        ctk.set_appearance_mode(mode)
        self.rebuild_ui()

    def _record_scan(self, tool: str, target: str, data: dict[str, Any]) -> None:
        try:
            storage.record_scan(tool, target, data)
            notifications.notify_new_alerts()
        except Exception as exc:
            self.set_status(f"History storage warning: {exc}")

    def _scheduler_loop(self) -> None:
        while not self._scheduler_stop.is_set():
            try:
                outcomes = scheduler.run_due_schedules()
                if outcomes:
                    self.queue.put(("refresh", None))
            except Exception:
                pass
            self._scheduler_stop.wait(30)

    def page_header(self, parent: ctk.CTkFrame, title: str, subtitle: str) -> None:
        ctk.CTkLabel(parent, text=title, font=self.font_title, text_color=TEXT, anchor=self.anchor).pack(anchor=self.anchor, fill="x")
        ctk.CTkLabel(parent, text=subtitle, font=self.font_subtitle, text_color=MUTED, anchor=self.anchor, justify="right" if i18n.is_rtl(self.lang) else "left").pack(anchor=self.anchor, fill="x", pady=(2, 14))

    def card(self, parent: Any, title: str | None = None) -> ctk.CTkFrame:
        frame = ctk.CTkFrame(parent, corner_radius=18, fg_color=CARD, border_width=1, border_color=BORDER)
        if title:
            ctk.CTkLabel(frame, text=title, font=self.font_card, text_color=TEXT, anchor=self.anchor).pack(anchor=self.anchor, fill="x", padx=18, pady=(16, 8))
        return frame

    def button(self, parent: Any, text: str, command: Callable[[], None], *, accent: bool = False, width: int | None = None) -> ctk.CTkButton:
        return ctk.CTkButton(
            parent,
            text=text,
            command=command,
            height=38,
            width=width or 140,
            corner_radius=12,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=ACCENT if accent else CARD2,
            hover_color=ACCENT_HOVER if accent else BORDER,
            text_color=DARK if accent else TEXT,
        )

    def entry(self, parent: Any, placeholder: str = "", *, show: str | None = None, width: int | None = None) -> ctk.CTkEntry:
        return ctk.CTkEntry(parent, placeholder_text=placeholder, show=show, width=width if width is not None else 220, height=38, corner_radius=12, fg_color=CARD2, border_color=BORDER, border_width=1, text_color=TEXT, placeholder_text_color=MUTED, font=self.font_body)

    def switch(self, parent: Any, text: str, variable: tk.BooleanVar) -> ctk.CTkSwitch:
        return ctk.CTkSwitch(parent, text=text, variable=variable, font=self.font_body, text_color=TEXT, fg_color=CARD2, progress_color=ACCENT, button_color=ACCENT, button_hover_color=ACCENT_HOVER)

    def textbox(self, parent: Any, height: int = 140) -> ctk.CTkTextbox:
        box = ctk.CTkTextbox(parent, height=height, corner_radius=12, fg_color=CARD2, border_width=1, border_color=BORDER, text_color=TEXT, font=self.font_mono, wrap="word")
        box.configure(state="disabled")
        return box

    def set_text(self, box: ctk.CTkTextbox, content: str) -> None:
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", content)
        box.configure(state="disabled")

    def scroll(self, parent: Any) -> ctk.CTkScrollableFrame:
        return ctk.CTkScrollableFrame(parent, fg_color="transparent", corner_radius=0)

    def pill(self, parent: Any, text: str, severity: str) -> ctk.CTkLabel:
        background, foreground = SEVERITY_PILL.get(severity, SEVERITY_PILL["INFO"])
        return ctk.CTkLabel(parent, text=f" {text} ", font=ctk.CTkFont(size=11, weight="bold"), corner_radius=10, fg_color=background, text_color=foreground)

    def clear(self, container: Any) -> None:
        for child in container.winfo_children():
            child.destroy()

    def run_async(self, label: str, worker: Callable[[], Any], on_success: Callable[[Any], None]) -> None:
        self.set_status(f"Running {label}...")
        self.progress.configure(mode="indeterminate")
        self.progress.start()

        def target() -> None:
            try:
                result = worker()
                self.queue.put(("success", (label, on_success, result)))
            except Exception as exc:
                self.queue.put(("error", (label, exc)))

        threading.Thread(target=target, daemon=True).start()

    def _process_queue(self) -> None:
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                self.progress.stop()
                self.progress.set(0)
                if kind == "success":
                    label, callback, result = payload
                    self.set_status(f"{label} complete")
                    callback(result)
                elif kind == "error":
                    label, exc = payload
                    self.set_status(f"{label} failed")
                    ctk.CTkMessagebox(title="Parrot Security Suite", message=f"{label} failed:\n{exc}", icon="cancel")
                elif kind == "refresh":
                    self.refresh_history()
                    self.refresh_schedules()
        except queue.Empty:
            pass
        self.root.after(100, self._process_queue)

    def _metric_card(self, parent: Any, key: str, title: str) -> None:
        card = ctk.CTkFrame(parent, corner_radius=16, fg_color=CARD, border_width=1, border_color=BORDER)
        card.pack(side="right" if i18n.is_rtl(self.lang) else "left", fill="both", expand=True, padx=5)
        card._rtl_pack_done = True
        ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=11, weight="bold"), text_color=MUTED).pack(anchor="w", padx=14, pady=(12, 2))
        value = ctk.CTkLabel(card, text="—", font=ctk.CTkFont(size=22, weight="bold"), text_color=TEXT)
        value.pack(anchor="w", padx=14)
        sub = ctk.CTkLabel(card, text="", font=ctk.CTkFont(size=11), text_color=MUTED, wraplength=150, justify="left")
        sub.pack(anchor="w", padx=14, pady=(2, 12))
        self.dashboard_metrics[key] = (value, sub)

    def _detail_row(self, parent: Any, key: str, label: str) -> None:
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", padx=18, pady=3)
        ctk.CTkLabel(row, text=label, font=self.font_small, text_color=MUTED, width=120, anchor="w").pack(side="left")
        value = ctk.CTkLabel(row, text="—", font=self.font_small, text_color=TEXT, anchor="w")
        value.pack(side="left", fill="x", expand=True)
        self.dashboard_details[key] = value

    def _build_dashboard(self) -> None:
        outer = self.new_page("dashboard")
        page = ctk.CTkScrollableFrame(outer, fg_color="transparent")
        page.pack(fill="both", expand=True)
        self.dashboard_metrics: dict[str, tuple[ctk.CTkLabel, ctk.CTkLabel]] = {}
        self.dashboard_details: dict[str, ctk.CTkLabel] = {}
        self.chart_data: dict[str, Any] = {}
        header = ctk.CTkFrame(page, fg_color="transparent")
        header.pack(fill="x")
        ctk.CTkLabel(header, text=self.tr("system_overview"), font=self.font_title, text_color=TEXT).pack(side="left")
        self.button(header, self.tr("refresh"), self.refresh_dashboard, accent=True, width=110).pack(side="right")
        ctk.CTkLabel(page, text="Live details about this machine and your security posture.", font=self.font_subtitle, text_color=MUTED).pack(anchor="w", pady=(2, 12))

        metrics = ctk.CTkFrame(page, fg_color="transparent")
        metrics.pack(fill="x", pady=(0, 12))
        for key, title in (("cpu", "CPU LOAD"), ("memory", "MEMORY"), ("disk", "DISK"), ("uptime", "UPTIME"), ("firewall", "FIREWALL"), ("alerts", "ALERTS")):
            self._metric_card(metrics, key, title)

        middle = ctk.CTkFrame(page, fg_color="transparent")
        middle.pack(fill="x", pady=(0, 12))
        middle.grid_columnconfigure((0, 1), weight=1)
        details = self.card(middle, self.tr("system_details"))
        details.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        for key, label in (("os", "OS"), ("kernel", "Kernel"), ("architecture", "Architecture"), ("hostname", "Hostname"), ("user", "User"), ("cpu_model", "CPU"), ("interfaces", "Interfaces"), ("python", "Python")):
            self._detail_row(details, key, label)
        ctk.CTkLabel(details, text="", height=8).pack()
        posture = self.card(middle, self.tr("security_posture"))
        posture.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        risk_row = ctk.CTkFrame(posture, fg_color="transparent")
        risk_row.pack(fill="x", padx=18, pady=(0, 10))
        self.risk_value = ctk.CTkLabel(risk_row, text="0", font=ctk.CTkFont(size=34, weight="bold"), text_color=GREEN)
        self.risk_value.pack(side="left", padx=(0, 12))
        risk_text = ctk.CTkFrame(risk_row, fg_color="transparent")
        risk_text.pack(side="left", fill="x", expand=True)
        self.risk_label = ctk.CTkLabel(risk_text, text="Low risk", font=self.font_card, text_color=TEXT)
        self.risk_label.pack(anchor="w")
        ctk.CTkLabel(risk_text, text="Weighted open-alert score", font=ctk.CTkFont(size=11), text_color=MUTED).pack(anchor="w")
        self.risk_meter = ctk.CTkProgressBar(risk_row, width=180, height=10, progress_color=GREEN, fg_color=CARD2)
        self.risk_meter.pack(side="right")
        self.risk_meter.set(0)
        for key, label in (("last_scan", "Last scan"), ("alert_summary", "Open alerts"), ("schedules", "Schedules")):
            self._detail_row(posture, key, label)
        actions = ctk.CTkFrame(posture, fg_color="transparent")
        actions.pack(fill="x", padx=18, pady=(12, 16))
        action_side = "right" if i18n.is_rtl(self.lang) else "left"
        for widget in (
            self.button(actions, self.tr("run_system_audit"), self.dashboard_system_audit, accent=True, width=160),
            self.button(actions, self.tr("network_snapshot"), self.dashboard_network_snapshot, width=160),
        ):
            widget.pack(side=action_side, padx=8)
            widget._rtl_pack_done = True

        trends = self.card(page, self.tr("trends"))
        trends.pack(fill="x", pady=(0, 12))
        trend_grid = ctk.CTkFrame(trends, fg_color="transparent")
        trend_grid.pack(fill="x", padx=18, pady=(0, 16))
        trend_grid.grid_columnconfigure((0, 1), weight=1)
        alert_box = ctk.CTkFrame(trend_grid, corner_radius=12, fg_color=CARD2)
        alert_box.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        ctk.CTkLabel(alert_box, text="Alerts", font=self.font_small, text_color=MUTED).pack(anchor="w", padx=10, pady=(8, 0))
        self.alert_chart = tk.Canvas(alert_box, height=150, bg=CARD2, highlightthickness=0)
        self.alert_chart.pack(fill="both", expand=True, padx=8, pady=8)
        self.alert_chart.bind("<Configure>", lambda _event: self.draw_dashboard_charts())
        scan_box = ctk.CTkFrame(trend_grid, corner_radius=12, fg_color=CARD2)
        scan_box.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        ctk.CTkLabel(scan_box, text="Scans", font=self.font_small, text_color=MUTED).pack(anchor="w", padx=10, pady=(8, 0))
        self.scan_chart = tk.Canvas(scan_box, height=150, bg=CARD2, highlightthickness=0)
        self.scan_chart.pack(fill="both", expand=True, padx=8, pady=8)
        self.scan_chart.bind("<Configure>", lambda _event: self.draw_dashboard_charts())

        bottom = ctk.CTkFrame(page, fg_color="transparent")
        bottom.pack(fill="both", expand=True)
        bottom.grid_columnconfigure((0, 1), weight=1)
        recent = self.card(bottom, self.tr("recent_activity"))
        recent.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.dashboard_recent = ctk.CTkFrame(recent, fg_color="transparent")
        self.dashboard_recent.pack(fill="both", expand=True, padx=18, pady=(0, 16))
        launch = self.card(bottom, self.tr("quick_launch"))
        launch.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        launch_row = ctk.CTkFrame(launch, fg_color="transparent")
        launch_row.pack(fill="x", padx=18, pady=(0, 16))
        launch_side = "right" if i18n.is_rtl(self.lang) else "left"
        for key, spec in TOOLS.items():
            widget = self.button(launch_row, spec.title.split()[0], lambda name=key: self.show_page(name), width=110)
            widget.pack(side=launch_side, padx=6)
            widget._rtl_pack_done = True
        widget = self.button(launch_row, "Firewall", lambda: self.show_page("firewall"), width=110)
        widget.pack(side=launch_side, padx=6)
        widget._rtl_pack_done = True
        ctk.CTkLabel(launch, text="Local-first • Read-only where possible • Authorized testing only", font=ctk.CTkFont(size=11), text_color=MUTED).pack(anchor="w", padx=18, pady=(0, 16))

    def refresh_dashboard(self) -> None:
        self.run_async("System overview", system_info.collect, self.show_dashboard)

    def show_dashboard(self, data: dict[str, Any]) -> None:
        cpu = data["cpu"]
        memory = data["memory"]
        disk = data["disk"]
        firewall = data["firewall"]
        security = data["security"]
        updates = {
            "cpu": (f"{cpu['load_1m']:.2f}", f"{cpu['cores']} cores • 5m {cpu['load_5m']:.2f}", TEXT),
            "memory": (f"{memory['percent']:.0f}%", f"{system_info.human_bytes(memory['used'])} / {system_info.human_bytes(memory['total'])}", YELLOW if memory['percent'] > 85 else TEXT),
            "disk": (f"{disk['percent']:.0f}%", f"{system_info.human_bytes(disk['used'])} / {system_info.human_bytes(disk['total'])}", YELLOW if disk['percent'] > 85 else TEXT),
            "uptime": (data["uptime"], data["hostname"], TEXT),
            "firewall": ("Active" if firewall["active"] else "Inactive", ", ".join(name for name, state in firewall["services"].items() if state == "active") or "no active service", GREEN if firewall["active"] else RED),
            "alerts": (str(security["unacknowledged_alerts"]), f"critical {security['alert_counts']['CRITICAL']} • high {security['alert_counts']['HIGH']}", RED if security["alert_counts"]["CRITICAL"] else (ORANGE if security["alert_counts"]["HIGH"] else GREEN)),
        }
        for key, (value, sub, color) in updates.items():
            label, sublabel = self.dashboard_metrics[key]
            label.configure(text=value, text_color=color)
            sublabel.configure(text=sub)
        details = {
            "os": data["os"], "kernel": data["kernel"], "architecture": data["architecture"],
            "hostname": data["hostname"], "user": data["user"], "cpu_model": cpu["model"],
            "interfaces": ", ".join(data["interfaces"]) or "none", "python": data["python"],
        }
        for key, value in details.items():
            self.dashboard_details[key].configure(text=value)
        last = security["last_scan"]
        self.dashboard_details["last_scan"].configure(text=f"{last['timestamp']} • {last['tool']}" if last else "No scans yet")
        self.dashboard_details["alert_summary"].configure(text=f"{security['unacknowledged_alerts']} open • critical {security['alert_counts']['CRITICAL']} • high {security['alert_counts']['HIGH']}")
        self.dashboard_details["schedules"].configure(text=f"{security['schedules_enabled']} enabled / {security['schedules_total']} total")
        score = security["risk_score"]
        risk_color = RED if score >= 76 else (ORANGE if score >= 51 else (YELLOW if score >= 21 else GREEN))
        self.risk_value.configure(text=str(score), text_color=risk_color)
        self.risk_label.configure(text=self.tr(f"risk_{security['risk_label'].lower()}"))
        self.risk_meter.configure(progress_color=risk_color)
        self.risk_meter.set(score / 100)
        self.chart_data = {"alerts": security["alert_trend"], "scans": security["scan_trend"]}
        self.draw_dashboard_charts()
        for child in self.dashboard_recent.winfo_children():
            child.destroy()
        if not security["recent_scans"]:
            ctk.CTkLabel(self.dashboard_recent, text="No recent scans.", font=self.font_small, text_color=MUTED).pack(anchor="w")
        for scan in security["recent_scans"]:
            row = ctk.CTkFrame(self.dashboard_recent, fg_color="transparent")
            row.pack(fill="x", pady=2)
            ctk.CTkLabel(row, text=scan["timestamp"], font=self.font_small, text_color=MUTED, width=180, anchor="w").pack(side="left")
            ctk.CTkLabel(row, text=scan["tool"], font=self.font_small, text_color=ACCENT, width=110, anchor="w").pack(side="left")
            ctk.CTkLabel(row, text=scan["target"], font=self.font_small, text_color=TEXT, anchor="w").pack(side="left", fill="x", expand=True)

    def draw_dashboard_charts(self) -> None:
        if not hasattr(self, "alert_chart") or not self.chart_data:
            return
        alerts = self.chart_data.get("alerts", {"labels": [], "values": []})
        scans = self.chart_data.get("scans", {"labels": [], "values": []})
        charts.draw_bar_chart(self.alert_chart, alerts["labels"], alerts["values"], bar_color=ACCENT, text_color=TEXT, muted_color=MUTED, border_color=BORDER)
        charts.draw_bar_chart(self.scan_chart, scans["labels"], scans["values"], bar_color=PURPLE, text_color=TEXT, muted_color=MUTED, border_color=BORDER)

    def dashboard_system_audit(self) -> None:
        args = vulnerability_system_args(skip_packages=True)
        self.run_async("System audit", lambda: run_json("vulnerability", args), lambda data: (self.show_vuln_result(data), self.show_page("vulnerability")))

    def dashboard_network_snapshot(self) -> None:
        args = network_snapshot_args(no_process=False)
        self.run_async("Network snapshot", lambda: run_json("network", args), lambda data: (self.show_network(data), self.show_page("network")))

    def _build_vulnerability(self) -> None:
        page = self.new_page("vulnerability")
        self.page_header(page, self.tr("vulnerability"), "Local system and dependency checks only.")
        controls = self.card(page)
        controls.pack(fill="x", pady=(0, 12))
        tabs = ctk.CTkTabview(controls, corner_radius=14, fg_color=CARD2, segmented_button_fg_color=CARD, segmented_button_selected_color=ACCENT, segmented_button_selected_hover_color=ACCENT_HOVER, segmented_button_unselected_color=CARD, segmented_button_unselected_hover_color=BORDER, text_color=TEXT)
        tabs.pack(fill="x", padx=16, pady=16)
        deps = tabs.add("Dependencies")
        system = tabs.add("Local system")
        self.deps_path = self.entry(deps, "Project path")
        self.deps_path.insert(0, ".")
        self.deps_path.grid(row=0, column=0, sticky="ew", padx=12, pady=(12, 8))
        self.button(deps, "Audit dependencies", self.scan_deps, accent=True).grid(row=1, column=0, padx=12, pady=14, sticky="w")
        deps.grid_columnconfigure(0, weight=1)
        self.system_skip = tk.BooleanVar(value=True)
        self.switch(system, "Skip installed-package OSV audit", self.system_skip).grid(row=0, column=0, sticky="w", padx=12, pady=(16, 8))
        self.button(system, "Run local system audit", self.scan_system, accent=True).grid(row=1, column=0, padx=12, pady=14, sticky="w")

        self.vuln_summary = ctk.CTkFrame(page, fg_color="transparent")
        self.vuln_summary.pack(fill="x", pady=(0, 10))
        self.vuln_summary_labels: dict[str, ctk.CTkLabel] = {}
        for key in ("TOTAL", "CRITICAL", "HIGH", "MEDIUM", "LOW"):
            label = ctk.CTkLabel(self.vuln_summary, text=f"{key}: 0", font=self.font_small, text_color=SEVERITY_TEXT.get(key, MUTED))
            label.pack(side="left", padx=(0, 18))
            self.vuln_summary_labels[key] = label
        result = self.card(page, "Findings")
        result.pack(fill="both", expand=True)
        self.vuln_rows = self.scroll(result)
        self.vuln_rows.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        self.vuln_details = self.textbox(result, height=150)
        self.vuln_details.pack(fill="x", padx=16, pady=(0, 16))
        self.set_text(self.vuln_details, "Select a finding to view details.")

    def scan_deps(self) -> None:
        path = self.deps_path.get().strip() or "."
        self.run_async("Dependency audit", lambda: run_json("vulnerability", vulnerability_deps_args(path)), self.show_vuln_result)

    def scan_system(self) -> None:
        args = vulnerability_system_args(skip_packages=self.system_skip.get())
        self.run_async("System audit", lambda: run_json("vulnerability", args), self.show_vuln_result)

    def show_vuln_result(self, data: dict[str, Any]) -> None:
        self._record_scan("vulnerability", data.get("target", ""), data)
        summary = data.get("summary", {})
        for key, label in self.vuln_summary_labels.items():
            label.configure(text=f"{key}: {summary.get(key, 0)}")
        self.vuln_findings = data.get("findings", [])
        self.clear(self.vuln_rows)
        if not self.vuln_findings:
            ctk.CTkLabel(self.vuln_rows, text="No findings.", font=self.font_body, text_color=GREEN).pack(anchor="w", padx=8, pady=8)
        for finding in self.vuln_findings:
            self._finding_row(self.vuln_rows, finding, lambda item=finding: self._show_vuln_details(item))
        self.set_text(self.vuln_details, "Select a finding to view details.")

    def _finding_row(self, parent: Any, finding: dict[str, Any], on_details: Callable[[], None]) -> None:
        row = ctk.CTkFrame(parent, corner_radius=14, fg_color=CARD2, border_width=1, border_color=BORDER)
        row.pack(fill="x", padx=4, pady=4)
        top = ctk.CTkFrame(row, fg_color="transparent")
        top.pack(fill="x", padx=14, pady=(12, 4))
        self.pill(top, finding.get("severity", "INFO"), finding.get("severity", "INFO")).pack(side="left")
        ctk.CTkLabel(top, text=finding.get("id", ""), font=self.font_mono, text_color=ACCENT).pack(side="left", padx=10)
        ctk.CTkLabel(top, text=finding.get("title", ""), font=ctk.CTkFont(size=13, weight="bold"), text_color=TEXT, anchor="w").pack(side="left", fill="x", expand=True)
        ctk.CTkButton(top, text="Details", width=76, height=28, corner_radius=10, fg_color=CARD, hover_color=BORDER, text_color=TEXT, font=self.font_small, command=on_details).pack(side="right")
        ctk.CTkLabel(row, text=finding.get("target", ""), font=self.font_small, text_color=MUTED, anchor="w").pack(fill="x", padx=14, pady=(0, 12))

    def _show_vuln_details(self, finding: dict[str, Any]) -> None:
        lines = [
            f"{finding.get('severity')} {finding.get('id')} — {finding.get('title')}",
            f"Target: {finding.get('target')}",
            "",
            finding.get("description", ""),
            "",
            f"Remediation: {finding.get('remediation', '')}",
        ]
        if finding.get("evidence"):
            lines.extend(["", f"Evidence: {finding['evidence']}"])
        if finding.get("references"):
            lines.extend(["", "References:", *[f"  {item}" for item in finding["references"]]])
        self.set_text(self.vuln_details, "\n".join(lines))

    def _build_password(self) -> None:
        page = self.new_page("password")
        self.page_header(page, self.tr("password"), "Local strength analysis and secure generation. Passwords are not stored.")
        top = ctk.CTkFrame(page, fg_color="transparent")
        top.pack(fill="x")
        top.grid_columnconfigure((0, 1), weight=1)
        analyze = self.card(top, "Analyze password")
        analyze.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.password_entry = self.entry(analyze, "Enter password", show="•")
        self.password_entry.pack(fill="x", padx=18, pady=(0, 8))
        self.show_password = tk.BooleanVar(value=False)
        self.switch(analyze, "Show password", self.show_password).pack(anchor="w", padx=18)
        self.password_entry.configure(show="•")
        self.show_password.trace_add("write", lambda *_: self.password_entry.configure(show="" if self.show_password.get() else "•"))
        ctk.CTkLabel(analyze, text="Minimum length", font=self.font_small, text_color=MUTED).pack(anchor="w", padx=18, pady=(10, 2))
        self.password_min_length = self.entry(analyze, "12", width=100)
        self.password_min_length.insert(0, "12")
        self.password_min_length.pack(anchor="w", padx=18)
        ctk.CTkLabel(analyze, text="Avoid terms (comma-separated)", font=self.font_small, text_color=MUTED).pack(anchor="w", padx=18, pady=(10, 2))
        self.password_avoid = self.entry(analyze, "username, site, company")
        self.password_avoid.pack(fill="x", padx=18, pady=(0, 12))
        self.button(analyze, "Analyze", self.analyze_password, accent=True).pack(anchor="w", padx=18, pady=(0, 18))

        generate = self.card(top, "Generate secret")
        generate.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        ctk.CTkLabel(generate, text="Mode", font=self.font_small, text_color=MUTED).pack(anchor="w", padx=18, pady=(0, 2))
        self.generate_mode = ctk.CTkOptionMenu(generate, values=["passphrase", "password"], height=38, corner_radius=12, fg_color=CARD2, button_color=BORDER, button_hover_color=ACCENT, text_color=TEXT, font=self.font_body)
        self.generate_mode.pack(anchor="w", padx=18)
        ctk.CTkLabel(generate, text="Words / Length", font=self.font_small, text_color=MUTED).pack(anchor="w", padx=18, pady=(10, 2))
        numbers = ctk.CTkFrame(generate, fg_color="transparent")
        numbers.pack(anchor="w", padx=18)
        self.generate_words = self.entry(numbers, "6", width=80)
        self.generate_words.insert(0, "6")
        self.generate_words.pack(side="left", padx=(0, 8))
        self.generate_length = self.entry(numbers, "20", width=80)
        self.generate_length.insert(0, "20")
        self.generate_length.pack(side="left")
        self.button(generate, "Generate", self.generate_secret, accent=True).pack(anchor="w", padx=18, pady=14)
        self.generated_value = self.entry(generate, "Generated secret appears here")
        self.generated_value.pack(fill="x", padx=18, pady=(0, 8))
        self.button(generate, "Copy", self.copy_generated, width=100).pack(anchor="w", padx=18, pady=(0, 18))

        score_card = self.card(page)
        score_card.pack(fill="x", pady=12)
        score_row = ctk.CTkFrame(score_card, fg_color="transparent")
        score_row.pack(fill="x", padx=18, pady=16)
        self.password_score = ctk.CTkLabel(score_row, text="—", font=ctk.CTkFont(size=30, weight="bold"), text_color=ACCENT)
        self.password_score.pack(side="left", padx=(0, 16))
        score_text = ctk.CTkFrame(score_row, fg_color="transparent")
        score_text.pack(side="left", fill="x", expand=True)
        self.password_label = ctk.CTkLabel(score_text, text="No analysis yet", font=self.font_card, text_color=TEXT)
        self.password_label.pack(anchor="w")
        self.password_meta = ctk.CTkLabel(score_text, text="Entropy and policy will appear here.", font=self.font_small, text_color=MUTED)
        self.password_meta.pack(anchor="w")
        self.password_meter = ctk.CTkProgressBar(score_row, width=220, height=10, progress_color=ACCENT, fg_color=CARD2)
        self.password_meter.pack(side="right")
        self.password_meter.set(0)

        result = self.card(page, "Analysis findings")
        result.pack(fill="both", expand=True)
        self.password_rows = self.scroll(result)
        self.password_rows.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        self.password_recommendations = self.textbox(result, height=120)
        self.password_recommendations.pack(fill="x", padx=16, pady=(0, 16))

    def analyze_password(self) -> None:
        password = self.password_entry.get()
        if not password:
            ctk.CTkMessagebox(title="Parrot Security Suite", message="Enter a password to analyze.", icon="warning")
            return
        try:
            min_length = int(self.password_min_length.get())
        except ValueError:
            min_length = 12
        avoid = [term.strip() for term in self.password_avoid.get().split(",") if term.strip()]
        args = password_analyze_args(min_length=min_length, avoid_terms=avoid)
        self.run_async("Password analysis", lambda: run_json("password", args, input_text=password + "\n"), self.show_password_result)

    def show_password_result(self, data: dict[str, Any]) -> None:
        self._record_scan("password", "local-analysis", data)
        score = data.get("score", 0)
        color = (RED, RED, YELLOW, GREEN, GREEN)[score]
        self.password_score.configure(text=f"{score}/4", text_color=color)
        self.password_label.configure(text=data.get("label", ""), text_color=color)
        self.password_meta.configure(text=f"Entropy: {data.get('entropy_bits')} bits • Policy: {'PASS' if data.get('policy_passed') else 'FAIL'}")
        self.password_meter.configure(progress_color=color)
        self.password_meter.set((score + 1) / 5)
        self.clear(self.password_rows)
        findings = data.get("findings", [])
        if not findings:
            ctk.CTkLabel(self.password_rows, text="No findings.", font=self.font_body, text_color=GREEN).pack(anchor="w", padx=8, pady=8)
        for finding in findings:
            row = ctk.CTkFrame(self.password_rows, corner_radius=14, fg_color=CARD2, border_width=1, border_color=BORDER)
            row.pack(fill="x", padx=4, pady=4)
            top = ctk.CTkFrame(row, fg_color="transparent")
            top.pack(fill="x", padx=14, pady=(12, 4))
            self.pill(top, finding.get("severity", "INFO"), finding.get("severity", "INFO")).pack(side="left")
            ctk.CTkLabel(top, text=finding.get("id", ""), font=self.font_mono, text_color=ACCENT).pack(side="left", padx=10)
            ctk.CTkLabel(top, text=finding.get("title", ""), font=ctk.CTkFont(size=13, weight="bold"), text_color=TEXT, anchor="w").pack(side="left", fill="x", expand=True)
            ctk.CTkLabel(row, text=finding.get("recommendation", ""), font=self.font_small, text_color=MUTED, anchor="w", wraplength=850, justify="left").pack(fill="x", padx=14, pady=(0, 12))
        recommendations = data.get("recommendations", [])
        violations = data.get("policy_violations", [])
        text = "Recommendations:\n" + "\n".join(f"  • {item}" for item in recommendations)
        if violations:
            text += "\n\nPolicy violations:\n" + "\n".join(f"  • {item}" for item in violations)
        self.set_text(self.password_recommendations, text)

    def generate_secret(self) -> None:
        mode = self.generate_mode.get()
        try:
            words = int(self.generate_words.get())
            length = int(self.generate_length.get())
        except ValueError:
            words, length = 6, 20
        args = password_generate_args(mode=mode, words=words, length=length)
        self.run_async("Secret generation", lambda: run_json("password", args), self.show_generated)

    def show_generated(self, data: list[dict[str, Any]]) -> None:
        value = data[0]["value"] if data else ""
        self.generated_value.delete(0, "end")
        self.generated_value.insert(0, value)
        self.set_status("Secret generated. Copy it into a password manager.")

    def copy_generated(self) -> None:
        value = self.generated_value.get()
        if value:
            self.root.clipboard_clear()
            self.root.clipboard_append(value)
            self.set_status("Generated secret copied to clipboard.")

    def _build_network(self) -> None:
        page = self.new_page("network")
        self.page_header(page, self.tr("network"), "Read-only interface, connection, listener, and alert visibility.")
        controls = self.card(page)
        controls.pack(fill="x", pady=(0, 12))
        row = ctk.CTkFrame(controls, fg_color="transparent")
        row.pack(fill="x", padx=18, pady=16)
        self.button(row, "Refresh snapshot", self.refresh_network, accent=True, width=170).pack(side="left")
        self.network_auto = tk.BooleanVar(value=False)
        self.switch(row, "Auto refresh", self.network_auto).pack(side="left", padx=16)
        ctk.CTkLabel(row, text="Interval (s)", font=self.font_small, text_color=MUTED).pack(side="left")
        self.network_interval = self.entry(row, "5", width=70)
        self.network_interval.insert(0, "5")
        self.network_interval.pack(side="left", padx=8)
        self.network_no_process = tk.BooleanVar(value=False)
        self.switch(row, "Skip process mapping", self.network_no_process).pack(side="left", padx=16)
        self.network_summary = ctk.CTkLabel(page, text="No snapshot yet.", font=self.font_small, text_color=MUTED)
        self.network_summary.pack(anchor="w", pady=(0, 8))
        tabs = ctk.CTkTabview(page, corner_radius=16, fg_color=CARD, segmented_button_fg_color=CARD2, segmented_button_selected_color=ACCENT, segmented_button_selected_hover_color=ACCENT_HOVER, segmented_button_unselected_color=CARD2, segmented_button_unselected_hover_color=BORDER, text_color=TEXT)
        tabs.pack(fill="both", expand=True)
        interfaces = tabs.add("Interfaces")
        connections = tabs.add("Connections")
        alerts = tabs.add("Alerts")
        self.network_interfaces = self.scroll(interfaces)
        self.network_interfaces.pack(fill="both", expand=True, padx=8, pady=8)
        self.network_connections = self.scroll(connections)
        self.network_connections.pack(fill="both", expand=True, padx=8, pady=8)
        self.network_alerts = self.scroll(alerts)
        self.network_alerts.pack(fill="both", expand=True, padx=8, pady=8)

    def refresh_network(self) -> None:
        args = network_snapshot_args(no_process=self.network_no_process.get())
        self.run_async("Network snapshot", lambda: run_json("network", args), self.show_network)

    def _network_row(self, parent: Any, values: list[str], severity: str | None = None) -> None:
        row = ctk.CTkFrame(parent, corner_radius=12, fg_color=CARD2, border_width=1, border_color=BORDER)
        row.pack(fill="x", padx=4, pady=3)
        row.grid_columnconfigure(tuple(range(len(values))), weight=1)
        for index, value in enumerate(values):
            color = SEVERITY_TEXT.get(severity, TEXT) if index == 0 and severity else TEXT
            ctk.CTkLabel(row, text=value, font=self.font_small, text_color=color, anchor="w").grid(row=0, column=index, sticky="ew", padx=12, pady=10)

    def show_network(self, data: dict[str, Any]) -> None:
        self._record_scan("network", "local-system", data)
        self.network_summary.configure(text=f"Snapshot: {data.get('timestamp')} • Interfaces: {len(data.get('interfaces', []))} • Connections: {len(data.get('connections', []))} • Alerts: {len(data.get('alerts', []))}")
        self.clear(self.network_interfaces)
        self._network_row(self.network_interfaces, ["Interface", "RX total", "TX total", "Errors", "Drops"])
        for item in data.get("interfaces", []):
            self._network_row(self.network_interfaces, [item["name"], human_bytes(item["rx_bytes"]), human_bytes(item["tx_bytes"]), str(item["rx_errors"] + item["tx_errors"]), str(item["rx_dropped"] + item["tx_dropped"])])
        self.clear(self.network_connections)
        self._network_row(self.network_connections, ["Proto", "Local", "Remote", "State", "Process"])
        for item in data.get("connections", []):
            process = f"{item.get('process', '')}({item.get('pid')})" if item.get("process") else ""
            self._network_row(self.network_connections, [item["protocol"], f"{item['local_address']}:{item['local_port']}", f"{item['remote_address']}:{item['remote_port']}", item["state"], process])
        self.clear(self.network_alerts)
        if not data.get("alerts"):
            ctk.CTkLabel(self.network_alerts, text="No alerts.", font=self.font_body, text_color=GREEN).pack(anchor="w", padx=8, pady=8)
            self._network_row(self.network_alerts, [item["severity"], item["id"], item["title"], item["detail"]], severity=item["severity"])
        if self.network_auto.get():
            try:
                interval = max(1, int(self.network_interval.get()))
            except ValueError:
                interval = 5
            if self._network_after_id:
                self.root.after_cancel(self._network_after_id)
            self._network_after_id = self.root.after(interval * 1000, self.refresh_network)

    def _build_fim(self) -> None:
        page = self.new_page("fim")
        self.page_header(page, self.tr("fim"), "Create baselines and detect file changes.")
        controls = self.card(page, "Baseline controls")
        controls.pack(fill="x", pady=(0, 12))
        form = ctk.CTkFrame(controls, fg_color="transparent")
        form.pack(fill="x", padx=18, pady=(0, 16))
        form.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(form, text="Paths", font=self.font_small, text_color=MUTED).grid(row=0, column=0, sticky="w", pady=6)
        self.fim_paths = self.entry(form, "Comma-separated paths")
        self.fim_paths.insert(0, ".")
        self.fim_paths.grid(row=0, column=1, sticky="ew", padx=(14, 0), pady=6)
        ctk.CTkLabel(form, text="Database", font=self.font_small, text_color=MUTED).grid(row=1, column=0, sticky="w", pady=6)
        self.fim_database = self.entry(form, ".parrot-fim.db")
        self.fim_database.insert(0, ".parrot-fim.db")
        self.fim_database.grid(row=1, column=1, sticky="ew", padx=(14, 0), pady=6)
        self.fim_force = tk.BooleanVar(value=False)
        self.switch(form, "Force overwrite baseline", self.fim_force).grid(row=2, column=0, sticky="w", pady=6)
        buttons = ctk.CTkFrame(form, fg_color="transparent")
        buttons.grid(row=3, column=0, columnspan=2, sticky="w", pady=10)
        self.button(buttons, "Initialize", self.fim_init, accent=True, width=120).pack(side="left", padx=(0, 8))
        self.button(buttons, "Check", self.fim_check, width=100).pack(side="left", padx=8)
        self.button(buttons, "Update", self.fim_update, width=100).pack(side="left", padx=8)
        self.button(buttons, "Status", self.fim_status, width=100).pack(side="left", padx=8)
        self.fim_summary = ctk.CTkLabel(page, text="No baseline operation yet.", font=self.font_small, text_color=MUTED)
        self.fim_summary.pack(anchor="w", pady=(0, 8))
        result = self.card(page, "Changes")
        result.pack(fill="both", expand=True)
        self.fim_rows = self.scroll(result)
        self.fim_rows.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        self.fim_output = self.textbox(result, height=120)
        self.fim_output.pack(fill="x", padx=16, pady=(0, 16))

    def fim_init(self) -> None:
        paths = [item.strip() for item in self.fim_paths.get().split(",") if item.strip()]
        database = self.fim_database.get().strip() or ".parrot-fim.db"
        args = fim_init_args(paths, database, force=self.fim_force.get())
        self.run_async("Baseline initialization", lambda: run_json("fim", args), self.show_fim_info)

    def fim_check(self) -> None:
        database = self.fim_database.get().strip() or ".parrot-fim.db"
        self.run_async("Integrity check", lambda: run_json("fim", fim_check_args(database)), self.show_fim_check)

    def fim_update(self) -> None:
        database = self.fim_database.get().strip() or ".parrot-fim.db"
        self.run_async("Baseline update", lambda: run_json("fim", fim_update_args(database)), self.show_fim_info)

    def fim_status(self) -> None:
        database = self.fim_database.get().strip() or ".parrot-fim.db"
        self.run_async("Baseline status", lambda: run_json("fim", fim_status_args(database)), self.show_fim_info)

    def show_fim_check(self, data: dict[str, Any]) -> None:
        self._record_scan("fim", self.fim_database.get(), data)
        summary = data.get("summary", {})
        self.fim_summary.configure(text=f"Changed: {data.get('changed')} • Changes: {summary.get('TOTAL', 0)} • Scanned: {data.get('scanned')} • Baseline entries: {data.get('baseline_entries')}")
        self.clear(self.fim_rows)
        changes = data.get("changes", [])
        if not changes:
            ctk.CTkLabel(self.fim_rows, text="No integrity changes detected.", font=self.font_body, text_color=GREEN).pack(anchor="w", padx=8, pady=8)
        for item in changes:
            row = ctk.CTkFrame(self.fim_rows, corner_radius=14, fg_color=CARD2, border_width=1, border_color=BORDER)
            row.pack(fill="x", padx=4, pady=4)
            top = ctk.CTkFrame(row, fg_color="transparent")
            top.pack(fill="x", padx=14, pady=(12, 4))
            self.pill(top, item["severity"], item["severity"]).pack(side="left")
            ctk.CTkLabel(top, text=item["type"].upper(), font=self.font_mono, text_color=ACCENT).pack(side="left", padx=10)
            ctk.CTkLabel(top, text=item["path"], font=ctk.CTkFont(size=13, weight="bold"), text_color=TEXT, anchor="w").pack(side="left", fill="x", expand=True)
            ctk.CTkLabel(row, text=item["detail"], font=self.font_small, text_color=MUTED, anchor="w").pack(fill="x", padx=14, pady=(0, 12))
        self.set_text(self.fim_output, json.dumps(data.get("errors", []), indent=2) if data.get("errors") else "No errors.")

    def show_fim_info(self, data: dict[str, Any]) -> None:
        self.fim_summary.configure(text=f"Database: {data.get('database')} • Entries: {data.get('entries')}")
        self.set_text(self.fim_output, json.dumps(data, indent=2))

    def confirm(self, title: str, message: str, *, danger: bool = False) -> bool:
        dialog = ctk.CTkToplevel(self.root)
        dialog.title(title)
        dialog.geometry("500x240")
        dialog.configure(fg_color=CARD)
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)
        ctk.CTkLabel(dialog, text=title, font=ctk.CTkFont(size=17, weight="bold"), text_color=RED if danger else TEXT).pack(anchor="w", padx=22, pady=(22, 8))
        ctk.CTkLabel(dialog, text=message, font=self.font_body, text_color=MUTED, wraplength=450, justify="left").pack(anchor="w", padx=22)
        result = {"value": False}
        buttons = ctk.CTkFrame(dialog, fg_color="transparent")
        buttons.pack(side="bottom", fill="x", padx=22, pady=22)

        def choose(value: bool) -> None:
            result["value"] = value
            dialog.destroy()

        ctk.CTkButton(buttons, text="Cancel", width=110, height=36, corner_radius=12, fg_color=CARD2, hover_color=BORDER, text_color=TEXT, command=lambda: choose(False)).pack(side="right", padx=(8, 0))
        ctk.CTkButton(buttons, text="Confirm", width=110, height=36, corner_radius=12, fg_color=RED if danger else ACCENT, hover_color="#fca5a5" if danger else ACCENT_HOVER, text_color=DARK, font=ctk.CTkFont(size=13, weight="bold"), command=lambda: choose(True)).pack(side="right")
        dialog.wait_window()
        return result["value"]

    def _build_firewall(self) -> None:
        page = self.new_page("firewall")
        self.page_header(page, self.tr("firewall"), "Manage UFW with explicit confirmations and rule backups. Privileged actions use pkexec/sudo.")
        top = ctk.CTkFrame(page, fg_color="transparent")
        top.pack(fill="x")
        top.grid_columnconfigure((0, 1), weight=1)
        status = self.card(top, "Firewall status")
        status.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.firewall_status_label = ctk.CTkLabel(status, text="Status: unknown", font=self.font_card, text_color=MUTED)
        self.firewall_status_label.pack(anchor="w", padx=18)
        self.firewall_defaults_label = ctk.CTkLabel(status, text="Defaults: unknown", font=self.font_small, text_color=MUTED)
        self.firewall_defaults_label.pack(anchor="w", padx=18, pady=(4, 0))
        self.firewall_logging_label = ctk.CTkLabel(status, text="Logging: unknown", font=self.font_small, text_color=MUTED)
        self.firewall_logging_label.pack(anchor="w", padx=18, pady=(4, 12))
        self.button(status, "Refresh status", self.refresh_firewall, accent=True, width=160).pack(anchor="w", padx=18, pady=(0, 18))
        power = self.card(top, "Power")
        power.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        power_row = ctk.CTkFrame(power, fg_color="transparent")
        power_row.pack(fill="x", padx=18, pady=(0, 18))
        self.button(power_row, "Enable", lambda: self.firewall_power("enable"), accent=True, width=100).pack(side="left", padx=(0, 8))
        self.button(power_row, "Disable", lambda: self.firewall_power("disable"), width=100).pack(side="left", padx=8)
        self.button(power_row, "Reload", lambda: self.firewall_power("reload"), width=100).pack(side="left", padx=8)
        self.button(power_row, "Reset", lambda: self.firewall_power("reset"), width=100).pack(side="left", padx=8)

        policy = self.card(page, "Default policies and logging")
        policy.pack(fill="x", pady=12)
        policy_row = ctk.CTkFrame(policy, fg_color="transparent")
        policy_row.pack(fill="x", padx=18, pady=(0, 18))
        ctk.CTkLabel(policy_row, text="Incoming", font=self.font_small, text_color=MUTED).pack(side="left")
        self.firewall_incoming = ctk.CTkOptionMenu(policy_row, values=["deny", "allow", "reject"], width=110, fg_color=CARD2, button_color=BORDER, button_hover_color=ACCENT, text_color=TEXT)
        self.firewall_incoming.pack(side="left", padx=8)
        ctk.CTkLabel(policy_row, text="Outgoing", font=self.font_small, text_color=MUTED).pack(side="left", padx=(16, 0))
        self.firewall_outgoing = ctk.CTkOptionMenu(policy_row, values=["allow", "deny", "reject"], width=110, fg_color=CARD2, button_color=BORDER, button_hover_color=ACCENT, text_color=TEXT)
        self.firewall_outgoing.pack(side="left", padx=8)
        self.button(policy_row, "Apply policies", self.apply_firewall_policies, width=140).pack(side="left", padx=16)
        ctk.CTkLabel(policy_row, text="Logging", font=self.font_small, text_color=MUTED).pack(side="left", padx=(16, 0))
        self.firewall_logging = ctk.CTkOptionMenu(policy_row, values=["off", "low", "medium", "high", "full"], width=110, fg_color=CARD2, button_color=BORDER, button_hover_color=ACCENT, text_color=TEXT)
        self.firewall_logging.pack(side="left", padx=8)
        self.button(policy_row, "Apply logging", self.apply_firewall_logging, width=140).pack(side="left", padx=8)

        builder = self.card(page, "Add rule")
        builder.pack(fill="x", pady=(0, 12))
        form = ctk.CTkFrame(builder, fg_color="transparent")
        form.pack(fill="x", padx=18, pady=(0, 18))
        self.firewall_action = ctk.CTkOptionMenu(form, values=["allow", "deny", "limit", "reject"], width=100, fg_color=CARD2, button_color=BORDER, button_hover_color=ACCENT, text_color=TEXT)
        self.firewall_action.grid(row=0, column=0, padx=(0, 8), pady=6)
        self.firewall_direction = ctk.CTkOptionMenu(form, values=["in", "out"], width=80, fg_color=CARD2, button_color=BORDER, button_hover_color=ACCENT, text_color=TEXT)
        self.firewall_direction.grid(row=0, column=1, padx=8, pady=6)
        self.firewall_port = self.entry(form, "Port", width=100)
        self.firewall_port.grid(row=0, column=2, padx=8, pady=6)
        self.firewall_protocol = ctk.CTkOptionMenu(form, values=["both", "tcp", "udp"], width=90, fg_color=CARD2, button_color=BORDER, button_hover_color=ACCENT, text_color=TEXT)
        self.firewall_protocol.grid(row=0, column=3, padx=8, pady=6)
        self.firewall_source = self.entry(form, "From IP/CIDR", width=170)
        self.firewall_source.grid(row=1, column=0, padx=(0, 8), pady=6)
        self.firewall_destination = self.entry(form, "To IP/CIDR", width=170)
        self.firewall_destination.grid(row=1, column=1, padx=8, pady=6)
        self.firewall_interface = self.entry(form, "Interface", width=120)
        self.firewall_interface.grid(row=1, column=2, padx=8, pady=6)
        self.button(form, "Add rule", self.add_firewall_rule, accent=True, width=120).grid(row=1, column=3, padx=(12, 0), pady=6)

        rules = self.card(page, "Rules")
        rules.pack(fill="both", expand=True)
        self.firewall_rows = self.scroll(rules)
        self.firewall_rows.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        self.firewall_output = self.textbox(rules, height=120)
        self.firewall_output.pack(fill="x", padx=16, pady=(0, 16))
        self.set_text(self.firewall_output, "Refresh status to load UFW rules. Write operations create a backup first.")

    def refresh_firewall(self) -> None:
        self.run_async("Firewall status", self.firewall.status, self.show_firewall_status)

    def show_firewall_status(self, data: dict[str, Any]) -> None:
        self.firewall_status = data
        active = data.get("active")
        self.firewall_status_label.configure(text=f"Status: {data.get('status', 'unknown')}", text_color=GREEN if active else RED)
        defaults = data.get("defaults", {})
        self.firewall_defaults_label.configure(text=f"Defaults: incoming {defaults.get('incoming', '?')} • outgoing {defaults.get('outgoing', '?')} • routed {defaults.get('routed', '?')}")
        self.firewall_logging_label.configure(text=f"Logging: {data.get('logging', 'unknown')}")
        if defaults.get("incoming") in {"deny", "allow", "reject"}:
            self.firewall_incoming.set(defaults["incoming"])
        if defaults.get("outgoing") in {"allow", "deny", "reject"}:
            self.firewall_outgoing.set(defaults["outgoing"])
        self.clear(self.firewall_rows)
        rules = data.get("rules", [])
        if not rules:
            ctk.CTkLabel(self.firewall_rows, text="No numbered rules detected.", font=self.font_body, text_color=MUTED).pack(anchor="w", padx=8, pady=8)
        for rule in rules:
            row = ctk.CTkFrame(self.firewall_rows, corner_radius=12, fg_color=CARD2, border_width=1, border_color=BORDER)
            row.pack(fill="x", padx=4, pady=3)
            ctk.CTkLabel(row, text=f"#{rule['number']}", font=self.font_mono, text_color=ACCENT, width=50).pack(side="left", padx=(12, 6), pady=10)
            ctk.CTkLabel(row, text=rule["to"], font=self.font_small, text_color=TEXT, anchor="w").pack(side="left", fill="x", expand=True, padx=6)
            ctk.CTkLabel(row, text=rule["action"], font=self.font_small, text_color=YELLOW if "DENY" in rule["action"] or "REJECT" in rule["action"] else GREEN, width=110).pack(side="left", padx=6)
            ctk.CTkLabel(row, text=rule["source"], font=self.font_small, text_color=MUTED, anchor="w").pack(side="left", fill="x", expand=True, padx=6)
            ctk.CTkButton(row, text="Delete", width=76, height=28, corner_radius=10, fg_color=CARD, hover_color=RED, text_color=TEXT, font=self.font_small, command=lambda number=rule["number"]: self.delete_firewall_rule(number)).pack(side="right", padx=12)
        self.set_text(self.firewall_output, data.get("raw", ""))

    def _firewall_write(self, label: str, worker: Callable[[], dict[str, Any]], message: str, *, danger: bool = False) -> None:
        if not self.confirm(label, message, danger=danger):
            return

        def task() -> dict[str, Any]:
            backup = self.firewall.backup()
            result = worker()
            if result.get("returncode") != 0:
                raise FirewallError(result.get("stderr") or result.get("stdout") or f"{label} failed")
            status = self.firewall.status()
            return {"backup": backup, "result": result, "status": status}

        self.run_async(label, task, self.show_firewall_write)

    def show_firewall_write(self, data: dict[str, Any]) -> None:
        try:
            storage.record_alert("firewall", "MEDIUM", "Firewall configuration changed", f"Backup: {data['backup']}", "local-system")
            notifications.notify_new_alerts()
        except Exception:
            pass
        self.show_firewall_status(data["status"])
        output = f"Backup saved: {data['backup']}\n\n{data['result'].get('stdout', '')}{data['result'].get('stderr', '')}"
        self.set_text(self.firewall_output, output)

    def firewall_power(self, action: str) -> None:
        messages = {
            "enable": "Enable UFW? This may affect existing connections. A backup will be saved first.",
            "disable": "Disable UFW? This removes host firewall protection. A backup will be saved first.",
            "reload": "Reload UFW rules?",
            "reset": "Reset UFW? This disables the firewall and clears rules. A backup will be saved first.",
        }
        warning = ssh_lockout_warning(self.firewall_status) if action == "enable" else None
        message = messages[action] + (f"\n\nWARNING: {warning}" if warning else "")
        worker = getattr(self.firewall, action)
        self._firewall_write(f"Firewall {action}", worker, message, danger=action in {"disable", "reset"})

    def apply_firewall_policies(self) -> None:
        incoming = self.firewall_incoming.get()
        outgoing = self.firewall_outgoing.get()

        def worker() -> dict[str, Any]:
            first = self.firewall.set_default(incoming, "incoming")
            if first["returncode"] != 0:
                return first
            return self.firewall.set_default(outgoing, "outgoing")

        self._firewall_write("Apply firewall policies", worker, f"Set default incoming={incoming}, outgoing={outgoing}? A backup will be saved first.", danger=True)

    def apply_firewall_logging(self) -> None:
        level = self.firewall_logging.get()
        self._firewall_write("Apply firewall logging", lambda: self.firewall.set_logging(level), f"Set UFW logging to {level}?")

    def add_firewall_rule(self) -> None:
        try:
            arguments = build_rule_args(
                self.firewall_action.get(),
                port=self.firewall_port.get().strip(),
                protocol=self.firewall_protocol.get(),
                direction=self.firewall_direction.get(),
                source=self.firewall_source.get().strip(),
                destination=self.firewall_destination.get().strip(),
                interface=self.firewall_interface.get().strip(),
            )
        except FirewallError as exc:
            ctk.CTkMessagebox(title="Firewall rule", message=str(exc), icon="warning")
            return
        self._firewall_write("Add firewall rule", lambda: self.firewall.add_rule(arguments), f"Run: ufw {' '.join(arguments)} ? A backup will be saved first.")

    def delete_firewall_rule(self, number: int) -> None:
        self._firewall_write("Delete firewall rule", lambda: self.firewall.delete_rule(number), f"Delete UFW rule #{number}? A backup will be saved first.", danger=True)

    def _build_history(self) -> None:
        page = self.new_page("history")
        self.page_header(page, self.tr("history"), "Review stored scan results and export details.")
        controls = self.card(page)
        controls.pack(fill="x", pady=(0, 12))
        row = ctk.CTkFrame(controls, fg_color="transparent")
        row.pack(fill="x", padx=18, pady=16)
        ctk.CTkLabel(row, text="Tool", font=self.font_small, text_color=MUTED).pack(side="left")
        self.history_filter = ctk.CTkOptionMenu(row, values=["all", "vulnerability", "password", "network", "fim"], width=150, fg_color=CARD2, button_color=BORDER, button_hover_color=ACCENT, text_color=TEXT)
        self.history_filter.pack(side="left", padx=8)
        self.button(row, "Refresh", self.refresh_history, accent=True, width=110).pack(side="left", padx=8)
        result = self.card(page, "Stored scans")
        result.pack(fill="both", expand=True)
        self.history_rows = self.scroll(result)
        self.history_rows.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        self.history_details = self.textbox(result, height=160)
        self.history_details.pack(fill="x", padx=16, pady=(0, 16))

    def refresh_history(self) -> None:
        if not hasattr(self, "history_rows"):
            return
        tool = self.history_filter.get()
        scans = storage.list_scans(None if tool == "all" else tool)
        self.clear(self.history_rows)
        if not scans:
            ctk.CTkLabel(self.history_rows, text="No stored scans yet.", font=self.font_body, text_color=MUTED).pack(anchor="w", padx=8, pady=8)
        for scan in scans:
            row = ctk.CTkFrame(self.history_rows, corner_radius=12, fg_color=CARD2, border_width=1, border_color=BORDER)
            row.pack(fill="x", padx=4, pady=3)
            ctk.CTkLabel(row, text=f"#{scan['id']}", font=self.font_mono, text_color=ACCENT, width=50).pack(side="left", padx=(12, 6), pady=10)
            ctk.CTkLabel(row, text=scan["timestamp"], font=self.font_small, text_color=MUTED, width=180).pack(side="left", padx=6)
            ctk.CTkLabel(row, text=scan["tool"], font=self.font_small, text_color=TEXT, width=110).pack(side="left", padx=6)
            ctk.CTkLabel(row, text=scan["target"], font=self.font_small, text_color=TEXT, anchor="w").pack(side="left", fill="x", expand=True, padx=6)
            ctk.CTkButton(row, text="View", width=70, height=28, corner_radius=10, fg_color=CARD, hover_color=BORDER, text_color=TEXT, font=self.font_small, command=lambda sid=scan["id"]: self.view_history(sid)).pack(side="right", padx=6)
            ctk.CTkButton(row, text="Delete", width=76, height=28, corner_radius=10, fg_color=CARD, hover_color=RED, text_color=TEXT, font=self.font_small, command=lambda sid=scan["id"]: self.delete_history(sid)).pack(side="right", padx=(0, 12))

    def view_history(self, scan_id: int) -> None:
        scan = storage.get_scan(scan_id)
        if scan:
            self.set_text(self.history_details, json.dumps(json.loads(scan["result"]), indent=2))

    def delete_history(self, scan_id: int) -> None:
        if self.confirm("Delete scan", f"Delete stored scan #{scan_id}?", danger=True):
            storage.delete_scan(scan_id)
            self.refresh_history()

    def _build_schedules(self) -> None:
        page = self.new_page("schedules")
        self.page_header(page, self.tr("schedules"), "Run recurring scans while the GUI is open, or install a user timer for headless runs.")
        add = self.card(page, "Add schedule")
        add.pack(fill="x", pady=(0, 12))
        form = ctk.CTkFrame(add, fg_color="transparent")
        form.pack(fill="x", padx=18, pady=(0, 16))
        self.schedule_name = self.entry(form, "Name", width=180)
        self.schedule_name.grid(row=0, column=0, padx=(0, 8), pady=6)
        self.schedule_kind = ctk.CTkOptionMenu(form, values=list(scheduler.SCHEDULE_KINDS), width=230, fg_color=CARD2, button_color=BORDER, button_hover_color=ACCENT, text_color=TEXT)
        self.schedule_kind.grid(row=0, column=1, padx=8, pady=6)
        self.schedule_target = self.entry(form, "Target / path / database", width=260)
        self.schedule_target.grid(row=1, column=0, padx=(0, 8), pady=6)
        self.schedule_interval = self.entry(form, "Minutes", width=100)
        self.schedule_interval.insert(0, "60")
        self.schedule_interval.grid(row=1, column=1, padx=8, pady=6, sticky="w")
        self.button(form, "Add schedule", self.add_schedule, accent=True, width=140).grid(row=1, column=2, padx=(12, 0), pady=6, sticky="w")
        timer = self.card(page)
        timer.pack(fill="x", pady=(0, 12))
        timer_row = ctk.CTkFrame(timer, fg_color="transparent")
        timer_row.pack(fill="x", padx=18, pady=16)
        self.timer_status_label = ctk.CTkLabel(timer_row, text=f"User timer: {scheduler.timer_status()}", font=self.font_small, text_color=MUTED)
        self.timer_status_label.pack(side="left")
        self.button(timer_row, "Install user timer", self.install_user_timer, width=170).pack(side="right", padx=8)
        self.button(timer_row, "Remove timer", self.remove_user_timer, width=140).pack(side="right")
        result = self.card(page, "Schedules")
        result.pack(fill="both", expand=True)
        self.schedule_rows = self.scroll(result)
        self.schedule_rows.pack(fill="both", expand=True, padx=12, pady=12)

    def refresh_schedules(self) -> None:
        if not hasattr(self, "schedule_rows"):
            return
        schedules = storage.list_schedules()
        self.clear(self.schedule_rows)
        if not schedules:
            ctk.CTkLabel(self.schedule_rows, text="No schedules yet.", font=self.font_body, text_color=MUTED).pack(anchor="w", padx=8, pady=8)
        for item in schedules:
            row = ctk.CTkFrame(self.schedule_rows, corner_radius=12, fg_color=CARD2, border_width=1, border_color=BORDER)
            row.pack(fill="x", padx=4, pady=3)
            ctk.CTkLabel(row, text=item["name"], font=ctk.CTkFont(size=13, weight="bold"), text_color=TEXT, width=160, anchor="w").pack(side="left", padx=(12, 6), pady=10)
            ctk.CTkLabel(row, text=item["kind"], font=self.font_small, text_color=ACCENT, width=180, anchor="w").pack(side="left", padx=6)
            ctk.CTkLabel(row, text=item["target"] or "—", font=self.font_small, text_color=MUTED, anchor="w").pack(side="left", fill="x", expand=True, padx=6)
            ctk.CTkLabel(row, text=f"every {item['interval_minutes']}m", font=self.font_small, text_color=MUTED, width=90).pack(side="left", padx=6)
            enabled = tk.BooleanVar(value=bool(item["enabled"]))
            ctk.CTkSwitch(row, text="", variable=enabled, width=40, fg_color=CARD, progress_color=ACCENT, button_color=ACCENT, command=lambda sid=item["id"], var=enabled: storage.set_schedule_enabled(sid, var.get())).pack(side="left", padx=6)
            ctk.CTkButton(row, text="Run now", width=86, height=28, corner_radius=10, fg_color=CARD, hover_color=BORDER, text_color=TEXT, font=self.font_small, command=lambda schedule=item: self.run_schedule_now(schedule)).pack(side="right", padx=6)
            ctk.CTkButton(row, text="Delete", width=76, height=28, corner_radius=10, fg_color=CARD, hover_color=RED, text_color=TEXT, font=self.font_small, command=lambda sid=item["id"]: self.delete_schedule(sid)).pack(side="right", padx=(0, 12))

    def add_schedule(self) -> None:
        name = self.schedule_name.get().strip() or self.schedule_kind.get()
        try:
            interval = int(self.schedule_interval.get())
            storage.add_schedule(name, self.schedule_kind.get(), self.schedule_target.get().strip(), interval)
        except (ValueError, Exception) as exc:
            ctk.CTkMessagebox(title="Schedule", message=str(exc), icon="warning")
            return
        self.refresh_schedules()

    def delete_schedule(self, schedule_id: int) -> None:
        if self.confirm("Delete schedule", f"Delete schedule #{schedule_id}?", danger=True):
            storage.delete_schedule(schedule_id)
            self.refresh_schedules()

    def run_schedule_now(self, schedule: dict[str, Any]) -> None:
        def worker() -> dict[str, Any]:
            result = scheduler.execute_schedule(schedule)
            storage.mark_schedule_run(schedule["id"], int(schedule["interval_minutes"]))
            return result

        self.run_async(f"Schedule {schedule['name']}", worker, lambda _result: self.queue.put(("refresh", None)))

    def install_user_timer(self) -> None:
        if not self.confirm("Install user timer", "Install a systemd user timer to run due schedules every 5 minutes, even when the GUI is closed?"):
            return
        self.run_async("Install user timer", scheduler.install_timer, lambda _result: self.timer_status_label.configure(text=f"User timer: {scheduler.timer_status()}"))

    def remove_user_timer(self) -> None:
        if not self.confirm("Remove user timer", "Remove the headless scheduled-scan timer?", danger=True):
            return
        self.run_async("Remove user timer", scheduler.remove_timer, lambda _result: self.timer_status_label.configure(text=f"User timer: {scheduler.timer_status()}"))

    def _build_settings(self) -> None:
        page = self.new_page("settings")
        self.page_header(page, self.tr("settings"), "Configure alerts, retention, tool paths, and appearance.")
        card = self.card(page, "Preferences")
        card.pack(fill="x", pady=(0, 12))
        form = ctk.CTkFrame(card, fg_color="transparent")
        form.pack(fill="x", padx=18, pady=(0, 18))
        form.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(form, text="Alert threshold", font=self.font_small, text_color=MUTED).grid(row=0, column=0, sticky="w", pady=6)
        self.setting_threshold = ctk.CTkOptionMenu(form, values=["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"], width=160, fg_color=CARD2, button_color=BORDER, button_hover_color=ACCENT, text_color=TEXT)
        self.setting_threshold.set(self.settings.get("alert_threshold", "HIGH"))
        self.setting_threshold.grid(row=0, column=1, sticky="w", padx=(14, 0), pady=6)
        ctk.CTkLabel(form, text="Retention days", font=self.font_small, text_color=MUTED).grid(row=1, column=0, sticky="w", pady=6)
        self.setting_retention = self.entry(form, "30", width=120)
        self.setting_retention.insert(0, self.settings.get("retention_days", "30"))
        self.setting_retention.grid(row=1, column=1, sticky="w", padx=(14, 0), pady=6)
        ctk.CTkLabel(form, text="Projects root", font=self.font_small, text_color=MUTED).grid(row=2, column=0, sticky="w", pady=6)
        self.setting_projects_root = self.entry(form, "/home/user/Projects")
        self.setting_projects_root.insert(0, self.settings.get("projects_root", ""))
        self.setting_projects_root.grid(row=2, column=1, sticky="ew", padx=(14, 0), pady=6)
        ctk.CTkLabel(form, text="Appearance", font=self.font_small, text_color=MUTED).grid(row=3, column=0, sticky="w", pady=6)
        self.setting_appearance = ctk.CTkOptionMenu(form, values=["dark", "light", "system"], width=160, fg_color=CARD2, button_color=BORDER, button_hover_color=ACCENT, text_color=TEXT)
        self.setting_appearance.set(self.settings.get("appearance", "dark"))
        self.setting_appearance.grid(row=3, column=1, sticky="w", padx=(14, 0), pady=6)
        ctk.CTkLabel(form, text="UI scaling", font=self.font_small, text_color=MUTED).grid(row=4, column=0, sticky="w", pady=6)
        self.setting_scaling = ctk.CTkOptionMenu(form, values=["0.8", "0.9", "1.0", "1.1", "1.2"], width=160, fg_color=CARD2, button_color=BORDER, button_hover_color=ACCENT, text_color=TEXT)
        self.setting_scaling.set(self.settings.get("scaling", "1.0"))
        self.setting_scaling.grid(row=4, column=1, sticky="w", padx=(14, 0), pady=6)
        ctk.CTkLabel(form, text="Desktop notifications", font=self.font_small, text_color=MUTED).grid(row=5, column=0, sticky="w", pady=6)
        self.setting_notifications = tk.BooleanVar(value=self.settings.get("notifications_enabled", "1") == "1")
        self.switch(form, "Notify on new alerts", self.setting_notifications).grid(row=5, column=1, sticky="w", padx=(14, 0), pady=6)
        buttons = ctk.CTkFrame(form, fg_color="transparent")
        buttons.grid(row=6, column=0, columnspan=2, sticky="w", pady=12)
        self.button(buttons, "Save settings", self.save_settings, accent=True, width=150).pack(side="left", padx=(0, 8))
        self.button(buttons, "Reset defaults", self.reset_settings, width=150).pack(side="left", padx=8)
        data = self.card(page, "Data")
        data.pack(fill="x")
        ctk.CTkLabel(data, text=f"Database: {storage.default_db_path()}", font=self.font_small, text_color=MUTED).pack(anchor="w", padx=18, pady=(0, 16))

    def save_settings(self) -> None:
        try:
            retention = int(self.setting_retention.get())
            if retention < 1:
                raise ValueError("Retention must be at least 1 day")
            scaling = float(self.setting_scaling.get())
        except ValueError as exc:
            ctk.CTkMessagebox(title="Settings", message=str(exc), icon="warning")
            return
        values = {
            "alert_threshold": self.setting_threshold.get(),
            "retention_days": str(retention),
            "projects_root": self.setting_projects_root.get().strip(),
            "appearance": self.setting_appearance.get(),
            "scaling": str(scaling),
            "notifications_enabled": "1" if self.setting_notifications.get() else "0",
        }
        for key, value in values.items():
            storage.set_setting(key, value)
        self.settings.update(values)
        if values["projects_root"]:
            os.environ["PARROT_PROJECTS_ROOT"] = values["projects_root"]
        elif "PARROT_PROJECTS_ROOT" in os.environ:
            del os.environ["PARROT_PROJECTS_ROOT"]
        ctk.set_widget_scaling(scaling)
        self.apply_theme(values["appearance"])
        self.set_status("Settings saved")

    def reset_settings(self) -> None:
        for key, value in storage.DEFAULT_SETTINGS.items():
            storage.set_setting(key, value)
        self.settings = storage.all_settings()
        self.setting_threshold.set(self.settings["alert_threshold"])
        self.setting_retention.delete(0, "end")
        self.setting_retention.insert(0, self.settings["retention_days"])
        self.setting_projects_root.delete(0, "end")
        self.setting_appearance.set(self.settings["appearance"])
        self.setting_scaling.set(self.settings["scaling"])
        self.setting_notifications.set(self.settings.get("notifications_enabled", "1") == "1")
        ctk.set_widget_scaling(1.0)
        self.apply_theme(self.settings["appearance"])
        self.set_status("Settings reset")

    def _build_hardening(self) -> None:
        page = self.new_page("hardening")
        self.page_header(page, self.tr("hardening"), "Review recommended hardening actions. Run only what you understand and approve.")
        controls = self.card(page)
        controls.pack(fill="x", pady=(0, 12))
        row = ctk.CTkFrame(controls, fg_color="transparent")
        row.pack(fill="x", padx=18, pady=16)
        self.button(row, self.tr("refresh"), self.refresh_hardening, accent=True, width=120).pack(side="left")
        ctk.CTkLabel(row, text="Commands are suggestions; review before running.", font=self.font_small, text_color=MUTED).pack(side="left", padx=12)
        self.hardening_rows = self.scroll(page)
        self.hardening_rows.pack(fill="both", expand=True)

    def refresh_hardening(self) -> None:
        self.run_async("Hardening recommendations", hardening.collect_recommendations, self.show_hardening)

    def show_hardening(self, items: list[dict[str, Any]]) -> None:
        self.clear(self.hardening_rows)
        if not items:
            ctk.CTkLabel(self.hardening_rows, text="No recommendations detected.", font=self.font_body, text_color=GREEN).pack(anchor="w", padx=8, pady=8)
        for item in items:
            row = ctk.CTkFrame(self.hardening_rows, corner_radius=14, fg_color=CARD, border_width=1, border_color=BORDER)
            row.pack(fill="x", padx=4, pady=4)
            top = ctk.CTkFrame(row, fg_color="transparent")
            top.pack(fill="x", padx=14, pady=(12, 4))
            self.pill(top, item["severity"], item["severity"]).pack(side="left")
            ctk.CTkLabel(top, text=item["title"], font=ctk.CTkFont(size=13, weight="bold"), text_color=TEXT).pack(side="left", padx=10)
            ctk.CTkLabel(row, text=item["description"], font=self.font_small, text_color=MUTED, anchor="w").pack(fill="x", padx=14)
            command_row = ctk.CTkFrame(row, fg_color="transparent")
            command_row.pack(fill="x", padx=14, pady=(6, 12))
            ctk.CTkLabel(command_row, text=item["command"], font=self.font_mono, text_color=ACCENT, anchor="w").pack(side="left", fill="x", expand=True)
            ctk.CTkButton(command_row, text=self.tr("copy_command"), width=120, height=28, corner_radius=10, fg_color=CARD2, hover_color=BORDER, text_color=TEXT, font=self.font_small, command=lambda command=item["command"]: self.copy_text(command)).pack(side="right", padx=6)
            if item.get("action"):
                ctk.CTkButton(command_row, text=self.tr("run_action"), width=100, height=28, corner_radius=10, fg_color=ACCENT, hover_color=ACCENT_HOVER, text_color=DARK, font=self.font_small, command=lambda action=item["action"], title=item["title"]: self.run_hardening_action(action, title)).pack(side="right")

    def copy_text(self, text: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.set_status("Copied to clipboard")

    def run_hardening_action(self, action: str, title: str) -> None:
        if not self.confirm(title, f"Run hardening action: {title}?", danger=True):
            return
        self.run_async(title, lambda: hardening.apply_action(action), lambda _result: self.refresh_hardening())

    def _build_reports(self) -> None:
        page = self.new_page("reports")
        self.page_header(page, self.tr("reports"), "Generate PDF reports manually or schedule them.")
        controls = self.card(page)
        controls.pack(fill="x", pady=(0, 12))
        row = ctk.CTkFrame(controls, fg_color="transparent")
        row.pack(fill="x", padx=18, pady=16)
        self.report_dir = self.entry(row, str(reports.default_report_dir()), width=320)
        self.report_dir.insert(0, str(reports.default_report_dir()))
        self.report_dir.pack(side="left", padx=(0, 8))
        self.button(row, self.tr("generate_pdf"), self.generate_report, accent=True, width=180).pack(side="left", padx=8)
        self.button(row, self.tr("refresh"), self.refresh_reports, width=110).pack(side="left", padx=8)
        self.report_rows = self.scroll(page)
        self.report_rows.pack(fill="both", expand=True)

    def generate_report(self) -> None:
        directory = self.report_dir.get().strip() or str(reports.default_report_dir())
        path = str(Path(directory) / f"parrot-report-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.pdf")
        self.run_async("PDF report", lambda: reports.generate_pdf(path, self.lang), lambda _result: self.refresh_reports())

    def refresh_reports(self) -> None:
        directory = self.report_dir.get().strip() or str(reports.default_report_dir())
        files = reports.list_reports(directory)
        self.clear(self.report_rows)
        if not files:
            ctk.CTkLabel(self.report_rows, text="No PDF reports yet.", font=self.font_body, text_color=MUTED).pack(anchor="w", padx=8, pady=8)
        for path in files[:50]:
            row = ctk.CTkFrame(self.report_rows, corner_radius=12, fg_color=CARD, border_width=1, border_color=BORDER)
            row.pack(fill="x", padx=4, pady=3)
            ctk.CTkLabel(row, text=path.name, font=self.font_small, text_color=TEXT, anchor="w").pack(side="left", fill="x", expand=True, padx=12, pady=10)
            ctk.CTkButton(row, text="Open", width=80, height=28, corner_radius=10, fg_color=CARD2, hover_color=BORDER, text_color=TEXT, font=self.font_small, command=lambda p=str(path): self.open_file(p)).pack(side="right", padx=12)

    def open_file(self, path: str) -> None:
        import subprocess
        subprocess.Popen(["xdg-open", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _build_about(self) -> None:
        page = self.new_page("about")
        self.page_header(page, "About", "Parrot Security Suite desktop console.")
        card = self.card(page)
        card.pack(fill="both", expand=True)
        ctk.CTkLabel(card, image=self._logo_image(128), text="").pack(anchor="w", padx=20, pady=20)
        ctk.CTkLabel(card, text=f"Version {__version__}", font=self.font_card, text_color=ACCENT).pack(anchor="w", padx=20)
        lines = ["Integrated tools:"]
        for spec in TOOLS.values():
            lines.append(f"  • {spec.title}: {tool_directory(spec.key)}")
        lines.extend(["", "The GUI launches the existing CLI tools and displays their JSON reports.", "Passwords are analyzed locally and are not stored by the GUI."])
        ctk.CTkLabel(card, text="\n".join(lines), font=self.font_body, text_color=TEXT, justify="left").pack(anchor="w", padx=20, pady=16)


def main() -> int:
    root = ctk.CTk()
    _app = ParrotGUI(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
