import tkinter as tk
from tkinter import scrolledtext, messagebox
import subprocess
import threading
import time
import queue
import json
import os
import sys
from collections import deque
from pathlib import Path
from datetime import datetime
from python.risk_engine import RiskEngine
from python.event_normalizer import normalize_event
from honeypot_monitor import monitor_honeypot, decoy_paths_overlap
from soc_modules import honeypot_state_path
from honeypot_events import HoneypotEventAdapter
from sensor_watchdog import SensorWatchdog
from python.network_radar.radar_panel import RadarPanel
from python.network_radar.device_trust import DeviceTrustRegistry
from python.network_radar.radar_view import (
    RadarNode,
    apply_radar_trust,
    apply_device_intelligence,
    apply_known_devices,
    radar_node_identity,
)
from python.network_radar.known_device_memory import KnownDeviceMemory
from python.network_radar.device_intelligence import DeviceIntelligence
from python.network_radar.vendor_lookup import VendorLookup
from python.network_radar.neighbor_state import read_neighbor_states
from python.network_radar.radar_alerts import (
    RadarAlertTracker,
    apply_radar_alerts,
)
from python.network_radar.dashboard_bridge import (
    NetworkUpdate, run_network_bridge,
)
from event_activity import EventActivity
from threat_analysis_window import ThreatAnalysisWindow
class LiveSOCDashboard:
    def __init__(self, root):
        self.root = root
        self.root.title("Zero-Day Radar | Security Operations Center")
        self.root.geometry("1150x740")
        self.root.minsize(900, 600)
        self.root.configure(bg="#0f172a")

        # Application state
        self.total_events = 0
        self.high_alerts = 0
        self.risk_engine = RiskEngine()
        self.session_threat_level = "NO ALERTS"
        self.is_running = False

        self.stop_event = threading.Event()
        self.event_queue = queue.Queue()
        self.closing = False
        self.threat_analysis_window = None
        self.python_watchdog = None
        self.python_watchdog_timed_out = False
        self.python_health_state = "STARTING"
        self.session_id = 0
        self.event_activity = EventActivity()
        self.activity_rendered_second = None
        self.session_started_at = None
        self.session_elapsed_seconds = 0

        self.process = None
        self.process_lock = threading.Lock()

        self.core_thread = None
        self.honeypot_thread = None
        self.honeypot_stop_event = threading.Event()
        self.network_enabled = False
        self.network_thread = None
        self.network_stop_event = threading.Event()
        self.network_stop_event.set()
        self.network_watchdog = None
        self.network_health_state = 'OFFLINE'
        self.network_update = None
        self.network_liveness_state = 'INACTIVE'
        self.network_watchdog_timed_out = False
        self.network_dropped_events = 0
        self.network_radar_alerts = RadarAlertTracker()
        self.network_device_trust = DeviceTrustRegistry()
        self.network_device_intelligence = None
        self.honeypot_path = (
            Path.home()
            / ".local"
            / "state"
            / "zero-day-radar-python"
            / "secret_keys.env"
        )
        self.network_device_memory = KnownDeviceMemory(
            self.honeypot_path.parent / "network-known"
        )
        self.core_path = (
            Path(__file__).resolve().parent / "build" / "radar_core"
        )

        self.display_paused = False
        self.pending_logs = deque(maxlen=1000)
        self.paused_log_dropped = 0

        self._build_interface()

        if not self.network_device_memory.available:
            self.log(
                "Known-device memory unavailable.",
                "WARNING",
            )

        self.log(
            "Dashboard initialized successfully.",
            "SUCCESS"
        )

        self.root.after(100, self.process_queue)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    # --------------------------------------------------
    # UI
    # --------------------------------------------------

    def _build_interface(self):
        header = tk.Frame(
            self.root,
            bg="#1e293b",
            height=65
        )
        header.pack(fill=tk.X, padx=12, pady=12)
        header.pack_propagate(False)

        tk.Label(
            header,
            text="ZERO-DAY RADAR",
            font=("Segoe UI", 17, "bold"),
            bg="#1e293b",
            fg="#38bdf8"
        ).pack(side=tk.LEFT, padx=18, pady=12)

        tk.Label(
            header,
            text="SECURITY OPERATIONS CENTER",
            font=("Segoe UI", 9, "bold"),
            bg="#1e293b",
            fg="#94a3b8"
        ).pack(side=tk.LEFT, padx=5, pady=18)

        self.status_badge = tk.Label(
            header,
            text="● OFFLINE",
            font=("Segoe UI", 10, "bold"),
            bg="#334155",
            fg="#facc15",
            padx=12,
            pady=7
        )
        self.status_badge.pack(side=tk.RIGHT, padx=15)

        self.session_timer_label = tk.Label(
            header,
            text="SESSION 00:00:00",
            font=("Consolas", 11, "bold"),
            bg="#1e293b",
            fg="#38bdf8"
        )
        self.session_timer_label.pack(
            side=tk.RIGHT, padx=10
        )

        # KPI section
        kpi_frame = tk.Frame(
            self.root,
            bg="#0f172a"
        )
        kpi_frame.pack(fill=tk.X, padx=10, pady=5)

        self.card_events = self.create_kpi_card(
            kpi_frame,
            "TOTAL EVENTS",
            "0",
            "#38bdf8"
        )

        self.card_alerts = self.create_kpi_card(
            kpi_frame,
            "HIGH ALERTS",
            "0",
            "#ef4444"
        )

        self.card_status = self.create_kpi_card(
            kpi_frame,
            "ENGINE STATUS",
            "OFFLINE",
            "#94a3b8"
        )

        self.card_threat = self.create_kpi_card(
            kpi_frame,
            "SESSION THREAT STATUS",
            "NO ALERTS",
            "#94a3b8"
        )

        # Main body
        body = tk.Frame(
            self.root,
            bg="#0f172a"
        )
        body.pack(
            fill=tk.BOTH,
            expand=True,
            padx=12,
            pady=8
        )

        # Event stream
        log_container = tk.LabelFrame(
            body,
            text=" LIVE EVENT STREAM ",
            font=("Segoe UI", 10, "bold"),
            bg="#0f172a",
            fg="#94a3b8",
            bd=1
        )
        log_container.pack(
            side=tk.LEFT,
            fill=tk.BOTH,
            expand=True,
            padx=(0, 12)
        )

        log_toolbar = tk.Frame(
            log_container, bg="#0f172a"
        )
        log_toolbar.pack(fill=tk.X, padx=10, pady=4)

        self.event_filter = tk.StringVar(
            master=self.root, value="ALL"
        )

        tk.Label(
            log_toolbar,
            text="VIEW FILTER:",
            bg="#0f172a",
            fg="#94a3b8",
            font=("Segoe UI", 9, "bold")
        ).pack(side=tk.LEFT)

        filter_menu = tk.OptionMenu(
            log_toolbar,
            self.event_filter,
            "ALL", "INFO", "SUCCESS",
            "WARNING", "HIGH", "ERROR",
            command=self.set_event_filter
        )
        filter_menu.config(
            bg="#334155",
            fg="#f8fafc",
            activebackground="#475569",
            activeforeground="#ffffff",
            relief=tk.FLAT,
            highlightthickness=0,
            width=9,
            cursor="hand2"
        )
        filter_menu.pack(side=tk.LEFT, padx=6)

        self.auto_scroll = tk.BooleanVar(
            master=self.root, value=True
        )

        tk.Checkbutton(
            log_toolbar,
            text="AUTO SCROLL",
            variable=self.auto_scroll,
            bg="#0f172a",
            fg="#94a3b8",
            selectcolor="#1e293b",
            activebackground="#0f172a",
            activeforeground="#38bdf8",
            font=("Segoe UI", 9, "bold")
        ).pack(side=tk.RIGHT)

        self.btn_pause_display = tk.Button(
            log_toolbar,
            text="PAUSE DISPLAY",
            command=self.toggle_log_display,
            bg="#334155",
            fg="#f8fafc",
            relief=tk.FLAT,
            cursor="hand2",
            font=("Segoe UI", 9, "bold")
        )
        self.btn_pause_display.pack(side=tk.LEFT, padx=6)

        self.display_status = tk.Label(
            log_container,
            text="DISPLAY LIVE",
            bg="#0f172a",
            fg="#34d399",
            font=("Consolas", 9, "bold")
        )
        self.display_status.pack(anchor="w", padx=10)

        # Network sensor controls
        network_strip = tk.Frame(log_container, bg="#1e293b")
        network_strip.pack(fill=tk.X, padx=8, pady=(3, 0))

        self.network_enabled_var = tk.BooleanVar(
            master=self.root, value=self.network_enabled
        )

        self.network_toggle = tk.Checkbutton(
            network_strip,
            text="NETWORK RADAR",
            variable=self.network_enabled_var,
            command=self.toggle_network_sensor,
            bg="#1e293b",
            fg="#38bdf8",
            activebackground="#1e293b",
            activeforeground="#38bdf8",
            selectcolor="#0f172a",
            font=("Segoe UI", 9, "bold"),
        )
        self.network_toggle.pack(side=tk.LEFT, padx=5)

        self.network_status_label = tk.Label(
            network_strip,
            text="OFFLINE | N: -- | R: --",
            bg="#1e293b",
            fg="#94a3b8",
            font=("Consolas", 9, "bold"),
        )
        self.network_status_label.pack(side=tk.LEFT, padx=5)

        self.btn_radar_view = tk.Button(
            network_strip,
            text="RADAR VIEW",
            command=self.toggle_radar_view,
            bg="#155e75",
            fg="#f8fafc",
            relief=tk.FLAT,
            cursor="hand2",
            font=("Segoe UI", 9, "bold"),
        )
        self.btn_radar_view.pack(side=tk.RIGHT, padx=5)

        activity_frame = tk.Frame(
            log_container, bg="#1e293b"
        )
        activity_frame.pack(
            fill=tk.X, padx=8, pady=(4, 0)
        )

        self.activity_summary = tk.Label(
            activity_frame,
            text="EVENTS / 60s: 0 | LAST EVENT: --",
            font=("Consolas", 9, "bold"),
            bg="#1e293b",
            fg="#38bdf8",
            anchor="w"
        )
        self.activity_summary.pack(
            fill=tk.X, padx=8, pady=(4, 0)
        )

        self.activity_canvas = tk.Canvas(
            activity_frame,
            height=46,
            bg="#1e293b",
            highlightthickness=0
        )
        self.activity_canvas.pack(
            fill=tk.X, padx=8, pady=(0, 4)
        )

        self.activity_canvas.bind(
            "<Configure>",
            lambda event: self.render_event_activity(
                force=True
            )
        )

        self.log_area = scrolledtext.ScrolledText(
            log_container,
            wrap=tk.WORD,
            font=("Consolas", 10),
            bg="#020617",
            fg="#cbd5e1",
            insertbackground="white",
            bd=0,
            padx=10,
            pady=10
        )
        self.log_area.pack(
            fill=tk.BOTH,
            expand=True,
            padx=8,
            pady=8
        )

        self.log_container = log_container
        self.log_toolbar = log_toolbar
        self.network_strip = network_strip
        self.activity_frame = activity_frame
        self.radar_visible = False
        self.radar_panel = RadarPanel(
            log_container, on_trust_action=self.handle_radar_trust_action
        )

        self.log_area.tag_config(
            "INFO",
            foreground="#cbd5e1"
        )
        self.log_area.tag_config(
            "SUCCESS",
            foreground="#34d399"
        )
        self.log_area.tag_config(
            "WARNING",
            foreground="#facc15"
        )
        self.log_area.tag_config(
            "HIGH",
            foreground="#f87171"
        )
        self.log_area.tag_config(
            "ERROR",
            foreground="#fb7185"
        )

        # Control panel
        controls = tk.Frame(
            body,
            width=230,
            bg="#1e293b"
        )
        controls.pack(
            side=tk.RIGHT,
            fill=tk.Y,
            before=log_container
        )
        controls.pack_propagate(False)

        tk.Label(
            controls,
            text="CONTROL CENTER",
            font=("Segoe UI", 12, "bold"),
            bg="#1e293b",
            fg="#f8fafc"
        ).pack(pady=3)

        button_style = {
            "font": ("Segoe UI", 10, "bold"),
            "relief": tk.FLAT,
            "cursor": "hand2",
            "pady": 2
        }

        self.btn_start = tk.Button(
            controls,
            text="▶ START MONITORING",
            bg="#059669",
            fg="white",
            command=self.start_monitoring,
            **button_style
        )
        self.btn_start.pack(
            fill=tk.X,
            padx=15,
            pady=1
        )

        self.btn_stop = tk.Button(
            controls,
            text="■ STOP MONITORING",
            bg="#475569",
            fg="white",
            state=tk.DISABLED,
            command=self.stop_monitoring,
            **button_style
        )
        self.btn_stop.pack(
            fill=tk.X,
            padx=15,
            pady=1
        )

        self.btn_clear = tk.Button(
            controls,
            text="CLEAR LOGS",
            bg="#334155",
            fg="white",
            command=self.clear_logs,
            **button_style
        )
        self.btn_clear.pack(
            fill=tk.X,
            padx=15,
            pady=1
        )

        self.btn_threat_analysis = tk.Button(
            controls,
            text="THREAT ANALYSIS",
            bg="#155e75",
            fg="white",
            command=self.open_threat_analysis,
            **button_style
        )
        self.btn_threat_analysis.pack(
            fill=tk.X,
            padx=15,
            pady=1
        )

        # System information
        tk.Label(
            controls,
            text="SYSTEM INFORMATION",
            font=("Segoe UI", 10, "bold"),
            bg="#1e293b",
            fg="#38bdf8"
        ).pack(pady=(4, 2))

        self.system_info = tk.Label(
            controls,
            text=f"Python: {sys.version_info.major}."
                 f"{sys.version_info.minor}\n"
                 f"Platform: {sys.platform}",
            font=("Consolas", 9),
            bg="#1e293b",
            fg="#94a3b8",
            justify=tk.LEFT
        )
        self.system_info.pack(padx=15, anchor="w")

        self.python_liveness_status = tk.Label(controls, text="PYTHON LIVENESS\nINACTIVE", font=("Consolas", 10, "bold"), bg="#1e293b", fg="#94a3b8", justify=tk.LEFT)
        self.python_liveness_status.pack(padx=15, pady=(1, 0), anchor="w")

        self.python_readiness_status = tk.Label(controls, text="PYTHON READINESS\nOFFLINE", font=("Consolas", 10, "bold"), bg="#1e293b", fg="#94a3b8", justify=tk.LEFT)
        self.python_readiness_status.pack(padx=15, pady=(1, 0), anchor="w")

        self.python_sensor_status = tk.Label(
            controls,
            text="PYTHON SENSOR\nINACTIVE",
            font=("Consolas", 10, "bold"),
            bg="#1e293b",
            fg="#94a3b8",
            justify=tk.LEFT,
            wraplength=190
        )
        self.python_sensor_status.pack(
            padx=15, pady=2, anchor="w"
        )

        # Footer
        footer = tk.Label(
            self.root,
            text="ZERO-DAY RADAR | DEFENSIVE MONITORING SYSTEM",
            font=("Segoe UI", 8),
            bg="#0f172a",
            fg="#64748b"
        )
        footer.pack(
            side=tk.BOTTOM,
            fill=tk.X,
            before=body,
            pady=5
        )

    # --------------------------------------------------
    # KPI cards
    # --------------------------------------------------

    def create_kpi_card(
        self,
        parent,
        title,
        initial_value,
        color
    ):
        card = tk.Frame(
            parent,
            bg="#1e293b",
            bd=1,
            relief=tk.SOLID,
            padx=15,
            pady=12
        )
        card.pack(
            side=tk.LEFT,
            fill=tk.X,
            expand=True,
            padx=5
        )

        tk.Label(
            card,
            text=title,
            font=("Segoe UI", 9, "bold"),
            bg="#1e293b",
            fg="#94a3b8"
        ).pack(anchor="w")

        value = tk.Label(
            card,
            text=initial_value,
            font=("Segoe UI", 19, "bold"),
            bg="#1e293b",
            fg=color
        )
        value.pack(anchor="w", pady=(5, 0))

        return value

    def render_threat_status(self):
        colors = {
            "NO ALERTS": "#94a3b8",
            "LOW": "#38bdf8",
            "MEDIUM": "#facc15",
            "HIGH": "#fb923c",
            "CRITICAL": "#ef4444"
        }
        self.card_threat.config(
            text=self.session_threat_level,
            fg=colors[self.session_threat_level]
        )

    def render_event_activity(self, force=False):
        now = time.monotonic()
        second = int(now)

        if (
            not force
            and second == self.activity_rendered_second
        ):
            return

        self.activity_rendered_second = second

        counts, total, age = self.event_activity.snapshot(now)
        peak = max(counts, default=0)
        scale = max(1, peak)

        last_event = (
            "--" if age is None else f"{age}s ago"
        )

        self.activity_summary.config(
            text=(
                f"EVENTS / 60s: {total} | "
                f"LAST EVENT: {last_event} | "
                f"PEAK/s: {peak}"
            )
        )

        canvas = self.activity_canvas
        width = canvas.winfo_width()

        canvas.delete("activity")

        if width <= 4:
            return

        baseline = 32
        step = (width - 4) / len(counts)

        canvas.create_line(
            2, baseline, width - 2, baseline,
            fill="#475569",
            tags="activity"
        )

        for index, count in enumerate(counts):
            if count == 0:
                continue

            x = 2 + index * step
            height = max(1, count * 28 / scale)

            canvas.create_rectangle(
                x,
                baseline - height,
                x + step * 0.78,
                baseline,
                fill="#38bdf8",
                outline="",
                tags="activity"
            )

        canvas.create_text(
            2, 40,
            text="-59s",
            anchor="w",
            fill="#94a3b8",
            font=("Consolas", 8),
            tags="activity"
        )

        canvas.create_text(
            width - 2, 40,
            text="NOW",
            anchor="e",
            fill="#94a3b8",
            font=("Consolas", 8),
            tags="activity"
        )

    def reset_session_timer(self):
        self.session_started_at = None
        self.session_elapsed_seconds = 0
        self.session_timer_label.config(
            text="SESSION 00:00:00"
        )

    def start_session_timer(self):
        if self.session_started_at is None:
            self.session_started_at = time.monotonic()

    def update_session_timer(self):
        if self.session_started_at is None:
            return

        elapsed = max(
            0, int(time.monotonic() - self.session_started_at)
        )

        if elapsed == self.session_elapsed_seconds:
            return

        self.session_elapsed_seconds = elapsed

        hours, remainder = divmod(elapsed, 3600)
        minutes, seconds = divmod(remainder, 60)

        self.session_timer_label.config(
            text=f"SESSION {hours:02d}:{minutes:02d}:{seconds:02d}"
        )

    def stop_session_timer(self):
        self.update_session_timer()
        self.session_started_at = None

    def update_kpi(self):
        self.card_events.config(
            text=str(self.total_events)
        )
        self.card_alerts.config(
            text=str(self.high_alerts)
        )

    # --------------------------------------------------
    # Logging
    # --------------------------------------------------

    def log(self, message, level="INFO"):
        timestamp = datetime.now().strftime(
            "%H:%M:%S"
        )

        prefixes = {
            "INFO": "[INFO]",
            "SUCCESS": "[SUCCESS]",
            "WARNING": "[WARNING]",
            "HIGH": "[HIGH ALERT]",
            "ERROR": "[ERROR]"
        }

        if level not in prefixes:
            level = "INFO"

        prefix = prefixes[level]

        entry = (
            f"{timestamp} {prefix} {message}\n",
            level
        )

        if self.display_paused:
            if len(self.pending_logs) == self.pending_logs.maxlen:
                self.paused_log_dropped += 1

            self.pending_logs.append(entry)
            self.update_display_status()
            return

        self.append_log_entries([entry])

    def append_log_entries(self, entries):
        if not entries:
            return

        parts = [
            part for entry in entries for part in entry
        ]

        self.log_area.insert(tk.END, *parts)

        if self.auto_scroll.get():
            self.log_area.see(tk.END)

        # Keep the log widget bounded in size.
        line_count = int(
            self.log_area.index("end-1c").split(".")[0]
        )

        if line_count > 5000:
            trim = max(1000, line_count - 5000 + 1)
            self.log_area.delete("1.0", f"{trim}.0")

    def update_display_status(self):
        if self.display_paused:
            self.display_status.config(
                text=(
                    f"DISPLAY PAUSED | "
                    f"{len(self.pending_logs)} pending | "
                    f"{self.paused_log_dropped} dropped"
                ),
                fg="#facc15"
            )
        else:
            self.display_status.config(
                text="DISPLAY LIVE",
                fg="#34d399"
            )

    def toggle_log_display(self):
        self.display_paused = not self.display_paused

        if self.display_paused:
            self.btn_pause_display.config(
                text="RESUME DISPLAY",
                bg="#92400e"
            )
            self.update_display_status()
            return

        entries = list(self.pending_logs)
        dropped = self.paused_log_dropped

        self.pending_logs.clear()
        self.paused_log_dropped = 0

        self.btn_pause_display.config(
            text="PAUSE DISPLAY",
            bg="#334155"
        )

        self.append_log_entries(entries)
        self.update_display_status()

        if dropped:
            self.log(
                f"Display buffer overflow: "
                f"{dropped} old messages dropped.",
                "WARNING"
            )
            self.display_status.config(
                text=f"DISPLAY LIVE | {dropped} dropped",
                fg="#facc15"
            )

    def set_event_filter(self, selected):
        levels = (
            "INFO", "SUCCESS", "WARNING",
            "HIGH", "ERROR"
        )

        if selected not in ("ALL", *levels):
            return

        for level in levels:
            self.log_area.tag_config(
                level,
                elide=(
                    selected != "ALL"
                    and selected != level
                )
            )

        if self.auto_scroll.get():
            self.log_area.see(tk.END)

    def clear_logs(self):
        self.pending_logs.clear()
        self.paused_log_dropped = 0
        self.update_display_status()
        self.log_area.delete("1.0", tk.END)
        self.log("Event log cleared.", "SUCCESS")

    # --------------------------------------------------
    # Process management
    # --------------------------------------------------
    def get_core_decoy_path(self):
        root = Path(__file__).resolve().parent

        result = subprocess.run(
            [str(self.core_path), "--print-decoy-path"],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=True,
            timeout=5
        )

        path = result.stdout.removesuffix("\n")

        if not path or "\n" in path or "\r" in path:
            raise ValueError("Invalid core decoy path")

        return root / path

    def get_core_trust_state(self):
        result = subprocess.run(
            [str(self.core_path), "--print-decoy-trust-state"],
            cwd=str(Path(__file__).resolve().parent),
            capture_output=True,
            text=True,
            check=True,
            timeout=5
        )
        path = result.stdout.removesuffix("\n")
        if not path:
            return None
        if "\n" in path or "\r" in path or not Path(path).is_absolute():
            raise ValueError("Invalid core trust state path")
        return Path(path)

    def start_monitoring(self):
        if getattr(self, "closing", False):
            return

        if self.is_running:
            return
        with self.process_lock:
            previous = self.process

        if previous is not None and previous.poll() is None:
            self.log(
                "Previous engine is still running.",
                "ERROR"
            )
            return
        for worker in (
            self.core_thread,
            self.honeypot_thread,
            getattr(self, 'network_thread', None)
        ):
            if worker is not None and worker.is_alive():
                self.log(
                    "Previous monitoring thread is still active.",
                    "ERROR"
                )
                return
        if not self.core_path.is_file():
            self.log(
                f"Core executable not found: {self.core_path}",
                "ERROR"
            )
            return

        if not os.access(self.core_path, os.X_OK):
            self.log(
                "Core executable is not executable. "
                "Check its permissions.",
                "ERROR"
            )
            return
        try:
            core_decoy = self.get_core_decoy_path()
            core_state = self.get_core_trust_state()

            python_decoy = os.path.abspath(self.honeypot_path)
            python_state = honeypot_state_path(python_decoy)

            if (
                decoy_paths_overlap(python_decoy, core_decoy)
                or decoy_paths_overlap(python_state, core_decoy)
                or decoy_paths_overlap(python_decoy, python_state)
                or (core_state is not None and (
                    decoy_paths_overlap(core_state, core_decoy)
                    or decoy_paths_overlap(core_state, python_decoy)
                    or decoy_paths_overlap(core_state, python_state)
                ))
            ):
                self.log(
                    "Honeypot paths overlap.",
                    "ERROR"
                )
                return

        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            self.log(
                "Unable to validate honeypot paths.",
                "ERROR"
            )
            return
        self.session_id += 1
        self.reset_session_timer()
        self.event_activity.reset()
        self.activity_rendered_second = None
        session_id = self.session_id
        self.stop_event.clear()
        self.honeypot_stop_event.clear()
        if getattr(self, 'network_enabled', False):
            self.network_stop_event.clear()
            self.network_watchdog = SensorWatchdog(time.monotonic())
            self.network_watchdog_timed_out = False
            self.network_health_state = 'STARTING'
            self.network_liveness_state = 'WAITING'
            self.network_update = None
            self.network_dropped_events = 0
            self.network_device_trust = DeviceTrustRegistry()
            self.network_device_intelligence = DeviceIntelligence(VendorLookup())
            tracker = getattr(self, "network_radar_alerts", None)
            if tracker is not None:
                tracker.clear()
        self.risk_engine = RiskEngine()
        self.session_threat_level = "NO ALERTS"
        self.render_threat_status()
        self.is_running = True
        self.python_watchdog = SensorWatchdog(
            time.monotonic()
        )
        self.python_watchdog_timed_out = False
        self.python_health_state = "STARTING"
        self.python_sensor_status.config(
            text="PYTHON SENSOR\nSTARTING",
            fg="#facc15"
        )

        self.btn_start.config(
            state=tk.DISABLED,
            bg="#334155"
        )

        self.btn_stop.config(
            state=tk.NORMAL,
            bg="#dc2626"
        )

        self.status_badge.config(
            text="● STARTING",
            bg="#854d0e",
            fg="#fef08a"
        )

        self.card_status.config(
            text="STARTING",
            fg="#facc15"
        )

        self.log(
            "Starting C++ monitoring engine...",
            "SUCCESS"
        )
        self.core_thread = threading.Thread(
            target=self.run_core,
            args=(core_decoy, self.honeypot_path, session_id),
            daemon=True
        )
        self.core_thread.start()

    def run_honeypot(self, path, stop_event, session_id=None):
        if session_id is None:
            session_id = self.session_id

        def emit(event):
            self.event_queue.put(
                (session_id, "output", json.dumps(event))
            )

        def on_ready(status):
            if not stop_event.is_set():
                self.event_queue.put(
                    (session_id, "python_ready", status)
                )

        def on_health(state):
            if not stop_event.is_set():
                self.event_queue.put(
                    (session_id, "python_health", state)
                )

        def on_heartbeat():
            if not stop_event.is_set():
                self.event_queue.put(
                    (
                        session_id,
                        "python_heartbeat",
                        time.monotonic()
                    )
                )

        try:
            monitor_honeypot(
                path, stop_event, emit,
                on_ready=on_ready,
                on_health=on_health,
                on_heartbeat=on_heartbeat
            )

        except Exception:
            if not stop_event.is_set():
                emit({
                    "source": "python_honeypot",
                    "event": "monitor_error",
                    "level": "MEDIUM",
                    "detail": os.path.abspath(path),
                    "rule": "honeypot_integrity"
                })
                on_health("ERROR")

    def run_core(self, decoy_path=None, honeypot_path=None, session_id=None):
        if session_id is None:
            session_id = self.session_id

        process = None
        sensor_thread = None
        network_thread = None

        try:
            command = [str(self.core_path)]

            if decoy_path is not None:
                command.append(str(decoy_path))

            process = subprocess.Popen(
                command,
                cwd=str(Path(__file__).resolve().parent),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1
            )

            with self.process_lock:
                self.process = process

            self.event_queue.put(
                (session_id, "status", "RUNNING")
            )

            # If stop was requested before the process
            # finished starting, terminate it immediately.
            if self.stop_event.is_set():
                process.terminate()

            elif honeypot_path is not None and not self.honeypot_stop_event.is_set():
                self.honeypot_thread = threading.Thread(
                    target=self.run_honeypot,
                    args=(
                        honeypot_path,
                        self.honeypot_stop_event,
                        session_id
                    ),
                    daemon=True
                )
                self.honeypot_thread.start()
                sensor_thread = self.honeypot_thread

            if (
                getattr(self, "network_enabled", False)
                and not self.stop_event.is_set()
                and not self.network_stop_event.is_set()
            ):
                try:
                    network_thread = threading.Thread(
                        target=run_network_bridge,
                        kwargs={"state_reader": read_neighbor_states},
                        args=(
                            self.network_stop_event,
                            self.event_queue.put,
                            session_id,
                        ),
                        daemon=True,
                    )
                    self.network_thread = network_thread
                    network_thread.start()

                except Exception:
                    network_thread = None
                    self.network_thread = None
                    self.event_queue.put(
                        (session_id, "network_error", "sensor_start_failed")
                    )

            if process.stdout is not None:
                for line in process.stdout:
                    if self.stop_event.is_set():
                        break

                    line = line.strip()

                    if line:
                        self.event_queue.put(
                            (session_id, "output", line)
                        )

            if self.stop_event.is_set() and process.poll() is None:
                process.terminate()

            try:
                return_code = process.wait(timeout=3)

            except subprocess.TimeoutExpired:
                process.kill()
                return_code = process.wait()

            terminal_event = ("exit", return_code)

        except Exception as exc:
            terminal_event = ("error", str(exc))

            if process is not None:
                try:
                    if process.poll() is None:
                        process.terminate()

                    try:
                        process.wait(timeout=3)

                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=3)

                except (OSError, subprocess.TimeoutExpired) as cleanup_error:
                    terminal_event = (
                        "error",
                        f"{exc}; cleanup failed: {cleanup_error}"
                    )
        finally:
            self.honeypot_stop_event.set()
            network_stop = getattr(self, 'network_stop_event', None)
            if network_stop is not None:
                network_stop.set()

            if sensor_thread is not None:
                sensor_thread.join(timeout=3)

                if sensor_thread.is_alive():
                    message = "Python sensor shutdown timeout."

                    if terminal_event[0] == "error":
                        message = f"{terminal_event[1]}; {message}"

                    terminal_event = ("error", message)

            if network_thread is not None:
                network_thread.join(timeout=3)

                if network_thread.is_alive():
                    message = "Network sensor shutdown timeout."

                    if terminal_event[0] == "error":
                        message = f"{terminal_event[1]}; {message}"

                    terminal_event = ("error", message)

            if process is not None and process.poll() is not None:

                with self.process_lock:
                    if self.process is process:
                        self.process = None

        self.event_queue.put((session_id, *terminal_event))

    # --------------------------------------------------
    # Event processing
    # --------------------------------------------------

    @staticmethod
    def classify_threat_level(event, correlated=False):
        if event is None:
            return None
        if (event["source"], event["event"]) in (
            ("decoy", "overflow"),
            ("decoy", "watch_lost"),
            ("python_honeypot", "monitor_error")
        ):
            return None
        level = event["level"]
        if correlated and level in ("LOW", "MEDIUM"):
            return "HIGH"
        return level

    def update_threat_level(self, level):
        levels = ("NO ALERTS", "LOW", "MEDIUM", "HIGH", "CRITICAL")
        if level not in levels:
            return
        if levels.index(level) > levels.index(self.session_threat_level):
            self.session_threat_level = level
            self.render_threat_status()

    def process_output(self, line):
        try:
            data = json.loads(line)

        except json.JSONDecodeError:
            # Plain text output is diagnostic information,
            # not automatically a security event.
            self.log(line, "INFO")
            return

        if not isinstance(data, dict):
            self.log(
                "Received JSON data with an invalid structure.",
                "WARNING"
            )
            return

        # Count only structured event or analysis records.
        is_event = any(
            key in data
            for key in (
                "event_id",
                "event_type",
                "schema_version"
            )
        ) or all(
            key in data
            for key in ("source", "event", "level")
        )

        if not is_event:
            self.log(
                json.dumps(data, ensure_ascii=False),
                "INFO"
            )
            return

        self.total_events += 1
        self.event_activity.record(time.monotonic())

        level = str(
            data.get("level", "LOW")
        ).upper()

        try:
            risk_score = float(
                data.get("risk_score", 0)
            )
        except (ValueError, TypeError):
            risk_score = 0

        if level in ("HIGH", "CRITICAL"):
            self.high_alerts += 1
            log_level = "HIGH"

        elif level in ("MEDIUM", "WARNING"):
            log_level = "WARNING"

        else:
            log_level = "SUCCESS"

        event_id = data.get(
            "event_id",
            "N/A"
        )

        event_type = data.get(
            "event_type",
            "analysis_result"
        )

        if all(key in data for key in ("source", "event", "level")):
            message = (
                f"Event: {data['source']}/{data['event']} | "
                f"Rule: {data.get('rule', 'N/A')} | "
                f"Detail: {data.get('detail', 'N/A')} | "
                f"Level: {level}"
            )
        else:
            message = (
                f"Event: {event_type} | "
                f"ID: {event_id} | "
                f"Risk: {risk_score:g} | "
                f"Level: {level}"
            )
        indicators = data.get("indicators", [])

        if isinstance(indicators, list) and indicators:
            message += (
                " | Indicators: "
                + ", ".join(map(str, indicators))
            )
        normalized = normalize_event(data)
        alert = None

        if normalized is not None:
            alert = self.risk_engine.ingest_event(normalized)

            if alert is not None:
                if level not in ("HIGH", "CRITICAL"):
                    self.high_alerts += 1

                log_level = "HIGH"

                message += (
                    " | RISK CORRELATION ALERT"
                    f" | Entity: {alert['entity_id']}"
                    f" | Score: {alert['accumulated_score']:g}"
                    f" | Threshold: {alert['threshold']:g}"
                )

        self.update_threat_level(
            self.classify_threat_level(normalized, correlated=alert is not None)
        )

        self.log(message, log_level)
        self.update_kpi()

    # --------------------------------------------------
    # Main-thread event queue
    # --------------------------------------------------

    def set_python_health(self, state):
        self.python_health_state = state

        if not self.python_watchdog_timed_out:
            self.render_python_health(state)

    def render_python_health(self, state):
        colors = {
            "STARTING": "#facc15",
            "READY": "#34d399",
            "READY (first check)": "#34d399",
            "THREAT DETECTED": "#f87171",
            "ERROR": "#f87171",
            "UNRESPONSIVE": "#f87171"
        }

        self.python_sensor_status.config(
            text="PYTHON SENSOR\n" + state,
            fg=colors[state]
        )

    def get_python_readiness(self, now):
        if (
            self.python_watchdog is None
            or not self.is_running
            or self.stop_event.is_set()
            or self.honeypot_stop_event.is_set()
        ):
            return "OFFLINE"
        if self.python_watchdog.expired(now):
            return "NOT READY"
        if self.python_health_state == "ERROR":
            return "ERROR"
        if self.python_health_state == "THREAT DETECTED":
            return "DEGRADED"
        if not self.python_watchdog.has_heartbeat:
            return "STARTING"
        if self.python_health_state in ("READY", "READY (first check)"):
            return "READY"
        return "STARTING"

    def render_python_readiness(self, state):
        if getattr(self, "_python_readiness_state", None) == state:
            return
        colors = {
            "OFFLINE": "#94a3b8",
            "STARTING": "#facc15",
            "READY": "#34d399",
            "DEGRADED": "#fb923c",
            "ERROR": "#f87171",
            "NOT READY": "#f87171"
        }
        self.python_readiness_status.config(
            text="PYTHON READINESS\n" + state,
            fg=colors[state]
        )
        self._python_readiness_state = state

    def render_python_liveness(self, state):
        if getattr(self, "_python_liveness_state", None) == state:
            return
        colors = {
            "INACTIVE": "#94a3b8",
            "WAITING": "#facc15",
            "RESPONSIVE": "#34d399",
            "UNRESPONSIVE": "#f87171"
        }
        self.python_liveness_status.config(
            text="PYTHON LIVENESS\n" + state,
            fg=colors[state]
        )
        self._python_liveness_state = state

    def check_python_watchdog(self):
        if (
            self.python_watchdog is None
            or not self.is_running
            or self.stop_event.is_set()
            or self.honeypot_stop_event.is_set()
        ):
            self.render_python_liveness("INACTIVE")
            self.render_python_readiness("OFFLINE")
            return

        now = time.monotonic()
        self.render_python_readiness(self.get_python_readiness(now))

        expired = self.python_watchdog.expired(
            now
        )

        if expired:
            self.render_python_liveness("UNRESPONSIVE")
        elif self.python_watchdog.has_heartbeat:
            self.render_python_liveness("RESPONSIVE")
        else:
            self.render_python_liveness("WAITING")

        if expired and not self.python_watchdog_timed_out:
            self.python_watchdog_timed_out = True
            self.render_python_health("UNRESPONSIVE")
            self.log(
                "Python sensor heartbeat timeout.",
                "WARNING"
            )

        elif not expired and self.python_watchdog_timed_out:
            self.python_watchdog_timed_out = False
            self.render_python_health(
                self.python_health_state
            )
            self.log(
                "Python sensor heartbeat restored.",
                "SUCCESS"
            )

    def toggle_radar_view(self):
        if self.radar_visible:
            self.radar_panel.pack_forget()

            self.log_toolbar.pack(
                fill=tk.X, padx=10, pady=4,
                before=self.network_strip,
            )
            self.display_status.pack(
                anchor="w", padx=10,
                before=self.network_strip,
            )
            self.activity_frame.pack(
                fill=tk.X, padx=8, pady=(4, 0),
            )

            self.log_container.config(
                text=" LIVE EVENT STREAM "
            )

            self.log_area.pack(
                fill=tk.BOTH, expand=True,
                padx=8, pady=8,
            )
            self.btn_radar_view.config(text="RADAR VIEW")
        else:
            self.log_toolbar.pack_forget()
            self.display_status.pack_forget()
            self.activity_frame.pack_forget()
            self.log_area.pack_forget()

            self.log_container.config(
                text=" NETWORK RADAR "
            )

            self.radar_panel.pack(
                fill=tk.BOTH, expand=True,
                padx=8, pady=8,
            )
            self.btn_radar_view.config(text="EVENT LOG")

        self.radar_visible = not self.radar_visible

    def handle_radar_trust_action(self, action, node):
        registry = getattr(self, "network_device_trust", None)
        watchdog = self.network_watchdog
        update = self.network_update

        if (
            not isinstance(node, RadarNode)
            or action not in ("approve", "revoke", "remember", "forget")
            or registry is None
            or watchdog is None
            or not self.network_enabled
            or not self.is_running
            or getattr(self, "closing", False)
            or self.stop_event.is_set()
            or self.network_stop_event.is_set()
            or self.network_watchdog_timed_out
            or self.network_liveness_state != "RESPONSIVE"
            or self.network_health_state not in ("READY", "DEGRADED")
            or update is None
            or update.status != "READY"
            or update.radar_view is None
        ):
            return False

        now = time.monotonic()

        if watchdog.expired(now) or not watchdog.has_heartbeat:
            return False

        key = (node.interface, node.ip)

        if (
            node.trust_revision is None
            or registry.revision(*key) != node.trust_revision
            or not any(
                (item.interface, item.ip) == key
                for item in update.radar_view.nodes
            )
        ):
            return False

        if action == "approve":
            tracker = self.network_radar_alerts

            if (
                self.network_health_state != "READY"
                or node.alert_level is not None
                or key in tracker.active(now)
                or registry.is_approved(*key)
                or not registry.approve(*key)
            ):
                return False

            self.log("Network device approved for this session.", "INFO")

        elif action == "revoke":
            if not registry.is_approved(*key):
                return False

            registry.revoke(*key)
            self.log("Network device approval revoked.", "INFO")

        else:
            memory = getattr(
                self, "network_device_memory", None
            )

            intelligence = getattr(
                self, "network_device_intelligence", None
            )

            if (
                memory is None
                or not memory.available
                or intelligence is None
            ):
                return False

            identity = radar_node_identity(node)
            profile = intelligence.profile(*key)

            if (
                identity is None
                or profile.identity_state != "OBSERVED"
                or profile.mac != identity.mac
            ):
                return False

            if action == "remember":
                if (
                    self.network_health_state != "READY"
                    or node.alert_level is not None
                    or key in self.network_radar_alerts.active(now)
                ):
                    return False

                changed = memory.remember(identity)
                message = "Network device remembered locally."

            else:
                changed = memory.forget(identity)
                message = "Network device forgotten."

            if not memory.available:
                self.log(
                    "Known-device memory unavailable.",
                    "WARNING",
                )
                self.render_network_status()
                return False

            if not changed:
                if memory.last_change_busy:
                    self.log(
                        "Known-device memory busy. Please retry.",
                        "INFO",
                    )
                self.render_network_status()
                return False

            self.log(message, "INFO")

        self.render_network_status()
        return True

    def network_controls_locked(self):
        return (
            self.is_running
            or getattr(self, "closing", False)
            or any(
                worker is not None and worker.is_alive()
                for worker in (
                    getattr(self, "core_thread", None),
                    getattr(self, "honeypot_thread", None),
                    getattr(self, "network_thread", None),
                )
            )
        )

    def toggle_network_sensor(self):
        if self.network_controls_locked():
            self.network_enabled_var.set(self.network_enabled)
            return

        self.network_enabled = bool(self.network_enabled_var.get())
        self.network_update = None
        self.render_network_status()

    def render_network_status(self):
        locked = self.network_controls_locked()
        health = self.network_health_state
        liveness = self.network_liveness_state
        neighbors = routes = "--"

        if not self.network_enabled:
            health, liveness = "OFFLINE", "INACTIVE"

        elif not self.is_running:
            health, liveness = (
                ("STOPPING", "INACTIVE") if locked
                else ("ARMED", "INACTIVE")
            )

        elif self.stop_event.is_set():
            health, liveness = "STOPPING", "INACTIVE"

        elif self.network_watchdog_timed_out:
            health = "NOT READY"

        elif self.network_update is not None:
            update = self.network_update
            if update.status == "READY":
                neighbors = update.neighbor_count
                routes = update.route_count

        colors = {
            "READY": "#34d399",
            "ARMED": "#38bdf8",
            "STARTING": "#facc15",
            "RETRY": "#facc15",
            "STOPPING": "#facc15",
            "DEGRADED": "#fb923c",
            "NOT READY": "#f87171",
            "ERROR": "#f87171",
            "OFFLINE": "#94a3b8",
        }

        message = f"{health} | {liveness} | N: {neighbors} | R: {routes}"
        state = tk.DISABLED if locked else tk.NORMAL
        key = (message, state)

        if getattr(self, "_network_render_key", None) != key:
            self.network_status_label.config(
                text=message,
                fg=colors.get(health, "#94a3b8"),
            )
            self.network_toggle.config(state=state)
            self._network_render_key = key

        tracker = getattr(self, "network_radar_alerts", None)

        if tracker is not None and (
            health in ("OFFLINE", "ARMED", "STOPPING")
            or getattr(self, "closing", False)
        ):
            tracker.clear()

        panel = getattr(self, "radar_panel", None)

        if panel is not None:
            view = None
            radar_status = health

            if health in ("READY", "DEGRADED"):
                if (
                    liveness == "RESPONSIVE"
                    and not getattr(self, "closing", False)
                    and not self.network_stop_event.is_set()
                    and self.network_update is not None
                    and self.network_update.status == "READY"
                ):
                    view = self.network_update.radar_view

                if view is None:
                    radar_status = f"{health} / NO DATA"

            if view is not None and tracker is not None:
                alerts = tracker.active(time.monotonic())

                if alerts:
                    view = apply_radar_alerts(view, alerts)

            registry = getattr(self, "network_device_trust", None)
            if registry is not None:
                if health in ("OFFLINE", "ARMED", "STOPPING") or getattr(self, "closing", False):
                    registry.update(())
                elif view is not None:
                    view = apply_radar_trust(view, registry)

            intelligence = getattr(self, "network_device_intelligence", None)

            if intelligence is not None:
                if health in ("OFFLINE", "ARMED", "STOPPING") or getattr(self, "closing", False):
                    intelligence.clear()
                elif view is not None:
                    view = apply_device_intelligence(view, intelligence)

            memory = getattr(
                self, "network_device_memory", None
            )

            if view is not None and memory is not None:
                view = apply_known_devices(view, memory)

            panel.set_view(view, radar_status)
            panel.advance_sweep()

    def check_network_watchdog(self):
        if (
            not getattr(self, "network_enabled", False)
            or not self.is_running
            or self.stop_event.is_set()
            or self.network_stop_event.is_set()
            or self.network_watchdog is None
        ):
            self.network_liveness_state = "INACTIVE"
            return

        expired = self.network_watchdog.expired(time.monotonic())

        if expired:
            self.network_liveness_state = "UNRESPONSIVE"
        elif self.network_watchdog.has_heartbeat:
            self.network_liveness_state = "RESPONSIVE"
        else:
            self.network_liveness_state = "WAITING"

        if expired and not self.network_watchdog_timed_out:
            self.network_watchdog_timed_out = True
            intelligence = getattr(self, "network_device_intelligence", None)
            if intelligence is not None:
                intelligence.clear()
            registry = getattr(self, "network_device_trust", None)
            if registry is not None:
                registry.update(())
            self.network_update = None
            self.log(
                "Network sensor heartbeat timeout.",
                "WARNING",
            )

        elif not expired and self.network_watchdog_timed_out:
            self.network_watchdog_timed_out = False
            self.log(
                "Network sensor heartbeat restored.",
                "SUCCESS",
            )

    def handle_network_message(self, event_type, payload):
        if (
            not getattr(self, "network_enabled", False)
            or not self.is_running
            or getattr(self, "closing", False)
            or self.stop_event.is_set()
            or self.network_stop_event.is_set()
        ):
            return

        registry = getattr(self, "network_device_trust", None)

        intelligence = getattr(self, "network_device_intelligence", None)

        if event_type == "network_error":
            if intelligence is not None:
                intelligence.clear()
            if registry is not None:
                registry.update(())
            self.network_watchdog = None
            self.network_watchdog_timed_out = False
            self.network_health_state = "ERROR"
            self.network_liveness_state = "INACTIVE"
            self.network_update = None
            self.log("Network sensor stopped unexpectedly.", "ERROR")
            return

        if self.network_watchdog is None:
            return

        if event_type == "network_heartbeat":
            self.network_watchdog.observe(payload, time.monotonic())
            return

        if event_type != "network_result":
            return

        if not isinstance(payload, NetworkUpdate):
            return

        if payload.status not in ("READY", "RETRY", "ERROR"):
            return

        previous_state = self.network_health_state
        self.network_update = payload
        self.network_health_state = payload.status

        if registry is not None:
            registry.update(payload.trust_neighbors if payload.status == "READY" else ())

        if intelligence is not None:
            if payload.status == "READY" and payload.observed_at is not None:
                try:
                    intelligence.update(
                        payload.trust_neighbors, payload.observed_at,
                        dict(payload.reachability)
                    )
                except (TypeError, ValueError):
                    intelligence.clear()
            else:
                intelligence.clear()

        if payload.status != "READY":
            if previous_state != payload.status:
                self.log(
                    f"Network sensor: {payload.status}",
                    "WARNING",
                )
            return

        if payload.dropped_events:
            self.network_dropped_events += payload.dropped_events
            self.log(
                f"Network sensor dropped {payload.dropped_events} risk events.",
                "WARNING",
            )

        if self.network_dropped_events:
            self.network_health_state = "DEGRADED"

        tracker = getattr(self, "network_radar_alerts", None)

        for event in payload.risk_events:
            if (
                isinstance(event, dict)
                and event.get("source") == "network_radar"
                and normalize_event(event) is not None
            ):
                self.process_output(json.dumps(event))

                if tracker is not None:
                    tracker.observe((event,), time.monotonic())

    def process_queue(self):
        try:
            while True:
                item = self.event_queue.get_nowait()

                if not isinstance(item, tuple) or len(item) != 3:
                    continue

                session_id, event_type, payload = item

                if session_id != self.session_id:
                    continue

                if event_type == "exit":
                    normal_exit = (
                        payload == 0
                        or (
                            payload == -15
                            and self.stop_event.is_set()
                        )
                    )

                    if not normal_exit:
                        event_type = "error"
                        payload = (
                            f"Engine exited with code {payload}."
                        )


                if event_type in ("exit", "error") and hasattr(self, "network_watchdog"):
                    self.network_watchdog = None
                    self.network_watchdog_timed_out = False
                    self.network_health_state = "OFFLINE"
                    self.network_liveness_state = "INACTIVE"
                    self.network_update = None

                if event_type == "output":
                    self.process_output(payload)

                elif event_type in (
                    "network_result",
                    "network_heartbeat",
                    "network_error",
                ):
                    if getattr(self, "network_enabled", False):
                        self.handle_network_message(event_type, payload)

                elif event_type in (
                    "python_health",
                    "python_ready",
                    "python_heartbeat"
                ):
                    if (
                        not self.is_running
                        or self.stop_event.is_set()
                        or self.honeypot_stop_event.is_set()
                    ):
                        continue

                    if event_type == "python_heartbeat":
                        if self.python_watchdog is not None:
                            self.python_watchdog.observe(
                                payload, time.monotonic()
                            )

                    elif event_type == "python_health":
                        if payload in (
                            "READY",
                            "THREAT DETECTED",
                            "ERROR"
                        ):
                            self.set_python_health(payload)

                    elif isinstance(payload, str):
                        if payload in (
                            "[OK] Honeypot initialized.",
                            "[OK] Honeypot integrity verified."
                        ):
                            self.set_python_health(
                                "READY (first check)"
                            )
                        elif payload in HoneypotEventAdapter.RULES:
                            self.set_python_health(
                                "THREAT DETECTED"
                            )

                elif event_type == "status":
                    if not self.is_running or self.stop_event.is_set():
                        continue
                    self.status_badge.config(
                        text="● ONLINE",
                        bg="#065f46",
                        fg="#34d399"
                    )

                    self.card_status.config(
                        text="RUNNING",
                        fg="#34d399"
                    )

                    self.start_session_timer()

                    self.log(
                        "C++ engine is running.",
                        "SUCCESS"
                    )

                elif event_type == "exit":
                    self.python_watchdog = None
                    self.python_watchdog_timed_out = False
                    self.is_running = False
                    self.stop_session_timer()
                    self.python_sensor_status.config(
                        text="PYTHON SENSOR\nINACTIVE",
                        fg="#94a3b8"
                    )

                    self.btn_start.config(
                        state=tk.NORMAL,
                        bg="#059669"
                    )

                    self.btn_stop.config(
                        state=tk.DISABLED,
                        bg="#475569"
                    )

                    self.status_badge.config(
                        text="● OFFLINE",
                        bg="#334155",
                        fg="#facc15"
                    )

                    self.card_status.config(
                        text="STOPPED",
                        fg="#facc15"
                    )

                    if self.stop_event.is_set():
                        self.log(
                            "Monitoring stopped.",
                            "WARNING"
                        )
                    else:
                        self.log(
                            f"Engine exited with code {payload}.",
                            "WARNING"
                        )

                elif event_type == "error":
                    self.python_watchdog = None
                    self.python_watchdog_timed_out = False
                    self.python_sensor_status.config(
                        text="PYTHON SENSOR\nINACTIVE",
                        fg="#f87171"
                    )
                    self.log(
                        f"Process error: {payload}",
                        "ERROR"
                    )

                    self.is_running = False
                    self.stop_session_timer()

                    self.btn_start.config(
                        state=tk.NORMAL,
                        bg="#059669"
                    )

                    self.btn_stop.config(
                        state=tk.DISABLED,
                        bg="#475569"
                    )

                    self.status_badge.config(
                        text="● ERROR",
                        bg="#7f1d1d",
                        fg="#fecaca"
                    )

                    self.card_status.config(
                        text="ERROR",
                        fg="#f87171"
                    )

        except queue.Empty:
            pass

        self.check_python_watchdog()
        if getattr(self, 'network_enabled', False):
            self.check_network_watchdog()
        if hasattr(self, 'network_status_label'):
            self.render_network_status()
        self.update_session_timer()
        self.render_event_activity()

        self.root.after(
            100,
            self.process_queue
        )

    # --------------------------------------------------
    # Stop and shutdown
    # --------------------------------------------------

    def stop_monitoring(self):
        network_stop = getattr(self, "network_stop_event", None)
        if network_stop is not None:
            network_stop.set()
        self.honeypot_stop_event.set()
        if not self.is_running:
            return

        self.python_sensor_status.config(
            text="PYTHON SENSOR\nSTOP REQUESTED",
            fg="#facc15"
        )

        self.stop_event.set()
        self.card_status.config(text="STOPPING", fg="#facc15")
        self.status_badge.config(text="● STOPPING", bg="#854d0e", fg="#fef08a")

        with self.process_lock:
            process = self.process

        if process is not None and process.poll() is None:
            try:
                process.terminate()
            except OSError:
                pass

        self.log(
            "Stopping monitoring engine...",
            "WARNING"
        )

        self.btn_stop.config(
            state=tk.DISABLED
        )

    def open_threat_analysis(self):
        if getattr(self, "closing", False):
            return

        window = getattr(
            self, "threat_analysis_window", None
        )

        if window is not None and window.winfo_exists():
            window.deiconify()
            window.lift()
            window.focus_set()
            return

        window = ThreatAnalysisWindow(self.root)

        self.threat_analysis_window = window

        window.protocol(
            "WM_DELETE_WINDOW",
            self.close_threat_analysis
        )

    def close_threat_analysis(self, force=False):
        window = getattr(
            self, "threat_analysis_window", None
        )

        if window is not None and window.winfo_exists():
            if window.busy and not force:
                window.withdraw()
                return

            window.destroy()

        self.threat_analysis_window = None

    def on_close(self):
        if getattr(self, "closing", False):
            return

        self.closing = True
        self.close_threat_analysis(force=True)
        self.stop_session_timer()
        self.shutdown_started_at = time.monotonic()
        self.shutdown_kill_target = None
        self.shutdown_timeout_reported = False
        network_stop = getattr(self, "network_stop_event", None)
        if network_stop is not None:
            network_stop.set()
        self.honeypot_stop_event.set()
        self.stop_event.set()

        with self.process_lock:
            process = self.process

        if process is not None and process.poll() is None:
            try:
                process.terminate()
            except OSError:
                pass

        self.check_shutdown()

    def check_shutdown(self):
        elapsed = time.monotonic() - self.shutdown_started_at

        with self.process_lock:
            process = self.process

        process_active = (
            process is not None
            and process.poll() is None
        )

        if (
            process_active
            and elapsed >= 3
            and self.shutdown_kill_target is not process
        ):
            self.shutdown_kill_target = process

            try:
                process.kill()
            except OSError as exc:
                self.log(
                    f"Engine kill failed: {exc}",
                    "ERROR"
                )

        threads_active = any(
            worker is not None and worker.is_alive()
            for worker in (
                self.core_thread,
                self.honeypot_thread,
                getattr(self, 'network_thread', None)
            )
        )

        if process_active or threads_active:
            if (
                elapsed >= 10
                and not self.shutdown_timeout_reported
            ):
                self.shutdown_timeout_reported = True
                self.log(
                    "Application shutdown timeout; resources still active.",
                    "ERROR"
                )

            self.root.after(100, self.check_shutdown)
            return

        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    app = LiveSOCDashboard(root)
    root.mainloop()
