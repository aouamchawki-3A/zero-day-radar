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
        self.honeypot_path = (
            Path.home()
            / ".local"
            / "state"
            / "zero-day-radar-python"
            / "secret_keys.env"
        )
        self.core_path = (
            Path(__file__).resolve().parent / "build" / "radar_core"
        )

        self.display_paused = False
        self.pending_logs = deque(maxlen=1000)
        self.paused_log_dropped = 0

        self._build_interface()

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
            self.honeypot_thread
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

            if sensor_thread is not None:
                sensor_thread.join(timeout=3)

                if sensor_thread.is_alive():
                    message = "Python sensor shutdown timeout."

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


                if event_type == "output":
                    self.process_output(payload)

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
                self.honeypot_thread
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
