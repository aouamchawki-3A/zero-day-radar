"""Independent offline threat analysis window."""

import queue
import threading
import time
import tkinter as tk
from tkinter import scrolledtext

from python.threat_analysis.clickfix_analyzer import (
    MAX_CLICKFIX_INPUT,
)

from python.threat_analysis.analysis_service import (
    analyze_threat,
    failed_analysis
)


class ThreatAnalysisWindow(tk.Toplevel):

    COLORS = {
        "NOT_ASSESSED": "#94a3b8",
        "NO_WEIGHTED_INDICATORS": "#94a3b8",
        "LOW": "#38bdf8",
        "MEDIUM": "#facc15",
        "HIGH": "#f87171"
    }

    ANALYSIS_TIMEOUT = 10.0

    INPUT_LIMITS = {
        "url": 16384,
        "jwt": 16384,
        "email": 65536,
        "clickfix": MAX_CLICKFIX_INPUT
    }

    def __init__(self, parent):
        super().__init__(parent)

        self.title("Zero-Day Radar - Threat Analysis")
        self.geometry("780x660")
        self.minsize(620, 540)
        self.configure(bg="#0f172a")

        self.kind = tk.StringVar(
            master=self, value="url"
        )

        self.results = queue.Queue(maxsize=1)
        self.poll_id = None
        self.busy = False
        self.worker = None
        self.deadline = None
        self.timed_out = False

        self.protocol(
            "WM_DELETE_WINDOW", self.destroy
        )

        self.build_interface()

    def build_interface(self):
        tk.Label(
            self,
            text="THREAT ANALYSIS CENTER",
            font=("Segoe UI", 17, "bold"),
            bg="#0f172a",
            fg="#38bdf8"
        ).pack(pady=(12, 4))

        tk.Label(
            self,
            text="OFFLINE | MANUAL ANALYSIS | TRUST NOT VERIFIED",
            font=("Consolas", 9),
            bg="#0f172a",
            fg="#94a3b8"
        ).pack(pady=(0, 8))

        modes = tk.Frame(self, bg="#0f172a")
        modes.pack(fill=tk.X, padx=15)

        self.mode_buttons = []

        for kind, label in (
            ("url", "URL"),
            ("email", "EMAIL HEADERS"),
            ("jwt", "JWT"),
            ("clickfix", "CLICKFIX")
        ):
            button = tk.Radiobutton(
                modes,
                text=label,
                variable=self.kind,
                value=kind,
                indicatoron=False,
                bg="#1e293b",
                fg="#f8fafc",
                selectcolor="#155e75",
                activebackground="#164e63",
                activeforeground="white",
                relief=tk.FLAT,
                font=("Segoe UI", 10, "bold"),
                command=self.clear
            )
            self.mode_buttons.append(button)
            button.pack(
                side=tk.LEFT,
                fill=tk.X,
                expand=True,
                padx=2,
                pady=3
            )

        self.input_area = scrolledtext.ScrolledText(
            self,
            height=5,
            wrap=tk.WORD,
            undo=False,
            exportselection=False,
            bg="#1e293b",
            fg="#e2e8f0",
            insertbackground="white",
            font=("Consolas", 10)
        )
        self.input_area.pack(
            fill=tk.X, padx=15, pady=8
        )

        controls = tk.Frame(self, bg="#0f172a")
        controls.pack(fill=tk.X, padx=15)

        self.analyze_button = tk.Button(
            controls,
            text="ANALYZE",
            command=self.start_analysis,
            bg="#0891b2",
            fg="white",
            relief=tk.FLAT,
            font=("Segoe UI", 10, "bold")
        )
        self.analyze_button.pack(
            side=tk.LEFT,
            fill=tk.X,
            expand=True,
            padx=2
        )

        self.clear_button = tk.Button(
            controls,
            text="CLEAR",
            command=self.clear,
            bg="#334155",
            fg="white",
            relief=tk.FLAT,
            font=("Segoe UI", 10, "bold")
        )
        self.clear_button.pack(
            side=tk.LEFT,
            fill=tk.X,
            expand=True,
            padx=2
        )

        self.score_label = tk.Label(
            self,
            text="RISK SCORE: --",
            bg="#0f172a",
            fg="#94a3b8",
            font=("Consolas", 23, "bold")
        )
        self.score_label.pack(pady=(12, 2))

        self.level_label = tk.Label(
            self,
            text="AWAITING INPUT",
            bg="#0f172a",
            fg="#94a3b8",
            font=("Segoe UI", 11, "bold")
        )
        self.level_label.pack()

        self.output_area = scrolledtext.ScrolledText(
            self,
            height=8,
            wrap=tk.WORD,
            state=tk.DISABLED,
            bg="#020617",
            fg="#cbd5e1",
            font=("Consolas", 10)
        )
        self.output_area.pack(
            fill=tk.BOTH,
            expand=True,
            padx=15,
            pady=10
        )

        tk.Label(
            self,
            text="Structural findings are not proof of safety.",
            bg="#0f172a",
            fg="#facc15",
            font=("Segoe UI", 9)
        ).pack(pady=(0, 8))

    def write_output(self, text):
        self.output_area.config(state=tk.NORMAL)
        self.output_area.delete("1.0", tk.END)
        self.output_area.insert("1.0", text)
        self.output_area.config(state=tk.DISABLED)

    def clear(self):
        if self.busy:
            return

        self.input_area.delete("1.0", tk.END)

        self.score_label.config(
            text="RISK SCORE: --",
            fg="#94a3b8"
        )

        self.level_label.config(
            text="AWAITING INPUT",
            fg="#94a3b8"
        )

        self.write_output("")

    @staticmethod
    def run_analysis(results, kind, raw_input):
        try:
            result = analyze_threat(kind, raw_input)
        except Exception:
            # Keep worker failures private and recoverable.
            result = failed_analysis(
                kind, "analysis_execution_failed"
            )

        results.put_nowait(result)

    def start_analysis(self):
        if self.busy:
            return

        kind = self.kind.get()
        limit = self.INPUT_LIMITS[kind]

        raw_input = self.input_area.get(
            "1.0", "end-1c"
        ) if (
            self.input_area.compare(
                "end-1c", "<=", f"1.0 + {limit} chars"
            )
        ) else None

        self.clear()

        if raw_input is None:
            self.level_label.config(
                text="INPUT LIMIT EXCEEDED",
                fg="#f87171"
            )
            return

        if not raw_input.strip():
            self.level_label.config(
                text="EMPTY INPUT",
                fg="#facc15"
            )
            return

        self.busy = True
        self.timed_out = False

        self.set_busy_controls(True)
        self.level_label.config(
            text="ANALYZING...",
            fg="#38bdf8"
        )

        worker = threading.Thread(
            target=self.run_analysis,
            args=(self.results, kind, raw_input),
            daemon=True
        )

        try:
            worker.start()
        except RuntimeError:
            self.busy = False
            self.set_busy_controls(False)
            self.level_label.config(
                text="ANALYSIS EXECUTION FAILED",
                fg="#f87171"
            )
            return

        self.worker = worker
        self.deadline = (
            time.monotonic() + self.ANALYSIS_TIMEOUT
        )

        self.poll_id = self.after(
            50, self.poll_result
        )

    def set_busy_controls(self, busy):
        state = tk.DISABLED if busy else tk.NORMAL

        self.analyze_button.config(state=state)
        self.clear_button.config(state=state)
        self.input_area.config(state=state)

        for button in self.mode_buttons:
            button.config(state=state)

    def finish_analysis(self):
        self.busy = False
        self.worker = None
        self.deadline = None
        self.set_busy_controls(False)

    def poll_result(self):
        self.poll_id = None

        worker_alive = (
            self.worker is not None
            and self.worker.is_alive()
        )

        if (
            not self.timed_out
            and self.deadline is not None
            and time.monotonic() >= self.deadline
        ):
            self.timed_out = True

            self.level_label.config(
                text="ANALYSIS TIMEOUT",
                fg="#f87171"
            )

            self.write_output(
                "Analysis timed out. "
                + (
                    "Waiting for the worker to exit. "
                    if worker_alive else ""
                )
                + "No risk conclusion is available."
            )

        if self.timed_out:
            if worker_alive:
                self.poll_id = self.after(
                    250, self.poll_result
                )
                return

            try:
                self.results.get_nowait()
            except queue.Empty:
                pass

            self.finish_analysis()
            return

        if worker_alive:
            self.poll_id = self.after(
                50, self.poll_result
            )
            return

        try:
            result = self.results.get_nowait()
        except queue.Empty:
            self.finish_analysis()

            self.level_label.config(
                text="ANALYSIS EXECUTION FAILED",
                fg="#f87171"
            )
            return

        self.finish_analysis()
        self.render_result(result)

    def render_result(self, result):
        score = result["score"]
        level = result["level"]
        color = self.COLORS.get(level, "#94a3b8")

        score_text = (
            "--" if score is None
            else f"{score}/100"
        )

        self.score_label.config(
            text="RISK SCORE: " + score_text,
            fg=color
        )

        self.level_label.config(
            text=level.replace("_", " "),
            fg=color
        )

        lines = [
            "ANALYSIS STATUS: " +
            result["analysis"]["status"].upper(),
            "COVERAGE: " + result["coverage"],
            "TRUST VERIFIED: NO",
            "Heuristic score, not a probability.",
            "Trust was not verified.",
            "This is not a safety verdict.",
            "",
            "RISK EXPLANATION",
            "-" * 40
        ]

        if result["coverage"] == "LIMITED":
            lines.insert(
                2,
                "Coverage limited: some indicators may be missed."
            )

        for reason in result["reasons"]:
            lines.append(
                f"+{reason['weight']:3}  "
                + reason["rule"].replace("_", " ")
            )

        total_weight = sum(
            reason["weight"]
            for reason in result["reasons"]
        )

        if total_weight > 100:
            lines.append(
                f"Uncapped total: {total_weight}; "
                "score capped at 100."
            )

        if not result["reasons"]:
            lines.append("No weighted reasons.")

        lines.extend([
            "",
            "DETECTED INDICATORS",
            "-" * 40
        ])

        for indicator in result["analysis"]["indicators"]:
            lines.append(
                "- " + indicator.replace("_", " ")
            )

        self.write_output("\n".join(lines))

    def destroy(self):
        if self.poll_id is not None:
            self.after_cancel(self.poll_id)
            self.poll_id = None

        super().destroy()
