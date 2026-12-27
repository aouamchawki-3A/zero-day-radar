"""Interactive logical network radar panel."""

import math
import time
import tkinter as tk

from .radar_layout import layout_nodes
from .device_intelligence import DeviceProfile
from .radar_view import radar_node_identity


class RadarPanel(tk.Frame):

    def __init__(self, master, on_trust_action=None):
        super().__init__(master, bg="#020617")

        self._on_trust_action = on_trust_action
        self._view = None
        self._status = "OFFLINE"
        self._selected = None
        self._info_window = None
        self._info_label = None
        self._node_items = {}
        self._sweep_arc = None
        self._sweep_line = None

        self.status_label = tk.Label(
            self,
            text="NETWORK RADAR | OFFLINE",
            bg="#020617",
            fg="#38bdf8",
            font=("Consolas", 10, "bold"),
        )
        self.status_label.pack(pady=5)

        self.canvas = tk.Canvas(
            self,
            bg="#020617",
            height=1,
            width=220,
            highlightthickness=0,
        )
        self.canvas.pack(fill=tk.BOTH, expand=True)

        self.canvas.bind(
            "<Configure>", lambda event: self.render()
        )
        self.canvas.bind(
            "<Button-1>", self.select_node
        )

        self.details = tk.Label(
            self,
            text="Select a device",
            bg="#0f172a",
            fg="#cbd5e1",
            font=("Consolas", 9),
            pady=6,
        )
        self.details.pack(
            side=tk.BOTTOM,
            fill=tk.X,
            before=self.canvas,
        )

        tk.Label(
            self,
            text="Cyan: gateway | Gray: observed | Green: approved\nViolet: known | Amber: med/conflict | Red: high/crit",
            bg="#020617",
            fg="#94a3b8",
            font=("Consolas", 8),
        ).pack(
            side=tk.BOTTOM,
            pady=4,
            before=self.details,
        )

        controls = tk.Frame(self, bg="#020617")

        self.approve_button = tk.Button(
            controls, text="Approve",
            bg="#14532d", fg="white",
            state=tk.DISABLED,
            command=lambda: self.request_trust_action("approve"),
        )
        self.approve_button.pack(side=tk.LEFT, padx=4)

        self.revoke_button = tk.Button(
            controls, text="Revoke",
            bg="#7f1d1d", fg="white",
            state=tk.DISABLED,
            command=lambda: self.request_trust_action("revoke"),
        )
        self.revoke_button.pack(side=tk.LEFT, padx=4)

        self.info_button = tk.Button(
            controls, text="Device Info",
            bg="#075985", fg="white",
            state=tk.DISABLED,
            command=self.show_device_info,
        )
        self.info_button.pack(side=tk.LEFT, padx=4)

        self.remember_button = tk.Button(
            controls, text="Remember",
            bg="#6d28d9", fg="white",
            state=tk.DISABLED,
            command=lambda: self.request_trust_action("remember"),
        )
        self.remember_button.pack(side=tk.LEFT, padx=4)

        self.forget_button = tk.Button(
            controls, text="Forget",
            bg="#475569", fg="white",
            state=tk.DISABLED,
            command=lambda: self.request_trust_action("forget"),
        )
        self.forget_button.pack(side=tk.LEFT, padx=4)

        if on_trust_action is not None:
            controls.pack(
                side=tk.BOTTOM, pady=3, before=self.details
            )

    def can_trust_action(self, action):
        node = self._selected

        if (
            self._on_trust_action is None
            or self._view is None
            or node is None
            or node.trust_revision is None
        ):
            return False

        if action == "approve":
            return (
                self._status == "READY"
                and not node.is_approved
                and not node.identity_conflict
                and node.alert_level is None
            )

        if action == "revoke":
            return (
                self._status in ("READY", "DEGRADED")
                and node.is_approved
            )

        if action in ("remember", "forget"):
            if (
                not self._view.known_memory_available
                or radar_node_identity(node) is None
            ):
                return False

            if action == "remember":
                return (
                    self._status == "READY"
                    and not node.is_known
                    and node.alert_level is None
                )

            return (
                self._status in ("READY", "DEGRADED")
                and node.is_known
            )

        return False

    def request_trust_action(self, action):
        if self.can_trust_action(action):
            self._on_trust_action(action, self._selected)

    def set_view(self, view, status):
        if self._view == view and self._status == status:
            return

        self._view = view
        self._status = status

        if view is None:
            self._selected = None

        elif self._selected is not None:
            key = (self._selected.interface, self._selected.ip)

            self._selected = next(
                (
                    node for node in view.nodes
                    if (node.interface, node.ip) == key
                    and node.trust_revision == self._selected.trust_revision
                ),
                None,
            )

        self.render()

    def render(self):
        canvas = self.canvas
        canvas.delete("all")
        self._node_items.clear()
        self._sweep_arc = None
        self._sweep_line = None

        width = canvas.winfo_width()
        height = canvas.winfo_height()

        cx, cy = width / 2, height / 2
        radius = min(width, height) / 2 - 12

        count = len(self._view.nodes) if self._view else 0

        status = f"NETWORK RADAR | {self._status}"
        if self._view is not None:
            status += f" | PASSIVE | VISIBLE: {count}"

            marked = sum(
                (node.alert_level is not None
                 or node.identity_conflict)
                for node in self._view.nodes
            )

            if marked:
                status += f" | MARKED: {marked}"
            if self._view.omitted_count:
                status += f" | +{self._view.omitted_count}"

        self.status_label.config(text=status)
        self.update_details()

        if radius < 20:
            return

        active = (
            self._view is not None
            and self._status in ("READY", "DEGRADED")
        )

        if active:
            self._sweep_arc = canvas.create_arc(
                cx-radius, cy-radius,
                cx+radius, cy+radius,
                start=0,
                extent=30,
                fill=(
                    "#362519" if self._status == "DEGRADED"
                    else "#083b35"
                ),
                outline="",
                style=tk.PIESLICE,
            )

        for fraction in (0.32, 0.60, 0.86, 1.0):
            r = radius * fraction
            canvas.create_oval(
                cx-r, cy-r, cx+r, cy+r,
                outline="#145747",
            )

        canvas.create_line(
            cx-radius, cy, cx+radius, cy,
            fill="#164e46", dash=(3, 4),
        )
        canvas.create_line(
            cx, cy-radius, cx, cy+radius,
            fill="#164e46", dash=(3, 4),
        )

        if active:
            self._sweep_line = canvas.create_line(
                cx, cy, cx+radius, cy,
                fill=(
                    "#fb923c" if self._status == "DEGRADED"
                    else "#34d399"
                ),
                width=2,
            )
            self.advance_sweep()

        if self._view is None or not self._view.nodes:
            canvas.create_text(
                cx, cy,
                text="No current devices",
                fill="#94a3b8",
                font=("Consolas", 10),
            )
            return

        for point in layout_nodes(self._view):
            node = point.node
            x = cx + point.x * radius
            y = cy + point.y * radius

            if node.alert_level in ("HIGH", "CRITICAL"):
                color, size = "#f87171", 7

            elif node.alert_level == "MEDIUM" or node.identity_conflict:
                color, size = "#fbbf24", 7

            elif node.is_approved:
                color, size = "#34d399", 6

            elif node.is_known:
                color, size = "#a78bfa", 6

            else:
                color = (
                    "#38bdf8" if node.is_gateway else "#94a3b8"
                )
                size = 6 if node.is_gateway else 4

            item = canvas.create_oval(
                x-size, y-size, x+size, y+size,
                fill=color,
                outline=(
                    "#ffffff" if node == self._selected else color
                ),
                width=2,
            )
            self._node_items[item] = node

    def advance_sweep(self, now=None):
        if (
            self._sweep_arc is None
            or self._sweep_line is None
            or not self.winfo_ismapped()
        ):
            return

        now = time.monotonic() if now is None else now
        angle = (-360.0 * (now % 8.0) / 8.0) % 360.0
        radians = math.radians(angle)

        canvas = self.canvas
        cx = canvas.winfo_width() / 2
        cy = canvas.winfo_height() / 2
        radius = min(cx, cy) - 12

        canvas.itemconfig(self._sweep_arc, start=angle)

        canvas.coords(
            self._sweep_line,
            cx, cy,
            cx + radius * math.cos(radians),
            cy - radius * math.sin(radians),
        )

    def select_node(self, event):
        items = self.canvas.find_overlapping(
            event.x-3, event.y-3,
            event.x+3, event.y+3,
        )

        for item in reversed(items):
            if item in self._node_items:
                self._selected = self._node_items[item]
                self.render()
                return

    def close_device_info(self):
        window = self._info_window
        self._info_window = None
        self._info_label = None

        if window is not None and window.winfo_exists():
            window.destroy()

    def show_device_info(self):
        if self._selected is None or self._view is None:
            return

        if self._info_window is not None:
            self._info_window.lift()
            self.refresh_device_info()
            return

        self._info_window = tk.Toplevel(self)
        self._info_window.title("Device Intelligence")
        self._info_window.configure(bg="#020617")
        self._info_window.resizable(False, False)
        self._info_window.protocol(
            "WM_DELETE_WINDOW", self.close_device_info
        )

        self._info_label = tk.Label(
            self._info_window,
            bg="#020617", fg="#cbd5e1",
            font=("Consolas", 11),
            justify=tk.LEFT, anchor="w",
            wraplength=460, padx=20, pady=15,
        )
        self._info_label.pack(fill=tk.BOTH, expand=True)

        tk.Button(
            self._info_window,
            text="Close",
            bg="#1e293b", fg="#ffffff",
            command=self.close_device_info,
        ).pack(pady=8)

        self.refresh_device_info()

    def refresh_device_info(self):
        if self._info_window is None:
            return

        node = self._selected

        if node is None or self._view is None:
            self.close_device_info()
            return

        profile = node.profile or DeviceProfile()
        now = time.monotonic()

        def age(value):
            if value is None:
                return "Unknown"
            return f"{max(0, int(now - value))}s ago"

        memory_status = (
            "KNOWN" if node.is_known else "Not saved"
        )

        if not self._view.known_memory_available:
            memory_status = "Unavailable"

        identity_state = (
            "CONFLICT"
            if node.identity_conflict
            else profile.identity_state
        )

        alert_status = node.alert_level or (
            "No recent alert; conflict persists"
            if node.identity_conflict
            else "None detected"
        )

        lines = [
            f"IP: {node.ip}",
            f"Interface: {node.interface}",
            f"MAC: {profile.mac or 'Unknown'}",
            f"OUI vendor: {profile.vendor or 'Unknown'}",
            f"Device type: {profile.device_type}",
            f"Role: {'Gateway' if node.is_gateway else 'Neighbor'}",
            f"Identity: {identity_state}",
            f"Reachability: {profile.reachability}",
            f"Trust: {'APPROVED' if node.is_approved else 'UNAPPROVED'}",
            f"Memory: {memory_status}",
            f"Alert: {alert_status}",
            f"First ARP observation: {age(profile.first_observed)}",
            f"Last ARP observation: {age(profile.last_observed)}",
        ]

        self._info_label.config(text=chr(10).join(lines))

    @staticmethod
    def style_action_button(button, enabled, color):
        button.config(
            state=tk.NORMAL if enabled else tk.DISABLED,
            bg=color if enabled else "#334155",
            fg="#ffffff",
            activebackground=color,
            activeforeground="#ffffff",
            disabledforeground="#94a3b8",
        )

    def update_details(self):
        self.style_action_button(
            self.info_button,
            self._selected is not None,
            "#075985",
        )
        self.refresh_device_info()
        self.style_action_button(
            self.approve_button,
            self.can_trust_action("approve"),
            "#14532d",
        )
        self.style_action_button(
            self.revoke_button,
            self.can_trust_action("revoke"),
            "#7f1d1d",
        )
        self.style_action_button(
            self.remember_button,
            self.can_trust_action("remember"),
            "#6d28d9",
        )
        self.style_action_button(
            self.forget_button,
            self.can_trust_action("forget"),
            "#475569",
        )
        node = self._selected

        if node is None:
            self.details.config(text="Select a device")
            return

        kind = "GATEWAY" if node.is_gateway else "OBSERVED"

        message = f"{kind} | {node.ip} | {node.interface}"
        message += " | APPROVED" if node.is_approved else " | UNAPPROVED"

        if node.is_known:
            message += " | KNOWN"

        if node.identity_conflict:
            message += " | IDENTITY CONFLICT"

        if node.alert_level and node.alert_kind:
            event = node.alert_kind.replace("_", " ").upper()
            message += f" | {node.alert_level}: {event}"

        self.details.config(text=message)
