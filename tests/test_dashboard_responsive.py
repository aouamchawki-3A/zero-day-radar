import time
import tkinter as tk

import pytest

from dashboard import LiveSOCDashboard


@pytest.fixture
def dashboard():
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        if "display" in str(exc).lower():
            pytest.skip("GUI display unavailable")
        raise

    try:
        root.withdraw()
        root.overrideredirect(True)

        app = LiveSOCDashboard(root)

        yield root, app

    finally:
        root.destroy()


@pytest.mark.parametrize("width,height", [
    (1150, 740),
    (900, 600),
])
def test_responsive_dashboard(
    dashboard, width, height
):
    root, app = dashboard

    root.geometry(f"{width}x{height}+0+0")
    root.deiconify()

    deadline = time.monotonic() + 2.0

    while time.monotonic() < deadline:
        root.update()

        if (
            root.winfo_ismapped()
            and root.winfo_width() == width
            and root.winfo_height() == height
        ):
            break

        time.sleep(0.01)

    assert root.winfo_width() == width
    assert root.winfo_height() == height

    widgets = {
        "START": app.btn_start,
        "STOP": app.btn_stop,
        "CLEAR LOGS": app.btn_clear,
        "THREAT ANALYSIS": app.btn_threat_analysis,
        "SYSTEM INFO": app.system_info,
        "LIVENESS": app.python_liveness_status,
        "READINESS": app.python_readiness_status,
        "SENSOR": app.python_sensor_status,
        "SESSION TIMER": app.session_timer_label,
        "STATUS BADGE": app.status_badge,
        "TOTAL EVENTS": app.card_events,
        "HIGH ALERTS": app.card_alerts,
        "ENGINE STATUS": app.card_status,
        "THREAT STATUS": app.card_threat,
        "PAUSE DISPLAY": app.btn_pause_display,
        "DISPLAY STATUS": app.display_status,
        "ACTIVITY SUMMARY": app.activity_summary,
    }

    states = (
        "INACTIVE",
        "READY",
        "READY (first check)",
        "THREAT DETECTED",
        "UNRESPONSIVE",
    )

    for state in states:
        app.python_sensor_status.config(
            text="PYTHON SENSOR\n" + state
        )

        root.update_idletasks()
        root.update()

        for name, widget in widgets.items():
            context = (
                f"{width}x{height}: "
                f"{state}: {name}"
            )

            assert widget.winfo_ismapped(), context

            assert (
                widget.winfo_width()
                >= widget.winfo_reqwidth()
            ), context

            assert (
                widget.winfo_height()
                >= widget.winfo_reqheight()
            ), context

        assert app.log_area.winfo_ismapped()
        assert app.log_area.winfo_width() >= 300
        assert app.log_area.winfo_height() >= 100

        assert app.activity_canvas.winfo_ismapped()
        assert app.activity_canvas.winfo_height() >= 46

    assert not app.is_running
    assert app.process is None
    assert app.total_events == 0
    assert app.high_alerts == 0
