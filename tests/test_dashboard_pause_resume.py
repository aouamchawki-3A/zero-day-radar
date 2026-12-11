import json
import tkinter as tk
from collections import deque
from unittest.mock import Mock

from dashboard import LiveSOCDashboard
from python.risk_engine import RiskEngine


def create_dashboard():
    app = LiveSOCDashboard.__new__(LiveSOCDashboard)
    app.display_paused = False
    app.pending_logs = deque(maxlen=1000)
    app.paused_log_dropped = 0
    app.display_status = Mock()
    app.btn_pause_display = Mock()
    app.log_area = Mock()
    app.log_area.index.return_value = "2.0"
    app.auto_scroll = Mock()
    app.auto_scroll.get.return_value = True
    from event_activity import EventActivity
    app.event_activity = EventActivity()
    app.total_events = 0
    app.high_alerts = 0
    app.session_threat_level = "NO ALERTS"
    app.risk_engine = RiskEngine()
    app.card_threat = Mock()
    app.update_kpi = Mock()
    return app


def test_pause_and_resume():
    app = create_dashboard()
    app.toggle_log_display()

    app.log("FIRST EVENT", "HIGH")
    app.log("SECOND EVENT", "INFO")

    assert app.display_paused
    assert len(app.pending_logs) == 2
    app.log_area.insert.assert_not_called()

    expected = [
        part
        for entry in app.pending_logs
        for part in entry
    ]

    app.toggle_log_display()

    assert not app.display_paused
    assert not app.pending_logs
    app.log_area.insert.assert_called_once_with(
        tk.END, *expected
    )


def test_buffer_overflow():
    app = create_dashboard()
    app.toggle_log_display()

    for i in range(1, 1006):
        app.log(f"EVENT {i}", "INFO")

    assert len(app.pending_logs) == 1000
    assert app.paused_log_dropped == 5
    assert app.pending_logs[0][0].endswith("EVENT 6\n")
    assert app.pending_logs[-1][0].endswith("EVENT 1005\n")

    expected = [
        part
        for entry in app.pending_logs
        for part in entry
    ]

    app.toggle_log_display()

    assert not app.pending_logs
    assert app.paused_log_dropped == 0

    calls = app.log_area.insert.call_args_list
    assert len(calls) == 2
    assert calls[0].args == (tk.END, *expected)
    assert "5 old messages dropped" in calls[1].args[1]
    assert calls[1].args[2] == "WARNING"

    assert app.display_status.config.call_args.kwargs[
        "text"
    ] == "DISPLAY LIVE | 5 dropped"


def test_clear_logs_while_paused():
    app = create_dashboard()
    app.session_threat_level = "HIGH"
    app.total_events = 10
    app.high_alerts = 3

    app.toggle_log_display()
    app.log("OLD EVENT", "HIGH")

    app.clear_logs()

    assert app.display_paused
    assert len(app.pending_logs) == 1
    assert "Event log cleared." in app.pending_logs[0][0]
    assert app.paused_log_dropped == 0
    assert app.session_threat_level == "HIGH"
    assert app.total_events == 10
    assert app.high_alerts == 3

    app.log_area.delete.assert_called_once_with(
        "1.0", tk.END
    )


def test_risk_processing_while_paused():
    app = create_dashboard()
    app.toggle_log_display()

    app.process_output(json.dumps({
        "source": "decoy",
        "event": "modify",
        "level": "CRITICAL",
        "detail": "/tmp/test-decoy.txt"
    }))

    assert app.display_paused
    assert app.total_events == 1
    assert app.high_alerts >= 1
    assert app.session_threat_level == "CRITICAL"
    assert len(app.pending_logs) > 0

    app.log_area.insert.assert_not_called()
    app.update_kpi.assert_called()

    app.card_threat.config.assert_called_with(
        text="CRITICAL", fg="#ef4444"
    )

def create_activity_dashboard():
    app = create_dashboard()
    app.activity_rendered_second = None
    app.activity_summary = Mock()
    app.activity_canvas = Mock()
    app.activity_canvas.winfo_width.return_value = 320
    return app


def test_activity_render_and_throttle():
    from unittest.mock import patch

    app = create_activity_dashboard()
    app.event_activity.record(100.0)
    app.event_activity.record(100.1)

    with patch("dashboard.time.monotonic",
               return_value=100.5):
        app.render_event_activity()
        app.render_event_activity()

    app.activity_summary.config.assert_called_once_with(
        text="EVENTS / 60s: 2 | LAST EVENT: 0s ago | PEAK/s: 2"
    )

    app.activity_canvas.create_rectangle.assert_called_once()
    app.activity_canvas.delete.assert_called_once_with(
        "activity"
    )


def test_activity_resize():
    from unittest.mock import patch

    app = create_activity_dashboard()
    app.event_activity.record(100.0)

    with patch("dashboard.time.monotonic",
               return_value=100.5):
        app.render_event_activity()

        first = app.activity_canvas.create_rectangle.call_args

        app.activity_canvas.winfo_width.return_value = 640
        app.render_event_activity(force=True)

    second = app.activity_canvas.create_rectangle.call_args

    assert first.args != second.args
    assert app.activity_canvas.create_rectangle.call_count == 2


def test_activity_visual_expiration():
    from unittest.mock import patch

    app = create_activity_dashboard()
    app.event_activity.record(100.0)

    with patch("dashboard.time.monotonic",
               return_value=160.0):
        app.render_event_activity()

    app.activity_summary.config.assert_called_once_with(
        text="EVENTS / 60s: 0 | LAST EVENT: 60s ago | PEAK/s: 0"
    )

    app.activity_canvas.create_rectangle.assert_not_called()


def test_activity_during_pause():
    from unittest.mock import patch

    app = create_activity_dashboard()
    app.toggle_log_display()

    with patch("dashboard.time.monotonic",
               return_value=100.0):

        app.process_output("Diagnostic message")

        app.process_output(json.dumps({
            "source": "decoy",
            "event": "modify",
            "level": "CRITICAL",
            "detail": "/tmp/activity-test.txt"
        }))

        app.render_event_activity()

    assert app.display_paused
    assert app.total_events == 1
    assert app.session_threat_level == "CRITICAL"
    assert app.event_activity.snapshot(100.0)[1] == 1

    app.log_area.insert.assert_not_called()

    app.activity_summary.config.assert_called_once_with(
        text="EVENTS / 60s: 1 | LAST EVENT: 0s ago | PEAK/s: 1"
    )

    app.clear_logs()

    assert app.event_activity.snapshot(100.0)[1] == 1
    assert app.session_threat_level == "CRITICAL"
