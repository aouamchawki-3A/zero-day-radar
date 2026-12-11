from unittest.mock import Mock, patch
from gui import ZeroDayRadarGUI


def test_gui_alert_deduplication():
    app = ZeroDayRadarGUI.__new__(ZeroDayRadarGUI)
    app.monitoring_active = True
    app.near_text = Mock()

    threat = "[ALERT] Honeypot file deleted."

    with patch("gui.messagebox.showwarning") as warn:
        app.update_ui_background(threat, [], "OK", True)
        assert warn.call_count == 1

        app.update_ui_background(threat, [], "OK", True)
        assert warn.call_count == 1
        assert app.near_text.config.call_args.kwargs["bg"] == "#7f1d1d"

        app.update_ui_background("[OK]", [], "OK", False)

        app.update_ui_background(threat, [], "OK", True)
        assert warn.call_count == 2
