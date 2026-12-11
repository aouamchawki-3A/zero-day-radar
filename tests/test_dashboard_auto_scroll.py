import tkinter as tk
from unittest.mock import Mock

import pytest

from dashboard import LiveSOCDashboard


@pytest.mark.parametrize("enabled", [True, False])
def test_auto_scroll(enabled):
    app = LiveSOCDashboard.__new__(LiveSOCDashboard)
    app.display_paused = False
    app.auto_scroll = Mock()
    app.log_area = Mock()

    app.auto_scroll.get.return_value = enabled
    app.log_area.index.return_value = "2.0"

    LiveSOCDashboard.log(
        app, "Test security event", "HIGH"
    )

    app.log_area.insert.assert_called_once()

    args = app.log_area.insert.call_args.args
    assert args[0] == tk.END
    assert "Test security event" in args[1]
    assert args[2] == "HIGH"

    if enabled:
        app.log_area.see.assert_called_once_with(tk.END)
    else:
        app.log_area.see.assert_not_called()
