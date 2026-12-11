import tkinter as tk
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from dashboard import LiveSOCDashboard


LEVELS = (
    "INFO", "SUCCESS", "WARNING", "HIGH", "ERROR"
)


@pytest.mark.parametrize("selected", ("ALL", *LEVELS))
@pytest.mark.parametrize("auto_scroll", [True, False])
def test_event_filter(selected, auto_scroll):
    app = SimpleNamespace(
        log_area=Mock(),
        auto_scroll=Mock(),
        total_events=100,
        high_alerts=5,
        session_threat_level="HIGH"
    )

    app.auto_scroll.get.return_value = auto_scroll

    LiveSOCDashboard.set_event_filter(app, selected)

    assert app.log_area.tag_config.call_args_list == [
        call(
            level,
            elide=(selected != "ALL" and selected != level)
        )
        for level in LEVELS
    ]

    app.log_area.delete.assert_not_called()
    app.log_area.insert.assert_not_called()

    assert app.total_events == 100
    assert app.high_alerts == 5
    assert app.session_threat_level == "HIGH"

    if auto_scroll:
        app.log_area.see.assert_called_once_with(tk.END)
    else:
        app.log_area.see.assert_not_called()


def test_invalid_event_filter():
    app = SimpleNamespace(
        log_area=Mock(),
        auto_scroll=Mock()
    )

    LiveSOCDashboard.set_event_filter(app, "INVALID")

    assert not app.log_area.mock_calls
    assert not app.auto_scroll.mock_calls
