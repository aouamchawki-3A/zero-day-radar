import queue
import tkinter as tk
from unittest.mock import Mock, patch

import pytest

from dashboard import LiveSOCDashboard
from threat_analysis_window import ThreatAnalysisWindow


@pytest.fixture
def app():
    dashboard = LiveSOCDashboard.__new__(
        LiveSOCDashboard
    )
    dashboard.root = Mock()
    dashboard.closing = False
    dashboard.threat_analysis_window = None
    return dashboard


@pytest.fixture
def window():
    instance = Mock()
    instance.winfo_exists.return_value = True
    instance.busy = False
    return instance


def test_open_window(app, window):
    with patch(
        "dashboard.ThreatAnalysisWindow",
        return_value=window
    ) as constructor:
        app.open_threat_analysis()

    constructor.assert_called_once_with(app.root)
    assert app.threat_analysis_window is window

    window.protocol.assert_called_once_with(
        "WM_DELETE_WINDOW",
        app.close_threat_analysis
    )


def test_prevent_duplicate_window(app, window):
    app.threat_analysis_window = window

    with patch(
        "dashboard.ThreatAnalysisWindow"
    ) as constructor:
        app.open_threat_analysis()

    constructor.assert_not_called()
    window.deiconify.assert_called_once()
    window.lift.assert_called_once()
    window.focus_set.assert_called_once()


def test_open_blocked_during_shutdown(app):
    app.closing = True

    with patch(
        "dashboard.ThreatAnalysisWindow"
    ) as constructor:
        app.open_threat_analysis()

    constructor.assert_not_called()
    assert app.threat_analysis_window is None


def test_close_idle_window(app, window):
    app.threat_analysis_window = window

    app.close_threat_analysis()

    window.destroy.assert_called_once()
    window.withdraw.assert_not_called()
    assert app.threat_analysis_window is None


def test_busy_window_hide_and_reopen(app, window):
    app.threat_analysis_window = window
    window.busy = True

    app.close_threat_analysis()

    window.withdraw.assert_called_once()
    window.destroy.assert_not_called()
    assert app.threat_analysis_window is window

    with patch(
        "dashboard.ThreatAnalysisWindow"
    ) as constructor:
        app.open_threat_analysis()

    constructor.assert_not_called()
    window.deiconify.assert_called_once()
    assert window.busy is True


def test_force_close_busy_window(app, window):
    app.threat_analysis_window = window
    window.busy = True

    app.close_threat_analysis(force=True)

    window.destroy.assert_called_once()
    window.withdraw.assert_not_called()
    assert app.threat_analysis_window is None


def test_recreate_destroyed_window(app, window):
    previous = Mock()
    previous.winfo_exists.return_value = False
    app.threat_analysis_window = previous

    with patch(
        "dashboard.ThreatAnalysisWindow",
        return_value=window
    ) as constructor:
        app.open_threat_analysis()

    constructor.assert_called_once_with(app.root)
    assert app.threat_analysis_window is window


def test_destroy_cancels_pending_poll():
    window = ThreatAnalysisWindow.__new__(
        ThreatAnalysisWindow
    )
    window.poll_id = "after#123"
    window.after_cancel = Mock()

    with patch.object(
        tk.Toplevel, "destroy"
    ) as destroy:
        window.destroy()

    window.after_cancel.assert_called_once_with(
        "after#123"
    )
    assert window.poll_id is None
    destroy.assert_called_once()


def test_destroy_without_pending_poll():
    window = ThreatAnalysisWindow.__new__(
        ThreatAnalysisWindow
    )
    window.poll_id = None
    window.after_cancel = Mock()

    with patch.object(
        tk.Toplevel, "destroy"
    ) as destroy:
        window.destroy()

    window.after_cancel.assert_not_called()
    destroy.assert_called_once()


def create_poll_window():
    window = ThreatAnalysisWindow.__new__(
        ThreatAnalysisWindow
    )
    window.results = queue.Queue(maxsize=1)
    window.poll_id = "after#1"
    window.busy = True
    window.worker = Mock()
    window.worker.is_alive.return_value = True
    window.deadline = float("inf")
    window.timed_out = False
    window.after = Mock(return_value="after#2")
    window.set_busy_controls = Mock()
    window.render_result = Mock()
    return window


def test_poll_waits_for_result():
    window = create_poll_window()

    window.poll_result()

    assert window.busy is True
    assert window.poll_id == "after#2"

    window.after.assert_called_once_with(
        50, window.poll_result
    )
    window.render_result.assert_not_called()
    window.set_busy_controls.assert_not_called()


def test_poll_receives_result():
    window = create_poll_window()
    result = {"score": 80, "level": "HIGH"}
    window.worker.is_alive.return_value = False
    window.results.put_nowait(result)

    window.poll_result()

    assert window.busy is False
    assert window.poll_id is None
    assert window.results.empty()

    window.set_busy_controls.assert_called_once_with(
        False
    )
    window.render_result.assert_called_once_with(
        result
    )
    window.after.assert_not_called()


def create_input_window(kind="url", raw=""):
    window = create_poll_window()
    window.busy = False
    window.poll_id = None

    window.kind = Mock()
    window.kind.get.return_value = kind

    window.input_area = Mock()
    window.input_area.get.return_value = raw
    window.input_area.compare.return_value = True

    window.score_label = Mock()
    window.level_label = Mock()
    window.write_output = Mock()

    window.analyze_button = Mock()
    window.clear_button = Mock()
    window.mode_buttons = [Mock(), Mock(), Mock()]

    return window


@pytest.mark.parametrize("kind,limit", [
    ("url", 16384),
    ("jwt", 16384),
    ("email", 65536),
])
def test_input_at_limit(kind, limit):
    raw = "x" * limit
    window = create_input_window(kind, raw)

    with patch(
        "threat_analysis_window.threading.Thread"
    ) as worker:

        def verify_cleared():
            window.input_area.delete.assert_called_once_with(
                "1.0", tk.END
            )

        worker.return_value.start.side_effect = verify_cleared
        window.start_analysis()

    window.input_area.compare.assert_called_once_with(
        "end-1c", "<=", f"1.0 + {limit} chars"
    )

    worker.assert_called_once_with(
        target=window.run_analysis,
        args=(window.results, kind, raw),
        daemon=True
    )

    worker.return_value.start.assert_called_once()
    assert window.busy is True
    assert window.poll_id == "after#2"
    window.set_busy_controls.assert_called_once_with(True)


@pytest.mark.parametrize("kind", [
    "url", "jwt", "email"
])
def test_reject_oversized_input(kind):
    window = create_input_window(kind)
    window.input_area.compare.return_value = False

    with patch(
        "threat_analysis_window.threading.Thread"
    ) as worker:
        window.start_analysis()

    worker.assert_not_called()
    window.input_area.get.assert_not_called()

    window.input_area.delete.assert_called_once_with(
        "1.0", tk.END
    )

    assert not window.busy
    assert window.poll_id is None

    window.level_label.config.assert_called_with(
        text="INPUT LIMIT EXCEEDED",
        fg="#f87171"
    )


def test_reject_empty_input():
    window = create_input_window(raw=" \n\t ")

    with patch(
        "threat_analysis_window.threading.Thread"
    ) as worker:
        window.start_analysis()

    worker.assert_not_called()
    assert not window.busy
    window.after.assert_not_called()

    window.level_label.config.assert_called_with(
        text="EMPTY INPUT",
        fg="#facc15"
    )


def test_block_duplicate_analysis():
    window = create_input_window()
    window.busy = True

    with patch(
        "threat_analysis_window.threading.Thread"
    ) as worker:
        window.start_analysis()

    worker.assert_not_called()
    window.input_area.get.assert_not_called()
    window.input_area.delete.assert_not_called()


def test_worker_start_failure():
    window = create_input_window(
        raw="https://example.test"
    )

    with patch(
        "threat_analysis_window.threading.Thread"
    ) as worker:
        worker.return_value.start.side_effect = (
            RuntimeError("synthetic-private-error")
        )

        window.start_analysis()

    assert not window.busy
    assert window.poll_id is None
    window.after.assert_not_called()

    assert [
        call.args[0]
        for call in window.set_busy_controls.call_args_list
    ] == [True, False]

    window.level_label.config.assert_called_with(
        text="ANALYSIS EXECUTION FAILED",
        fg="#f87171"
    )


def test_worker_result_privacy(capsys):
    results = queue.Queue(maxsize=1)

    raw = (
        "http://privateuser:privatepassword@"
        "example.test/?token=syntheticsecret"
    )

    ThreatAnalysisWindow.run_analysis(
        results, "url", raw
    )

    result = results.get_nowait()
    captured = capsys.readouterr()

    assert result["score"] > 0
    assert result["trust_verified"] is False

    for secret in (
        "privateuser",
        "privatepassword",
        "syntheticsecret",
        "example.test"
    ):
        assert secret not in repr(result)
        assert secret not in captured.out
        assert secret not in captured.err

    assert results.empty()


def test_render_result_privacy():
    window = create_input_window()
    results = queue.Queue(maxsize=1)

    ThreatAnalysisWindow.run_analysis(
        results,
        "url",
        "http://privateuser:privatepassword@"
        "example.test/?token=syntheticsecret"
    )

    result = results.get_nowait()

    ThreatAnalysisWindow.render_result(
        window, result
    )

    output = window.write_output.call_args.args[0]

    assert "TRUST VERIFIED: NO" in output
    assert "RISK EXPLANATION" in output

    for secret in (
        "privateuser",
        "privatepassword",
        "syntheticsecret",
        "example.test"
    ):
        assert secret not in output


@pytest.mark.parametrize("kind", [
    "url", "email", "jwt"
])
def test_worker_exception_recovery(kind, capsys):
    results = queue.Queue(maxsize=1)

    with patch(
        "threat_analysis_window.analyze_threat",
        side_effect=RuntimeError(
            "synthetic-private-exception"
        )
    ):
        ThreatAnalysisWindow.run_analysis(
            results,
            kind,
            "synthetic-private-input"
        )

    result = results.get_nowait()

    assert result["score"] is None
    assert result["level"] == "NOT_ASSESSED"
    assert result["coverage"] == "NOT_ASSESSED"
    assert result["trust_verified"] is False
    assert result["analysis"]["status"] == "invalid"

    assert result["analysis"]["indicators"] == (
        "analysis_execution_failed",
    )

    if kind == "jwt":
        assert result["analysis"]["signature_verified"] is False

    if kind == "email":
        assert result["analysis"]["authentication_verified"] is False

    captured = capsys.readouterr()

    for secret in (
        "synthetic-private-input",
        "synthetic-private-exception"
    ):
        assert secret not in repr(result)
        assert secret not in captured.out
        assert secret not in captured.err

    assert results.empty()


def create_timeout_window():
    window = create_input_window()
    window.busy = True
    window.deadline = 110.0
    window.worker.is_alive.return_value = True
    return window


def test_analysis_timeout():
    window = create_timeout_window()

    with patch(
        "threat_analysis_window.time.monotonic",
        return_value=110.0
    ):
        window.poll_result()

    assert window.timed_out
    assert window.busy
    assert window.poll_id == "after#2"

    window.level_label.config.assert_called_once_with(
        text="ANALYSIS TIMEOUT",
        fg="#f87171"
    )

    window.after.assert_called_once_with(
        250, window.poll_result
    )

    window.render_result.assert_not_called()
    window.set_busy_controls.assert_not_called()

    assert "No risk conclusion" in (
        window.write_output.call_args.args[0]
    )


def test_timeout_blocks_new_analysis():
    window = create_timeout_window()
    window.timed_out = True

    window.poll_result()

    with patch(
        "threat_analysis_window.threading.Thread"
    ) as worker:
        window.start_analysis()

    worker.assert_not_called()
    assert window.busy
    assert window.timed_out

    window.after.assert_called_once_with(
        250, window.poll_result
    )

    window.render_result.assert_not_called()


def test_timeout_discards_late_result():
    window = create_timeout_window()
    window.timed_out = True

    window.results.put_nowait({
        "score": 80,
        "level": "HIGH"
    })

    window.poll_result()

    assert window.busy
    window.render_result.assert_not_called()

    window.worker.is_alive.return_value = False

    window.poll_result()

    assert window.results.empty()
    assert not window.busy
    assert window.worker is None
    assert window.deadline is None
    assert window.poll_id is None

    window.render_result.assert_not_called()

    window.set_busy_controls.assert_called_once_with(
        False
    )


def test_timeout_recovers_without_result():
    window = create_timeout_window()
    window.timed_out = True
    window.worker.is_alive.return_value = False

    window.poll_result()

    assert not window.busy
    assert window.worker is None
    assert window.deadline is None
    assert window.poll_id is None
    assert window.results.empty()

    window.set_busy_controls.assert_called_once_with(
        False
    )

    window.render_result.assert_not_called()
    window.after.assert_not_called()


def test_worker_exit_without_result():
    window = create_timeout_window()
    window.worker.is_alive.return_value = False

    with patch(
        "threat_analysis_window.time.monotonic",
        return_value=109.0
    ):
        window.poll_result()

    assert not window.busy
    assert window.worker is None
    assert window.deadline is None
    assert window.poll_id is None

    window.level_label.config.assert_called_once_with(
        text="ANALYSIS EXECUTION FAILED",
        fg="#f87171"
    )

    window.set_busy_controls.assert_called_once_with(
        False
    )

    window.render_result.assert_not_called()
    window.after.assert_not_called()


def test_restart_after_timeout():
    window = create_timeout_window()
    window.timed_out = True
    window.worker.is_alive.return_value = False

    window.results.put_nowait({
        "score": 80,
        "level": "HIGH"
    })

    window.poll_result()

    assert not window.busy
    assert window.results.empty()

    window.input_area.get.return_value = (
        "https://example.test"
    )

    with patch(
        "threat_analysis_window.threading.Thread"
    ) as worker:
        with patch(
            "threat_analysis_window.time.monotonic",
            return_value=200.0
        ):
            window.start_analysis()

        worker.return_value.start.assert_called_once()

        assert window.worker is worker.return_value

    assert window.busy
    assert not window.timed_out
    assert window.deadline == 210.0

    result = {
        "score": 0,
        "level": "NO_WEIGHTED_INDICATORS"
    }

    window.results.put_nowait(result)
    window.worker.is_alive.return_value = False

    with patch(
        "threat_analysis_window.time.monotonic",
        return_value=209.0
    ):
        window.poll_result()

    assert not window.busy
    assert window.results.empty()

    window.render_result.assert_called_once_with(
        result
    )


@pytest.mark.parametrize("running", [True, False])
def test_manual_analysis_isolated_from_soc(app, running):
    from python.risk_engine import RiskEngine

    app.is_running = running
    app.total_events = 0
    app.high_alerts = 0
    app.session_threat_level = "NO ALERTS"
    app.risk_engine = RiskEngine()
    app.event_queue = queue.Queue()
    app.log = Mock()
    app.update_kpi = Mock()
    app.card_threat = Mock()

    window = create_input_window()
    window.busy = True
    app.threat_analysis_window = window

    ThreatAnalysisWindow.run_analysis(
        window.results,
        "url",
        "http://privateuser:privatepassword@"
        "example.test/?token=syntheticsecret"
    )

    window.worker.is_alive.return_value = False
    window.poll_result()

    result = window.render_result.call_args.args[0]

    assert result["score"] > 0
    assert result["trust_verified"] is False

    assert app.total_events == 0
    assert app.high_alerts == 0
    assert app.session_threat_level == "NO ALERTS"
    assert app.is_running is running

    assert not app.risk_engine.events
    assert not app.risk_engine.entity_risk_scores
    assert not app.risk_engine.alerted_entities
    assert app.event_queue.empty()

    app.log.assert_not_called()
    app.update_kpi.assert_not_called()
    app.card_threat.config.assert_not_called()


@pytest.mark.parametrize("status,indicators,score,level,color", [
    (
        "invalid", (), None,
        "NOT_ASSESSED", "#94a3b8"
    ),
    (
        "parsed", (), 0,
        "NO_WEIGHTED_INDICATORS", "#94a3b8"
    ),
    (
        "parsed", ("ip_literal_host",), 15,
        "LOW", "#38bdf8"
    ),
    (
        "parsed",
        ("ip_literal_host", "unencrypted_http"),
        25, "MEDIUM", "#facc15"
    ),
    (
        "parsed",
        ("embedded_userinfo", "embedded_different_host"),
        55, "HIGH", "#f87171"
    ),
])
def test_risk_presentation(
    status, indicators, score, level, color
):
    from python.threat_analysis.risk_assessment import (
        assess_risk
    )

    window = create_input_window()

    result = assess_risk("url", {
        "status": status,
        "indicators": indicators
    })

    assert result["score"] == score
    assert result["level"] == level

    ThreatAnalysisWindow.render_result(
        window, result
    )

    score_text = (
        "--" if score is None else f"{score}/100"
    )

    window.score_label.config.assert_called_once_with(
        text="RISK SCORE: " + score_text,
        fg=color
    )

    window.level_label.config.assert_called_once_with(
        text=level.replace("_", " "),
        fg=color
    )

    output = window.write_output.call_args.args[0]

    assert "Heuristic score, not a probability." in output
    assert "Trust was not verified." in output
    assert "This is not a safety verdict." in output
    assert "TRUST VERIFIED: NO" in output
    assert result["trust_verified"] is False


@pytest.mark.parametrize("indicators,expected_score", [
    (("query_decode_limit",), 0),
    (("query_decode_limit", "unencrypted_http"), 10),
])
def test_limited_coverage_warning(
    indicators, expected_score
):
    from python.threat_analysis.risk_assessment import (
        assess_risk
    )

    window = create_input_window()

    result = assess_risk("url", {
        "status": "parsed",
        "indicators": indicators
    })

    assert result["coverage"] == "LIMITED"
    assert result["score"] == expected_score

    ThreatAnalysisWindow.render_result(
        window, result
    )

    output = window.write_output.call_args.args[0]

    assert "COVERAGE: LIMITED" in output
    assert (
        "Coverage limited: some indicators may be missed."
        in output
    )
    assert "This is not a safety verdict." in output


def test_capped_score_explanation():
    from python.threat_analysis.risk_assessment import (
        assess_risk
    )

    window = create_input_window()

    result = assess_risk("url", {
        "status": "parsed",
        "indicators": (
            "embedded_userinfo",
            "embedded_different_host",
            "ip_literal_host",
            "jwt_unsigned_token",
            "unencrypted_http",
            "jwt_status_invalid",
            "multiple_encoding_layers",
            "non_default_port"
        )
    })

    assert result["score"] == 100
    assert result["level"] == "HIGH"

    assert sum(
        reason["weight"]
        for reason in result["reasons"]
    ) == 115

    ThreatAnalysisWindow.render_result(
        window, result
    )

    output = window.write_output.call_args.args[0]

    assert (
        "Uncapped total: 115; score capped at 100."
        in output
    )

    window.score_label.config.assert_called_once_with(
        text="RISK SCORE: 100/100",
        fg="#f87171"
    )


@pytest.mark.parametrize("now", [110.0, 110.01])
@pytest.mark.parametrize("alive", [True, False])
def test_queued_result_at_or_after_deadline(now, alive):
    window = create_timeout_window()
    window.worker.is_alive.return_value = alive

    window.results.put_nowait({
        "score": 80,
        "level": "HIGH"
    })

    with patch(
        "threat_analysis_window.time.monotonic",
        return_value=now
    ):
        window.poll_result()

    assert window.timed_out
    assert window.busy is alive

    window.render_result.assert_not_called()

    window.level_label.config.assert_called_once_with(
        text="ANALYSIS TIMEOUT",
        fg="#f87171"
    )

    if alive:
        window.set_busy_controls.assert_not_called()

        with patch(
            "threat_analysis_window.threading.Thread"
        ) as worker:
            window.start_analysis()

        worker.assert_not_called()

        window.worker.is_alive.return_value = False
        window.poll_result()

    assert not window.busy
    assert window.results.empty()
    assert window.worker is None
    assert window.deadline is None
    assert window.poll_id is None

    window.render_result.assert_not_called()


def test_result_waits_for_worker_exit():
    window = create_timeout_window()

    result = {
        "score": 80,
        "level": "HIGH"
    }

    window.results.put_nowait(result)

    with patch(
        "threat_analysis_window.time.monotonic",
        return_value=109.0
    ):
        window.poll_result()

    assert window.busy
    assert not window.results.empty()

    window.render_result.assert_not_called()
    window.set_busy_controls.assert_not_called()

    with patch(
        "threat_analysis_window.threading.Thread"
    ) as worker:
        window.start_analysis()

    worker.assert_not_called()

    window.worker.is_alive.return_value = False

    with patch(
        "threat_analysis_window.time.monotonic",
        return_value=109.5
    ):
        window.poll_result()

    assert not window.busy
    assert not window.timed_out
    assert window.results.empty()
    assert window.worker is None

    window.render_result.assert_called_once_with(result)


def test_expired_worker_without_result():
    window = create_timeout_window()
    window.worker.is_alive.return_value = False

    with patch(
        "threat_analysis_window.time.monotonic",
        return_value=110.01
    ):
        window.poll_result()

    assert window.timed_out
    assert not window.busy
    assert window.worker is None
    assert window.poll_id is None

    window.level_label.config.assert_called_once_with(
        text="ANALYSIS TIMEOUT",
        fg="#f87171"
    )

    window.render_result.assert_not_called()
