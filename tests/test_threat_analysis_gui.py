import gc
import time
import tkinter as tk
from unittest.mock import patch

import pytest

from threat_analysis_window import ThreatAnalysisWindow


@pytest.fixture
def root():
    gc.collect()

    try:
        instance = tk.Tk()
    except tk.TclError as exc:
        if "display" in str(exc).lower():
            pytest.skip("GUI display unavailable")
        raise

    instance.withdraw()

    try:
        yield instance
    finally:
        instance.destroy()
        gc.collect()


@pytest.fixture
def window(root):
    instance = ThreatAnalysisWindow(root)
    root.update_idletasks()

    try:
        yield instance
    finally:
        if instance.winfo_exists():
            instance.destroy()

        root.update_idletasks()


@pytest.mark.parametrize("kind,limit", [
    ("url", 16384),
    ("jwt", 16384),
    ("email", 65536),
    ("clickfix", 65536),
])
@pytest.mark.parametrize("oversized", [False, True])
def test_real_input_limits(
    window, kind, limit, oversized
):
    window.kind.set(kind)

    raw = "x" * (limit + int(oversized))

    window.input_area.insert("1.0", raw)

    with patch(
        "threat_analysis_window.threading.Thread"
    ) as worker:
        window.start_analysis()

    assert window.input_area.get(
        "1.0", "end-1c"
    ) == ""

    if oversized:
        worker.assert_not_called()
        assert not window.busy
        assert window.poll_id is None

        assert window.level_label.cget(
            "text"
        ) == "INPUT LIMIT EXCEEDED"

    else:
        worker.return_value.start.assert_called_once()

        assert window.busy
        assert window.poll_id is not None

        assert window.input_area.cget(
            "state"
        ) == tk.DISABLED


def test_real_poll_cancellation(root, window):
    window.input_area.insert(
        "1.0", "https://example.test"
    )

    with patch(
        "threat_analysis_window.threading.Thread"
    ):
        window.start_analysis()

    poll_id = window.poll_id
    assert poll_id is not None

    root.tk.call("after", "info", poll_id)

    window.destroy()

    assert window.poll_id is None

    with pytest.raises(tk.TclError):
        root.tk.call("after", "info", poll_id)

    root.update()


def test_real_analysis_privacy(root, window):
    raw = (
        "http://privateuser:privatepassword@"
        "example.test/?token=syntheticsecret"
    )

    window.input_area.insert("1.0", raw)
    window.start_analysis()

    deadline = time.monotonic() + 5.0

    while window.busy and time.monotonic() < deadline:
        root.update()
        time.sleep(0.01)

    assert not window.busy
    assert window.poll_id is None

    assert window.input_area.get(
        "1.0", "end-1c"
    ) == ""

    assert window.input_area.cget(
        "state"
    ) == tk.NORMAL

    assert window.output_area.cget(
        "state"
    ) == tk.DISABLED

    output = window.output_area.get(
        "1.0", "end-1c"
    )

    assert "TRUST VERIFIED: NO" in output
    assert "RISK EXPLANATION" in output
    assert "ANALYSIS STATUS: PARSED" in output

    for secret in (
        "privateuser",
        "privatepassword",
        "syntheticsecret",
        "example.test"
    ):
        assert secret not in output

    window.clear()

    assert window.output_area.get(
        "1.0", "end-1c"
    ) == ""

    assert window.score_label.cget(
        "text"
    ) == "RISK SCORE: --"



@pytest.mark.parametrize("kind", [
    "url", "email", "jwt", "clickfix"
])
def test_soc_analysis_isolation(
    root, kind, capfd, caplog
):
    import base64
    import json
    import logging
    import queue

    from unittest.mock import Mock
    from dashboard import LiveSOCDashboard

    caplog.set_level(logging.DEBUG)

    if kind == "url":
        raw = (
            "https://isolateduser:isolatedpassword@"
            "isolated.example.test/"
            "?token=isolatedtoken"
        )

        secrets = (
            raw,
            "isolateduser",
            "isolatedpassword",
            "isolated.example.test",
            "isolatedtoken"
        )

    elif kind == "email":
        raw = (
            "From: Isolated Sender "
            "<isolated@example.test>\n"
            "Reply-To: private@other.test"
        )

        secrets = (
            raw,
            "Isolated Sender",
            "isolated@example.test",
            "private@other.test"
        )

    elif kind == "clickfix":
        raw = (
            "<p>Verify you are human.</p>"
            "<p>Open the terminal and paste the command.</p>"
            '<button data-clipboard-text="ISOLATED_PRIVATE_TEST">'
            "Copy</button>"
            '<a href="/isolated-private.exe" hidden>Download</a>'
        )

        secrets = (
            raw,
            "ISOLATED_PRIVATE_TEST",
            "/isolated-private.exe"
        )

    else:
        def encode(value):
            return base64.urlsafe_b64encode(
                json.dumps(value).encode()
            ).decode().rstrip("=")

        payload = encode({
            "exp": 4102444800,
            "email": "jwt-private@example.test",
            "secret": "isolated-jwt-secret"
        })

        raw = ".".join((
            encode({"alg": "none"}),
            payload,
            ""
        ))

        secrets = (
            raw,
            payload,
            "jwt-private@example.test",
            "isolated-jwt-secret"
        )

    app = LiveSOCDashboard.__new__(LiveSOCDashboard)
    app.root = root
    app.closing = False
    app.threat_analysis_window = None
    app.log = Mock()
    app.event_queue = Mock(wraps=queue.Queue())

    try:
        app.open_threat_analysis()

        window = app.threat_analysis_window

        assert isinstance(
            window, ThreatAnalysisWindow
        )

        window.kind.set(kind)
        window.input_area.insert("1.0", raw)
        window.start_analysis()

        deadline = time.monotonic() + 12

        while (
            window.busy
            and time.monotonic() < deadline
        ):
            root.update()
            time.sleep(0.01)

        assert not window.busy
        assert window.poll_id is None

        assert window.input_area.get(
            "1.0", "end-1c"
        ) == ""

        output = window.output_area.get(
            "1.0", "end-1c"
        )

        assert "ANALYSIS STATUS: PARSED" in output
        assert "TRUST VERIFIED: NO" in output
        assert "RISK EXPLANATION" in output

    finally:
        app.close_threat_analysis(force=True)

    captured = capfd.readouterr()

    app.log.assert_not_called()
    assert app.event_queue.mock_calls == []
    assert app.threat_analysis_window is None

    for secret in secrets:
        assert secret not in output
        assert secret not in captured.out
        assert secret not in captured.err
        assert secret not in caplog.text



def test_real_clickfix_analysis(root, window):
    buttons = [
        button for button in window.mode_buttons
        if button.cget("value") == "clickfix"
    ]

    assert len(buttons) == 1

    buttons[0].invoke()
    assert window.kind.get() == "clickfix"

    raw = (
        "<p>Verify you are human.</p>"
        "<p>Open the terminal and paste the command.</p>"
        '<button data-clipboard-text="PRIVATE_TEST">'
        "Copy</button>"
        '<a href="/sample.exe" hidden>Download</a>'
    )

    window.input_area.insert("1.0", raw)
    window.start_analysis()

    deadline = time.monotonic() + 5.0

    while window.busy and time.monotonic() < deadline:
        root.update()
        time.sleep(0.01)

    assert not window.busy
    assert window.poll_id is None

    assert window.score_label.cget("text") == (
        "RISK SCORE: 70/100"
    )
    assert window.level_label.cget("text") == "HIGH"

    assert window.input_area.get("1.0", "end-1c") == ""

    output = window.output_area.get("1.0", "end-1c")

    assert "TRUST VERIFIED: NO" in output
    assert "clickfix hidden executable link" in output
    assert "PRIVATE_TEST" not in output
    assert "/sample.exe" not in output
