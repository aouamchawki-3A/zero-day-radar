import pytest

from python.threat_analysis.clickfix_analyzer import (
    MAX_CLICKFIX_INPUT,
    analyze_clickfix,
)


@pytest.mark.parametrize("prefix,suffix", [
    ("", ""),
    ("<p>", "</p>"),
])
def test_exact_input_limit(prefix, suffix):
    raw = (
        prefix
        + "a" * (
            MAX_CLICKFIX_INPUT
            - len(prefix)
            - len(suffix)
        )
        + suffix
    )

    assert len(raw) == MAX_CLICKFIX_INPUT

    result = analyze_clickfix(raw)

    assert result["status"] == "parsed"
    assert result["indicators"] == ()


def test_unicode_normalization_limit():
    raw = "ß" * MAX_CLICKFIX_INPUT

    result = analyze_clickfix(raw)

    assert result["status"] == "parsed"
    assert result["indicators"] == ()


@pytest.mark.parametrize("raw", [
    "<div><p>Welcome.",
    '<div><span title="unfinished',
    '<a hidden href="https://[example.invalid/sample.exe">'
    "Download</a>",
])
def test_malformed_html(raw):
    result = analyze_clickfix(raw)

    assert result["status"] == "parsed"
    assert result["indicators"] == ()


def test_no_external_interactions():
    from contextlib import ExitStack
    from unittest.mock import patch

    from python.threat_analysis.analysis_service import (
        analyze_threat,
    )

    targets = (
        "socket.socket",
        "socket.create_connection",
        "socket.getaddrinfo",
        "subprocess.Popen",
        "os.system",
        "webbrowser.open",
        "tkinter.Misc.clipboard_get",
        "tkinter.Misc.clipboard_clear",
        "tkinter.Misc.clipboard_append",
    )

    raw = (
        '<button data-clipboard-text="SAFE_TEST">'
        'Copy</button>'
        '<a href="https://example.invalid/sample.exe" hidden>'
        'Download</a>'
    )

    with ExitStack() as stack:
        guards = [
            stack.enter_context(
                patch(
                    target,
                    side_effect=AssertionError(
                        "External interaction forbidden"
                    ),
                )
            )
            for target in targets
        ]

        result = analyze_threat("clickfix", raw)

        for guard in guards:
            guard.assert_not_called()

    assert result["analysis"]["status"] == "parsed"
    assert result["score"] == 15
    assert "SAFE_TEST" not in repr(result)
    assert "example.invalid" not in repr(result)


def test_exception_privacy(monkeypatch, capsys, caplog):
    from python.threat_analysis import analysis_service as service

    secret = "PRIVATE_AUDIT_VALUE_12345"

    def fail(raw):
        raise RuntimeError(raw)

    monkeypatch.setattr(service, "analyze_clickfix", fail)

    result = service.analyze_threat("clickfix", secret)

    captured = capsys.readouterr()

    assert result["analysis"]["indicators"] == (
        "analysis_execution_failed",
    )
    assert result["score"] is None
    assert not result["trust_verified"]
    assert secret not in repr(result)
    assert secret not in captured.out
    assert secret not in captured.err
    assert secret not in caplog.text


@pytest.mark.parametrize("case", [
    "extra_field",
    "too_many_indicators",
    "wrong_analysis_kind",
])
def test_reject_invalid_output(monkeypatch, case):
    from python.threat_analysis import analysis_service as service
    from python.threat_analysis.redaction import MAX_INDICATORS

    output = {
        "status": "parsed",
        "indicators": ("clickfix_terminal_instruction",),
    }

    if case == "extra_field":
        output["raw"] = "PRIVATE_AUDIT_VALUE"

    elif case == "too_many_indicators":
        output["indicators"] *= MAX_INDICATORS + 1

    else:
        output["indicators"] = ("unsigned_token",)

    monkeypatch.setattr(
        service, "analyze_clickfix", lambda raw: output
    )

    result = service.analyze_threat("clickfix", "test")

    assert result["analysis"]["status"] == "invalid"
    assert result["analysis"]["indicators"] == (
        "analysis_output_rejected",
    )
    assert result["score"] is None
    assert "PRIVATE_AUDIT_VALUE" not in repr(result)


def test_duplicate_indicators_not_overweighted(monkeypatch):
    from python.threat_analysis import analysis_service as service

    monkeypatch.setattr(
        service,
        "analyze_clickfix",
        lambda raw: {
            "status": "parsed",
            "indicators": (
                "clickfix_terminal_instruction",
            ) * 10,
        },
    )

    result = service.analyze_threat("clickfix", "test")

    assert result["score"] == 10
    assert result["level"] == "LOW"
    assert len(result["reasons"]) == 1
