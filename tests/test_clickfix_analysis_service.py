from python.threat_analysis import analysis_service as service


def test_benign_verification():
    result = service.analyze_threat(
        "clickfix",
        "Verify you are human. Select the images.",
    )

    assert result["score"] == 0
    assert result["level"] == "NO_WEIGHTED_INDICATORS"
    assert not result["trust_verified"]


def test_terminal_documentation():
    result = service.analyze_threat(
        "clickfix",
        "Open the terminal and paste the command.",
    )

    assert result["score"] == 20
    assert result["level"] == "LOW"


def test_combined_indicators():
    result = service.analyze_threat(
        "clickfix",
        "Verify you are human. "
        "Open the terminal and paste the command.",
    )

    assert result["score"] == 55
    assert result["level"] == "HIGH"
    assert result["coverage"] == "STRUCTURAL_ONLY"
    assert not result["trust_verified"]


def test_download_instruction():
    result = service.analyze_threat(
        "clickfix",
        "Download the executable and run it.",
    )

    assert result["score"] == 15
    assert result["level"] == "LOW"


def test_invalid_not_assessed():
    result = service.analyze_threat(
        "clickfix", ""
    )

    assert result["analysis"]["status"] == "invalid"
    assert result["analysis"]["indicators"] == ("invalid_input",)
    assert result["score"] is None
    assert result["level"] == "NOT_ASSESSED"


def test_reject_unapproved_output(monkeypatch):
    secret = "PRIVATE_TEST_VALUE_12345"

    monkeypatch.setattr(
        service,
        "analyze_clickfix",
        lambda raw: {
            "status": "parsed",
            "indicators": (secret,),
        },
    )

    result = service.analyze_threat(
        "clickfix", "test"
    )

    assert result["analysis"]["indicators"] == (
        "analysis_output_rejected",
    )
    assert result["score"] is None
    assert secret not in repr(result)


def test_clipboard_control_unweighted():
    result = service.analyze_threat(
        "clickfix",
        '<button data-clipboard-text="SAFE_TEST">'
        "Copy</button>",
    )

    assert result["analysis"]["status"] == "parsed"
    assert result["score"] == 0
    assert "clickfix_clipboard_control" in (
        result["analysis"]["indicators"]
    )


def test_hidden_executable_low_risk():
    result = service.analyze_threat(
        "clickfix",
        '<a href="/sample.exe" hidden>Download</a>',
    )

    assert result["score"] == 15
    assert result["level"] == "LOW"


def test_combined_html_indicators():
    result = service.analyze_threat(
        "clickfix",
        "<p>Verify you are human.</p>"
        "<p>Open the terminal and paste the command.</p>"
        '<button data-clipboard-text="SAFE_TEST">'
        "Copy</button>"
        '<a href="/sample.exe" hidden>Download</a>',
    )

    assert result["score"] == 70
    assert result["level"] == "HIGH"
    assert not result["trust_verified"]
    assert "SAFE_TEST" not in repr(result)
    assert "/sample.exe" not in repr(result)
