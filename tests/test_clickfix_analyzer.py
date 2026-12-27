import pytest

from python.threat_analysis.clickfix_analyzer import (
    MAX_CLICKFIX_INPUT,
    analyze_clickfix,
)


@pytest.mark.parametrize("raw", [
    None,
    123,
    b"example",
    "",
    "   \n\t",
])
def test_invalid_input(raw):
    result = analyze_clickfix(raw)

    assert result["status"] == "invalid"
    assert result["indicators"] == ("invalid_input",)


def test_input_limit():
    result = analyze_clickfix(
        "a" * (MAX_CLICKFIX_INPUT + 1)
    )

    assert result["status"] == "limit_exceeded"
    assert result["indicators"] == ("input_too_long",)


@pytest.mark.parametrize("text", [
    "Verify you are human. Select the images.",
    "Copy this page link.",
    "This article explains what a terminal is.",
])
def test_benign_text(text):
    result = analyze_clickfix(text)

    assert result["status"] == "parsed"
    assert result["indicators"] == ()


def test_terminal_instruction():
    result = analyze_clickfix(
        "Open the terminal and run the command."
    )

    assert result["indicators"] == (
        "clickfix_terminal_instruction",
    )


def test_clipboard_and_terminal():
    result = analyze_clickfix(
        "Open the terminal and paste the command."
    )

    assert set(result["indicators"]) == {
        "clickfix_terminal_instruction",
        "clickfix_clipboard_instruction",
    }


def test_verification_and_execution():
    result = analyze_clickfix(
        "Verify you are human. "
        "Open the terminal and paste the command."
    )

    assert set(result["indicators"]) == {
        "clickfix_terminal_instruction",
        "clickfix_clipboard_instruction",
        "clickfix_verification_execution",
    }


def test_download_and_execution():
    result = analyze_clickfix(
        "Download the executable and run it."
    )

    assert "clickfix_download_execution" in result["indicators"]


def test_no_raw_content_in_result():
    secret = "PRIVATE_TEST_VALUE_12345"

    result = analyze_clickfix(
        "Open the terminal. " + secret
    )

    assert set(result) == {"status", "indicators"}
    assert secret not in repr(result)


def test_html_visible_instructions():
    result = analyze_clickfix(
        "<div>Verify you are <strong>human</strong>.</div>"
        "<p>Open the terminal and paste the command.</p>"
    )

    assert set(result["indicators"]) == {
        "clickfix_terminal_instruction",
        "clickfix_clipboard_instruction",
        "clickfix_verification_execution",
    }


def test_html_character_references():
    result = analyze_clickfix(
        "<p>Verify&nbsp;you are human.</p>"
        "<p>Open the terminal and paste the command.</p>"
    )

    assert "clickfix_verification_execution" in (
        result["indicators"]
    )


@pytest.mark.parametrize("tag", ["script", "style"])
def test_nonvisible_code_not_treated_as_instructions(tag):
    result = analyze_clickfix(
        f"<{tag}>"
        "Verify you are human. "
        "Open the terminal and paste the command."
        f"</{tag}>"
        "<p>Welcome.</p>"
    )

    assert result["indicators"] == ()


def test_html_comments_ignored():
    result = analyze_clickfix(
        "<!-- Open the terminal and paste the command. -->"
        "<p>Welcome.</p>"
    )

    assert result["indicators"] == ()


def test_distant_verification_not_combined():
    result = analyze_clickfix(
        "Verify you are human. "
        + ("Example text. " * 50)
        + "Open the terminal."
    )

    assert "clickfix_verification_execution" not in (
        result["indicators"]
    )


def test_clipboard_control():
    result = analyze_clickfix(
        '<button data-clipboard-text="SAFE_TEST">'
        'Copy</button>'
    )

    assert "clickfix_clipboard_control" in (
        result["indicators"]
    )
    assert "SAFE_TEST" not in repr(result)


def test_ordinary_button():
    result = analyze_clickfix(
        "<button>Submit</button>"
    )

    assert result["indicators"] == ()


@pytest.mark.parametrize("attribute", [
    "hidden",
    'style="display: none;"',
    'style="visibility: hidden;"',
])
def test_hidden_executable_link(attribute):
    result = analyze_clickfix(
        f'<a href="/sample.exe" {attribute}>'
        "Download</a>"
    )

    assert "clickfix_hidden_executable_link" in (
        result["indicators"]
    )


def test_hidden_document_link():
    result = analyze_clickfix(
        '<a href="/manual.pdf" hidden>Manual</a>'
    )

    assert result["indicators"] == ()


def test_visible_executable_link():
    result = analyze_clickfix(
        '<a href="/sample.exe">Download</a>'
    )

    assert "clickfix_hidden_executable_link" not in (
        result["indicators"]
    )


@pytest.mark.parametrize("shortcut", [
    "Win+R",
    "Windows + R",
    "Windows key + R",
])
def test_windows_run_verification(shortcut):
    result = analyze_clickfix(
        "Verify that you are human. "
        f"Press {shortcut}. "
        "Paste the verification command. "
        "Press Enter."
    )

    assert set(result["indicators"]) == {
        "clickfix_terminal_instruction",
        "clickfix_clipboard_instruction",
        "clickfix_verification_execution",
    }


@pytest.mark.parametrize("text", [
    "Press Win+R.",
    "Press Windows + R to access settings.",
    "Press Win+R. Paste the verification code.",
])
def test_windows_shortcut_alone_is_not_scored(text):
    result = analyze_clickfix(text)

    assert result["status"] == "parsed"
    assert result["indicators"] == ()


def test_distant_windows_run_context_not_combined():
    result = analyze_clickfix(
        "Press Win+R. "
        + ("Example text. " * 50)
        + "Paste the verification command."
    )

    assert result["indicators"] == ()
