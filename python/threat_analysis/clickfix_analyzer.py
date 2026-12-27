"""Bounded offline ClickFix text analysis."""

import re

from .clickfix_html import (
    inspect_html,
    looks_like_html,
)


MAX_CLICKFIX_INPUT = 65536
MAX_CONTEXT_GAP = 160


TERMINAL_PATTERN = re.compile(
    r"\b(?:open|launch|start)\s+"
    r"(?:(?:the|a|your|windows)\s+){0,2}"
    r"(?:terminal|command prompt|powershell|run dialog)\b"
    r"|\b(?:run|execute|paste|type)\s+"
    r"(?:(?:the|a|this|following|provided)\s+){0,3}"
    r"(?:command|script)\b"
)

CLIPBOARD_PATTERN = re.compile(
    r"\b(?:copy|paste)\s+"
    r"(?:(?:the|a|this|following|provided)\s+){0,3}"
    r"(?:command|script|code)\b"
)

WINDOWS_RUN_PASTE_PATTERN = re.compile(
    r"\b(?:press|hit)\s+(?:the\s+)?win(?:dows)?"
    r"(?:\s+key)?\s*\+\s*r\b"
    rf".{{0,{MAX_CONTEXT_GAP}}}"
    r"\bpaste\s+"
    r"(?:(?:the|a|this|following|provided)\s+){0,3}"
    r"(?:verification\s+)?(?:command|script)\b"
)


VERIFICATION_PATTERN = re.compile(
    r"\b(?:"
    r"verify (?:that )?you are (?:a )?human"
    r"|prove you are (?:a )?human"
    r"|human verification"
    r"|captcha"
    r"|security check"
    r")\b"
)

DOWNLOAD_PATTERN = re.compile(
    r"\bdownload\s+"
    r"(?:(?:the|a|this|following)\s+){0,2}"
    r"(?:executable|script|file)\b"
    r".{0,100}"
    r"\b(?:run|execute|launch)\s+"
    r"(?:it|the file|the executable|the script)\b"
)


def _near(left, right, text):
    first = iter(left.finditer(text))
    second = iter(right.finditer(text))

    a = next(first, None)
    b = next(second, None)

    while a is not None and b is not None:
        if a.end() + MAX_CONTEXT_GAP < b.start():
            a = next(first, None)
        elif b.end() + MAX_CONTEXT_GAP < a.start():
            b = next(second, None)
        else:
            return True

    return False


def _result(status, *indicators):
    return {
        "status": status,
        "indicators": indicators,
    }


def analyze_clickfix(raw_input):
    if type(raw_input) is not str:
        return _result("invalid", "invalid_input")

    if len(raw_input) > MAX_CLICKFIX_INPUT:
        return _result(
            "limit_exceeded", "input_too_long"
        )

    if not raw_input.strip():
        return _result("invalid", "invalid_input")

    content = raw_input
    html_indicators = ()

    if looks_like_html(raw_input):
        try:
            content, html_indicators = inspect_html(raw_input)
        except (ValueError, AssertionError):
            return _result("invalid", "invalid_input")

    text = " ".join(content.casefold().split())
    indicators = []

    windows_run = (
        WINDOWS_RUN_PASTE_PATTERN.search(text) is not None
    )

    if windows_run or TERMINAL_PATTERN.search(text):
        indicators.append(
            "clickfix_terminal_instruction"
        )

    if windows_run or _near(
        TERMINAL_PATTERN, CLIPBOARD_PATTERN, text
    ):
        indicators.append(
            "clickfix_clipboard_instruction"
        )

    if (
        _near(TERMINAL_PATTERN, VERIFICATION_PATTERN, text)
        or (
            windows_run and _near(
                WINDOWS_RUN_PASTE_PATTERN,
                VERIFICATION_PATTERN,
                text,
            )
        )
    ):
        indicators.append(
            "clickfix_verification_execution"
        )

    if DOWNLOAD_PATTERN.search(text):
        indicators.append(
            "clickfix_download_execution"
        )

    return _result("parsed", *indicators, *html_indicators)
