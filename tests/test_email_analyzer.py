import json

import pytest

from python.threat_analysis.email_analyzer import (
    analyze_email_headers,
    MAX_HEADER_LENGTH
)


@pytest.mark.parametrize("headers, expected", [
    ("From: alice@example.test", ()),
    (
        "From: Alice <alice@example.test>",
        ()
    ),
    (
        "From: alice@example.test\n"
        "Reply-To: bob@EXAMPLE.test",
        ()
    ),
    (
        "From: alice@example.test\n"
        "Reply-To: help@other.test",
        ("reply_to_domain_mismatch",)
    ),
    (
        "From: alice@example.test\n"
        "Reply-To:\n help@other.test",
        ("reply_to_domain_mismatch",)
    ),
    (
        "From: alice@example.test\r\n"
        "Reply-To: bob@example.test\r\n",
        ()
    ),
    (
        "From: alice@example.test\n"
        "Authentication-Results: mx.example.test; spf=pass",
        (
            "authentication_results_present_unverified",
            "spf_reported_pass",
            "authentication_reports_unverified"
        )
    ),
    (
        "From: alice@example.test\n"
        "Received-SPF: fail",
        (
            "received_spf_present_unverified",
            "received_spf_reported_fail",
            "authentication_reports_unverified"
        )
    ),
])
def test_valid_headers(headers, expected):
    result = analyze_email_headers(headers)

    assert result["status"] == "parsed"
    assert result["indicators"] == expected
    assert result["authentication_verified"] is False


@pytest.mark.parametrize("headers, status, indicator", [
    (None, "invalid", "invalid_input"),
    ("", "invalid", "invalid_input"),
    (
        "a" * (MAX_HEADER_LENGTH + 1),
        "limit_exceeded",
        "input_too_long"
    ),
    (
        "From: alice@example.test\x00",
        "invalid",
        "invalid_control_character"
    ),
    (
        "From: alice@example.test\x7f",
        "invalid",
        "invalid_control_character"
    ),
    (
        "From: alice@example.test\r",
        "invalid",
        "invalid_control_character"
    ),
    (
        "Subject: Synthetic message",
        "invalid",
        "missing_from"
    ),
    (
        "From: a@example.test\nFrom: b@example.test",
        "invalid",
        "duplicate_from"
    ),
    (
        "From: a@example.test\n"
        "Reply-To: b@example.test\n"
        "Reply-To: c@example.test",
        "invalid",
        "duplicate_reply_to"
    ),
    (
        "From: alice",
        "invalid",
        "from_malformed_mailbox"
    ),
    (
        "From:",
        "invalid",
        "from_missing_mailbox"
    ),
    (
        "From: a@example.test, b@example.test",
        "unsupported",
        "from_multiple_mailboxes"
    ),
    (
        "From: Team: a@example.test;",
        "unsupported",
        "from_unsupported_address_group"
    ),
    (
        "From: a@[192.0.2.1]",
        "unsupported",
        "from_unsupported_domain"
    ),
    (
        "From: a@example_test.test",
        "unsupported",
        "from_unsupported_domain"
    ),
    (
        "From: a@example.test\nReply-To: bob",
        "invalid",
        "reply_to_malformed_mailbox"
    ),
    (
        "From: a@example.test\nReply-To:",
        "invalid",
        "reply_to_missing_mailbox"
    ),
    (
        "From: a@example.test\n"
        "Reply-To: b@example.test, c@example.test",
        "unsupported",
        "reply_to_multiple_mailboxes"
    ),
    (
        "From: a@example.test\n"
        "Reply-To: Team: b@example.test;",
        "unsupported",
        "reply_to_unsupported_address_group"
    ),
    (
        "From: a@example.test\n"
        "Reply-To: b@[192.0.2.1]",
        "unsupported",
        "reply_to_unsupported_domain"
    ),
    (
        "Not a header\nFrom: a@example.test",
        "invalid",
        "malformed_headers"
    ),
])
def test_invalid_headers(headers, status, indicator):
    result = analyze_email_headers(headers)

    assert result["status"] == status
    assert indicator in result["indicators"]
    assert result["authentication_verified"] is False


def test_email_privacy():
    headers = (
        "From: Private Sender <secret@example.test>\n"
        "Reply-To: private@other.test\n"
        "Subject: Synthetic confidential subject\n"
        "Authentication-Results: mx.example.test; spf=pass"
    )

    result = analyze_email_headers(headers)
    serialized = json.dumps(result)

    assert result["status"] == "parsed"
    assert result["authentication_verified"] is False

    assert set(result) == {
        "status",
        "indicators",
        "authentication_verified"
    }

    for secret in (
        headers,
        "Private Sender",
        "secret@example.test",
        "private@other.test",
        "Synthetic confidential subject",
        "mx.example.test"
    ):
        assert secret not in serialized
