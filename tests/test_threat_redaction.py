import json

import pytest

from python.threat_analysis.redaction import (
    sanitize_analysis,
    MAX_INDICATORS
)

from python.threat_analysis.url_analyzer import analyze_url
from python.threat_analysis.jwt_analyzer import analyze_jwt
from python.threat_analysis.email_analyzer import (
    analyze_email_headers
)


def make_result(indicators=(), status="parsed"):
    return {
        "status": status,
        "indicators": indicators
    }


@pytest.mark.parametrize("secret", [
    "https://example.test/?token=secret",
    "private@example.test",
    "synthetic-password",
    "eyJsynthetic.token.signature",
    "192.0.2.10",
    "/home/private/confidential.txt",
])
def test_sensitive_indicator_rejected(secret):
    result = sanitize_analysis(
        "url",
        make_result(("embedded_url", secret))
    )

    assert result == {
        "status": "invalid",
        "indicators": ("analysis_output_rejected",)
    }

    assert secret not in json.dumps(result)


@pytest.mark.parametrize("field", [
    "raw_url",
    "token",
    "email",
    "payload",
    "headers",
    "debug"
])
def test_unknown_field_rejected(field):
    analysis = make_result()
    analysis[field] = "synthetic-secret"

    result = sanitize_analysis("url", analysis)

    assert result["status"] == "invalid"
    assert result["indicators"] == (
        "analysis_output_rejected",
    )
    assert "synthetic-secret" not in json.dumps(result)


@pytest.mark.parametrize("status", [
    "trusted",
    "safe",
    "synthetic-secret",
    None
])
def test_invalid_status_rejected(status):
    result = sanitize_analysis(
        "url", make_result(status=status)
    )

    assert result["status"] == "invalid"
    assert result["indicators"] == (
        "analysis_output_rejected",
    )


@pytest.mark.parametrize("indicators", [
    None,
    "embedded_url",
    {"embedded_url": True},
    ({"secret": "private"},),
    (123,),
])
def test_invalid_indicator_structure(indicators):
    result = sanitize_analysis(
        "url", make_result(indicators)
    )

    assert result["indicators"] == (
        "analysis_output_rejected",
    )


@pytest.mark.parametrize("kind, field", [
    ("jwt", "signature_verified"),
    ("email", "authentication_verified"),
])
def test_false_verification_claim_rejected(kind, field):
    analysis = make_result()
    analysis[field] = True

    result = sanitize_analysis(kind, analysis)

    assert result["status"] == "invalid"
    assert result[field] is False
    assert result["indicators"] == (
        "analysis_output_rejected",
    )


def test_indicator_limit():
    analysis = make_result(
        ("embedded_url",) * (MAX_INDICATORS + 1)
    )

    result = sanitize_analysis("url", analysis)

    assert result["indicators"] == (
        "analysis_output_rejected",
    )


def test_duplicate_indicators_removed():
    analysis = make_result((
        "embedded_url",
        "embedded_url",
        "embedded_different_host"
    ))

    result = sanitize_analysis("url", analysis)

    assert result["status"] == "parsed"
    assert result["indicators"] == (
        "embedded_url",
        "embedded_different_host"
    )


def test_unknown_analysis_kind():
    result = sanitize_analysis(
        "unknown", make_result()
    )

    assert result["indicators"] == (
        "analysis_output_rejected",
    )


def test_cross_analyzer_indicator_rejected():
    result = sanitize_analysis(
        "url",
        make_result(("dmarc_reported_fail",))
    )

    assert result["indicators"] == (
        "analysis_output_rejected",
    )


def test_real_url_output_accepted():
    analysis = analyze_url(
        "http://example.test/"
        "?next=https://other.test"
    )

    result = sanitize_analysis("url", analysis)

    assert result == analysis
    assert "unencrypted_http" in result["indicators"]
    assert (
        "embedded_different_host"
        in result["indicators"]
    )


def test_real_jwt_output_accepted():
    analysis = analyze_jwt("a.b.c", now=100)

    result = sanitize_analysis("jwt", analysis)

    assert result == analysis
    assert result["signature_verified"] is False
    assert "malformed_token" in result["indicators"]


def test_real_email_output_accepted():
    analysis = analyze_email_headers(
        "From: private@example.test\n"
        "Reply-To: secret@other.test\n"
        "Authentication-Results: mx.test;"
        " spf=fail; dkim=pass; dmarc=fail"
    )

    result = sanitize_analysis("email", analysis)

    assert result == analysis
    assert result["authentication_verified"] is False
    assert "spf_reported_fail" in result["indicators"]
    assert "dmarc_reported_fail" in result["indicators"]
    assert "reply_to_domain_mismatch" in result["indicators"]

    serialized = json.dumps(result)

    assert "private@example.test" not in serialized
    assert "secret@other.test" not in serialized
