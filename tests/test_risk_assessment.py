import json

import pytest

from python.threat_analysis.risk_assessment import (
    assess_risk,
    classify_score
)

from python.threat_analysis.url_analyzer import analyze_url
from python.threat_analysis.email_analyzer import (
    analyze_email_headers
)


def make_result(indicators=(), status="parsed"):
    return {
        "status": status,
        "indicators": indicators
    }


@pytest.mark.parametrize("score, expected", [
    (0, "NO_WEIGHTED_INDICATORS"),
    (1, "LOW"),
    (24, "LOW"),
    (25, "MEDIUM"),
    (49, "MEDIUM"),
    (50, "HIGH"),
    (100, "HIGH"),
])
def test_score_boundaries(score, expected):
    assert classify_score(score) == expected


@pytest.mark.parametrize("indicator, weight", [
    ("embedded_userinfo", 35),
    ("embedded_different_host", 20),
    ("ip_literal_host", 15),
    ("unicode_hostname", 15),
    ("punycode_hostname", 15),
    ("jwt_unsigned_token", 15),
    ("unencrypted_http", 10),
    ("jwt_status_invalid", 10),
    ("multiple_encoding_layers", 5),
    ("non_default_port", 5),
])
def test_individual_url_weights(indicator, weight):
    result = assess_risk(
        "url", make_result((indicator,))
    )

    assert result["score"] == weight
    assert len(result["reasons"]) == 1
    assert result["reasons"][0]["weight"] == weight
    assert result["trust_verified"] is False


def test_no_weighted_indicators():
    result = assess_risk("url", make_result())

    assert result["score"] == 0
    assert result["level"] == "NO_WEIGHTED_INDICATORS"
    assert result["trust_verified"] is False
    assert result["coverage"] == "STRUCTURAL_ONLY"


def test_related_indicators_not_stacked():
    result = assess_risk(
        "url",
        make_result((
            "ip_literal_host",
            "unicode_hostname",
            "punycode_hostname",
            "ip_literal_host"
        ))
    )

    assert result["score"] == 15
    assert len(result["reasons"]) == 1


def test_score_upper_limit():
    result = assess_risk(
        "url",
        make_result((
            "embedded_userinfo",
            "embedded_different_host",
            "ip_literal_host",
            "jwt_unsigned_token",
            "unencrypted_http",
            "jwt_status_invalid",
            "multiple_encoding_layers",
            "non_default_port"
        ))
    )

    assert result["score"] == 100
    assert result["level"] == "HIGH"


@pytest.mark.parametrize("status", [
    "invalid",
    "unsupported",
    "limit_exceeded"
])
def test_unassessable_results(status):
    result = assess_risk(
        "url", make_result(status=status)
    )

    assert result["score"] is None
    assert result["level"] == "NOT_ASSESSED"
    assert result["coverage"] == "NOT_ASSESSED"
    assert result["trust_verified"] is False


def test_limited_coverage():
    result = assess_risk(
        "url",
        make_result((
            "query_decode_limit",
            "unencrypted_http"
        ))
    )

    assert result["score"] == 10
    assert result["coverage"] == "LIMITED"


def test_authentication_failures_not_stacked():
    analysis = analyze_email_headers(
        "From: sender@example.test\n"
        "Authentication-Results: mx.test;"
        " spf=fail; dkim=fail; dmarc=fail"
    )

    result = assess_risk("email", analysis)

    assert result["score"] == 15
    assert len(result["reasons"]) == 1
    assert result["trust_verified"] is False


def test_soft_failure_not_stacked():
    analysis = analyze_email_headers(
        "From: sender@example.test\n"
        "Authentication-Results: mx.test;"
        " spf=softfail; dmarc=fail"
    )

    result = assess_risk("email", analysis)

    assert result["score"] == 15


def test_reported_pass_does_not_reduce_risk():
    analysis = analyze_email_headers(
        "From: sender@example.test\n"
        "Reply-To: reply@other.test\n"
        "Authentication-Results: mx.test;"
        " spf=pass; dkim=pass; dmarc=pass"
    )

    result = assess_risk("email", analysis)

    assert result["score"] == 25
    assert result["level"] == "MEDIUM"
    assert result["trust_verified"] is False


def test_sensitive_output_rejected():
    result = assess_risk(
        "url",
        make_result((
            "embedded_userinfo",
            "synthetic-private-secret"
        ))
    )

    assert result["score"] is None
    assert result["level"] == "NOT_ASSESSED"

    assert result["analysis"]["indicators"] == (
        "analysis_output_rejected",
    )

    assert (
        "synthetic-private-secret"
        not in json.dumps(result)
    )


def test_url_analysis_integration():
    analysis = analyze_url(
        "http://private:secret@192.0.2.10/"
        "?next=https://other.test"
    )

    result = assess_risk("url", analysis)

    assert result["score"] == 80
    assert result["level"] == "HIGH"

    serialized = json.dumps(result)

    assert "192.0.2.10" not in serialized
    assert "private:secret" not in serialized
    assert "other.test" not in serialized


def test_email_analysis_integration():
    analysis = analyze_email_headers(
        "From: sender@example.test\n"
        "Reply-To: reply@other.test\n"
        "Authentication-Results: mx.test;"
        " spf=fail; dmarc=fail"
    )

    result = assess_risk("email", analysis)

    assert result["score"] == 40
    assert result["level"] == "MEDIUM"
    assert result["trust_verified"] is False


def test_repeated_analysis_does_not_accumulate():
    analysis = make_result(("embedded_userinfo",))

    first = assess_risk("url", analysis)

    for _ in range(100):
        assert assess_risk("url", analysis) == first

    assert first["score"] == 35


def test_explainable_score():
    result = assess_risk(
        "url",
        make_result((
            "embedded_userinfo",
            "embedded_different_host"
        ))
    )

    assert result["score"] == 55

    assert result["reasons"] == (
        {
            "rule": "embedded_credentials",
            "weight": 35,
            "indicators": ("embedded_userinfo",)
        },
        {
            "rule": "different_destination",
            "weight": 20,
            "indicators": ("embedded_different_host",)
        }
    )
