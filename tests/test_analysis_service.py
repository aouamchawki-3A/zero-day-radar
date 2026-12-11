import base64
import json

import pytest

from python.threat_analysis import analysis_service
from python.threat_analysis.analysis_service import (
    analyze_threat
)


def encode(data):
    return base64.urlsafe_b64encode(
        json.dumps(data).encode()
    ).decode().rstrip("=")


def test_url_service():
    result = analyze_threat(
        "url",
        "http://example.test/?next=https://other.test"
    )

    assert result["score"] == 30
    assert result["level"] == "MEDIUM"
    assert result["trust_verified"] is False


def test_email_service():
    result = analyze_threat(
        "email",
        "From: sender@example.test\n"
        "Reply-To: reply@other.test\n"
        "Authentication-Results: mx.test; dmarc=fail"
    )

    assert result["score"] == 40
    assert result["level"] == "MEDIUM"

    assert (
        result["analysis"]["authentication_verified"]
        is False
    )


def test_jwt_service():
    token = ".".join((
        encode({"alg": "none"}),
        encode({"exp": 99}),
        ""
    ))

    result = analyze_threat(
        "jwt", token, now=100
    )

    assert result["score"] == 15
    assert result["level"] == "LOW"

    assert (
        "expired_token"
        in result["analysis"]["indicators"]
    )

    assert (
        result["analysis"]["signature_verified"]
        is False
    )


@pytest.mark.parametrize("kind", [
    "unknown", "", None, 123
])
def test_unsupported_kind(kind):
    result = analyze_threat(
        kind, "synthetic-secret"
    )

    assert result["score"] is None
    assert result["level"] == "NOT_ASSESSED"

    assert result["analysis"]["indicators"] == (
        "unsupported_analysis_kind",
    )

    assert "synthetic-secret" not in json.dumps(result)


@pytest.mark.parametrize("kind", [
    "url", "jwt", "email"
])
def test_invalid_input(kind):
    result = analyze_threat(kind, None)

    assert result["score"] is None
    assert result["level"] == "NOT_ASSESSED"
    assert result["analysis"]["status"] == "invalid"
    assert result["trust_verified"] is False


@pytest.mark.parametrize("kind, function", [
    ("url", "analyze_url"),
    ("jwt", "analyze_jwt"),
    ("email", "analyze_email_headers"),
])
def test_exception_privacy(monkeypatch, kind, function):
    def fail(*args, **kwargs):
        raise RuntimeError(
            "synthetic-private-exception"
        )

    monkeypatch.setattr(
        analysis_service, function, fail
    )

    result = analyze_threat(
        kind, "synthetic-private-input"
    )

    assert result["score"] is None
    assert result["level"] == "NOT_ASSESSED"

    assert result["analysis"]["indicators"] == (
        "analysis_execution_failed",
    )

    serialized = json.dumps(result)

    assert "synthetic-private-exception" not in serialized
    assert "synthetic-private-input" not in serialized


def test_reject_unsafe_analyzer_output(monkeypatch):
    def unsafe(*args, **kwargs):
        return {
            "status": "parsed",
            "indicators": (),
            "raw_url": "synthetic-private-url"
        }

    monkeypatch.setattr(
        analysis_service, "analyze_url", unsafe
    )

    result = analyze_threat(
        "url", "https://example.test"
    )

    assert result["score"] is None

    assert result["analysis"]["indicators"] == (
        "analysis_output_rejected",
    )

    assert "synthetic-private-url" not in json.dumps(result)


def test_independent_analyses():
    first = analyze_threat(
        "url",
        "http://user:secret@example.test"
    )

    second = analyze_threat(
        "url", "https://example.test"
    )

    assert first["score"] == 45
    assert second["score"] == 0

    assert (
        second["level"]
        == "NO_WEIGHTED_INDICATORS"
    )

    assert second["trust_verified"] is False


def test_repeated_analysis():
    url = "http://example.test"

    expected = analyze_threat("url", url)

    for _ in range(100):
        assert analyze_threat("url", url) == expected


def test_limited_coverage():
    query = "&".join(
        "field" + str(i) + "=value"
        for i in range(65)
    )

    result = analyze_threat(
        "url", "https://example.test/?" + query
    )

    assert result["coverage"] == "LIMITED"
    assert result["trust_verified"] is False


def test_url_privacy():
    result = analyze_threat(
        "url",
        "https://privateuser:privatepassword@"
        "example.test/?token=syntheticsecret"
    )

    serialized = json.dumps(result)

    for secret in (
        "privateuser",
        "privatepassword",
        "syntheticsecret",
        "example.test"
    ):
        assert secret not in serialized


def test_email_privacy():
    result = analyze_threat(
        "email",
        "From: Private Sender <secret@example.test>\n"
        "Reply-To: private@other.test"
    )

    serialized = json.dumps(result)

    assert "Private Sender" not in serialized
    assert "secret@example.test" not in serialized
    assert "private@other.test" not in serialized


def test_jwt_privacy():
    token = ".".join((
        encode({"alg": "none"}),
        encode({
            "exp": 200,
            "email": "private@example.test",
            "secret": "synthetic-secret"
        }),
        ""
    ))

    result = analyze_threat(
        "jwt", token, now=100
    )

    serialized = json.dumps(result)

    assert result["analysis"]["status"] == "parsed"
    assert token not in serialized
    assert "private@example.test" not in serialized
    assert "synthetic-secret" not in serialized
