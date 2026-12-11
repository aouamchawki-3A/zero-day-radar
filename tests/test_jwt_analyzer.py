import base64
import json

import pytest

from python.threat_analysis.jwt_analyzer import (
    analyze_jwt,
    MAX_JWT_LENGTH
)


def encode(raw):
    return base64.urlsafe_b64encode(
        raw
    ).decode("ascii").rstrip("=")


def segment(data):
    return encode(json.dumps(data).encode("utf-8"))


def make_token(payload, header=None, signed=True):
    if header is None:
        header = {"alg": "HS256"}

    signature = encode(b"synthetic-signature") if signed else ""

    return ".".join((
        segment(header),
        segment(payload),
        signature
    ))


@pytest.mark.parametrize("payload, expected", [
    ({"exp": 200}, ()),
    ({"exp": 100}, ("expired_token",)),
    ({"exp": 99}, ("expired_token",)),
    ({}, ("missing_expiration",)),
    (
        {"exp": 200, "nbf": 150},
        ("token_not_yet_valid",)
    ),
    (
        {"exp": 200, "iat": 150},
        ("future_issued_at",)
    ),
    (
        {"exp": 100, "nbf": 110},
        (
            "expired_token",
            "token_not_yet_valid",
            "inconsistent_validity_period"
        )
    ),
])
def test_numeric_dates(payload, expected):
    result = analyze_jwt(
        make_token(payload), now=100
    )

    assert result["status"] == "parsed"
    assert result["signature_verified"] is False
    assert result["indicators"] == (
        *expected, "signature_not_verified"
    )


@pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
@pytest.mark.parametrize("value", [True, None, "200"])
def test_invalid_numeric_date(claim, value):
    result = analyze_jwt(
        make_token({claim: value}), now=100
    )

    assert result["status"] == "invalid"
    assert "invalid_" + claim in result["indicators"]
    assert result["signature_verified"] is False


@pytest.mark.parametrize("token, status, indicator", [
    ("abc.def", "invalid", "invalid_segment_count"),
    ("a.b.c.d.e", "unsupported", "unsupported_encrypted_token"),
    ("!.abc.def", "invalid", "malformed_token"),
    (
        make_token({"exp": 200}, signed=False),
        "invalid",
        "missing_signature"
    ),
    (
        make_token({"exp": 200}, {"alg": "none"}),
        "invalid",
        "unexpected_signature"
    ),
    (
        make_token({"exp": 200}, {}),
        "invalid",
        "missing_or_invalid_algorithm"
    ),
    (
        encode(b'{"alg":"HS256","alg":"none"}')
        + "." + segment({"exp": 200})
        + "." + encode(b"signature"),
        "invalid",
        "malformed_token"
    ),
    (
        segment({"alg": "HS256"})
        + "." + encode(b'{"exp":200,"exp":300}')
        + "." + encode(b"signature"),
        "invalid",
        "malformed_token"
    ),
])
def test_token_structure(token, status, indicator):
    result = analyze_jwt(token, now=100)

    assert result["status"] == status
    assert indicator in result["indicators"]
    assert result["signature_verified"] is False


def test_unsigned_token():
    token = make_token(
        {"exp": 200},
        {"alg": "none"},
        signed=False
    )

    result = analyze_jwt(token, now=100)

    assert result["status"] == "parsed"
    assert "unsigned_token" in result["indicators"]
    assert result["signature_verified"] is False


def test_sensitive_claims_not_exposed():
    token = make_token({
        "exp": 200,
        "sub": "synthetic-user",
        "email": "private@example.test",
        "secret": "synthetic-private-secret"
    })

    result = analyze_jwt(token, now=100)
    serialized = json.dumps(result)

    assert result["status"] == "parsed"
    assert set(result) == {
        "status",
        "indicators",
        "signature_verified"
    }

    for secret in (
        token,
        "synthetic-user",
        "private@example.test",
        "synthetic-private-secret"
    ):
        assert secret not in serialized


@pytest.mark.parametrize("token, now, status, indicator", [
    (None, 100, "invalid", "invalid_input"),
    ("", 100, "invalid", "invalid_input"),
    (
        "a" * (MAX_JWT_LENGTH + 1),
        100,
        "limit_exceeded",
        "input_too_long"
    ),
    (
        make_token({"exp": 200}),
        float("nan"),
        "invalid",
        "invalid_reference_time"
    ),
])
def test_input_validation(token, now, status, indicator):
    result = analyze_jwt(token, now=now)

    assert result["status"] == status
    assert indicator in result["indicators"]
    assert result["signature_verified"] is False


@pytest.mark.parametrize("header", [
    {"alg": "HS256", "crit": ["custom"]},
    {"alg": "HS256", "b64": False},
])
def test_unsupported_extensions(header):
    result = analyze_jwt(
        make_token({"exp": 200}, header),
        now=100
    )

    assert result["status"] == "unsupported"
    assert "unsupported_header_extension" in result["indicators"]
    assert result["signature_verified"] is False
