"""Offline JWT inspection without signature verification."""

import base64
import binascii
import json
import math
import re
import time


MAX_JWT_LENGTH = 16384


def decode_segment(segment):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", segment):
        raise ValueError("Invalid segment")

    padded = segment + "=" * (-len(segment) % 4)

    decoded = base64.b64decode(
        padded, altchars=b"-_", validate=True
    )

    canonical = base64.urlsafe_b64encode(
        decoded
    ).decode("ascii").rstrip("=")

    if canonical != segment:
        raise ValueError("Non-canonical encoding")

    return decoded


def unique_object(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")

        result[key] = value

    return result


def reject_constant(value):
    raise ValueError("Invalid JSON constant")


def decode_json(segment):
    data = json.loads(
        decode_segment(segment).decode("utf-8"),
        object_pairs_hook=unique_object,
        parse_constant=reject_constant
    )

    if not isinstance(data, dict):
        raise ValueError("Expected JSON object")

    return data


def valid_numeric_date(value):
    return (
        type(value) is int
        or (
            type(value) is float
            and math.isfinite(value)
        )
    )


def analyze_jwt(token, now=None):
    indicators = []

    def result(status):
        return {
            "status": status,
            "indicators": tuple(indicators),
            "signature_verified": False
        }

    if not isinstance(token, str) or not token:
        indicators.append("invalid_input")
        return result("invalid")

    if len(token) > MAX_JWT_LENGTH:
        indicators.append("input_too_long")
        return result("limit_exceeded")

    if now is None:
        now = time.time()

    if not valid_numeric_date(now):
        indicators.append("invalid_reference_time")
        return result("invalid")

    segments = token.split(".")

    if len(segments) == 5:
        indicators.append("unsupported_encrypted_token")
        return result("unsupported")

    if len(segments) != 3:
        indicators.append("invalid_segment_count")
        return result("invalid")

    try:
        header = decode_json(segments[0])
        payload = decode_json(segments[1])

        if segments[2]:
            decode_segment(segments[2])

    except (
        ValueError,
        UnicodeError,
        binascii.Error,
        RecursionError
    ):
        indicators.append("malformed_token")
        return result("invalid")

    algorithm = header.get("alg")

    if not isinstance(algorithm, str) or not algorithm:
        indicators.append("missing_or_invalid_algorithm")
        return result("invalid")

    if algorithm == "none":
        indicators.append("unsigned_token")

        if segments[2]:
            indicators.append("unexpected_signature")
            return result("invalid")

    elif not segments[2]:
        indicators.append("missing_signature")
        return result("invalid")

    if "crit" in header or header.get("b64", True) is not True:
        indicators.append("unsupported_header_extension")
        return result("unsupported")

    for claim in ("exp", "nbf", "iat"):
        if claim in payload:
            if not valid_numeric_date(payload[claim]):
                indicators.append("invalid_" + claim)
                return result("invalid")

    if "exp" not in payload:
        indicators.append("missing_expiration")
    elif now >= payload["exp"]:
        indicators.append("expired_token")

    if "nbf" in payload and now < payload["nbf"]:
        indicators.append("token_not_yet_valid")

    if "iat" in payload and now < payload["iat"]:
        indicators.append("future_issued_at")

    if "exp" in payload and "nbf" in payload:
        if payload["exp"] <= payload["nbf"]:
            indicators.append("inconsistent_validity_period")

    indicators.append("signature_not_verified")

    return result("parsed")
