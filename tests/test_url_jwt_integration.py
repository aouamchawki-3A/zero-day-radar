import base64
import json
from urllib.parse import quote

import pytest

from python.threat_analysis.url_analyzer import analyze_url


def encode(data):
    return base64.urlsafe_b64encode(
        data
    ).decode("ascii").rstrip("=")


def make_token(payload, algorithm="HS256"):
    header = encode(
        json.dumps({"alg": algorithm}).encode()
    )

    body = encode(json.dumps(payload).encode())

    signature = (
        "" if algorithm == "none"
        else encode(b"synthetic-signature")
    )

    return ".".join((header, body, signature))


@pytest.mark.parametrize("depth", range(4))
def test_encoded_jwt(depth):
    token = make_token({"exp": 99})

    if depth:
        token = token.replace(".", "%2E")

        for _ in range(depth - 1):
            token = quote(token, safe="")

    result = analyze_url(
        "https://example.test/?token=" + token,
        now=100
    )

    findings = result["indicators"]

    assert result["status"] == "parsed"
    assert "jwt_candidate_detected" in findings
    assert "jwt_status_parsed" in findings
    assert "jwt_expired_token" in findings
    assert "jwt_signature_not_verified" in findings


def test_jwt_in_unknown_parameter():
    token = make_token({"exp": 200})

    result = analyze_url(
        "https://example.test/?custom=" + token,
        now=100
    )

    assert "jwt_candidate_detected" in result["indicators"]


def test_unsigned_jwt():
    token = make_token({"exp": 200}, "none")

    result = analyze_url(
        "https://example.test/?jwt=" + token,
        now=100
    )

    assert "jwt_unsigned_token" in result["indicators"]


def test_jwt_candidate_limit():
    token = make_token({"exp": 200})

    query = "&".join(
        "token=" + token for _ in range(9)
    )

    result = analyze_url(
        "https://example.test/?" + query,
        now=100
    )

    assert "jwt_candidate_limit" in result["indicators"]
    assert result["indicators"].count(
        "jwt_candidate_detected"
    ) == 1


def test_malformed_jwt():
    result = analyze_url(
        "https://example.test/?token=a.b.c",
        now=100
    )

    assert "jwt_status_invalid" in result["indicators"]
    assert "jwt_malformed_token" in result["indicators"]


def test_encrypted_jwt_candidate():
    result = analyze_url(
        "https://example.test/?token=a.b.c.d.e",
        now=100
    )

    assert "jwt_status_unsupported" in result["indicators"]
    assert (
        "jwt_unsupported_encrypted_token"
        in result["indicators"]
    )


def test_jwt_privacy():
    token = make_token({
        "exp": 200,
        "email": "private@example.test",
        "secret": "synthetic-secret"
    })

    url = "https://example.test/?token=" + token
    result = analyze_url(url, now=100)
    serialized = json.dumps(result)

    assert "jwt_candidate_detected" in result["indicators"]

    for secret in (
        url,
        token,
        "private@example.test",
        "synthetic-secret"
    ):
        assert secret not in serialized


def test_ordinary_query_values():
    result = analyze_url(
        "https://example.test/?page=1&name=example.test",
        now=100
    )

    assert "jwt_candidate_detected" not in result["indicators"]


def test_jwt_decode_depth_limit():
    token = make_token({"exp": 200})
    token = token.replace(".", "%2E")

    for _ in range(3):
        token = quote(token, safe="")

    result = analyze_url(
        "https://example.test/?token=" + token,
        now=100
    )

    assert "jwt_candidate_detected" not in result["indicators"]
    assert "query_decode_limit" in result["indicators"]


@pytest.mark.parametrize("location", [
    "path",
    "fragment",
    "fragment_parameter"
])
@pytest.mark.parametrize("depth", range(4))
def test_jwt_in_url_components(location, depth):
    token = make_token({"exp": 99})

    if depth:
        token = token.replace(".", "%2E")

        for _ in range(depth - 1):
            token = quote(token, safe="")

    prefixes = {
        "path": "https://example.test/session/",
        "fragment": "https://example.test/#",
        "fragment_parameter":
            "https://example.test/#token="
    }

    result = analyze_url(
        prefixes[location] + token,
        now=100
    )

    findings = result["indicators"]

    assert result["status"] == "parsed"
    assert "jwt_candidate_detected" in findings
    assert "jwt_status_parsed" in findings
    assert "jwt_expired_token" in findings
    assert "jwt_signature_not_verified" in findings


def test_shared_jwt_candidate_budget():
    valid = make_token({"exp": 200})
    expired = make_token({"exp": 99})

    query = "&".join(
        "token=" + valid for _ in range(7)
    )

    url = (
        "https://example.test/session/"
        + valid + "?" + query
        + "#token=" + expired
    )

    result = analyze_url(url, now=100)

    findings = result["indicators"]

    assert "jwt_candidate_detected" in findings
    assert "jwt_candidate_limit" in findings
    assert "jwt_expired_token" not in findings

    assert findings.count(
        "jwt_candidate_detected"
    ) == 1


def test_component_jwt_service_privacy():
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    token = make_token({
        "exp": 99,
        "email": "private@example.test",
        "secret": "synthetic-private-secret"
    })

    url = (
        "https://example.test/session/"
        + token
    )

    result = analyze_threat(
        "url", url, now=100
    )

    assert result["analysis"]["status"] == "parsed"

    assert "jwt_expired_token" in (
        result["analysis"]["indicators"]
    )

    assert result["trust_verified"] is False

    serialized = json.dumps(result)

    for secret in (
        url,
        token,
        "private@example.test",
        "synthetic-private-secret"
    ):
        assert secret not in serialized


def test_ordinary_path_and_fragment():
    result = analyze_url(
        "https://example.test/files/"
        "report.final.pdf#section.one.two",
        now=100
    )

    assert result["status"] == "parsed"

    assert "jwt_candidate_detected" not in (
        result["indicators"]
    )


def test_component_decode_depth_limit():
    token = make_token({"exp": 200})
    token = token.replace(".", "%2E")

    for _ in range(3):
        token = quote(token, safe="")

    result = analyze_url(
        "https://example.test/session/" + token,
        now=100
    )

    assert "jwt_candidate_detected" not in (
        result["indicators"]
    )

    assert "jwt_component_decode_limit" in (
        result["indicators"]
    )


@pytest.mark.parametrize("location", [
    "query", "path", "fragment"
])
def test_jwt_in_nested_destination(location):
    token = make_token({"exp": 99})

    prefixes = {
        "query": "https://destination.test/?token=",
        "path": "https://destination.test/session/",
        "fragment": "https://destination.test/#token="
    }

    target = prefixes[location] + token

    url = (
        "https://example.test/?next="
        + quote(target, safe="")
    )

    result = analyze_url(url, now=100)
    findings = result["indicators"]

    assert result["status"] == "parsed"
    assert "embedded_url" in findings
    assert "jwt_candidate_detected" in findings
    assert "jwt_expired_token" in findings
    assert "jwt_signature_not_verified" in findings


@pytest.mark.parametrize("depth", [3, 4])
def test_nested_destination_depth_limit(depth):
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    token = make_token({"exp": 99})

    target = (
        "https://destination.test/?token="
        + token
    )

    for _ in range(depth - 1):
        target = (
            "https://intermediate.test/?next="
            + quote(target, safe="")
        )

    url = (
        "https://example.test/?next="
        + quote(target, safe="")
    )

    result = analyze_threat("url", url, now=100)
    findings = result["analysis"]["indicators"]

    assert result["analysis"]["status"] == "parsed"

    if depth == 3:
        assert "jwt_expired_token" in findings
        assert "embedded_depth_limit" not in findings

    else:
        assert "jwt_expired_token" not in findings
        assert "embedded_depth_limit" in findings
        assert result["coverage"] == "LIMITED"


def test_embedded_destination_budget():
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    targets = [
        f"https://destination{i}.test"
        for i in range(8)
    ]

    targets.append(
        "https://last.test/?token="
        + make_token({"exp": 99})
    )

    query = "&".join(
        "next=" + quote(target, safe="")
        for target in targets
    )

    result = analyze_threat(
        "url",
        "https://example.test/?" + query,
        now=100
    )

    findings = result["analysis"]["indicators"]

    assert "embedded_destination_limit" in findings
    assert "jwt_expired_token" not in findings
    assert result["coverage"] == "LIMITED"


def test_nested_shared_jwt_budget():
    valid = make_token({"exp": 200})
    expired = make_token({"exp": 99})

    query = "&".join(
        "token=" + valid for _ in range(8)
    )

    target = (
        "https://destination.test/?token="
        + expired
    )

    url = (
        "https://example.test/?"
        + query
        + "&next=" + quote(target, safe="")
    )

    result = analyze_url(url, now=100)
    findings = result["indicators"]

    assert "jwt_candidate_detected" in findings
    assert "jwt_candidate_limit" in findings
    assert "jwt_expired_token" not in findings


def test_nested_destination_privacy():
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    token = make_token({
        "exp": 99,
        "secret": "synthetic-private-secret",
        "email": "private@example.test"
    })

    target = (
        "https://privateuser:privatepassword@"
        "destination.test/?token=" + token
    )

    url = (
        "https://example.test/?next="
        + quote(target, safe="")
    )

    result = analyze_threat("url", url, now=100)

    assert result["analysis"]["status"] == "parsed"
    assert "jwt_expired_token" in (
        result["analysis"]["indicators"]
    )
    assert result["trust_verified"] is False

    serialized = json.dumps(result)

    for secret in (
        url,
        target,
        token,
        "privateuser",
        "privatepassword",
        "destination.test",
        "private@example.test",
        "synthetic-private-secret"
    ):
        assert secret not in serialized


def test_second_level_different_host():
    target = (
        "https://example.test/?next="
        + quote("https://other.test", safe="")
    )

    url = (
        "https://example.test/?next="
        + quote(target, safe="")
    )

    result = analyze_url(url)

    assert result["status"] == "parsed"
    assert "embedded_different_host" in (
        result["indicators"]
    )


@pytest.mark.parametrize("kind", [
    "url", "email", "jwt"
])
def test_analysis_remains_offline(monkeypatch, kind):
    import socket

    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    attempts = []

    def blocked(*args, **kwargs):
        attempts.append(True)
        raise AssertionError("Network access forbidden")

    for name in (
        "getaddrinfo",
        "gethostbyname",
        "gethostbyname_ex",
        "create_connection"
    ):
        monkeypatch.setattr(socket, name, blocked)

    for name in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(
            socket.socket, name, blocked
        )

    token = make_token({"exp": 99})

    target = (
        "https://destination.test/?token="
        + token
    )

    inputs = {
        "url": (
            "https://example.test/?next="
            + quote(target, safe="")
        ),
        "email": (
            "From: sender@example.test\n"
            "Reply-To: reply@other.test\n"
            "Authentication-Results: mx.test; "
            "spf=fail; dkim=fail; dmarc=fail"
        ),
        "jwt": token
    }

    result = analyze_threat(
        kind, inputs[kind], now=100
    )

    assert result["analysis"]["status"] == "parsed"
    assert result["trust_verified"] is False
    assert attempts == []


def test_nested_structural_risk():
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    target = (
        "http://privateuser:privatepassword"
        "@192.0.2.10:8080/login"
    )

    url = (
        "https://example.test/?next="
        + quote(target, safe="")
    )

    result = analyze_threat("url", url)
    findings = result["analysis"]["indicators"]

    for indicator in (
        "embedded_userinfo",
        "embedded_different_host",
        "unencrypted_http",
        "ip_literal_host",
        "non_default_port"
    ):
        assert indicator in findings

    assert result["score"] == 85
    assert result["level"] == "HIGH"
    assert result["trust_verified"] is False

    serialized = json.dumps(result)

    for secret in (
        target,
        "privateuser",
        "privatepassword",
        "192.0.2.10"
    ):
        assert secret not in serialized


def test_nested_invalid_encoding_coverage():
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    target = "https://destination.test/%FF"

    result = analyze_threat(
        "url",
        "https://example.test/?next="
        + quote(target, safe="")
    )

    assert result["analysis"]["status"] == "parsed"

    assert "jwt_component_invalid_encoding" in (
        result["analysis"]["indicators"]
    )

    assert result["coverage"] == "LIMITED"


def test_malformed_destinations_consume_budget():
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    targets = ["https:///login"] * 8

    targets.append(
        "https://destination.test/?token="
        + make_token({"exp": 99})
    )

    query = "&".join(
        "next=" + quote(target, safe="")
        for target in targets
    )

    result = analyze_threat(
        "url",
        "https://example.test/?" + query,
        now=100
    )

    findings = result["analysis"]["indicators"]

    assert "malformed_embedded_url" in findings
    assert "embedded_destination_limit" in findings
    assert "jwt_expired_token" not in findings
    assert result["coverage"] == "LIMITED"
