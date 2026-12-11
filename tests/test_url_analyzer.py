import json

import pytest

from python.threat_analysis.url_analyzer import (
    analyze_url,
    MAX_URL_LENGTH
)


@pytest.mark.parametrize("url, expected", [
    ("https://example.test", ()),
    ("http://example.test", ("unencrypted_http",)),
    (
        "https://user:password@example.test",
        ("embedded_userinfo",)
    ),
    (
        "https://192.0.2.10",
        ("ip_literal_host",)
    ),
    (
        "https://[2001:db8::1]",
        ("ip_literal_host",)
    ),
    (
        "https://éxample.test",
        ("unicode_hostname",)
    ),
    (
        "https://xn--xample-9ua.test",
        ("punycode_hostname",)
    ),
    (
        "https://example.test:8443",
        ("non_default_port",)
    ),
    ("https://example.test:443", ()),
    (
        "https://example.test/%41",
        ("percent_encoded_content",)
    ),
    (
        "https://example.test/?next=%2Flogin",
        ("percent_encoded_content",)
    ),
])
def test_url_indicators(url, expected):
    result = analyze_url(url)

    assert result["status"] == "parsed"
    assert result["indicators"] == expected


@pytest.mark.parametrize("url, status, indicator", [
    (None, "invalid", "invalid_input"),
    ("", "invalid", "invalid_input"),
    (
        "https://example.test/a b",
        "invalid",
        "whitespace_or_control_character"
    ),
    (
        "https://example.test/\n",
        "invalid",
        "whitespace_or_control_character"
    ),
    (
        "https://example.test\\login",
        "invalid",
        "ambiguous_backslash"
    ),
    (
        "https://example.test/%ZZ",
        "invalid",
        "invalid_percent_encoding"
    ),
    (
        "https://example.test:99999",
        "invalid",
        "malformed_url"
    ),
    (
        "https:///login",
        "invalid",
        "missing_hostname"
    ),
    (
        "https://%65xample.test",
        "invalid",
        "encoded_hostname"
    ),
    (
        "ftp://example.test",
        "unsupported",
        "unsupported_scheme"
    ),
    (
        "https://example.test/" + "a" * MAX_URL_LENGTH,
        "limit_exceeded",
        "input_too_long"
    ),
])
def test_invalid_urls(url, status, indicator):
    result = analyze_url(url)

    assert result["status"] == status
    assert indicator in result["indicators"]


def test_sensitive_data_not_exposed():
    url = (
        "https://privateuser:privatepassword@example.test/"
        "privatepath?token=syntheticsecret#privatefragment"
    )

    result = analyze_url(url)
    serialized = json.dumps(result)

    assert result["status"] == "parsed"
    assert set(result) == {"status", "indicators"}

    for secret in (
        "privateuser",
        "privatepassword",
        "privatepath",
        "syntheticsecret",
        "privatefragment"
    ):
        assert secret not in serialized

from urllib.parse import quote


@pytest.mark.parametrize("depth", range(5))
def test_nested_url_decoding(depth):
    target = "https://destination.test/login"

    for _ in range(depth):
        target = quote(target, safe="")

    result = analyze_url(
        "https://example.test/?next=" + target
    )

    findings = result["indicators"]

    assert result["status"] == "parsed"

    if depth <= 3:
        assert "embedded_url" in findings
        assert "embedded_different_host" in findings
        assert "query_decode_limit" not in findings

        assert (
            "multiple_encoding_layers" in findings
        ) == (depth > 1)
    else:
        assert "query_decode_limit" in findings
        assert "embedded_url" not in findings


def test_relative_embedded_destination():
    result = analyze_url(
        "https://example.test/?next=//destination.test"
    )

    assert "embedded_url" in result["indicators"]
    assert "embedded_different_host" in result["indicators"]


def test_same_host_destination():
    result = analyze_url(
        "https://example.test/?next=https://EXAMPLE.test./login"
    )

    assert "embedded_url" in result["indicators"]
    assert "embedded_different_host" not in result["indicators"]


def test_malformed_embedded_destination():
    result = analyze_url(
        "https://example.test/?next=https:///login"
    )

    assert "malformed_embedded_url" in result["indicators"]
    assert "embedded_url" not in result["indicators"]


def test_invalid_query_encoding():
    result = analyze_url(
        "https://example.test/?next=%FF"
    )

    assert "invalid_query_encoding" in result["indicators"]


def test_query_field_limit():
    fields = ["field" + str(i) + "=value" for i in range(64)]
    fields.append("next=https://destination.test")

    result = analyze_url(
        "https://example.test/?" + "&".join(fields)
    )

    assert "query_field_limit" in result["indicators"]
    assert "embedded_url" not in result["indicators"]


def test_embedded_indicator_deduplication():
    result = analyze_url(
        "https://example.test/"
        "?a=https://destination.test"
        "&b=https://another.test"
    )

    findings = result["indicators"]

    assert findings.count("embedded_url") == 1
    assert findings.count("embedded_different_host") == 1


def test_embedded_sensitive_data_not_exposed():
    target = (
        "https://privateuser:privatepassword@destination.test/"
        "privatepath?token=syntheticsecret#privatefragment"
    )

    result = analyze_url(
        "https://example.test/?next=" + quote(target, safe="")
    )

    assert "embedded_url" in result["indicators"]

    serialized = json.dumps(result)

    for secret in (
        "privateuser",
        "privatepassword",
        "privatepath",
        "syntheticsecret",
        "privatefragment",
        "destination.test"
    ):
        assert secret not in serialized

@pytest.mark.parametrize("host", [
    "example..test",
    "-example.test",
    "example-.test",
    "example_test.test",
    "a" * 64 + ".test",
    ".".join(["a" * 63] * 4),
    "example.test:",
    "[2001:db8::1]suffix",
    "[2001:db8::invalid]",
])
def test_invalid_hostname(host):
    result = analyze_url("https://" + host)

    assert result["status"] == "invalid"
    assert any(
        indicator in result["indicators"]
        for indicator in (
            "invalid_hostname",
            "malformed_url"
        )
    )


@pytest.mark.parametrize("host", [
    "sub.example.test",
    "example.test.",
    "a" * 63 + ".test",
    ".".join(["a" * 63] * 3 + ["b" * 61]),
])
def test_valid_hostname_boundaries(host):
    result = analyze_url("https://" + host)

    assert result["status"] == "parsed"
    assert "invalid_hostname" not in result["indicators"]


@pytest.mark.parametrize("target", [
    "https://example..test/login",
    "https://-example.test/login",
    "https://example.test:/login",
])
def test_invalid_embedded_hostname(target):
    result = analyze_url(
        "https://example.test/?next=" +
        quote(target, safe="")
    )

    assert result["status"] == "parsed"
    assert "malformed_embedded_url" in result["indicators"]
    assert "embedded_url" not in result["indicators"]


@pytest.mark.parametrize("host", [
    "3221225994",
    "0xc000020a",
    "0300.0.02.012",
    "192.0.522",
    "0xc0.0.2.10",
])
def test_ambiguous_ipv4_host(host):
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    result = analyze_threat(
        "url", "https://" + host
    )

    assert result["analysis"]["status"] == "parsed"

    assert "ambiguous_ipv4_host" in (
        result["analysis"]["indicators"]
    )

    assert result["score"] == 15
    assert result["coverage"] == "LIMITED"
    assert result["trust_verified"] is False

    assert host not in json.dumps(result)


def test_ipv4_with_trailing_dot():
    result = analyze_url(
        "https://192.0.2.10."
    )

    assert result["status"] == "parsed"
    assert "ip_literal_host" in result["indicators"]


@pytest.mark.parametrize("host", [
    "123.example.test",
    "server123.example.test",
])
def test_numeric_dns_labels_not_ambiguous(host):
    result = analyze_url("https://" + host)

    assert result["status"] == "parsed"

    assert "ambiguous_ipv4_host" not in (
        result["indicators"]
    )

    assert "ip_literal_host" not in (
        result["indicators"]
    )


def test_nested_ambiguous_ipv4():
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    target = "https://3221225994/login"

    result = analyze_threat(
        "url",
        "https://example.test/?next="
        + quote(target, safe="")
    )

    findings = result["analysis"]["indicators"]

    assert result["analysis"]["status"] == "parsed"
    assert "embedded_different_host" in findings
    assert "ambiguous_ipv4_host" in findings
    assert result["score"] == 35
    assert result["coverage"] == "LIMITED"
    assert "3221225994" not in json.dumps(result)
