import json
from email import policy
from email.parser import HeaderParser

import pytest

from python.threat_analysis.email_authentication import (
    inspect_authentication,
    MAX_AUTH_HEADERS,
    MAX_AUTH_CLAUSES
)


def analyze(headers):
    message = HeaderParser(
        policy=policy.default
    ).parsestr(headers)

    return inspect_authentication(message)


@pytest.mark.parametrize("header, expected", [
    (
        "Authentication-Results: mx.test; spf=pass",
        ("spf_reported_pass",)
    ),
    (
        "Authentication-Results: mx.test; spf=fail",
        ("spf_reported_fail",)
    ),
    (
        "Authentication-Results: mx.test; spf=softfail",
        ("spf_reported_softfail",)
    ),
    (
        "Authentication-Results: mx.test; dkim=fail",
        ("dkim_reported_fail",)
    ),
    (
        "Authentication-Results: mx.test; dmarc=fail",
        ("dmarc_reported_fail",)
    ),
    (
        "Authentication-Results: mx.test;"
        " spf=pass; dkim=pass; dmarc=pass",
        (
            "spf_reported_pass",
            "dkim_reported_pass",
            "dmarc_reported_pass"
        )
    ),
    (
        "Received-SPF: fail (synthetic reason)",
        ("received_spf_reported_fail",)
    ),
    (
        "Authentication-Results: mx.test; spf=unexpected",
        ("spf_reported_unknown_result",)
    ),
    (
        "Authentication-Results: mx.test;"
        " spf=fail (nested (comment; dmarc=pass))",
        ("spf_reported_fail",)
    ),
    (
        "Authentication-Results: mx.test;"
        ' spf=fail reason="text; dmarc=pass"',
        ("spf_reported_fail",)
    ),
    (
        "Authentication-Results: mx.test; DKIM/1=PASS",
        ("dkim_reported_pass",)
    ),
    (
        "Authentication-Results: mx.test;\n"
        "\tspf=pass;\n"
        "\tdmarc=fail",
        (
            "spf_reported_pass",
            "dmarc_reported_fail"
        )
    ),
    (
        "Authentication-Results: mx.test; none",
        ()
    ),
])
def test_reported_authentication(header, expected):
    assert analyze(header) == (
        *expected,
        "authentication_reports_unverified"
    )


@pytest.mark.parametrize("header, indicator", [
    (
        "Authentication-Results: mx.test; spf=pass (",
        "malformed_authentication_report"
    ),
    (
        'Authentication-Results: mx.test; spf=pass reason="',
        "malformed_authentication_report"
    ),
    (
        "Authentication-Results: ; spf=pass",
        "malformed_authentication_report"
    ),
    (
        "Authentication-Results: mx.test",
        "malformed_authentication_report"
    ),
    (
        "Received-SPF:",
        "malformed_received_spf"
    ),
])
def test_malformed_reports(header, indicator):
    findings = analyze(header)

    assert indicator in findings
    assert "authentication_reports_unverified" in findings
    assert "spf_reported_pass" not in findings


def test_authentication_header_limit():
    headers = [
        "Authentication-Results: mx.test; spf=pass"
        for _ in range(MAX_AUTH_HEADERS)
    ]

    headers.append(
        "Authentication-Results: mx.test; dmarc=fail"
    )

    findings = analyze("\n".join(headers))

    assert "authentication_header_limit" in findings
    assert "dmarc_reported_fail" not in findings


def test_authentication_clause_limit():
    clauses = ["mx.test"] + [
        "spf=pass"
        for _ in range(MAX_AUTH_CLAUSES - 1)
    ]

    clauses.append("dmarc=fail")

    findings = analyze(
        "Authentication-Results: " + "; ".join(clauses)
    )

    assert "authentication_clause_limit" in findings
    assert "dmarc_reported_fail" not in findings


def test_authentication_privacy():
    headers = (
        "Authentication-Results: private-server.test;"
        " spf=fail smtp.mailfrom=secret@example.test;"
        " dkim=pass header.d=private-domain.test;"
        " dmarc=fail header.from=confidential.test"
    )

    findings = analyze(headers)
    serialized = json.dumps(findings)

    assert "spf_reported_fail" in findings
    assert "dkim_reported_pass" in findings
    assert "dmarc_reported_fail" in findings

    for secret in (
        headers,
        "private-server.test",
        "secret@example.test",
        "private-domain.test",
        "confidential.test"
    ):
        assert secret not in serialized


def test_no_authentication_headers():
    assert analyze(
        "From: alice@example.test"
    ) == ()


def test_duplicate_findings():
    findings = analyze(
        "Authentication-Results: mx.test;"
        " spf=pass; spf=pass\n"
        "Authentication-Results: mx2.test; spf=pass"
    )

    assert findings.count("spf_reported_pass") == 1
    assert findings.count(
        "authentication_reports_unverified"
    ) == 1


def test_conflicting_reported_outcomes():
    findings = analyze(
        "Authentication-Results: mx.test; spf=pass\n"
        "Authentication-Results: mx2.test; spf=fail"
    )

    assert "spf_reported_pass" in findings
    assert "spf_reported_fail" in findings
    assert "authentication_reports_unverified" in findings
