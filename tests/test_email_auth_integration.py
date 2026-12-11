import json

import pytest

from python.threat_analysis.email_analyzer import (
    analyze_email_headers
)

from python.threat_analysis.email_authentication import (
    MAX_AUTH_HEADERS
)


@pytest.mark.parametrize("method, outcome", [
    ("spf", "fail"),
    ("spf", "softfail"),
    ("dkim", "fail"),
    ("dmarc", "fail"),
])
def test_reported_failure(method, outcome):
    headers = (
        "From: sender@example.test\n"
        "Authentication-Results: mx.test; "
        + method + "=" + outcome
    )

    result = analyze_email_headers(headers)

    assert result["status"] == "parsed"
    assert (
        method + "_reported_" + outcome
        in result["indicators"]
    )
    assert result["authentication_verified"] is False


def test_all_pass_does_not_imply_trust():
    headers = (
        "From: sender@example.test\n"
        "Authentication-Results: mx.test;"
        " spf=pass; dkim=pass; dmarc=pass"
    )

    result = analyze_email_headers(headers)

    for method in ("spf", "dkim", "dmarc"):
        assert (
            method + "_reported_pass"
            in result["indicators"]
        )

    assert result["authentication_verified"] is False
    assert (
        "authentication_reports_unverified"
        in result["indicators"]
    )


def test_pass_does_not_hide_reply_mismatch():
    headers = (
        "From: sender@example.test\n"
        "Reply-To: reply@other.test\n"
        "Authentication-Results: mx.test;"
        " spf=pass; dkim=pass; dmarc=pass"
    )

    result = analyze_email_headers(headers)

    assert (
        "reply_to_domain_mismatch"
        in result["indicators"]
    )
    assert "dmarc_reported_pass" in result["indicators"]
    assert result["authentication_verified"] is False


def test_conflicting_authentication_reports():
    headers = (
        "From: sender@example.test\n"
        "Authentication-Results: mx1.test; spf=pass\n"
        "Authentication-Results: mx2.test; spf=fail\n"
        "Received-SPF: softfail"
    )

    result = analyze_email_headers(headers)
    findings = result["indicators"]

    assert "spf_reported_pass" in findings
    assert "spf_reported_fail" in findings
    assert "received_spf_reported_softfail" in findings
    assert result["authentication_verified"] is False


def test_malformed_authentication_report():
    headers = (
        "From: sender@example.test\n"
        "Authentication-Results: mx.test; spf=pass ("
    )

    result = analyze_email_headers(headers)

    assert result["status"] == "parsed"
    assert (
        "malformed_authentication_report"
        in result["indicators"]
    )
    assert "spf_reported_pass" not in result["indicators"]
    assert result["authentication_verified"] is False


def test_integration_header_limit():
    headers = ["From: sender@example.test"]

    headers.extend(
        "Authentication-Results: mx.test; spf=pass"
        for _ in range(MAX_AUTH_HEADERS)
    )

    headers.append(
        "Authentication-Results: mx.test; dmarc=fail"
    )

    result = analyze_email_headers("\n".join(headers))

    assert "authentication_header_limit" in result["indicators"]
    assert "dmarc_reported_fail" not in result["indicators"]


def test_integrated_privacy():
    headers = (
        "From: Private Sender <secret@example.test>\n"
        "Reply-To: confidential@other.test\n"
        "Authentication-Results: private-server.test;"
        " spf=fail smtp.mailfrom=secret@example.test;"
        " dkim=pass header.d=private-domain.test;"
        " dmarc=fail header.from=confidential.test"
    )

    result = analyze_email_headers(headers)
    serialized = json.dumps(result)

    assert result["status"] == "parsed"
    assert "spf_reported_fail" in result["indicators"]
    assert "reply_to_domain_mismatch" in result["indicators"]
    assert result["authentication_verified"] is False

    for secret in (
        headers,
        "Private Sender",
        "secret@example.test",
        "confidential@other.test",
        "private-server.test",
        "private-domain.test",
        "confidential.test"
    ):
        assert secret not in serialized


@pytest.mark.parametrize("method", [
    "spf", "dkim", "dmarc"
])
def test_mixed_authentication_outcomes(method):
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    headers = (
        "From: sender@example.test\n"
        "Authentication-Results: mx1.test; "
        + method + "=pass\n"
        "Authentication-Results: mx2.test; "
        + method + "=fail"
    )

    result = analyze_threat("email", headers)
    findings = result["analysis"]["indicators"]

    assert result["analysis"]["status"] == "parsed"
    assert method + "_reported_pass" in findings
    assert method + "_reported_fail" in findings
    assert "authentication_mixed_outcomes" in findings
    assert result["coverage"] == "LIMITED"
    assert result["score"] == 15
    assert result["trust_verified"] is False
    assert result["analysis"]["authentication_verified"] is False


def test_mixed_spf_across_header_types():
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    headers = (
        "From: sender@example.test\n"
        "Authentication-Results: mx.test; spf=pass\n"
        "Received-SPF: softfail"
    )

    result = analyze_threat("email", headers)
    findings = result["analysis"]["indicators"]

    assert "spf_reported_pass" in findings
    assert "received_spf_reported_softfail" in findings
    assert "authentication_mixed_outcomes" in findings
    assert result["coverage"] == "LIMITED"
    assert result["score"] == 5
    assert result["trust_verified"] is False


@pytest.mark.parametrize("reports", [
    "Authentication-Results: mx.test; spf=pass; spf=pass",
    "Authentication-Results: mx.test; spf=pass; dkim=fail",
    "Authentication-Results: mx.test; none",
])
def test_no_false_mixed_outcome(reports):
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    result = analyze_threat(
        "email",
        "From: sender@example.test\n" + reports
    )

    assert result["analysis"]["status"] == "parsed"

    assert "authentication_mixed_outcomes" not in (
        result["analysis"]["indicators"]
    )

    assert "malformed_authentication_report" not in (
        result["analysis"]["indicators"]
    )

    assert result["trust_verified"] is False


@pytest.mark.parametrize("clause", [
    "spf=",
    "dkim/abc=pass",
    "dmarc pass",
    "spf==pass",
])
def test_partially_malformed_authentication(clause):
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    headers = (
        "From: sender@example.test\n"
        "Authentication-Results: mx.test; "
        + clause + "; dkim=pass"
    )

    result = analyze_threat("email", headers)
    findings = result["analysis"]["indicators"]

    assert result["analysis"]["status"] == "parsed"
    assert "malformed_authentication_report" in findings
    assert "dkim_reported_pass" in findings
    assert result["coverage"] == "LIMITED"
    assert result["trust_verified"] is False


@pytest.mark.parametrize("report,indicator", [
    (
        "Authentication-Results: mx.test; spf=unexpected",
        "spf_reported_unknown_result"
    ),
    (
        "Authentication-Results: mx.test; dkim=unexpected",
        "dkim_reported_unknown_result"
    ),
    (
        "Authentication-Results: mx.test; dmarc=unexpected",
        "dmarc_reported_unknown_result"
    ),
    (
        "Received-SPF: unexpected",
        "received_spf_reported_unknown_result"
    ),
])
def test_unknown_authentication_limited_coverage(
    report, indicator
):
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    result = analyze_threat(
        "email",
        "From: sender@example.test\n" + report
    )

    assert result["analysis"]["status"] == "parsed"
    assert indicator in result["analysis"]["indicators"]
    assert result["coverage"] == "LIMITED"
    assert result["score"] == 0
    assert result["trust_verified"] is False

    serialized = json.dumps(result)

    assert "sender@example.test" not in serialized
    assert "mx.test" not in serialized
