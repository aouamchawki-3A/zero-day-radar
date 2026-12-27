"""Explainable offline risk assessment."""

from .redaction import sanitize_analysis


RISK_RULES = (
    (
        "clickfix_hidden_executable_link", 15,
        ("clickfix_hidden_executable_link",)
    ),
    (
        "clickfix_terminal_instruction", 10,
        ("clickfix_terminal_instruction",)
    ),
    (
        "clickfix_clipboard_instruction", 10,
        ("clickfix_clipboard_instruction",)
    ),
    (
        "clickfix_verification_execution", 35,
        ("clickfix_verification_execution",)
    ),
    (
        "clickfix_download_execution", 15,
        ("clickfix_download_execution",)
    ),
    (
        "embedded_credentials", 35,
        ("embedded_userinfo",)
    ),
    (
        "sender_reply_mismatch", 25,
        ("reply_to_domain_mismatch",)
    ),
    (
        "different_destination", 20,
        ("embedded_different_host",)
    ),
    (
        "reported_authentication_failure", 15,
        (
            "spf_reported_fail",
            "dkim_reported_fail",
            "dmarc_reported_fail",
            "received_spf_reported_fail"
        )
    ),
    (
        "reported_soft_failure", 5,
        (
            "spf_reported_softfail",
            "received_spf_reported_softfail"
        )
    ),
    (
        "unusual_hostname", 15,
        (
            "ip_literal_host",
            "ambiguous_ipv4_host",
            "unicode_hostname",
            "punycode_hostname"
        )
    ),
    (
        "unsigned_jwt", 15,
        (
            "unsigned_token",
            "jwt_unsigned_token"
        )
    ),
    (
        "unencrypted_transport", 10,
        ("unencrypted_http",)
    ),
    (
        "malformed_jwt", 10,
        ("jwt_status_invalid",)
    ),
    (
        "layered_encoding", 5,
        ("multiple_encoding_layers",)
    ),
    (
        "unusual_port", 5,
        ("non_default_port",)
    )
)


LIMITATION_CODES = frozenset({
    "ambiguous_ipv4_host",
    "query_field_limit",
    "query_decode_limit",
    "invalid_query_encoding",
    "jwt_candidate_limit",
    "jwt_component_decode_limit",
    "jwt_component_invalid_encoding",
    "jwt_status_invalid",
    "jwt_status_unsupported",
    "jwt_status_limit_exceeded",
    "malformed_embedded_url",
    "embedded_depth_limit",
    "embedded_destination_limit",
    "authentication_header_limit",
    "authentication_mixed_outcomes",
    "spf_reported_unknown_result",
    "dkim_reported_unknown_result",
    "dmarc_reported_unknown_result",
    "received_spf_reported_unknown_result",
    "authentication_clause_limit",
    "malformed_authentication_report",
    "malformed_received_spf"
})


def classify_score(score):
    if score == 0:
        return "NO_WEIGHTED_INDICATORS"

    if score < 25:
        return "LOW"

    if score < 50:
        return "MEDIUM"

    return "HIGH"


def assess_risk(kind, analysis):
    sanitized = sanitize_analysis(kind, analysis)

    findings = frozenset(
        sanitized["indicators"]
    )

    result = {
        "analysis": sanitized,
        "score": None,
        "level": "NOT_ASSESSED",
        "coverage": "NOT_ASSESSED",
        "reasons": (),
        "trust_verified": False
    }

    if sanitized["status"] != "parsed":
        return result

    reasons = []

    for rule, weight, codes in RISK_RULES:
        matched = tuple(
            code for code in codes
            if code in findings
        )

        if not matched:
            continue

        if rule == "reported_soft_failure":
            if any(
                item["rule"] ==
                "reported_authentication_failure"
                for item in reasons
            ):
                continue

        reasons.append({
            "rule": rule,
            "weight": weight,
            "indicators": matched
        })

    score = min(
        100,
        sum(item["weight"] for item in reasons)
    )

    result.update({
        "score": score,
        "level": classify_score(score),
        "coverage": (
            "LIMITED"
            if findings & LIMITATION_CODES
            else "STRUCTURAL_ONLY"
        ),
        "reasons": tuple(reasons)
    })

    return result
