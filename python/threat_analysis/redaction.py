"""Strict allowlist for sanitized threat analysis results."""

from .email_authentication import KNOWN_RESULTS


MAX_INDICATORS = 128

ALLOWED_STATUSES = frozenset({
    "parsed", "invalid", "unsupported", "limit_exceeded"
})

COMMON_CODES = frozenset({
    "invalid_input",
    "input_too_long"
})

JWT_CODES = COMMON_CODES | frozenset({
    "invalid_reference_time",
    "unsupported_encrypted_token",
    "invalid_segment_count",
    "malformed_token",
    "missing_or_invalid_algorithm",
    "unsigned_token",
    "unexpected_signature",
    "missing_signature",
    "unsupported_header_extension",
    "invalid_exp",
    "invalid_nbf",
    "invalid_iat",
    "missing_expiration",
    "expired_token",
    "token_not_yet_valid",
    "future_issued_at",
    "inconsistent_validity_period",
    "signature_not_verified"
})

URL_CODES = COMMON_CODES | frozenset({
    "whitespace_or_control_character",
    "ambiguous_backslash",
    "invalid_percent_encoding",
    "malformed_url",
    "unsupported_scheme",
    "missing_hostname",
    "encoded_hostname",
    "invalid_hostname",
    "unencrypted_http",
    "embedded_userinfo",
    "ip_literal_host",
    "ambiguous_ipv4_host",
    "unicode_hostname",
    "punycode_hostname",
    "non_default_port",
    "percent_encoded_content",
    "query_field_limit",
    "malformed_embedded_url",
    "embedded_url",
    "multiple_encoding_layers",
    "embedded_different_host",
    "embedded_depth_limit",
    "embedded_destination_limit",
    "query_decode_limit",
    "invalid_query_encoding",
    "jwt_candidate_detected",
    "jwt_candidate_limit",
    "jwt_component_decode_limit",
    "jwt_component_invalid_encoding"
}) | frozenset(
    "jwt_" + code for code in JWT_CODES
) | frozenset(
    "jwt_status_" + status
    for status in ALLOWED_STATUSES
)

MAILBOX_CODES = frozenset({
    "malformed_mailbox",
    "unsupported_address_group",
    "missing_mailbox",
    "multiple_mailboxes",
    "unsupported_domain"
})

AUTH_CODES = frozenset(
    method + "_reported_" + outcome
    for method, outcomes in KNOWN_RESULTS.items()
    for outcome in outcomes | {"unknown_result"}
) | frozenset(
    "received_spf_reported_" + outcome
    for outcome in KNOWN_RESULTS["spf"] | {"unknown_result"}
)

EMAIL_CODES = COMMON_CODES | AUTH_CODES | frozenset({
    "invalid_control_character",
    "malformed_headers",
    "missing_from",
    "duplicate_from",
    "duplicate_reply_to",
    "reply_to_domain_mismatch",
    "authentication_results_present_unverified",
    "received_spf_present_unverified",
    "authentication_reports_unverified",
    "authentication_mixed_outcomes",
    "authentication_header_limit",
    "authentication_clause_limit",
    "malformed_authentication_report",
    "malformed_received_spf"
}) | frozenset(
    prefix + code
    for prefix in ("from_", "reply_to_")
    for code in MAILBOX_CODES
)

CLICKFIX_CODES = COMMON_CODES | frozenset({
    "clickfix_terminal_instruction",
    "clickfix_clipboard_instruction",
    "clickfix_verification_execution",
    "clickfix_download_execution",
    "clickfix_clipboard_control",
    "clickfix_hidden_executable_link",
})


ALLOWED_CODES = {
    "url": URL_CODES,
    "jwt": JWT_CODES,
    "email": EMAIL_CODES,
    "clickfix": CLICKFIX_CODES
}

VERIFICATION_FIELDS = {
    "jwt": "signature_verified",
    "email": "authentication_verified"
}


def sanitize_analysis(kind, analysis):
    verification = (
        VERIFICATION_FIELDS.get(kind)
        if type(kind) is str else None
    )

    def rejected():
        result = {
            "status": "invalid",
            "indicators": ("analysis_output_rejected",)
        }

        if verification:
            result[verification] = False

        return result

    if type(kind) is not str or kind not in ALLOWED_CODES:
        return rejected()

    if type(analysis) is not dict:
        return rejected()

    expected_fields = {"status", "indicators"}

    if verification:
        expected_fields.add(verification)

    if set(analysis) != expected_fields:
        return rejected()

    status = analysis["status"]
    indicators = analysis["indicators"]

    if type(status) is not str:
        return rejected()

    if status not in ALLOWED_STATUSES:
        return rejected()

    if type(indicators) not in (tuple, list):
        return rejected()

    if len(indicators) > MAX_INDICATORS:
        return rejected()

    if verification and analysis[verification] is not False:
        return rejected()

    allowed = ALLOWED_CODES[kind]

    for code in indicators:
        if type(code) is not str or code not in allowed:
            return rejected()

    result = {
        "status": status,
        "indicators": tuple(dict.fromkeys(indicators))
    }

    if verification:
        result[verification] = False

    return result
