"""Unified offline threat analysis service."""

from .url_analyzer import analyze_url
from .jwt_analyzer import analyze_jwt
from .email_analyzer import analyze_email_headers
from .clickfix_analyzer import analyze_clickfix
from .risk_assessment import assess_risk


SUPPORTED_KINDS = frozenset({
    "url", "jwt", "email", "clickfix"
})


def failed_analysis(kind, indicator):
    analysis = {
        "status": "invalid",
        "indicators": (indicator,)
    }

    if kind == "jwt":
        analysis["signature_verified"] = False

    elif kind == "email":
        analysis["authentication_verified"] = False

    return {
        "analysis": analysis,
        "score": None,
        "level": "NOT_ASSESSED",
        "coverage": "NOT_ASSESSED",
        "reasons": (),
        "trust_verified": False
    }


def analyze_threat(kind, raw_input, *, now=None):
    if type(kind) is not str or kind not in SUPPORTED_KINDS:
        return failed_analysis(
            None, "unsupported_analysis_kind"
        )

    try:
        if kind == "url":
            analysis = analyze_url(
                raw_input, now=now
            )

        elif kind == "jwt":
            analysis = analyze_jwt(
                raw_input, now=now
            )

        elif kind == "clickfix":
            analysis = analyze_clickfix(raw_input)

        else:
            analysis = analyze_email_headers(
                raw_input
            )

        return assess_risk(kind, analysis)

    except Exception:
        # Never expose raw input or exception details.
        return failed_analysis(
            kind, "analysis_execution_failed"
        )
