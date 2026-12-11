"""Offline inspection of unverified email authentication reports."""

import re


MAX_AUTH_HEADERS = 32
MAX_AUTH_CLAUSES = 64

KNOWN_RESULTS = {
    "spf": frozenset({
        "pass", "fail", "softfail", "neutral",
        "none", "temperror", "permerror"
    }),
    "dkim": frozenset({
        "pass", "fail", "neutral", "none",
        "policy", "temperror", "permerror"
    }),
    "dmarc": frozenset({
        "pass", "fail", "none",
        "temperror", "permerror"
    })
}


def split_clauses(value):
    value = re.sub(r"\r?\n[ \t]+", " ", value)

    clauses = []
    buffer = []
    comment_depth = 0
    quoted = False
    escaped = False

    for char in value:
        if escaped:
            escaped = False
            continue

        if char == "\\" and (quoted or comment_depth):
            escaped = True
            continue

        if comment_depth:
            if char == "(":
                comment_depth += 1
            elif char == ")":
                comment_depth -= 1
            continue

        if quoted:
            if char == '"':
                quoted = False
            continue

        if char == '"':
            quoted = True
            buffer.append('""')

        elif char == "(":
            comment_depth = 1
            buffer.append(" ")

        elif char == ")":
            raise ValueError("Unbalanced comment")

        elif char == ";":
            clauses.append("".join(buffer).strip())
            buffer.clear()

        elif ord(char) < 32 and char != "\t":
            raise ValueError("Invalid control character")

        elif ord(char) == 127:
            raise ValueError("Invalid control character")

        else:
            buffer.append(char)

    if quoted or comment_depth or escaped:
        raise ValueError("Incomplete header structure")

    clauses.append("".join(buffer).strip())

    return clauses


def inspect_authentication(message):
    findings = []
    processed = 0

    observed = {
        method: set()
        for method in KNOWN_RESULTS
    }

    def add(code):
        if code not in findings:
            findings.append(code)

    def report(method, outcome, prefix):
        if outcome in KNOWN_RESULTS[method]:
            observed[method].add(outcome)
            add(prefix + outcome)
        else:
            add(prefix + "unknown_result")

    for name, raw_value in message.raw_items():
        name = name.lower()

        if name not in (
            "authentication-results",
            "received-spf"
        ):
            continue

        if processed >= MAX_AUTH_HEADERS:
            add("authentication_header_limit")
            break

        processed += 1

        try:
            clauses = split_clauses(raw_value)
        except ValueError:
            add("malformed_authentication_report")
            continue

        if len(clauses) > MAX_AUTH_CLAUSES:
            add("authentication_clause_limit")
            clauses = clauses[:MAX_AUTH_CLAUSES]

        if name == "received-spf":
            match = re.match(
                r"^([a-zA-Z][a-zA-Z0-9_-]*)"
                r"(?=\s|$)",
                clauses[0]
            )

            if not match:
                add("malformed_received_spf")
                continue

            report(
                "spf",
                match.group(1).lower(),
                "received_spf_reported_"
            )

            continue

        if not clauses[0] or len(clauses) < 2:
            add("malformed_authentication_report")
            continue

        for clause in clauses[1:]:
            match = re.match(
                r"^(spf|dkim|dmarc)"
                r"(?:\s*/\s*[0-9]+)?"
                r"\s*=\s*"
                r"([a-zA-Z][a-zA-Z0-9_-]*)"
                r"(?=\s|$)",
                clause,
                re.IGNORECASE
            )

            if not match:
                if re.match(
                    r"^(spf|dkim|dmarc)(?=\s|/|=|$)",
                    clause,
                    re.IGNORECASE
                ):
                    add("malformed_authentication_report")

                continue

            method, outcome = (
                part.lower() for part in match.groups()
            )

            report(
                method,
                outcome,
                method + "_reported_"
            )

    if any(
        len(outcomes) > 1
        for outcomes in observed.values()
    ):
        add("authentication_mixed_outcomes")

    if processed:
        add("authentication_reports_unverified")

    return tuple(findings)
