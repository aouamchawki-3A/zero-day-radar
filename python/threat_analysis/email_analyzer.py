"""Offline email header inspection."""

import re
from email import policy
from email.errors import MessageError
from email.parser import HeaderParser
from .email_authentication import inspect_authentication


MAX_HEADER_LENGTH = 65536


def canonical_domain(domain):
    if not domain or len(domain) > 253:
        return None

    labels = domain.split(".")

    for label in labels:
        if not 1 <= len(label) <= 63:
            return None

        if not re.fullmatch(
            r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?",
            label
        ):
            return None

    return domain.lower()


def inspect_mailbox(header):
    if header.defects:
        return None, "malformed_mailbox"

    if any(
        group.display_name is not None
        for group in header.groups
    ):
        return None, "unsupported_address_group"

    addresses = header.addresses

    if not addresses:
        return None, "missing_mailbox"

    if len(addresses) != 1:
        return None, "multiple_mailboxes"

    address = addresses[0]

    if not address.username or not address.domain:
        return None, "malformed_mailbox"

    domain = canonical_domain(address.domain)

    if domain is None:
        return None, "unsupported_domain"

    return domain, None


def analyze_email_headers(raw_headers):
    indicators = []

    def result(status):
        return {
            "status": status,
            "indicators": tuple(indicators),
            "authentication_verified": False
        }

    if not isinstance(raw_headers, str) or not raw_headers:
        indicators.append("invalid_input")
        return result("invalid")

    if len(raw_headers) > MAX_HEADER_LENGTH:
        indicators.append("input_too_long")
        return result("limit_exceeded")

    raw_headers = raw_headers.replace("\r\n", "\n")

    if any(
        (ord(char) < 32 and char not in "\n\t")
        or ord(char) == 127
        for char in raw_headers
    ):
        indicators.append("invalid_control_character")
        return result("invalid")

    try:
        message = HeaderParser(
            policy=policy.default
        ).parsestr(raw_headers)

        if message.defects:
            indicators.append("malformed_headers")
            return result("invalid")

        senders = message.get_all("From", [])
        replies = message.get_all("Reply-To", [])

        if not senders:
            indicators.append("missing_from")
            return result("invalid")

        if len(senders) != 1:
            indicators.append("duplicate_from")
            return result("invalid")

        if len(replies) > 1:
            indicators.append("duplicate_reply_to")
            return result("invalid")

        sender_domain, error = inspect_mailbox(senders[0])

        if error:
            indicators.append("from_" + error)
            return result("unsupported" if error in (
                "multiple_mailboxes",
                "unsupported_address_group",
                "unsupported_domain"
            ) else "invalid")

        if replies:
            reply_domain, error = inspect_mailbox(replies[0])

            if error:
                indicators.append("reply_to_" + error)
                return result("unsupported" if error in (
                    "multiple_mailboxes",
                    "unsupported_address_group",
                    "unsupported_domain"
                ) else "invalid")

            if sender_domain != reply_domain:
                indicators.append(
                    "reply_to_domain_mismatch"
                )

        names = {
            name.lower()
            for name, _ in message.raw_items()
        }

        if "authentication-results" in names:
            indicators.append(
                "authentication_results_present_unverified"
            )

        if "received-spf" in names:
            indicators.append(
                "received_spf_present_unverified"
            )

        indicators.extend(
            inspect_authentication(message)
        )

    except (
        ValueError,
        TypeError,
        IndexError,
        UnicodeError,
        RecursionError,
        MessageError
    ):
        indicators.append("malformed_headers")
        return result("invalid")

    return result("parsed")
