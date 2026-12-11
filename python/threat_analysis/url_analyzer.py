"""Offline structural URL inspection."""

import ipaddress
import re
from urllib.parse import urlsplit, unquote
from .jwt_analyzer import analyze_jwt


MAX_URL_LENGTH = 16384
MAX_DECODE_DEPTH = 3
MAX_QUERY_FIELDS = 64
MAX_JWT_CANDIDATES = 8
MAX_EMBEDDED_DEPTH = 3
MAX_EMBEDDED_DESTINATIONS = 8


def valid_hostname(parts):
    hostname = parts.hostname

    if not hostname or "%" in hostname:
        return False

    authority = parts.netloc.rsplit("@", 1)[-1]

    if authority.startswith("["):
        if not re.fullmatch(
            r"\[[^\[\]]+\](?::[0-9]+)?",
            authority
        ):
            return False

        try:
            return ipaddress.ip_address(hostname).version == 6
        except ValueError:
            return False

    if not re.fullmatch(
        r"[^:\[\]]+(?::[0-9]+)?",
        authority
    ):
        return False

    try:
        return ipaddress.ip_address(hostname).version == 4
    except ValueError:
        pass

    host = (
        hostname[:-1]
        if hostname.endswith(".")
        else hostname
    )

    try:
        labels = [
            label.encode("idna").decode("ascii")
            for label in host.split(".")
        ]
    except UnicodeError:
        return False

    if len(".".join(labels)) > 253:
        return False

    for label in labels:
        if not 1 <= len(label) <= 63:
            return False

        if not re.fullmatch(
            r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?",
            label
        ):
            return False

    return True


def inspect_query_destinations(
    parts, *, targets=None, budget=None, depth=0
):
    findings = []

    if targets is None:
        targets = []

    if budget is None:
        budget = {"destinations": 0}

    def add(code):
        if code not in findings:
            findings.append(code)

    depth_level = depth

    fields = parts.query.split("&", MAX_QUERY_FIELDS)

    if len(fields) > MAX_QUERY_FIELDS:
        add("query_field_limit")

    for field in fields[:MAX_QUERY_FIELDS]:
        _, separator, value = field.partition("=")

        if not separator or not value:
            continue

        candidate = value

        for depth in range(MAX_DECODE_DEPTH + 1):
            if candidate.lower().startswith(
                ("http://", "https://", "//")
            ):
                if depth_level >= MAX_EMBEDDED_DEPTH:
                    add("embedded_depth_limit")
                    break

                if budget["destinations"] >= MAX_EMBEDDED_DESTINATIONS:
                    add("embedded_destination_limit")
                    break

                budget["destinations"] += 1

                try:
                    if re.search(
                        r"%(?![0-9a-fA-F]{2})", candidate
                    ):
                        raise ValueError()

                    if any(
                        c.isspace() or ord(c) < 32
                        or ord(c) == 127
                        for c in candidate
                    ) or chr(92) in candidate:
                        raise ValueError()

                    target = urlsplit(candidate)
                    host = target.hostname
                    target.port

                    if not valid_hostname(target):
                        raise ValueError()

                except ValueError:
                    add("malformed_embedded_url")
                    break

                add("embedded_url")

                if depth > 1:
                    add("multiple_encoding_layers")

                if (
                    host.lower().rstrip(".")
                    != parts.hostname.lower().rstrip(".")
                ):
                    add("embedded_different_host")

                if not target.scheme:
                    target = target._replace(
                        scheme=parts.scheme
                    )

                targets.append(target)

                break

            if "%" not in candidate:
                break

            if depth == MAX_DECODE_DEPTH:
                add("query_decode_limit")
                break

            try:
                decoded = unquote(
                    candidate, errors="strict"
                )
            except UnicodeError:
                add("invalid_query_encoding")
                break

            if decoded == candidate:
                break

            candidate = decoded

    return findings


def inspect_query_jwts(
    query, now=None, *, path="", fragment="",
    budget=None
):
    findings = []

    if budget is None:
        budget = {"jwt": 0}

    token_fields = {
        "token", "jwt", "access_token",
        "id_token", "refresh_token"
    }

    def add(code):
        if code not in findings:
            findings.append(code)

    def candidates():
        fields = query.split("&", MAX_QUERY_FIELDS)

        for field in fields[:MAX_QUERY_FIELDS]:
            key, separator, value = field.partition("=")

            if separator and value:
                yield key, value, False

        for segment in path.split("/"):
            if segment:
                yield "", segment, True

        for field in fragment.split("&"):
            key, separator, value = field.partition("=")

            if separator and value:
                yield key, value, True
            elif field:
                yield "", field, True

    for key, candidate, component in candidates():
        try:
            key = unquote(
                key, errors="strict"
            ).lower()
        except UnicodeError:
            continue

        for depth in range(MAX_DECODE_DEPTH + 1):
            segments = candidate.split(".", 5)

            looks_like_jwt = (
                len(segments) in (3, 5)
                and bool(segments[0])
                and all(
                    re.fullmatch(r"[A-Za-z0-9_-]*", part)
                    for part in segments
                )
                and (
                    key in token_fields
                    or candidate.startswith("eyJ")
                )
            )

            if looks_like_jwt:
                if budget["jwt"] >= MAX_JWT_CANDIDATES:
                    add("jwt_candidate_limit")
                    return findings

                budget["jwt"] += 1
                add("jwt_candidate_detected")

                analysis = analyze_jwt(
                    candidate, now=now
                )

                add("jwt_status_" + analysis["status"])

                for indicator in analysis["indicators"]:
                    add("jwt_" + indicator)

                break

            if "%" not in candidate:
                break

            if depth == MAX_DECODE_DEPTH:
                if component:
                    add("jwt_component_decode_limit")
                break

            try:
                decoded = unquote(
                    candidate, errors="strict"
                )
            except UnicodeError:
                if component:
                    add("jwt_component_invalid_encoding")
                break

            if decoded == candidate:
                break

            candidate = decoded

    return findings


def inspect_ip_hostname(hostname):
    host = hostname.removesuffix(".")

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return "ip_literal_host"

    labels = host.split(".")

    if all(
        re.fullmatch(
            r"(?:[0-9]+|0[xX][0-9a-fA-F]+)",
            label
        )
        for label in labels
    ):
        return "ambiguous_ipv4_host"

    return None


def inspect_structure(parts):
    indicators = []
    hostname = parts.hostname
    port = parts.port

    if parts.scheme == "http":
        indicators.append("unencrypted_http")

    if "@" in parts.netloc:
        indicators.append("embedded_userinfo")

    ip_indicator = inspect_ip_hostname(hostname)

    if ip_indicator is not None:
        indicators.append(ip_indicator)

    if any(ord(char) > 127 for char in hostname):
        indicators.append("unicode_hostname")

    if any(
        label.startswith("xn--")
        for label in hostname.lower().split(".")
    ):
        indicators.append("punycode_hostname")

    default_port = 443 if parts.scheme == "https" else 80

    if port is not None and port != default_port:
        indicators.append("non_default_port")

    if "%" in parts.path or "%" in parts.query:
        indicators.append("percent_encoded_content")

    return indicators


def analyze_url(raw_url, *, now=None):
    indicators = []

    def result(status):
        return {
            "status": status,
            "indicators": tuple(indicators)
        }

    if not isinstance(raw_url, str) or not raw_url:
        indicators.append("invalid_input")
        return result("invalid")

    if len(raw_url) > MAX_URL_LENGTH:
        indicators.append("input_too_long")
        return result("limit_exceeded")

    if any(
        char.isspace()
        or ord(char) < 32
        or ord(char) == 127
        for char in raw_url
    ):
        indicators.append("whitespace_or_control_character")
        return result("invalid")

    if chr(92) in raw_url:
        indicators.append("ambiguous_backslash")
        return result("invalid")

    if re.search(r"%(?![0-9a-fA-F]{2})", raw_url):
        indicators.append("invalid_percent_encoding")
        return result("invalid")

    try:
        parts = urlsplit(raw_url)
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        indicators.append("malformed_url")
        return result("invalid")

    if parts.scheme not in ("http", "https"):
        indicators.append("unsupported_scheme")
        return result("unsupported")

    if not hostname:
        indicators.append("missing_hostname")
        return result("invalid")

    if "%" in hostname:
        indicators.append("encoded_hostname")
        return result("invalid")

    if not valid_hostname(parts):
        indicators.append("invalid_hostname")
        return result("invalid")

    budget = {
        "destinations": 0,
        "jwt": 0
    }

    def add_findings(findings):
        for finding in findings:
            if finding not in indicators:
                indicators.append(finding)

    def inspect(parts, depth=0):
        add_findings(inspect_structure(parts))

        targets = []

        add_findings(
            inspect_query_destinations(
                parts,
                targets=targets,
                budget=budget,
                depth=depth
            )
        )

        add_findings(
            inspect_query_jwts(
                parts.query,
                now=now,
                path=parts.path,
                fragment=parts.fragment,
                budget=budget
            )
        )

        for target in targets:
            inspect(target, depth + 1)

    inspect(parts)

    return result("parsed")
