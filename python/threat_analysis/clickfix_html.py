"""Static HTML text extraction for ClickFix analysis."""

import re
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit


HTML_PATTERN = re.compile(
    r"<(?:/?[a-z][a-z0-9:-]*[\s/>]|!--|!doctype\b)",
    re.IGNORECASE,
)

BLOCK_TAGS = frozenset({
    "html", "body", "p", "div", "br", "li", "ul",
    "ol", "section", "article", "button", "table",
    "tr", "td", "h1", "h2", "h3", "pre",
})

IGNORED_TAGS = frozenset({"script", "style"})


HIDDEN_STYLE = re.compile(
    r"(?:^|;)\s*(?:display\s*:\s*none"
    r"|visibility\s*:\s*hidden)"
    r"\s*(?:!\s*important\s*)?(?:;|$)",
    re.IGNORECASE,
)

CLIPBOARD_CALL = re.compile(
    r"\bnavigator\s*\.\s*clipboard\s*\.\s*"
    r"write(?:text)?\s*\(",
    re.IGNORECASE,
)

EXECUTABLE_SUFFIXES = (
    ".exe", ".msi", ".scr", ".bat", ".cmd",
    ".ps1", ".vbs", ".sh", ".com", ".jar",
)


def _hidden_executable_link(fields):
    hidden = (
        "hidden" in fields
        or bool(HIDDEN_STYLE.search(fields.get("style", "")))
    )

    href = fields.get("href", "")

    if not hidden or not href:
        return False

    try:
        address = urlsplit(href)
    except ValueError:
        return False

    if address.scheme.lower() not in ("", "http", "https"):
        return False

    path = unquote(address.path).lower()

    return path.endswith(EXECUTABLE_SUFFIXES)


class _TextExtractor(HTMLParser):

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.ignored = None
        self.indicators = set()

    def handle_starttag(self, tag, attrs):
        if self.ignored is not None:
            return

        fields = {}

        for name, value in attrs:
            fields.setdefault(name, value or "")

        if tag in ("button", "a", "input") or (
            fields.get("role") == "button"
        ):
            if (
                "data-clipboard-text" in fields
                or "data-clipboard-target" in fields
                or CLIPBOARD_CALL.search(
                    fields.get("onclick", "")
                )
            ):
                self.indicators.add(
                    "clickfix_clipboard_control"
                )

        if tag == "a" and _hidden_executable_link(fields):
            self.indicators.add(
                "clickfix_hidden_executable_link"
            )

        if tag in IGNORED_TAGS:
            self.ignored = tag
            self.parts.append(" ")
        elif tag in BLOCK_TAGS:
            self.parts.append(" ")

    def handle_endtag(self, tag):
        if self.ignored is not None:
            if tag == self.ignored:
                self.ignored = None
                self.parts.append(" ")
            return

        if tag in BLOCK_TAGS:
            self.parts.append(" ")

    def handle_data(self, data):
        if self.ignored is None:
            self.parts.append(data)


def inspect_html(raw):
    parser = _TextExtractor()
    parser.feed(raw)
    parser.close()

    return (
        "".join(parser.parts),
        tuple(sorted(parser.indicators)),
    )


def extract_html_text(raw):
    return inspect_html(raw)[0]


def looks_like_html(raw):
    return bool(HTML_PATTERN.search(raw))
