"""Offline IEEE MAC vendor lookup."""

import csv
import io
import re
from pathlib import Path


DEFAULT_OUI_PATH = "/usr/share/ieee-data/oui.csv"
MAX_DATA_SIZE = 16 * 1024 * 1024


class VendorLookup:

    def __init__(self, path=DEFAULT_OUI_PATH):
        self._vendors = self._load(Path(path))

    @staticmethod
    def _load(path):
        vendors = {}
        conflicting = set()

        try:
            if not path.is_file():
                return {}

            with path.open("rb") as stream:
                data = stream.read(MAX_DATA_SIZE + 1)

            if len(data) > MAX_DATA_SIZE:
                return {}

            reader = csv.DictReader(
                io.StringIO(data.decode("utf-8-sig")),
                strict=True,
            )

            for row in reader:
                if row.get("Registry") != "MA-L":
                    continue

                prefix = (row.get("Assignment") or "").upper()
                name = (row.get("Organization Name") or "").strip()

                if (
                    not re.fullmatch(r"[0-9A-F]{6}", prefix)
                    or not name
                    or not name.isprintable()
                    or len(name) > 160
                    or prefix in conflicting
                ):
                    continue

                if prefix in vendors and vendors[prefix] != name:
                    vendors.pop(prefix)
                    conflicting.add(prefix)
                else:
                    vendors[prefix] = name

        except (OSError, UnicodeError, csv.Error):
            return {}

        return vendors

    @property
    def available(self):
        return bool(self._vendors)

    def lookup(self, mac: str) -> str | None:
        if not isinstance(mac, str) or not re.fullmatch(
            r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac
        ):
            return None

        if int(mac[:2], 16) & 0x03:
            return None

        prefix = mac.replace(":", "").upper()[:6]

        if mac == "00:00:00:00:00:00":
            return None

        return self._vendors.get(prefix)
