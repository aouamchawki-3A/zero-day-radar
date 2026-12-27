import pytest

from python.network_radar.vendor_lookup import VendorLookup


HEADER = "Registry,Assignment,Organization Name,Organization Address\n"


@pytest.fixture
def lookup(tmp_path):
    path = tmp_path / "oui.csv"
    path.write_text(
        HEADER
        + "MA-L,88287D,Example Vendor,Test Address\n"
        + "MA-L,020000,Local Vendor,Test Address\n"
        + "MA-L,000000,Zero Vendor,Test Address\n"
    )
    return VendorLookup(path)


def test_vendor_lookup(lookup):
    assert lookup.available
    assert lookup.lookup("88:28:7d:00:00:01") == "Example Vendor"
    assert lookup.lookup("88:28:7D:00:00:02") == "Example Vendor"


@pytest.mark.parametrize("mac", [
    "invalid",
    "02:00:00:00:00:01",
    "01:00:00:00:00:01",
    "ff:ff:ff:ff:ff:ff",
    "00:00:00:00:00:00",
    "10:20:30:40:50:60",
    None,
])
def test_unknown_or_invalid_mac(lookup, mac):
    assert lookup.lookup(mac) is None


def test_missing_database(tmp_path):
    lookup = VendorLookup(tmp_path / "missing.csv")
    assert not lookup.available


def test_conflicting_vendor(tmp_path):
    path = tmp_path / "oui.csv"
    path.write_text(
        HEADER
        + "MA-L,88287D,Vendor One,Address\n"
        + "MA-L,88287D,Vendor Two,Address\n"
    )
    assert VendorLookup(path).lookup("88:28:7d:00:00:01") is None


def test_quoted_vendor_name(tmp_path):
    path = tmp_path / "oui.csv"
    path.write_text(
        HEADER + 'MA-L,88287D,"Vendor, Inc.",Address\n'
    )
    assert VendorLookup(path).lookup("88:28:7d:00:00:01") == "Vendor, Inc."


def test_oversized_database(tmp_path, monkeypatch):
    path = tmp_path / "oui.csv"
    path.write_text(HEADER)

    monkeypatch.setattr(
        "python.network_radar.vendor_lookup.MAX_DATA_SIZE", 10
    )

    assert not VendorLookup(path).available


def test_invalid_encoding(tmp_path):
    path = tmp_path / "oui.csv"
    path.write_bytes(bytes([255, 254]))
    assert not VendorLookup(path).available
