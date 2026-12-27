import pytest

from python.network_radar import arp_reader

HEADER = b"IP address HW type Flags HW address Mask Device\n"
ROW = b"192.0.2.1 0x1 0x2 aa:bb:cc:dd:ee:01 * eth0\n"


def test_read_valid_table(tmp_path):
    path = tmp_path / "arp"
    path.write_bytes(HEADER + ROW)
    result = arp_reader.read_arp_table(path)
    assert len(result) == 1
    assert result[0].ip == "192.0.2.1"


def test_read_empty_table(tmp_path):
    path = tmp_path / "arp"
    path.write_bytes(HEADER)
    assert arp_reader.read_arp_table(path) == ()


def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        arp_reader.read_arp_table(tmp_path / "missing")


def test_directory_instead_of_file(tmp_path):
    with pytest.raises(IsADirectoryError):
        arp_reader.read_arp_table(tmp_path)


@pytest.mark.parametrize("data", [b"", b"invalid header"])
def test_invalid_table(tmp_path, data):
    path = tmp_path / "arp"
    path.write_bytes(data)
    with pytest.raises(ValueError):
        arp_reader.read_arp_table(path)


def test_invalid_encoding(tmp_path):
    path = tmp_path / "arp"
    path.write_bytes(HEADER + b"\xff")
    with pytest.raises(UnicodeDecodeError):
        arp_reader.read_arp_table(path)


def test_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(arp_reader, "MAX_ARP_BYTES", 32)
    path = tmp_path / "arp"
    path.write_bytes(b"x" * 33)
    with pytest.raises(ValueError, match="size limit"):
        arp_reader.read_arp_table(path)


def test_exact_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(arp_reader, "MAX_ARP_BYTES", len(HEADER))
    path = tmp_path / "arp"
    path.write_bytes(HEADER)
    assert arp_reader.read_arp_table(path) == ()
