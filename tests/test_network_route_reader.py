import pytest

from python.network_radar import route_reader


HEADER = (
    b"Iface Destination Gateway Flags RefCnt Use "
    b"Metric Mask MTU Window IRTT\n"
)
ROW = b"eth0 00000000 010200C0 0003 0 0 100 00000000 0 0 0\n"


def test_read_valid_route(tmp_path):
    path = tmp_path / "route"
    path.write_bytes(HEADER + ROW)
    result = route_reader.read_default_routes(path)
    assert len(result) == 1
    assert result[0].interface == "eth0"
    assert result[0].metric == 100


def test_empty_table(tmp_path):
    path = tmp_path / "route"
    path.write_bytes(HEADER)
    assert route_reader.read_default_routes(path) == ()


def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        route_reader.read_default_routes(tmp_path / "missing")


def test_directory(tmp_path):
    with pytest.raises(IsADirectoryError):
        route_reader.read_default_routes(tmp_path)


@pytest.mark.parametrize("data", [b"", b"invalid header"])
def test_invalid_table(tmp_path, data):
    path = tmp_path / "route"
    path.write_bytes(data)
    with pytest.raises(ValueError):
        route_reader.read_default_routes(path)


def test_invalid_encoding(tmp_path):
    path = tmp_path / "route"
    path.write_bytes(HEADER + b"\xff")
    with pytest.raises(UnicodeDecodeError):
        route_reader.read_default_routes(path)


def test_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(route_reader, "MAX_ROUTE_BYTES", 32)
    path = tmp_path / "route"
    path.write_bytes(b"x" * 33)
    with pytest.raises(ValueError, match="size limit"):
        route_reader.read_default_routes(path)


def test_exact_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(route_reader, "MAX_ROUTE_BYTES", len(HEADER))
    path = tmp_path / "route"
    path.write_bytes(HEADER)
    assert route_reader.read_default_routes(path) == ()
