import pytest

from types import SimpleNamespace
from python.event_normalizer import normalize_event
from python.risk_engine import RiskEngine
from python import risk_engine


def event(kind="mac_changed", level="MEDIUM",
          detail="eth0/192.0.2.1"):
    return {
        "source": "network_radar",
        "event": kind,
        "level": level,
        "detail": detail,
    }


@pytest.mark.parametrize("kind", [
    "mac_changed", "ip_mac_conflict", "gateway_mac_changed"
])
def test_valid_network_event(kind):
    assert normalize_event(event(kind)) == {
        "entity_id": "network:eth0:192.0.2.1",
        "source": "network_radar",
        "event": kind,
        "level": "MEDIUM",
        "severity_score": 25.0,
    }


def test_lowercase_level():
    assert normalize_event(event(level="medium"))["level"] == "MEDIUM"


@pytest.mark.parametrize("level", [
    "LOW", "HIGH", "CRITICAL", "UNKNOWN"
])
def test_invalid_level(level):
    assert normalize_event(event(level=level)) is None


@pytest.mark.parametrize("kind", [
    "new_neighbor", "gateway_ip_changed",
    "gateway_candidates_changed", "unknown"
])
def test_invalid_event_kind(kind):
    assert normalize_event(event(kind)) is None


@pytest.mark.parametrize("detail", [
    "eth0/0.0.0.0",
    "eth0/224.0.0.1",
    "eth0/255.255.255.255",
    "eth0/999.0.2.1",
    "eth0/1.2.3",
    "eth0/192.0.2.01",
    "eth0/192.0.2.1\n",
    "eth0/192.0.2.1/extra",
    "/192.0.2.1",
    "abcdefghijklmnop/192.0.2.1",
    "eth 0/192.0.2.1",
    "eth0/::1",
    123,
    None,
])
def test_invalid_detail(detail):
    assert normalize_event(event(detail=detail)) is None


def test_entity_interface_isolation():
    first = normalize_event(event())
    second = normalize_event(event(detail="wlan0/192.0.2.1"))
    assert first["entity_id"] != second["entity_id"]


def test_accumulated_risk():
    engine = RiskEngine()

    first = normalize_event(event())
    second = normalize_event(event("gateway_mac_changed"))

    assert engine.ingest_event(first) is None

    alert = engine.ingest_event(second)
    assert alert["alert_triggered"] is True
    assert alert["accumulated_score"] == 50.0
    assert alert["entity_id"] == "network:eth0:192.0.2.1"

    assert engine.ingest_event(second) is None


def test_independent_entities():
    engine = RiskEngine()

    assert engine.ingest_event(normalize_event(event())) is None

    other = normalize_event(event(detail="wlan0/192.0.2.1"))
    assert engine.ingest_event(other) is None


def test_risk_window_expiration(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(
        risk_engine, "time",
        SimpleNamespace(monotonic=lambda: clock[0])
    )

    engine = RiskEngine()
    normalized = normalize_event(event())

    assert engine.ingest_event(normalized) is None

    clock[0] += 61.0

    assert engine.ingest_event(normalized) is None
    assert engine.entity_risk_scores[normalized["entity_id"]] == 25.0
