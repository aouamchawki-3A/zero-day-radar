from collections import deque
import json
from unittest.mock import Mock

from dashboard import LiveSOCDashboard
from python.risk_engine import RiskEngine


def create_dashboard():
    dashboard = LiveSOCDashboard.__new__(
        LiveSOCDashboard
    )
    from event_activity import EventActivity
    dashboard.event_activity = EventActivity()
    dashboard.total_events = 0
    dashboard.high_alerts = 0
    dashboard.risk_engine = RiskEngine()
    dashboard.session_threat_level = "NO ALERTS"
    dashboard.card_threat = Mock()
    dashboard.log = Mock()
    dashboard.update_kpi = Mock()
    dashboard.display_paused = False
    dashboard.pending_logs = deque(maxlen=1000)
    dashboard.paused_log_dropped = 0
    dashboard.display_status = Mock()
    return dashboard


def send_event(dashboard, source, event, level, detail):
    dashboard.process_output(json.dumps({
        "source": source,
        "event": event,
        "level": level,
        "detail": detail
    }))


def test_accumulated_risk():
    dashboard = create_dashboard()

    for _ in range(2):
        send_event(
            dashboard, "scanner", "high_entropy",
            "MEDIUM", "/tmp/a.bin (entropy 8.00)"
        )

    assert dashboard.total_events == 2
    assert dashboard.high_alerts == 1

    message, level = dashboard.log.call_args.args
    assert "RISK CORRELATION ALERT" in message
    assert level == "HIGH"


def test_entity_isolation():
    dashboard = create_dashboard()

    for name in ("a.bin", "b.bin"):
        send_event(
            dashboard, "scanner", "high_entropy",
            "MEDIUM", f"/tmp/{name} (entropy 8.00)"
        )

    assert dashboard.total_events == 2
    assert dashboard.high_alerts == 0


def test_high_event_counts_once():
    dashboard = create_dashboard()

    send_event(
        dashboard, "decoy", "open",
        "HIGH", "/tmp/decoy.txt"
    )

    assert dashboard.total_events == 1
    assert dashboard.high_alerts == 1
    dashboard.update_kpi.assert_called_once_with()


def test_duplicate_correlation_alert():
    dashboard = create_dashboard()

    for _ in range(3):
        send_event(
            dashboard, "scanner", "high_entropy",
            "MEDIUM", "/tmp/a.bin (entropy 8.00)"
        )

    assert dashboard.total_events == 3
    assert dashboard.high_alerts == 1

    alerts = [
        call for call in dashboard.log.call_args_list
        if "RISK CORRELATION ALERT" in call.args[0]
    ]

    assert len(alerts) == 1


def test_critical_event():
    dashboard = create_dashboard()

    send_event(
        dashboard, "decoy", "modify",
        "CRITICAL", "/tmp/decoy.txt"
    )

    assert dashboard.total_events == 1
    assert dashboard.high_alerts == 1
    assert dashboard.log.call_args.args[1] == "HIGH"
def test_python_honeypot_integration(monkeypatch):
    from queue import Queue
    from threading import Event

    dashboard = create_dashboard()
    dashboard.event_queue = Queue()
    dashboard.session_id = 0

    event = {
        "source": "python_honeypot",
        "event": "delete",
        "level": "HIGH",
        "detail": "/tmp/test_canary.env",
        "rule": "honeypot_integrity"
    }

    def fake_monitor(path, stop, emit, on_ready=None, on_health=None, on_heartbeat=None):
        emit(event)

    monkeypatch.setattr(
        "dashboard.monitor_honeypot",
        fake_monitor
    )

    dashboard.run_honeypot(
        "/tmp/test_canary.env", Event()
    )

    session_id, kind, payload = dashboard.event_queue.get_nowait()
    assert session_id == 0

    assert kind == "output"
    assert json.loads(payload) == event

    dashboard.process_output(payload)

    assert dashboard.total_events == 1
    assert dashboard.high_alerts == 1
    dashboard.update_kpi.assert_called_once()

def test_honeypot_monitor_failure(monkeypatch):
    from queue import Queue
    from threading import Event

    dashboard = create_dashboard()
    dashboard.event_queue = Queue()
    dashboard.session_id = 0

    def failing_monitor(*args, **kwargs):
        raise RuntimeError("Sensor failure")

    monkeypatch.setattr(
        "dashboard.monitor_honeypot",
        failing_monitor
    )

    dashboard.run_honeypot(
        "/tmp/test_canary.env", Event()
    )

    session_id, kind, payload = dashboard.event_queue.get_nowait()
    assert session_id == 0
    event = json.loads(payload)

    assert kind == "output"
    assert event["source"] == "python_honeypot"
    assert event["event"] == "monitor_error"
    assert event["level"] == "MEDIUM"


def test_honeypot_state_risk_integration(tmp_path):
    import json
    from unittest.mock import patch
    from honeypot_events import HoneypotEventAdapter

    dashboard = create_dashboard()
    decoy = tmp_path / "decoy.env"

    adapter = HoneypotEventAdapter(decoy)
    event = adapter.update(
        "[ALERT] Honeypot state invalid."
    )

    with patch.object(
        dashboard.risk_engine,
        "ingest_event",
        wraps=dashboard.risk_engine.ingest_event
    ) as ingest:
        dashboard.process_output(json.dumps(event))

    entity = "file:" + str(decoy)

    assert dashboard.risk_engine.entity_risk_scores[entity] == 50.0
    assert entity in dashboard.risk_engine.alerted_entities

    ingest.assert_called_once_with({
        "entity_id": "file:" + str(decoy),
        "source": "python_honeypot",
        "event": "state_invalid",
        "level": "HIGH",
        "severity_score": 50.0
    })

    assert dashboard.total_events == 1
    assert dashboard.high_alerts == 1


def test_decoy_overflow_risk_integration():
    dashboard = create_dashboard()

    path = "/tmp/test_decoy.txt"

    send_event(
        dashboard, "decoy", "overflow",
        "HIGH", path
    )

    entity = "monitor:decoy:" + path

    assert dashboard.total_events == 1
    assert dashboard.high_alerts == 1
    assert dashboard.risk_engine.entity_risk_scores[entity] == 50.0
    assert entity in dashboard.risk_engine.alerted_entities
    assert "RISK CORRELATION ALERT" in dashboard.log.call_args.args[0]


def test_watch_loss_risk_integration():
    dashboard = create_dashboard()
    path = "/tmp/test_decoy.txt"

    send_event(
        dashboard, "decoy", "watch_lost",
        "HIGH", path
    )

    entity = "monitor:decoy:" + path

    assert dashboard.total_events == 1
    assert dashboard.high_alerts == 1
    assert dashboard.risk_engine.entity_risk_scores[entity] == 50.0
    assert entity in dashboard.risk_engine.alerted_entities
    assert "RISK CORRELATION ALERT" in dashboard.log.call_args.args[0]


def test_monitor_error_risk_isolation():
    dashboard = create_dashboard()
    path = "/tmp/test_decoy.env"

    send_event(
        dashboard, "python_honeypot",
        "monitor_error", "MEDIUM", path
    )

    send_event(
        dashboard, "scanner", "high_entropy",
        "MEDIUM", path + " (entropy 8.00)"
    )

    scores = dashboard.risk_engine.entity_risk_scores

    assert scores["monitor:python_honeypot:" + path] == 25.0
    assert scores["file:" + path] == 25.0
    assert dashboard.high_alerts == 0


def test_trust_risk_isolation():
    dashboard = create_dashboard()
    path = "/tmp/test_decoy.txt"

    send_event(
        dashboard, "decoy", "overflow", "HIGH", path
    )

    send_event(
        dashboard, "decoy", "trust_invalid", "HIGH", path
    )

    scores = dashboard.risk_engine.entity_risk_scores

    assert scores["monitor:decoy:" + path] == 50.0
    assert scores["trust:decoy:" + path] == 50.0
    assert dashboard.high_alerts == 2


def test_session_threat_escalation():
    dashboard = create_dashboard()

    assert dashboard.session_threat_level == "NO ALERTS"

    for expected in ("MEDIUM", "HIGH"):
        send_event(
            dashboard, "scanner", "high_entropy",
            "MEDIUM", "/tmp/a.bin (entropy 8.00)"
        )
        assert dashboard.session_threat_level == expected

    send_event(
        dashboard, "decoy", "modify",
        "CRITICAL", "/tmp/decoy.txt"
    )
    assert dashboard.session_threat_level == "CRITICAL"

    send_event(
        dashboard, "decoy", "access",
        "LOW", "/tmp/decoy.txt"
    )
    assert dashboard.session_threat_level == "CRITICAL"


def test_operational_alerts_excluded_from_threat():
    dashboard = create_dashboard()
    path = "/tmp/decoy.txt"

    for _ in range(2):
        send_event(
            dashboard, "python_honeypot",
            "monitor_error", "MEDIUM", path
        )

    send_event(dashboard, "decoy", "overflow", "HIGH", path)
    send_event(dashboard, "decoy", "watch_lost", "HIGH", path)

    assert dashboard.session_threat_level == "NO ALERTS"
    assert dashboard.high_alerts == 3

    send_event(dashboard, "decoy", "trust_invalid", "HIGH", path)

    assert dashboard.session_threat_level == "HIGH"


def test_threat_card_and_clear_logs():
    dashboard = create_dashboard()
    dashboard.log_area = Mock()

    send_event(
        dashboard, "decoy", "modify",
        "CRITICAL", "/tmp/decoy.txt"
    )

    dashboard.card_threat.config.assert_called_once_with(
        text="CRITICAL", fg="#ef4444"
    )

    send_event(
        dashboard, "decoy", "access",
        "LOW", "/tmp/decoy.txt"
    )

    dashboard.clear_logs()

    assert dashboard.session_threat_level == "CRITICAL"
    dashboard.card_threat.config.assert_called_once()
    dashboard.log_area.delete.assert_called_once()
