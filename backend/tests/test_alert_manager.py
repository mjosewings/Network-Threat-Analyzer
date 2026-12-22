import pytest
from network_analyzer.detection.detection_engine import SecurityEvent
from network_analyzer.alerts.alert_manager import AlertManager


def make_event(
    severity="HIGH",
    event_type="POTENTIAL_SYN_FLOOD",
    source_ip="192.168.1.10",
):
    return SecurityEvent(
        rule_id="NET-001",
        event_type=event_type,
        severity=severity,
        timestamp="2026-12-21T20:30:00+00:00",
        source_ip=source_ip,
        description="Test security event.",
        evidence={"syn_count": 25},
    )


def test_create_alert():
    manager = AlertManager()

    alert = manager.create_alert(make_event())

    assert alert.rule_id == "NET-001"
    assert alert.severity == "HIGH"
    assert alert.event_type == "POTENTIAL_SYN_FLOOD"
    assert alert.alert_id is not None


def test_alert_has_unique_id():
    manager = AlertManager()

    first = manager.create_alert(make_event())
    second = manager.create_alert(make_event())

    assert first.alert_id != second.alert_id


def test_process_multiple_events():
    manager = AlertManager()

    events = [
        make_event(severity="HIGH"),
        make_event(severity="MEDIUM"),
        make_event(severity="CRITICAL"),
    ]

    alerts = manager.process_events(events)

    assert len(alerts) == 3
    assert len(manager.alerts) == 3


def test_filter_alerts_by_severity():
    manager = AlertManager()

    manager.create_alert(make_event(severity="HIGH"))
    manager.create_alert(make_event(severity="LOW"))
    manager.create_alert(make_event(severity="HIGH"))

    results = manager.get_alerts(severity="HIGH")

    assert len(results) == 2


def test_filter_alerts_by_event_type():
    manager = AlertManager()

    manager.create_alert(make_event(event_type="POTENTIAL_SYN_FLOOD"))
    manager.create_alert(make_event(event_type="POTENTIAL_ARP_SPOOFING"))

    results = manager.get_alerts(
        event_type="POTENTIAL_ARP_SPOOFING"
    )

    assert len(results) == 1


def test_filter_alerts_by_source_ip():
    manager = AlertManager()

    manager.create_alert(make_event(source_ip="192.168.1.10"))
    manager.create_alert(make_event(source_ip="192.168.1.20"))

    results = manager.get_alerts(source_ip="192.168.1.10")

    assert len(results) == 1


def test_get_alert_by_id():
    manager = AlertManager()

    alert = manager.create_alert(make_event())

    result = manager.get_alert_by_id(alert.alert_id)

    assert result == alert


def test_get_nonexistent_alert():
    manager = AlertManager()

    assert manager.get_alert_by_id("unknown-id") is None


def test_alert_statistics():
    manager = AlertManager()

    manager.create_alert(make_event(severity="HIGH"))
    manager.create_alert(make_event(severity="HIGH"))
    manager.create_alert(make_event(severity="MEDIUM"))

    stats = manager.get_statistics()

    assert stats["total_alerts"] == 3
    assert stats["severity_counts"]["HIGH"] == 2
    assert stats["severity_counts"]["MEDIUM"] == 1


def test_clear_alerts():
    manager = AlertManager()

    manager.create_alert(make_event())
    manager.clear_alerts()

    assert manager.alerts == []
    assert manager.get_statistics()["total_alerts"] == 0


def test_alert_history_respects_maximum_capacity():
    manager = AlertManager(max_alerts=2)

    first = manager.create_alert(make_event(source_ip="192.168.1.1"))
    manager.create_alert(make_event(source_ip="192.168.1.2"))
    manager.create_alert(make_event(source_ip="192.168.1.3"))

    assert len(manager.alerts) == 2
    assert manager.get_alert_by_id(first.alert_id) is None
    assert manager.alerts[-1].source_ip == "192.168.1.3"


def test_invalid_severity():
    manager = AlertManager()

    with pytest.raises(ValueError):
        manager.create_alert(make_event(severity="UNKNOWN"))


def test_invalid_max_alerts():
    with pytest.raises(ValueError):
        AlertManager(max_alerts=0)


def test_alert_to_dict():
    manager = AlertManager()

    alert = manager.create_alert(make_event())
    record = alert.to_dict()

    assert isinstance(record, dict)
    assert record["rule_id"] == "NET-001"
    assert record["severity"] == "HIGH"
