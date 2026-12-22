from datetime import datetime, timedelta, timezone
from network_analyzer.analysis.packet_analyzer import PacketRecord
from network_analyzer.analysis.protocol_analyzer import ProtocolDetails
from network_analyzer.detection.detection_engine import (
    DetectionConfig,
    DetectionEngine,
)


def make_packet(
    protocol="TCP",
    source_ip="192.168.1.10",
    source_mac="AA:BB:CC:DD:EE:FF",
    timestamp=None,
):
    return PacketRecord(
        timestamp=timestamp or datetime.now(timezone.utc).isoformat(),
        protocol=protocol,
        packet_length=60,
        source_ip=source_ip,
        destination_ip="192.168.1.20",
        source_mac=source_mac,
    )


def test_detect_syn_flood():
    engine = DetectionEngine(
        DetectionConfig(syn_threshold=3)
    )

    protocol = ProtocolDetails(
        protocol="TCP",
        tcp_flags="S",
    )

    for _ in range(2):
        events = engine.analyze(make_packet(), protocol)
        assert events == []

    events = engine.analyze(make_packet(), protocol)

    assert len(events) == 1
    assert events[0].rule_id == "NET-001"
    assert events[0].severity == "HIGH"


def test_syn_flood_ignores_ack_packets():
    engine = DetectionEngine(
        DetectionConfig(syn_threshold=2)
    )

    protocol = ProtocolDetails(
        protocol="TCP",
        tcp_flags="A",
    )

    events = engine.analyze(make_packet(), protocol)

    assert events == []


def test_syn_flood_ignores_packets_from_different_sources():
    engine = DetectionEngine(
        DetectionConfig(syn_threshold=2)
    )

    protocol = ProtocolDetails(
        protocol="TCP",
        tcp_flags="S",
    )

    engine.analyze(make_packet(source_ip="192.168.1.10"), protocol)

    events = engine.analyze(
        make_packet(source_ip="192.168.1.11"),
        protocol,
    )

    assert events == []


def test_detect_arp_spoofing():
    engine = DetectionEngine()

    protocol = ProtocolDetails(protocol="ARP")

    first_packet = make_packet(protocol="ARP")

    second_packet = make_packet(
        protocol="ARP",
        source_mac="11:22:33:44:55:66",
    )

    assert engine.analyze(first_packet, protocol) == []

    events = engine.analyze(second_packet, protocol)

    assert len(events) == 1
    assert events[0].rule_id == "NET-002"
    assert events[0].evidence["previous_mac"] == "AA:BB:CC:DD:EE:FF"


def test_detect_dns_nxdomain_activity():
    engine = DetectionEngine(
        DetectionConfig(dns_nxdomain_threshold=2)
    )

    protocol = ProtocolDetails(
        protocol="DNS",
        dns_query="unknown.example",
        dns_response=True,
        dns_response_code=3,
    )

    assert engine.analyze(
        make_packet(protocol="DNS"),
        protocol,
    ) == []

    events = engine.analyze(
        make_packet(protocol="DNS"),
        protocol,
    )

    assert len(events) == 1
    assert events[0].rule_id == "NET-003"
    assert events[0].severity == "MEDIUM"


def test_dns_query_does_not_trigger_nxdomain_detection():
    engine = DetectionEngine(
        DetectionConfig(dns_nxdomain_threshold=1)
    )

    protocol = ProtocolDetails(
        protocol="DNS",
        dns_query="example.com",
        dns_response=False,
    )

    events = engine.analyze(
        make_packet(protocol="DNS"),
        protocol,
    )

    assert events == []


def test_detection_event_can_be_converted_to_dict():
    engine = DetectionEngine(
        DetectionConfig(syn_threshold=1)
    )

    protocol = ProtocolDetails(
        protocol="TCP",
        tcp_flags="S",
    )

    events = engine.analyze(make_packet(), protocol)

    event_record = events[0].to_dict()

    assert isinstance(event_record, dict)
    assert event_record["event_type"] == "POTENTIAL_SYN_FLOOD"


def test_reset_clears_detection_history():
    engine = DetectionEngine()

    protocol = ProtocolDetails(protocol="ARP")

    engine.analyze(make_packet(protocol="ARP"), protocol)

    assert "192.168.1.10" in engine.arp_ip_mac_mapping

    engine.reset()

    assert engine.arp_ip_mac_mapping == {}
    assert len(engine.syn_history) == 0
    assert len(engine.dns_history) == 0
