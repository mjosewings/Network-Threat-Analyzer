from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP
from scapy.packet import Raw
from network_analyzer.analysis.protocol_analyzer import ProtocolAnalyzer


def test_analyze_tcp_syn():
    packet = IP() / TCP(flags="S")

    result = ProtocolAnalyzer().analyze(packet)

    assert result.protocol == "TCP"
    assert result.tcp_flags == "S"
    assert "SYN" in result.tcp_flag_meaning


def test_analyze_tcp_syn_ack():
    packet = IP() / TCP(flags="SA")

    result = ProtocolAnalyzer().analyze(packet)

    assert result.protocol == "TCP"
    assert result.tcp_flags == "SA"
    assert "SYN-ACK" in result.tcp_flag_meaning


def test_analyze_udp():
    packet = IP() / UDP(sport=5000, dport=5001)

    result = ProtocolAnalyzer().analyze(packet)

    assert result.protocol == "UDP"
    assert result.description is not None


def test_analyze_arp_request():
    packet = ARP(op=1)

    result = ProtocolAnalyzer().analyze(packet)

    assert result.protocol == "ARP"
    assert result.arp_operation == "Request"


def test_analyze_arp_reply():
    packet = ARP(op=2)

    result = ProtocolAnalyzer().analyze(packet)

    assert result.protocol == "ARP"
    assert result.arp_operation == "Reply"


def test_analyze_icmp():
    packet = IP() / ICMP(type=8, code=0)

    result = ProtocolAnalyzer().analyze(packet)

    assert result.protocol == "ICMP"
    assert result.icmp_type == 8
    assert result.icmp_code == 0


def test_analyze_dns_query():
    packet = (
        IP()
        / UDP(dport=53)
        / DNS(
            rd=1,
            qd=DNSQR(qname="example.com", qtype="A"),
        )
    )

    result = ProtocolAnalyzer().analyze(packet)

    assert result.protocol == "DNS"
    assert result.dns_query == "example.com"
    assert result.dns_query_type == 1
    assert result.dns_response is False


def test_analyze_unknown_protocol():
    packet = Raw(load=b"test data")

    result = ProtocolAnalyzer().analyze(packet)

    assert result.protocol == "OTHER"


def test_protocol_details_to_dict():
    packet = IP() / TCP(flags="S")

    result = ProtocolAnalyzer().analyze(packet)
    record = result.to_dict()

    assert isinstance(record, dict)
    assert record["protocol"] == "TCP"
    assert record["tcp_flags"] == "S"
