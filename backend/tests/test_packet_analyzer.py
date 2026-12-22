
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import ARP, Ether

from network_analyzer.analysis.packet_analyzer import PacketAnalyzer


def test_analyze_tcp_packet():
    packet = (
        Ether()
        / IP(src="192.168.1.10", dst="192.168.1.20")
        / TCP(sport=51520, dport=443, flags="S")
    )

    result = PacketAnalyzer().analyze(packet)

    assert result.protocol == "TCP"
    assert result.source_ip == "192.168.1.10"
    assert result.destination_ip == "192.168.1.20"
    assert result.source_port == 51520
    assert result.destination_port == 443
    assert result.tcp_flags == "S"


def test_analyze_udp_packet():
    packet = (
        IP(src="10.0.0.1", dst="10.0.0.2")
        / UDP(sport=53000, dport=53)
    )

    result = PacketAnalyzer().analyze(packet)

    assert result.protocol == "UDP"
    assert result.source_port == 53000
    assert result.destination_port == 53


def test_analyze_dns_query():
    packet = (
        IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(
            rd=1,
            qd=DNSQR(qname="example.com")
        )
    )

    result = PacketAnalyzer().analyze(packet)

    assert result.protocol == "DNS"
    assert result.dns_query == "example.com"
    assert result.dns_response is False


def test_analyze_arp_packet():
    packet = ARP(
        op=1,
        psrc="192.168.1.10",
        pdst="192.168.1.1",
    )

    result = PacketAnalyzer().analyze(packet)

    assert result.protocol == "ARP"
    assert result.source_ip == "192.168.1.10"
    assert result.destination_ip == "192.168.1.1"


def test_analyze_icmp_packet():
    packet = (
        IP(src="192.168.1.10", dst="192.168.1.20")
        / ICMP()
    )

    result = PacketAnalyzer().analyze(packet)

    assert result.protocol == "ICMP"
    assert result.source_ip == "192.168.1.10"
    assert result.destination_ip == "192.168.1.20"


def test_packet_record_can_be_converted_to_dict():
    packet = IP(src="10.0.0.1", dst="10.0.0.2") / ICMP()

    result = PacketAnalyzer().analyze(packet)
    record = result.to_dict()

    assert isinstance(record, dict)
    assert record["protocol"] == "ICMP"
    assert record["packet_length"] == len(packet)
