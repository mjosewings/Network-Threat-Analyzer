from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet


@dataclass(frozen=True)
class PacketRecord:
    """Structured metadata extracted from a network packet."""

    timestamp: str
    protocol: str
    packet_length: int

    source_ip: str | None = None
    destination_ip: str | None = None

    source_mac: str | None = None
    destination_mac: str | None = None

    source_port: int | None = None
    destination_port: int | None = None

    tcp_flags: str | None = None

    dns_query: str | None = None
    dns_response: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert the packet record into a dictionary."""
        return asdict(self)


class PacketAnalyzer:
    """Extract and normalize metadata from Scapy packets."""

    @staticmethod
    def _get_dns_query(packet: Packet) -> str | None:
        """Extract the DNS query name, if one exists."""
        dns_query = packet.getlayer(DNSQR)

        if dns_query is None or dns_query.qname is None:
            return None

        query_name = dns_query.qname

        if isinstance(query_name, bytes):
            return query_name.decode("utf-8", errors="replace").rstrip(".")

        return str(query_name).rstrip(".")

    def analyze(self, packet: Packet) -> PacketRecord:
        """
        Analyze a Scapy packet and return structured metadata.

        This method does not modify the original packet or retain
        its raw payload.
        """
        timestamp = datetime.fromtimestamp(
            float(packet.time),
            tz=timezone.utc,
        ).isoformat()

        source_ip = None
        destination_ip = None
        source_mac = None
        destination_mac = None

        source_port = None
        destination_port = None
        tcp_flags = None

        dns_query = None
        dns_response = None

        protocol = "OTHER"

        packet_length = len(packet)

        # Ethernet metadata
        ethernet = packet.getlayer(Ether)

        if ethernet is not None:
            source_mac = ethernet.src
            destination_mac = ethernet.dst

        # Network-layer metadata
        ipv4 = packet.getlayer(IP)
        ipv6 = packet.getlayer(IPv6)
        arp = packet.getlayer(ARP)

        if ipv4 is not None:
            source_ip = ipv4.src
            destination_ip = ipv4.dst

        elif ipv6 is not None:
            source_ip = ipv6.src
            destination_ip = ipv6.dst

        elif arp is not None:
            source_ip = arp.psrc
            destination_ip = arp.pdst

            source_mac = arp.hwsrc
            destination_mac = arp.hwdst

        # Transport-layer metadata
        tcp = packet.getlayer(TCP)
        udp = packet.getlayer(UDP)

        if tcp is not None:
            source_port = int(tcp.sport)
            destination_port = int(tcp.dport)
            tcp_flags = str(tcp.flags)
            protocol = "TCP"

        elif udp is not None:
            source_port = int(udp.sport)
            destination_port = int(udp.dport)
            protocol = "UDP"

        # Application and network protocols
        dns = packet.getlayer(DNS)

        if dns is not None:
            protocol = "DNS"
            dns_query = self._get_dns_query(packet)
            dns_response = bool(dns.qr)

        elif arp is not None:
            protocol = "ARP"

        elif packet.haslayer(ICMP):
            protocol = "ICMP"

        elif ipv6 is not None and tcp is None and udp is None:
            protocol = "IPv6"

        elif ipv4 is not None and tcp is None and udp is None:
            protocol = "IP"

        return PacketRecord(
            timestamp=timestamp,
            protocol=protocol,
            packet_length=packet_length,
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_mac=source_mac,
            destination_mac=destination_mac,
            source_port=source_port,
            destination_port=destination_port,
            tcp_flags=tcp_flags,
            dns_query=dns_query,
            dns_response=dns_response,
        )
