from dataclasses import asdict, dataclass
from typing import Any

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, TCP, UDP
from scapy.layers.l2 import ARP
from scapy.packet import Packet


@dataclass(frozen=True)
class ProtocolDetails:
    """Protocol-specific information extracted from a packet."""

    protocol: str
    description: str | None = None

    tcp_flags: str | None = None
    tcp_flag_meaning: str | None = None

    arp_operation: str | None = None

    icmp_type: int | None = None
    icmp_code: int | None = None

    dns_query: str | None = None
    dns_query_type: int | None = None
    dns_response: bool | None = None
    dns_response_code: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ProtocolAnalyzer:
    """Analyze protocol-specific packet information."""

    @staticmethod
    def _decode_dns_name(packet: Packet) -> str | None:
        query = packet.getlayer(DNSQR)

        if query is None or query.qname is None:
            return None

        name = query.qname

        if isinstance(name, bytes):
            return name.decode("utf-8", errors="replace").rstrip(".")

        return str(name).rstrip(".")

    @staticmethod
    def _describe_tcp_flags(flags: str) -> str:
        descriptions = {
            "S": "Connection initiation (SYN)",
            "SA": "Connection acknowledgment (SYN-ACK)",
            "A": "Acknowledgment (ACK)",
            "F": "Connection termination (FIN)",
            "R": "Connection reset (RST)",
            "P": "Data push (PSH)",
            "PA": "Data push with acknowledgment (PSH-ACK)",
        }

        return descriptions.get(flags, f"TCP flags: {flags}")

    def analyze(self, packet: Packet) -> ProtocolDetails:
        """Extract protocol-specific details from a Scapy packet."""

        tcp = packet.getlayer(TCP)
        udp = packet.getlayer(UDP)
        arp = packet.getlayer(ARP)
        icmp = packet.getlayer(ICMP)
        dns = packet.getlayer(DNS)

        if dns is not None:
            query = packet.getlayer(DNSQR)

            return ProtocolDetails(
                protocol="DNS",
                description="Domain Name System traffic",
                dns_query=self._decode_dns_name(packet),
                dns_query_type=int(query.qtype) if query else None,
                dns_response=bool(dns.qr),
                dns_response_code=int(dns.rcode),
            )

        if tcp is not None:
            flags = str(tcp.flags)

            return ProtocolDetails(
                protocol="TCP",
                description="Transmission Control Protocol traffic",
                tcp_flags=flags,
                tcp_flag_meaning=self._describe_tcp_flags(flags),
            )

        if udp is not None:
            return ProtocolDetails(
                protocol="UDP",
                description="User Datagram Protocol traffic",
            )

        if arp is not None:
            operations = {
                1: "Request",
                2: "Reply",
            }

            return ProtocolDetails(
                protocol="ARP",
                description="Address Resolution Protocol traffic",
                arp_operation=operations.get(
                    int(arp.op),
                    f"Unknown operation ({arp.op})",
                ),
            )

        if icmp is not None:
            return ProtocolDetails(
                protocol="ICMP",
                description="Internet Control Message Protocol traffic",
                icmp_type=int(icmp.type),
                icmp_code=int(icmp.code),
            )

        return ProtocolDetails(
            protocol="OTHER",
            description="Unrecognized or unsupported protocol",
        )
