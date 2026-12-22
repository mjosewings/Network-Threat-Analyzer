from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from network_analyzer.analysis.packet_analyzer import PacketRecord
from network_analyzer.analysis.protocol_analyzer import ProtocolDetails


@dataclass(frozen=True)
class DetectionConfig:
    """Configurable thresholds for security detections."""

    syn_threshold: int = 20
    syn_window_seconds: int = 10

    dns_nxdomain_threshold: int = 10
    dns_window_seconds: int = 60


@dataclass(frozen=True)
class SecurityEvent:
    """Represents a potentially suspicious network event."""

    rule_id: str
    event_type: str
    severity: str
    timestamp: str
    source_ip: str | None
    description: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class DetectionEngine:
    """
    Evaluate analyzed packets against configurable security rules.

    This engine uses packet metadata and protocol-specific details.
    It does not capture traffic or modify the original packets.
    """

    def __init__(self, config: DetectionConfig | None = None):
        self.config = config or DetectionConfig()

        self.syn_history = defaultdict(deque)
        self.dns_history = defaultdict(deque)

        # Tracks the MAC address previously observed for each IP.
        self.arp_ip_mac_mapping: dict[str, str] = {}

    @staticmethod
    def _parse_timestamp(timestamp: str) -> datetime:
        """Convert an ISO timestamp into an aware datetime."""

        parsed = datetime.fromisoformat(timestamp)

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed

    @staticmethod
    def _create_event(
        rule_id: str,
        event_type: str,
        severity: str,
        timestamp: str,
        source_ip: str | None,
        description: str,
        evidence: dict[str, Any],
    ) -> SecurityEvent:
        return SecurityEvent(
            rule_id=rule_id,
            event_type=event_type,
            severity=severity,
            timestamp=timestamp,
            source_ip=source_ip,
            description=description,
            evidence=evidence,
        )

    @staticmethod
    def _remove_expired_entries(
        history: deque,
        current_time: datetime,
        window_seconds: int,
    ) -> None:
        """Remove timestamps outside the configured detection window."""

        cutoff = current_time - timedelta(seconds=window_seconds)

        while history and history[0] < cutoff:
            history.popleft()

    def _detect_syn_flood(
        self,
        packet: PacketRecord,
        protocol: ProtocolDetails,
        current_time: datetime,
    ) -> list[SecurityEvent]:

        if protocol.protocol != "TCP":
            return []

        if protocol.tcp_flags != "S":
            return []

        source_ip = packet.source_ip

        if not source_ip:
            return []

        history = self.syn_history[source_ip]

        self._remove_expired_entries(
            history,
            current_time,
            self.config.syn_window_seconds,
        )

        history.append(current_time)

        if len(history) != self.config.syn_threshold:
            return []

        return [
            self._create_event(
                rule_id="NET-001",
                event_type="POTENTIAL_SYN_FLOOD",
                severity="HIGH",
                timestamp=packet.timestamp,
                source_ip=source_ip,
                description=(
                    "An unusually high number of TCP SYN packets "
                    "originated from one source within the configured "
                    "time window."
                ),
                evidence={
                    "syn_count": len(history),
                    "threshold": self.config.syn_threshold,
                    "window_seconds": self.config.syn_window_seconds,
                    "destination_ip": packet.destination_ip,
                },
            )
        ]

    def _detect_arp_spoofing(
        self,
        packet: PacketRecord,
        protocol: ProtocolDetails,
    ) -> list[SecurityEvent]:

        if protocol.protocol != "ARP":
            return []

        source_ip = packet.source_ip
        source_mac = packet.source_mac

        if not source_ip or not source_mac:
            return []

        previous_mac = self.arp_ip_mac_mapping.get(source_ip)

        # Store the first observed mapping.
        if previous_mac is None:
            self.arp_ip_mac_mapping[source_ip] = source_mac
            return []

        # The same IP is now associated with another MAC.
        if previous_mac != source_mac:
            return [
                self._create_event(
                    rule_id="NET-002",
                    event_type="POTENTIAL_ARP_SPOOFING",
                    severity="HIGH",
                    timestamp=packet.timestamp,
                    source_ip=source_ip,
                    description=(
                        "An IP address was observed with a different "
                        "MAC address than previously recorded."
                    ),
                    evidence={
                        "previous_mac": previous_mac,
                        "observed_mac": source_mac,
                        "destination_ip": packet.destination_ip,
                    },
                )
            ]

        return []

    def _detect_dns_nxdomain(
        self,
        packet: PacketRecord,
        protocol: ProtocolDetails,
        current_time: datetime,
    ) -> list[SecurityEvent]:

        if protocol.protocol != "DNS":
            return []

        if protocol.dns_response is not True:
            return []

        # DNS response code 3 means NXDOMAIN.
        if protocol.dns_response_code != 3:
            return []

        source_ip = packet.source_ip

        if not source_ip:
            return []

        history = self.dns_history[source_ip]

        self._remove_expired_entries(
            history,
            current_time,
            self.config.dns_window_seconds,
        )

        history.append(current_time)

        if len(history) != self.config.dns_nxdomain_threshold:
            return []

        return [
            self._create_event(
                rule_id="NET-003",
                event_type="EXCESSIVE_DNS_NXDOMAIN",
                severity="MEDIUM",
                timestamp=packet.timestamp,
                source_ip=source_ip,
                description=(
                    "An unusually high number of unsuccessful DNS "
                    "responses originated from one source within "
                    "the configured time window."
                ),
                evidence={
                    "nxdomain_count": len(history),
                    "threshold": self.config.dns_nxdomain_threshold,
                    "window_seconds": self.config.dns_window_seconds,
                    "dns_query": protocol.dns_query,
                },
            )
        ]

    def analyze(
        self,
        packet: PacketRecord,
        protocol: ProtocolDetails,
    ) -> list[SecurityEvent]:
        """Run all enabled detection rules against an analyzed packet."""

        current_time = self._parse_timestamp(packet.timestamp)

        events = []

        events.extend(
            self._detect_syn_flood(packet, protocol, current_time)
        )

        events.extend(
            self._detect_arp_spoofing(packet, protocol)
        )

        events.extend(
            self._detect_dns_nxdomain(
                packet,
                protocol,
                current_time,
            )
        )

        return events

    def reset(self) -> None:
        """Clear all in-memory detection history."""

        self.syn_history.clear()
        self.dns_history.clear()
        self.arp_ip_mac_mapping.clear()
