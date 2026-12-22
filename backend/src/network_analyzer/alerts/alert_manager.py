from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4
from network_analyzer.detection.detection_engine import SecurityEvent


VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


@dataclass(frozen=True)
class Alert:
    """A managed security alert."""

    alert_id: str
    rule_id: str
    event_type: str
    severity: str
    timestamp: str
    source_ip: str | None
    description: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AlertManager:
    """Manage, organize, and retrieve security alerts."""

    def __init__(self, max_alerts: int = 1000):
        if max_alerts < 1:
            raise ValueError("max_alerts must be greater than zero.")

        self.max_alerts = max_alerts
        self.alerts: list[Alert] = []

    @staticmethod
    def _validate_severity(severity: str) -> str:
        """Normalize and validate alert severity."""

        normalized = severity.upper()

        if normalized not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity: {severity}. "
                f"Expected one of {sorted(VALID_SEVERITIES)}."
            )

        return normalized

    def create_alert(self, event: SecurityEvent) -> Alert:
        """Convert a detection event into a managed alert."""

        severity = self._validate_severity(event.severity)

        alert = Alert(
            alert_id=str(uuid4()),
            rule_id=event.rule_id,
            event_type=event.event_type,
            severity=severity,
            timestamp=event.timestamp,
            source_ip=event.source_ip,
            description=event.description,
            evidence=event.evidence.copy(),
        )

        self.alerts.append(alert)

        # Keep the most recent alerts within the configured limit.
        if len(self.alerts) > self.max_alerts:
            self.alerts = self.alerts[-self.max_alerts:]

        return alert

    def process_events(
        self,
        events: list[SecurityEvent],
    ) -> list[Alert]:
        """Convert multiple detection events into alerts."""

        return [
            self.create_alert(event)
            for event in events
        ]

    def get_alerts(
        self,
        severity: str | None = None,
        event_type: str | None = None,
        source_ip: str | None = None,
    ) -> list[Alert]:
        """Retrieve alerts using optional filters."""

        filtered_alerts = self.alerts

        if severity is not None:
            normalized = self._validate_severity(severity)

            filtered_alerts = [
                alert for alert in filtered_alerts
                if alert.severity == normalized
            ]

        if event_type is not None:
            filtered_alerts = [
                alert for alert in filtered_alerts
                if alert.event_type == event_type
            ]

        if source_ip is not None:
            filtered_alerts = [
                alert for alert in filtered_alerts
                if alert.source_ip == source_ip
            ]

        return list(filtered_alerts)

    def get_alert_by_id(self, alert_id: str) -> Alert | None:
        """Retrieve a specific alert using its unique ID."""

        for alert in self.alerts:
            if alert.alert_id == alert_id:
                return alert

        return None

    def get_statistics(self) -> dict[str, Any]:
        """Return alert counts grouped by severity and event type."""

        severity_counts = {
            severity: 0
            for severity in sorted(VALID_SEVERITIES)
        }

        event_type_counts: dict[str, int] = {}

        for alert in self.alerts:
            severity_counts[alert.severity] += 1

            event_type_counts[alert.event_type] = (
                event_type_counts.get(alert.event_type, 0) + 1
            )

        return {
            "total_alerts": len(self.alerts),
            "severity_counts": severity_counts,
            "event_type_counts": event_type_counts,
        }

    def clear_alerts(self) -> None:
        """Clear all alerts from in-memory history."""

        self.alerts.clear()
