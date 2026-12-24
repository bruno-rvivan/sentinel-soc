from datetime import datetime, timezone


def _observation_timestamp(differences: dict | None = None) -> datetime:
    if differences:
        metadata = differences.get("Metadata", {})
        timestamp = metadata.get("current_timestamp")
        if timestamp:
            try:
                parsed = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed.astimezone(timezone.utc)
            except ValueError:
                pass
    return datetime.now(timezone.utc)


def _event(
    event_type: str,
    source: str,
    title: str,
    severity: str,
    description: str,
    details: dict,
    observed_at: datetime | None = None,
) -> dict:
    if observed_at is None:
        observed_at = datetime.now(timezone.utc)
    return {
        "event_type": event_type,
        "source": source,
        "title": title,
        "description": description,
        "severity": severity,
        "observed_at": observed_at,
        "details": details,
    }


def differences_to_events(differences: dict) -> list[dict]:
    """Convert observable differences into conservative local security evidence."""
    events: list[dict] = []
    observed_at = _observation_timestamp(differences)
    processes = differences.get("Processes", {})
    network = differences.get("Network", {})

    for process in processes.get("started", []):
        events.append(
            _event(
                "process_started",
                "process_snapshot",
                f"Process started: {process.get('name') or 'unknown'}",
                "informational",
                "A process appeared between the two snapshots.",
                {
                    "pid": process.get("pid"),
                    "name": process.get("name"),
                    "executable": process.get("executable"),
                    "create_time": process.get("create_time"),
                },
                observed_at,
            )
        )

    for process in processes.get("disappeared", []):
        events.append(
            _event(
                "process_disappeared",
                "process_snapshot",
                f"Process disappeared: {process.get('name') or 'unknown'}",
                "informational",
                "A process from the previous snapshot is not present in the current snapshot.",
                {"pid": process.get("pid"), "name": process.get("name"), "executable": process.get("executable")},
                observed_at,
            )
        )

    for change in processes.get("status_changed", []):
        events.append(
            _event(
                "process_status_changed",
                "process_snapshot",
                f"Process status changed: {change.get('name') or 'unknown'}",
                "low",
                "The process status changed between snapshots.",
                change,
                observed_at,
            )
        )

    for change in processes.get("name_changed", []) + processes.get("exe_changed", []):
        events.append(
            _event(
                "process_identity_changed",
                "process_snapshot",
                f"Process identity changed: {change.get('name') or 'unknown'}",
                "high",
                "A process retained an identity while its name or executable changed.",
                change,
                observed_at,
            )
        )

    for warning in processes.get("identity_warnings", []):
        events.append(
            _event(
                "process_identity_warning",
                "process_snapshot",
                f"Process identity incomplete: {warning.get('name') or 'unknown'}",
                "medium",
                "The process could not be matched reliably because pid or create_time was missing.",
                warning,
                observed_at,
            )
        )

    for connection in network.get("new", []):
        connection_details = dict(connection)
        connection_details.pop("collected_at", None)
        events.append(
            _event(
                "network_connection_new",
                "network_snapshot",
                "New network connection observed",
                "medium",
                "A network connection appeared between the two snapshots.",
                connection_details,
                observed_at,
            )
        )

    for connection in network.get("disappeared", []):
        connection_details = dict(connection)
        connection_details.pop("collected_at", None)
        events.append(
            _event(
                "network_connection_disappeared",
                "network_snapshot",
                "Network connection disappeared",
                "informational",
                "A network connection from the previous snapshot is no longer present.",
                connection_details,
                observed_at,
            )
        )

    for change in network.get("status_changed", []):
        events.append(
            _event(
                "network_status_changed",
                "network_snapshot",
                "Network connection status changed",
                "medium",
                "The status of a network connection changed between snapshots.",
                change,
                observed_at,
            )
        )

    return events
