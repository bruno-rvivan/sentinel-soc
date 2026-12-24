from datetime import datetime, timezone


def _event(event_type: str, source: str, title: str, severity: str, description: str, details: dict) -> dict:
    return {
        "event_type": event_type,
        "source": source,
        "title": title,
        "description": description,
        "severity": severity,
        "observed_at": datetime.now(timezone.utc),
        "details": details,
    }


def differences_to_events(differences: dict) -> list[dict]:
    """Convert observable differences into conservative local security evidence."""
    events: list[dict] = []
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
            )
        )

    return events
