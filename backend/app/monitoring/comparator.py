import argparse
import json
import signal
import time

from app.core.config import settings
from app.monitoring.system import collect_system_snapshot
from app.monitoring.persistence import persist_difference_events, persist_event_dicts
from app.detection.rules import detect

ALERT_DEDUP_SECONDS = 24 * 60 * 60

def collect_snapshot(process_limit: int | None = None, connection_limit: int | None = None) -> dict:
    """Collect a snapshot; without limits everything is collected, so it can be compared."""
    return collect_system_snapshot(process_limit, connection_limit)


def snapshot_summary(snapshot: dict) -> dict:
    """Generate a summary of the snapshot."""
    return {
        "system_info": snapshot.get("system_info", {}),
        "process_count": len(snapshot.get("processes", [])),
        "connection_count": len(snapshot.get("network_connections", [])),
    }



def format_processes(processes: list[dict]) -> str:
    """Format processes as readable pid/name blocks."""
    if not processes:
        return "(nenhum processo)"

    blocks = []
    for process_number, process in enumerate(processes, start=1):
        blocks.append(
            "\n".join(
                [
                    f"Processo {process_number}",
                    "----------------",
                    f"pid  : {process.get('pid', '-')}",
                    f"name : {process.get('name', '-')}",
                    f"status : {process.get('status', '-')}",
                    f"cpu_percent : {process.get('cpu_percent', '-')}",
                    f"memory_percent : {process.get('memory_percent', '-')}",
                    f"create_time : {process.get('create_time', '-')}",
                    f"executable : {process.get('executable', '-')}",
                ]
            )
        )
    return "\n\n".join(blocks)


def format_value(key: str, value) -> str:
    """Format a snapshot value according to its data type."""
    if key == "processes" and isinstance(value, list):
        return format_processes(value)
    if key in {"started", "disappeared", "processes"} and isinstance(value, list):
        return format_processes(value)
    if isinstance(value, (dict, list)):
        return json.dumps(value, indent=2, ensure_ascii=False)
    return str(value)


def _get_collection_status(snapshot: dict, group: str) -> str:
    """Get an explicit collection status, defaulting to complete."""
    collection_status = snapshot.get("collection_status")
    if isinstance(collection_status, dict):
        status = collection_status.get(group) or collection_status.get(f"{group}_collection_status")
        if status:
            return str(status).lower()
    if isinstance(collection_status, str):
        return collection_status.lower()

    for source in (snapshot.get("collection_status"), snapshot.get("metadata")):
        if isinstance(source, dict):
            status = source.get(f"{group}_collection_status") or source.get(group)
            if status:
                return str(status).lower()

    status = snapshot.get(f"{group}_collection_status")
    if status:
        return str(status).lower()

    return "complete"


def _snapshot_timestamp(snapshot: dict, items: list[dict]) -> str | None:
    metadata = snapshot.get("metadata")
    if isinstance(metadata, dict):
        timestamp = metadata.get("timestamp") or metadata.get("collected_at")
        if timestamp:
            return str(timestamp)

    timestamp = snapshot.get("collected_at")
    if timestamp:
        return str(timestamp)

    timestamps = [
        item["collected_at"]
        for item in items
        if isinstance(item, dict) and item.get("collected_at")
    ]
    return timestamps[0] if timestamps else None


def _process_identity(process: dict) -> tuple | None:
    pid = process.get("pid")
    create_time = process.get("create_time")
    if pid is None or create_time in (None, ""):
        return None
    return (pid, create_time)


def _connection_identity(connection: dict) -> tuple:
    return (
        connection.get("pid"),
        connection.get("family"),
        connection.get("type"),
        connection.get("local_address"),
        connection.get("remote_address"),
    )


def compare_snapshots(snapshot1: dict, snapshot2: dict) -> dict:
    """Compare process and network identities and observable attributes."""
    processes1 = snapshot1.get("processes", [])
    processes2 = snapshot2.get("processes", [])
    connections1 = snapshot1.get("network_connections", [])
    connections2 = snapshot2.get("network_connections", [])

    result = {
        "Processes": {
            "started": [],
            "disappeared": [],
            "status_changed": [],
            "name_changed": [],
            "exe_changed": [],
            "identity_warnings": [],
        },
        "Network": {
            "new": [],
            "disappeared": [],
            "status_changed": [],
        },
        "Metadata": {
            "previous_timestamp": _snapshot_timestamp(snapshot1, processes1),
            "current_timestamp": _snapshot_timestamp(snapshot2, processes2),
            "process_comparison_status": _get_collection_status(
                snapshot1, "process"
            ),
            "connection_comparison_status": _get_collection_status(
                snapshot1, "connection"
            ),
        },
    }

    process_status1 = _get_collection_status(snapshot1, "process")
    process_status2 = _get_collection_status(snapshot2, "process")
    process_statuses = {process_status1, process_status2}
    if "failed" in process_statuses or "failure" in process_statuses:
        process_comparison_status = "failed"
    elif "truncated" in process_statuses:
        process_comparison_status = "truncated"
    elif process_statuses != {"complete"}:
        process_comparison_status = "partial"
    else:
        process_comparison_status = "complete"
    result["Metadata"]["process_comparison_status"] = process_comparison_status

    for process in processes1 + processes2:
        if _process_identity(process) is None:
            result["Processes"]["identity_warnings"].append(
                {
                    "pid": process.get("pid"),
                    "name": process.get("name"),
                    "reason": "pid ou create_time ausente",
                }
            )

    processes1_by_identity = {
        identity: process
        for process in processes1
        if (identity := _process_identity(process)) is not None
    }
    processes2_by_identity = {
        identity: process
        for process in processes2
        if (identity := _process_identity(process)) is not None
    }

    identities1 = set(processes1_by_identity)
    identities2 = set(processes2_by_identity)

    if process_status1 == "complete":
        result["Processes"]["started"] = [
            processes2_by_identity[identity]
            for identity in sorted(identities2 - identities1)
        ]
    if process_status2 == "complete":
        result["Processes"]["disappeared"] = [
            processes1_by_identity[identity]
            for identity in sorted(identities1 - identities2)
        ]

    for identity in sorted(identities1 & identities2):
        previous = processes1_by_identity[identity]
        current = processes2_by_identity[identity]

        if previous.get("status") != current.get("status"):
            result["Processes"]["status_changed"].append(
                {
                    "pid": current.get("pid"),
                    "name": current.get("name"),
                    "previous_status": previous.get("status"),
                    "current_status": current.get("status"),
                }
            )
        if previous.get("name") != current.get("name"):
            result["Processes"]["name_changed"].append(
                {
                    "pid": current.get("pid"),
                    "previous_name": previous.get("name"),
                    "current_name": current.get("name"),
                }
            )
        previous_executable = previous.get("executable")
        current_executable = current.get("executable")
        if previous_executable and current_executable and previous_executable != current_executable:
            result["Processes"]["exe_changed"].append(
                {
                    "pid": current.get("pid"),
                    "name": current.get("name"),
                    "previous_executable": previous_executable,
                    "current_executable": current_executable,
                }
            )

    connection_status1 = _get_collection_status(snapshot1, "connection")
    connection_status2 = _get_collection_status(snapshot2, "connection")
    connection_statuses = {connection_status1, connection_status2}
    if "failed" in connection_statuses or "failure" in connection_statuses:
        connection_comparison_status = "failed"
    elif "truncated" in connection_statuses:
        connection_comparison_status = "truncated"
    elif connection_statuses != {"complete"}:
        connection_comparison_status = "partial"
    else:
        connection_comparison_status = "complete"
    result["Metadata"]["connection_comparison_status"] = connection_comparison_status

    connections1_by_identity = {
        _connection_identity(connection): connection
        for connection in connections1
    }
    connections2_by_identity = {
        _connection_identity(connection): connection
        for connection in connections2
    }
    identities1 = set(connections1_by_identity)
    identities2 = set(connections2_by_identity)

    if connection_status1 == "complete":
        result["Network"]["new"] = [
            connections2_by_identity[identity]
            for identity in identities2 - identities1
        ]
    if connection_status2 == "complete":
        result["Network"]["disappeared"] = [
            connections1_by_identity[identity]
            for identity in identities1 - identities2
        ]

    for identity in identities1 & identities2:
        previous = connections1_by_identity[identity]
        current = connections2_by_identity[identity]
        if previous.get("status") != current.get("status"):
            result["Network"]["status_changed"].append(
                {
                    "identity": identity,
                    "previous_status": previous.get("status"),
                    "current_status": current.get("status"),
                }
            )

    return result


def format_differences(differences: dict) -> str:
    """Format the differences for a readable terminal output."""
    if not differences:
        return "Nenhuma diferenca encontrada."

    processes = differences.get("Processes", {})
    network = differences.get("Network", {})
    metadata = differences.get("Metadata", {})

    process_changes = any(processes.get(key) for key in (
        "started",
        "disappeared",
        "status_changed",
        "name_changed",
        "exe_changed",
        "identity_warnings",
    ))
    network_changes = any(network.get(key) for key in (
        "new",
        "disappeared",
        "status_changed",
    ))

    sections = []
    if not process_changes and not network_changes:
        sections.append("Nenhuma diferenca encontrada.")
    if process_changes:
        process_lines = ["Processes"]
        for label in ("started", "disappeared"):
            items = processes.get(label, [])
            if items:
                process_lines.append(f"- {label}:")
                process_lines.append(format_processes(items))
        for label in (
            "status_changed",
            "name_changed",
            "exe_changed",
            "identity_warnings",
        ):
            items = processes.get(label, [])
            if items:
                process_lines.append(
                    f"- {label}: "
                    + json.dumps(items, indent=2, ensure_ascii=False)
                )
        sections.append("\n".join(process_lines))

    if network_changes:
        network_lines = ["Network"]
        for label in ("new", "disappeared", "status_changed"):
            items = network.get(label, [])
            if items:
                network_lines.append(
                    f"- {label}: "
                    + json.dumps(items, indent=2, ensure_ascii=False)
                )
        sections.append("\n".join(network_lines))

    if metadata:
        sections.append(
            "Metadata\n"
            + json.dumps(metadata, indent=2, ensure_ascii=False)
        )
    return "\n\n".join(sections)


def comparator(
    snapshot1: dict | None = None,
    snapshot2: dict | None = None,
    process_limit: int | None = None,
    connection_limit: int | None = None,
) -> dict:
    """Compare two snapshots, collecting them when arguments are omitted."""
    if snapshot1 is None:
        snapshot1 = collect_snapshot(process_limit, connection_limit)
        summary1 = snapshot_summary(snapshot1)
        print("Snapshot 1 summary:")
        print(json.dumps(summary1, indent=2, ensure_ascii=False))
        time.sleep(settings.monitoring_interval)
    if snapshot2 is None:
        snapshot2 = collect_snapshot(process_limit, connection_limit)
        summary2 = snapshot_summary(snapshot2)
        print("Snapshot 2 summary:")
        print(json.dumps(summary2, indent=2, ensure_ascii=False))
    differences = compare_snapshots(snapshot1, snapshot2)
    print(format_differences(differences))
    return differences


def run_detection(snapshot: dict, differences: dict | None = None) -> None:
    alerts = detect(snapshot, differences, settings.detection_allowlist)
    try:
        inserted, _repeated = persist_event_dicts(alerts, ALERT_DEDUP_SECONDS)
        if inserted:
            print(f"Detection: {inserted} new alert(s)")
    except Exception as exc:
        print(f"Alert persistence failed: {type(exc).__name__}: {exc}")


def run_continuous_monitor(process_limit: int | None, connection_limit: int | None, interval: int) -> None:
    """Run the shared continuous snapshot monitoring loop until a stop signal."""
    stop_requested = False

    def request_stop(_signum, _frame) -> None:
        nonlocal stop_requested
        stop_requested = True
        print("\nStopping Sentinel monitoring...")

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)

    previous_snapshot = collect_snapshot(process_limit, connection_limit)
    print("Initial snapshot collected.")
    run_detection(previous_snapshot)

    while not stop_requested:
        time.sleep(interval)
        if stop_requested:
            break
        try:
            current_snapshot = collect_snapshot(process_limit, connection_limit)
            differences = compare_snapshots(previous_snapshot, current_snapshot)
            print(format_differences(differences))
            try:
                inserted, deduplicated = persist_difference_events(differences)
                print(f"Persistence: {inserted} inserted, {deduplicated} deduplicated")
            except Exception as exc:
                print(f"Event persistence failed: {type(exc).__name__}: {exc}")
            run_detection(current_snapshot, differences)
            previous_snapshot = current_snapshot
        except Exception as exc:
            print(f"Monitoring cycle failed: {type(exc).__name__}: {exc}")


def positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return parsed


def main():
    parser = argparse.ArgumentParser(description="Continuous Sentinel snapshot monitor")
    parser.add_argument("--process-limit", type=positive_int, default=None)
    parser.add_argument("--connection-limit", type=positive_int, default=None)
    parser.add_argument("--interval", type=positive_int, default=settings.monitoring_interval)
    args = parser.parse_args()
    run_continuous_monitor(args.process_limit, args.connection_limit, args.interval)


if __name__ == "__main__":
    main()
