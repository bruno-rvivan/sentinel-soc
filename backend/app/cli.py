import argparse
import json
import signal
import time
from app.monitoring.system import collect_system_snapshot
from app.core.config import settings
from app.monitoring.comparator import compare_snapshots, format_differences

def main() -> None:
    parser = argparse.ArgumentParser(description="Read-only local system snapshot for Sentinel")
    parser.add_argument("--process-limit", type=int, default=settings.argp_process_limit)
    parser.add_argument("--connection-limit", type=int, default=settings.argp_connection_limit)
    parser.add_argument("--interval", type=int, default=settings.monitoring_interval)
    args = parser.parse_args()
    stop_requested = False

    def request_stop(_signum, _frame) -> None:
        nonlocal stop_requested
        stop_requested = True
        print("\nStopping Sentinel monitoring...")

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)

    previous_snapshot = collect_system_snapshot(args.process_limit, args.connection_limit)
    print(json.dumps(previous_snapshot, indent=2, ensure_ascii=False))

    while not stop_requested:
        time.sleep(args.interval)
        if stop_requested:
            break
        current_snapshot = collect_system_snapshot(args.process_limit, args.connection_limit)
        print(json.dumps(current_snapshot, indent=2, ensure_ascii=False))
        differences = compare_snapshots(previous_snapshot, current_snapshot)
        print(format_differences(differences))
        previous_snapshot = current_snapshot


def snapshot_summary(snapshot: dict) -> dict:
    """Generate a summary of the snapshot."""
    return {
        "system_info": snapshot.get("system_info", {}),
        "process_count": len(snapshot.get("processes", [])),
        "connection_count": len(snapshot.get("network_connections", [])),
    }

if __name__ == "__main__":
    print("Collecting system snapshot...")
    main()