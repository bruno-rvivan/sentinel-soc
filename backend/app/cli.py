import argparse
import json

from app.monitoring.system import collect_system_snapshot

from app.core.config import settings

import time

def main() -> None:
    parser = argparse.ArgumentParser(description="Read-only local system snapshot for Sentinel")
    parser.add_argument("--process-limit", type=int, default=settings.argp_process_limit)
    parser.add_argument("--connection-limit", type=int, default=settings.argp_connection_limit)
    args = parser.parse_args()
    snapshot = collect_system_snapshot(args.process_limit, args.connection_limit)
    print(json.dumps(snapshot, indent=2, ensure_ascii=False))


def snapshot_summary(snapshot: dict) -> dict:
    """Generate a summary of the snapshot."""
    return {
        "system_info": snapshot.get("system_info", {}),
        "process_count": len(snapshot.get("processes", [])),
        "connection_count": len(snapshot.get("network_connections", [])),
    }

if __name__ == "__main__":
    while True:
        print("Collecting system snapshot...")
        main()
        wait_time = settings.monitoring_interval
        print("Snapshot summary:")
        snapshot = collect_system_snapshot(settings.argp_process_limit, settings.argp_connection_limit)
        summary = snapshot_summary(snapshot)
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        print(f"Waiting for {wait_time} seconds before the next snapshot...")
        time.sleep(wait_time)