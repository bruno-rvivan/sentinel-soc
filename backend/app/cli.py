import argparse
from app.core.config import settings
from app.monitoring.comparator import positive_int, run_continuous_monitor

def main() -> None:
    parser = argparse.ArgumentParser(description="Read-only local system snapshot for Sentinel")
    parser.add_argument("--process-limit", type=positive_int, default=settings.argp_process_limit)
    parser.add_argument("--connection-limit", type=positive_int, default=settings.argp_connection_limit)
    parser.add_argument("--interval", type=positive_int, default=settings.monitoring_interval)
    args = parser.parse_args()
    run_continuous_monitor(args.process_limit, args.connection_limit, args.interval)

if __name__ == "__main__":
    print("Collecting system snapshot...")
    main()