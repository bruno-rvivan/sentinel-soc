import os
import re
import psutil
import platform
import typing as t
import datetime
from datetime import timezone

from app.core.config import settings

def format_address(value: t.Any) -> str | None:
    if value is None:
        return None
    if hasattr(value, "ip") and hasattr(value, "port"):
        return f"{value.ip}:{value.port}"
    if len(value) < 2:
        return None
    return f"{value[0]}:{value[1]}"


def format_adress(value: t.Any) -> str | None:
    """Backward-compatible alias for callers using the previous spelling."""
    return format_address(value)


SECRET_ARGUMENT = re.compile(
    r"((?:password|passwd|token|secret|api[-_]?key)[\w-]*(?:=|\s+))\S+|(://[^/\s:@]+:)[^@\s]+(?=@)", re.I
)


def redact(command: str) -> str:
    """Hide obvious credentials before a command line is stored."""
    return SECRET_ARGUMENT.sub(lambda m: (m.group(1) or m.group(2)) + "***", command)


def _optional(proc, attribute: str):
    """Read a protected field; being denied must not hide the whole process."""
    try:
        return getattr(proc, attribute)() if hasattr(proc, attribute) else None
    except (psutil.AccessDenied, psutil.ZombieProcess):
        return None


def _exe_deleted(pid: int) -> bool:
    try:
        return os.readlink(f"/proc/{pid}/exe").endswith(" (deleted)")
    except OSError:
        return False


def _collect_processes(limit: int | None) -> tuple[list[dict], str]:
    processes = []
    inaccessible_count = 0
    attrs = ["pid", "name", "status", "cpu_percent", "memory_percent", "create_time", "ppid", "username"]
    try:
        process_iter = psutil.process_iter(attrs=attrs)
        for proc in process_iter:
            try:
                info = proc.info
                create_time = info.get("create_time")
                cmdline = _optional(proc, "cmdline")
                processes.append({
                    "pid": info.get("pid"),
                    "name": info.get("name"),
                    "status": info.get("status"),
                    "cpu_percent": info.get("cpu_percent", 0.0),
                    "memory_percent": info.get("memory_percent", 0.0),
                    "create_time": datetime.datetime.fromtimestamp(create_time, tz=timezone.utc).isoformat() if create_time else None,
                    "ppid": info.get("ppid"),
                    "username": info.get("username"),
                    "executable": _optional(proc, "exe") or None,
                    "cmdline": redact(" ".join(cmdline))[:500] if cmdline else None,
                    "exe_deleted": _exe_deleted(info.get("pid")),
                    "collected_at": datetime.datetime.now(timezone.utc).isoformat(),
                })
            except psutil.NoSuchProcess:
                continue  # exited during the scan: normal, not a partial collection
            except (psutil.AccessDenied, psutil.TimeoutExpired):
                inaccessible_count += 1
                continue
    except (psutil.AccessDenied, psutil.Error):
        inaccessible_count = max(inaccessible_count, 1)
    processes.sort(key=lambda x: x["cpu_percent"] or 0.0, reverse=True)
    if inaccessible_count:
        return processes[:limit], "partial"
    if limit is not None and len(processes) > limit:
        return processes[:limit], "truncated"
    return processes, "complete"


def collect_processes(limit: int = settings.process_limit) -> list[dict]:
    """Collect information about running processes."""
    processes, _status = _collect_processes(limit)
    return processes


def collect_processes_with_status(limit: int = settings.process_limit) -> tuple[list[dict], str]:
    return _collect_processes(limit)


def collect_network_connections(limit: int = settings.connection_limit) -> list[dict]:
    """Collect information about network connections."""
    connections = []
    try:
        for conn in psutil.net_connections(kind="inet"):
            connections.append({
                "fd": conn.fd,
                "family": str(conn.family),
                "type": str(conn.type),
                "local_address": format_address(conn.laddr),
                "remote_address": format_address(conn.raddr),
                "status": conn.status,
                "pid": conn.pid,
                "collected_at": datetime.datetime.now(timezone.utc).isoformat(),
            })
    except (psutil.AccessDenied, psutil.TimeoutExpired, psutil.Error):
        return []
    return connections[:limit]


def collect_network_connections_with_status(limit: int = settings.connection_limit) -> tuple[list[dict], str]:
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, psutil.TimeoutExpired, psutil.Error):
        return [], "failed"

    formatted = []
    for conn in connections:
        formatted.append({
            "fd": conn.fd,
            "family": str(conn.family),
            "type": str(conn.type),
            "local_address": format_address(conn.laddr),
            "remote_address": format_address(conn.raddr),
            "status": conn.status,
            "pid": conn.pid,
            "collected_at": datetime.datetime.now(timezone.utc).isoformat(),
        })
    if limit is not None and len(formatted) > limit:
        return formatted[:limit], "truncated"
    return formatted, "complete"


def collect_system_info() -> dict:
    """Collect basic system information."""
    return {
        "platform": platform.system(),
        "platform_release": platform.release(),
        "platform_version": platform.version(),
        "architecture": platform.machine(),
        "hostname": platform.node(),
        "cpu_count": psutil.cpu_count(logical=True),
        "memory_total": psutil.virtual_memory().total,
        "memory_available": psutil.virtual_memory().available,
        "memory_percent": psutil.virtual_memory().percent,
        "cpu_percent": psutil.cpu_percent(interval=None),
        "boot_time": datetime.datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc).isoformat(),
    }


def collect_system_snapshot(process_limit: int | None = 100, connection_limit: int | None = 200, monitoring_interval: int = 30) -> dict:
    """Collect a snapshot of the system, including processes and network connections."""
    processes, process_status = collect_processes_with_status(process_limit)
    connections, connection_status = collect_network_connections_with_status(connection_limit)
    collected_at = datetime.datetime.now(timezone.utc).isoformat()
    return {
        "collected_at": collected_at,
        "collection_status": {
            "process": process_status,
            "connection": connection_status,
        },
        "process_collection_status": process_status,
        "connection_collection_status": connection_status,
        "metadata": {
            "timestamp": collected_at,
            "process_collection_status": process_status,
            "connection_collection_status": connection_status,
        },
        "system_info": collect_system_info(),
        "processes": processes,
        "network_connections": connections,
    }
