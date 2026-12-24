import psutil
import platform
import typing as t
import datetime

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


def collect_processes(limit: int = settings.process_limit) -> list[dict]:
    """Collect information about running processes."""
    processes = []
    attrs = ["pid", "name", "status", "cpu_percent", "memory_percent", "create_time", "ppid", "username"]
    for proc in psutil.process_iter(attrs=attrs):
        try:
            info = proc.info
            create_time = info.get("create_time")
            processes.append({
                "pid": info.get("pid"),
                "name": info.get("name"),
                "status": info.get("status"),
                "cpu_percent": info.get("cpu_percent", 0.0),
                "memory_percent": info.get("memory_percent", 0.0),
                "create_time": datetime.datetime.fromtimestamp(create_time).isoformat() if create_time else None,
                "ppid": info.get("ppid"),
                "username": info.get("username"),
                "executable": proc.exe() if hasattr(proc, "exe") and hasattr(proc, "is_running") and proc.is_running() else None,
                "collected_at": datetime.datetime.now().isoformat(),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, psutil.TimeoutExpired):
            continue
    processes.sort(key=lambda x: x["cpu_percent"] or 0.0, reverse=True)
    return processes[:limit]


def collect_network_connections(limit: int = settings.connection_limit) -> list[dict]:
    """Collect information about network connections."""
    connections = []
    for conn in psutil.net_connections(kind="inet"):
        connections.append({
            "fd": conn.fd,
            "family": str(conn.family),
            "type": str(conn.type),
            "local_address": format_address(conn.laddr),
            "remote_address": format_address(conn.raddr),
            "status": conn.status,
            "pid": conn.pid,
            "collected_at": datetime.datetime.now().isoformat(),
        })
    return connections[:limit]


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
        "cpu_percent": psutil.cpu_percent(interval=1),
        'boot_time': datetime.datetime.fromtimestamp(psutil.boot_time()).isoformat(),
    }


def collect_system_snapshot(process_limit: int = 100, connection_limit: int = 200, monitoring_interval: int = 30) -> dict:
    """Collect a snapshot of the system, including processes and network connections."""
    return {
        "system_info": collect_system_info(),
        "processes": collect_processes(limit=process_limit),
        "network_connections": collect_network_connections(limit=connection_limit),
    }
