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


def collect_processes(limit: settings.process_limit, monitoring_interval: settings.monitoring_interval) -> list[dict]:
    """Collect information about running processes."""
    processes = []
    for proc in psutil.process_iter(attrs=["pid", "name", "status", "cpu_percent", "memory_percent", "create_time", "ppid", "username"]):
        try:
            info = proc.info
            processes.append({
                "pid": info["pid"],
                "name": info["name"],
                "status": info["status"],
                "cpu_percent": info["cpu_percent"],
                "memory_percent": info["memory_percent"],
                "create_time": datetime.datetime.fromtimestamp(info["create_time"]).isoformat(),
                "ppid": info["ppid"],
                "username": info["username"],
                "executable": proc.exe() if proc.is_running() else None,
                "collected_at": datetime.datetime.now().isoformat(),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, psutil.TimeoutExpired):
            continue
    processes.sort(key=lambda x: x["cpu_percent"], reverse=True)
    return processes[:limit]


def collect_network_connections(limit: settings.connection_limit, monitoring_interval: settings.monitoring_interval) -> list[dict]:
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
        "processes": collect_processes(limit=process_limit, monitoring_interval=monitoring_interval),
        "network_connections": collect_network_connections(limit=connection_limit, monitoring_interval=monitoring_interval),
    }
