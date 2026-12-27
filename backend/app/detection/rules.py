"""Deterministic detection rules. Pure functions: snapshot in, alert events out.

An alert is a lead to investigate, not a confirmed threat.
"""
import ipaddress
import re
from datetime import datetime, timezone

SEVERITIES = ["informational", "low", "medium", "high", "critical"]
TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
TEMP_EXCEPTIONS = ("/tmp/.mount_",)  # AppImage
SHELLS = {"sh", "bash", "dash", "zsh", "fish", "nc", "ncat", "netcat", "socat"}
UNUSUAL_PORTS = {1337, 4444, 31337}
REVERSE_SHELL = re.compile(
    r"/dev/(tcp|udp)/|\b(nc|ncat|netcat)\b.*\s-[a-z]*e\s|\bsocat\b.*\bexec:|socket.*dup2", re.I
)
DOWNLOAD_PIPE = re.compile(r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|da|z)?sh\b", re.I)


def _split_address(address: str | None) -> tuple[str | None, int | None]:
    if not address or ":" not in address:
        return None, None
    host, port = address.rsplit(":", 1)
    return host, int(port) if port.isdigit() else None


def _is_remote(host: str | None) -> bool:
    try:
        ip = ipaddress.ip_address(host or "")
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return not (ip.is_loopback or ip.is_unspecified)


def _process_findings(process: dict) -> list[tuple]:
    """(rule_id, severity, confidence, reason)"""
    findings = []
    executable = process.get("executable") or ""
    cmdline = process.get("cmdline") or ""
    if executable.startswith(TEMP_DIRS) and not executable.startswith(TEMP_EXCEPTIONS):
        findings.append(("PROC_TEMP_EXEC", "medium", 0.6, "Executável em diretório temporário."))
    if process.get("exe_deleted"):
        findings.append(("PROC_DELETED_EXE", "low", 0.3,
                         "Executável apagado ou substituído (comum após atualizações)."))
    if REVERSE_SHELL.search(cmdline):
        findings.append(("PROC_REVERSE_SHELL", "high", 0.8, "Linha de comando com padrão de shell reverso."))
    if DOWNLOAD_PIPE.search(cmdline):
        findings.append(("PROC_DOWNLOAD_PIPE", "medium", 0.6, "Download enviado direto para um shell."))
    return findings


def _connection_findings(connection: dict, process: dict, is_new: bool) -> list[tuple]:
    findings = []
    status = connection.get("status")
    host, port = _split_address(connection.get("remote_address"))
    name = (process.get("name") or "").lower()
    if status == "ESTABLISHED" and _is_remote(host):
        if name in SHELLS:
            findings.append(("NET_SHELL_CONNECTION", "high", 0.7,
                             "Shell ou ferramenta de rede com conexão externa."))
        if port in UNUSUAL_PORTS:
            findings.append(("NET_UNUSUAL_PORT", "medium", 0.4, "Porta remota incomum."))
    if is_new and status == "LISTEN":
        local_host, _port = _split_address(connection.get("local_address"))
        if local_host in ("0.0.0.0", "::"):
            findings.append(("NET_NEW_LISTENER", "low", 0.3, "Nova porta aberta em todas as interfaces."))
    return findings


def _alert(rule_id, severity, confidence, reason, process, evidence) -> dict:
    details = {
        "rule_id": rule_id,
        "confidence": confidence,
        "pid": process.get("pid"),
        "name": process.get("name"),
        "executable": process.get("executable"),
        "create_time": process.get("create_time"),
        **evidence,
    }
    return {
        "event_type": "alert",
        "source": "rule_engine",
        "title": f"[{rule_id}] {process.get('name') or 'processo desconhecido'}"[:255],
        "description": reason,
        "severity": severity,
        "observed_at": datetime.now(timezone.utc),
        "details": details,
    }


def detect(snapshot: dict, differences: dict | None = None, allowlist: list[str] | None = None) -> list[dict]:
    """Evaluate every process and connection in the snapshot."""
    allowed = set(allowlist or [])
    processes = {p["pid"]: p for p in snapshot.get("processes", []) if p.get("pid") is not None}
    new_listeners = {
        (c.get("pid"), c.get("local_address"))
        for c in (differences or {}).get("Network", {}).get("new", [])
    }
    alerts = []
    for process in processes.values():
        for finding in _process_findings(process):
            alerts.append(_alert(*finding, process, {"cmdline": process.get("cmdline")}))

    for connection in snapshot.get("network_connections", []):
        pid = connection.get("pid")
        process = processes.get(pid, {"pid": pid})
        is_new = (pid, connection.get("local_address")) in new_listeners
        evidence = {
            "local_address": connection.get("local_address"),
            "remote_address": connection.get("remote_address"),
        }
        for finding in _connection_findings(connection, process, is_new):
            alerts.append(_alert(*finding, process, evidence))

    alerts = [a for a in alerts if a["details"]["executable"] not in allowed]
    return alerts + _correlate(alerts)


def _correlate(alerts: list[dict]) -> list[dict]:
    """Raise one extra alert when a process trips both process and network rules."""
    by_pid: dict = {}
    for alert in alerts:
        if alert["details"]["pid"] is not None:
            by_pid.setdefault(alert["details"]["pid"], []).append(alert)

    correlated = []
    for group in by_pid.values():
        rules = sorted({a["details"]["rule_id"] for a in group})
        if not (any(r.startswith("PROC_") for r in rules) and any(r.startswith("NET_") for r in rules)):
            continue
        highest = max(SEVERITIES.index(a["severity"]) for a in group)
        confidence = min(0.95, round(max(a["details"]["confidence"] for a in group) + 0.15, 2))
        correlated.append(_alert(
            "CORR_PROCESS_NETWORK",
            SEVERITIES[min(highest + 1, len(SEVERITIES) - 1)],
            confidence,
            "O mesmo processo disparou regras de execução e de rede.",
            group[0]["details"],
            {"matched_rules": rules},
        ))
    return correlated
