from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.api import system as system_api
from app.monitoring import system


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        (("127.0.0.1", 443), "127.0.0.1:443"),
        (SimpleNamespace(ip="192.168.1.10", port=8080), "192.168.1.10:8080"),
        ((), None),
    ],
)
def test_format_adress(value, expected):
    assert system.format_adress(value) == expected


def test_collect_processes_sorts_and_limits(monkeypatch):
    process_items = [
        SimpleNamespace(
            info={
                "pid": 1,
                "name": "low",
                "status": "running",
                "cpu_percent": 5.0,
                "memory_percent": 10.0,
                "create_time": 0,
            }
        ),
        SimpleNamespace(
            info={
                "pid": 2,
                "name": "high",
                "status": "sleeping",
                "cpu_percent": 80.0,
                "memory_percent": 20.0,
                "create_time": 0,
            }
        ),
    ]
    monkeypatch.setattr(system.psutil, "process_iter", lambda attrs: iter(process_items))

    processes = system.collect_processes(limit=1)

    assert len(processes) == 1
    assert processes[0]["pid"] == 2
    assert processes[0]["name"] == "high"


def test_collect_processes_skips_inaccessible_process(monkeypatch):
    class InaccessibleProcess:
        @property
        def info(self):
            raise system.psutil.AccessDenied()

    monkeypatch.setattr(
        system.psutil,
        "process_iter",
        lambda attrs: iter([InaccessibleProcess()]),
    )

    assert system.collect_processes() == []


def test_collect_network_connections_formats_addresses(monkeypatch):
    connection = SimpleNamespace(
        fd=10,
        family="AF_INET",
        type="SOCK_STREAM",
        laddr=("127.0.0.1", 8000),
        raddr=("8.8.8.8", 443),
        status="ESTABLISHED",
        pid=123,
    )
    monkeypatch.setattr(system.psutil, "net_connections", lambda kind: [connection])

    connections = system.collect_network_connections(limit=1)

    assert len(connections) == 1
    assert connections[0]["fd"] == 10
    assert connections[0]["local_address"] == "127.0.0.1:8000"
    assert connections[0]["remote_address"] == "8.8.8.8:443"
    assert connections[0]["status"] == "ESTABLISHED"
    assert connections[0]["pid"] == 123


def test_collect_network_connections_reports_access_denied(monkeypatch):
    def denied(kind):
        raise system.psutil.AccessDenied()

    monkeypatch.setattr(system.psutil, "net_connections", denied)

    connections, status = system.collect_network_connections_with_status(limit=10)

    assert connections == []
    assert status == "failed"


def test_collect_processes_reports_partial_when_process_access_fails(monkeypatch):
    class InaccessibleProcess:
        @property
        def info(self):
            raise system.psutil.AccessDenied()

    monkeypatch.setattr(
        system.psutil,
        "process_iter",
        lambda attrs: iter([InaccessibleProcess()]),
    )

    processes, status = system.collect_processes_with_status(limit=100)

    assert processes == []
    assert status == "partial"


def test_collect_system_info(monkeypatch):
    monkeypatch.setattr(system.platform, "system", lambda: "Linux")
    monkeypatch.setattr(system.platform, "release", lambda: "test-release")
    monkeypatch.setattr(system.platform, "version", lambda: "test-version")
    monkeypatch.setattr(system.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(system.platform, "node", lambda: "test-host")
    monkeypatch.setattr(system.psutil, "cpu_count", lambda logical: 8)
    monkeypatch.setattr(
        system.psutil,
        "virtual_memory",
        lambda: SimpleNamespace(
            total=16_000,
            available=8_000,
            percent=50.0,
        ),
    )
    monkeypatch.setattr(system.psutil, "cpu_percent", lambda interval: 25.0)
    monkeypatch.setattr(system.psutil, "boot_time", lambda: 0)

    info = system.collect_system_info()
    assert info["platform"] == "Linux"
    assert info["cpu_count"] == 8
    assert info["memory_total"] == 16_000
    assert info["memory_available"] == 8_000
    assert info["memory_percent"] == 50.0
    assert info["cpu_percent"] == 25.0


def test_collect_system_snapshot(monkeypatch):
    collect_system_info = Mock(return_value={"platform": "Linux"})
    collect_processes = Mock(return_value=([{"pid": 1}], "complete"))
    collect_network_connections = Mock(return_value=([], "complete"))
    monkeypatch.setattr(system, "collect_system_info", collect_system_info)
    monkeypatch.setattr(system, "collect_processes_with_status", collect_processes)
    monkeypatch.setattr(
        system,
        "collect_network_connections_with_status",
        collect_network_connections,
    )

    snapshot = system.collect_system_snapshot(
        process_limit=5,
        connection_limit=7,
    )

    assert snapshot["system_info"] == {"platform": "Linux"}
    assert snapshot["processes"] == [{"pid": 1}]
    assert snapshot["network_connections"] == []
    assert snapshot["process_collection_status"] == "complete"
    assert snapshot["connection_collection_status"] == "complete"
    assert snapshot["collection_status"]["process"] == "complete"
    collect_processes.assert_called_once_with(5)
    collect_network_connections.assert_called_once_with(7)


def test_system_snapshot_endpoint(monkeypatch):
    collect_snapshot = Mock(return_value={"system_info": {"platform": "Linux"}})
    monkeypatch.setattr(system_api, "collect_system_snapshot", collect_snapshot)

    response = system_api.system_snapshot(
        process_limit=5,
        connection_limit=7,
    )

    assert response == {"system_info": {"platform": "Linux"}}
    collect_snapshot.assert_called_once_with(5, 7)