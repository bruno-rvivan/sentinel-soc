from app.monitoring.comparator import (
    compare_snapshots,
    format_differences,
    format_processes,
)
from app.monitoring.detections import differences_to_events


def test_format_processes_prints_pid_and_name():
    output = format_processes(
        [
            {"pid": 208, "name": "code"},
            {"pid": 380, "name": "pet"},
        ]
    )

    assert "pid  : 208" in output
    assert "name : code" in output
    assert "pid  : 380" in output
    assert "name : pet" in output


def test_format_differences_formats_process_lists_readably():
    differences = compare_snapshots(
        {"processes": [{"pid": 1, "name": "bwrap", "create_time": "t1"}]},
        {"processes": [{"pid": 208, "name": "code", "create_time": "t2"}]},
    )

    output = format_differences(differences)

    assert "Processes" in output
    assert "started" in output
    assert "disappeared" in output
    assert "pid  : 208" in output
    assert "name : code" in output


def test_compare_snapshots_tracks_process_status_changes():
    differences = compare_snapshots(
        {
            "processes": [
                {
                    "pid": 100,
                    "name": "python",
                    "create_time": "t1",
                    "status": "running",
                    "executable": "/usr/bin/python",
                }
            ]
        },
        {
            "processes": [
                {
                    "pid": 100,
                    "name": "python",
                    "create_time": "t1",
                    "status": "sleeping",
                    "executable": "/usr/bin/python",
                }
            ]
        },
    )

    change = differences["Processes"]["status_changed"][0]
    assert change["pid"] == 100
    assert change["previous_status"] == "running"
    assert change["current_status"] == "sleeping"


def test_compare_snapshots_does_not_confirm_disappeared_processes_when_partial():
    differences = compare_snapshots(
        {
            "process_collection_status": "partial",
            "processes": [{"pid": 1, "name": "old", "create_time": "t1"}],
        },
        {
            "process_collection_status": "complete",
            "processes": [{"pid": 2, "name": "new", "create_time": "t2"}],
        },
    )

    assert differences["Processes"]["started"]
    assert differences["Processes"]["disappeared"] == []
    assert (
        differences["Metadata"]["process_comparison_status"] == "partial"
    )


def test_deterministic_detection_turns_changes_into_events():
    differences = compare_snapshots(
        {"processes": [], "network_connections": []},
        {
            "processes": [{"pid": 208, "name": "code", "create_time": "t2"}],
            "network_connections": [
                {
                    "pid": 208,
                    "family": "AF_INET",
                    "type": "SOCK_STREAM",
                    "local_address": "127.0.0.1:3000",
                    "remote_address": None,
                }
            ],
        },
    )

    events = differences_to_events(differences)

    assert any(event["event_type"] == "process_started" for event in events)
    assert any(event["event_type"] == "network_connection_new" for event in events)


def test_partial_process_collection_prevents_disappeared_confirmation():
    differences = compare_snapshots(
        {
            "process_collection_status": "partial",
            "processes": [{"pid": 1, "name": "old", "create_time": "t1"}],
        },
        {
            "process_collection_status": "complete",
            "processes": [],
        },
    )

    assert differences["Processes"]["disappeared"] == []
    assert differences["Metadata"]["process_comparison_status"] == "partial"
