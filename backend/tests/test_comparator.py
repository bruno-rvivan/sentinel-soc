from app.monitoring.comparator import (
    compare_snapshots,
    format_differences,
    format_processes,
)
from app.monitoring.detections import differences_to_events
from app.monitoring.comparator import positive_int
import argparse
import pytest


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


def test_compare_snapshots_blocks_started_but_confirms_disappeared_with_complete_current():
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

    assert differences["Processes"]["started"] == []
    assert len(differences["Processes"]["disappeared"]) == 1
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

    assert len(differences["Processes"]["disappeared"]) == 1
    assert differences["Metadata"]["process_comparison_status"] == "partial"


def test_partial_previous_process_collection_prevents_started_confirmation():
    differences = compare_snapshots(
        {
            "process_collection_status": "partial",
            "processes": [],
        },
        {
            "process_collection_status": "complete",
            "processes": [{"pid": 208, "name": "code", "create_time": "t2"}],
        },
    )

    assert differences["Processes"]["started"] == []
    assert differences["Metadata"]["process_comparison_status"] == "partial"


def test_partial_current_process_collection_prevents_disappeared_confirmation():
    differences = compare_snapshots(
        {
            "process_collection_status": "complete",
            "processes": [{"pid": 1, "name": "old", "create_time": "t1"}],
        },
        {
            "process_collection_status": "partial",
            "processes": [],
        },
    )

    assert differences["Processes"]["disappeared"] == []


def test_partial_previous_connection_collection_prevents_new_confirmation():
    differences = compare_snapshots(
        {
            "connection_collection_status": "partial",
            "network_connections": [],
        },
        {
            "connection_collection_status": "complete",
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

    assert differences["Network"]["new"] == []
    assert differences["Metadata"]["connection_comparison_status"] == "partial"


def test_format_differences_always_shows_collection_metadata():
    output = format_differences(
        {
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
                "previous_timestamp": "2026-12-24T19:00:00Z",
                "current_timestamp": "2026-12-24T19:01:00Z",
                "process_comparison_status": "complete",
                "connection_comparison_status": "failed",
            },
        }
    )

    assert "Nenhuma diferenca encontrada." in output
    assert "connection_comparison_status" in output
    assert '"failed"' in output


def test_positive_int_rejects_non_positive_values():
    assert positive_int("1") == 1
    with pytest.raises(argparse.ArgumentTypeError):
        positive_int("0")
