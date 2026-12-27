from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.agent import tools
from app.db.base import Base
from app.models.security_event import SecurityEvent


@pytest.fixture(autouse=True)
def database(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)
    monkeypatch.setattr(tools, "SessionLocal", session)
    now = datetime.now(timezone.utc)

    def event(event_type, severity, details, age_hours=0):
        return SecurityEvent(event_type=event_type, source="test", title=event_type, severity=severity,
                             observed_at=now - timedelta(hours=age_hours), details=details)

    with session() as db:
        db.add_all([
            event("alert", "low", {"pid": 7, "name": "tool", "rule_id": "R"}),
            event("alert", "high", {"pid": 8, "name": "old"}, age_hours=48),
            event("network_connection_new", "medium", {"pid": 7, "remote_address": "203.0.113.5:443"}),
        ])
        db.commit()


def test_alerts_are_selected_by_type_not_severity():
    assert [a["severity"] for a in tools.list_alerts()] == ["low"]


def test_event_details_by_id_and_invalid_id():
    alert = tools.list_alerts()[0]
    assert tools.get_event_details(alert["id"])["id"] == alert["id"]
    assert "error" in tools.get_event_details("abc")


def test_search_includes_connections_of_the_process():
    assert len(tools.search_processes("tool")) == 2
    assert len(tools.search_processes("7")) == 2
    assert tools.search_processes("inexistente") == []


def test_summary_separates_alerts_from_events():
    summary = tools.summarize_activity()
    assert summary["alerts_by_severity"] == {"low": 1}
    assert summary["events_by_type"] == {"network_connection_new": 1}
