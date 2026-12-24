from datetime import datetime, timezone
from uuid import UUID

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.security import (
    InvestigationCreate,
    InvestigationComplete,
    SecurityEventCreate,
    complete_investigation,
    create_investigation,
    create_security_event,
)
from app.db.base import Base
from app.monitoring.persistence import persist_event_dicts
from app.monitoring.detections import differences_to_events
from app.monitoring.comparator import compare_snapshots
from app.monitoring.persistence import persist_event_data


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    try:
        yield session
    finally:
        session.close()


def event_payload(title="Test event"):
    return SecurityEventCreate(
        event_type="test",
        source="manual_test",
        title=title,
        severity="medium",
        observed_at=datetime.now(timezone.utc),
        details={"value": 1},
    )


def test_create_security_event_persists(db):
    event = create_security_event(event_payload(), db)
    assert isinstance(event.id, UUID)


def test_create_security_event_deduplicates(db):
    first = create_security_event(event_payload(), db)
    second = create_security_event(event_payload(), db)
    assert first.id == second.id


def test_investigation_rejects_unknown_event(db):
    unknown_id = UUID("00000000-0000-0000-0000-000000000001")
    with pytest.raises(HTTPException) as exc:
        create_investigation(
            InvestigationCreate(
                title="Test",
                question="Is this relevant?",
                event_ids=[unknown_id],
            ),
            db,
        )
    assert exc.value.status_code == 400


def test_investigation_accepts_existing_event(db):
    event = create_security_event(event_payload(), db)
    investigation = create_investigation(
        InvestigationCreate(
            title="Test",
            question="Is this relevant?",
            event_ids=[event.id],
        ),
        db,
    )
    assert investigation.events == [event]


def test_investigation_confirmation_is_persisted(db):
    event = create_security_event(event_payload(), db)
    investigation = create_investigation(
        InvestigationCreate(
            title="Test",
            question="Is this relevant?",
            event_ids=[event.id],
        ),
        db,
    )

    completed = complete_investigation(
        investigation.id,
        InvestigationComplete(
            summary="Reviewed locally",
            confirmed=True,
            confirmed_by="Bruno",
        ),
        db,
    )

    assert completed.status == "completed"
    assert completed.confirmed_by == "Bruno"
    assert completed.confirmed_at is not None


def test_events_are_repeated_after_deduplication_window(db):
    first_payload = event_payload()
    first_payload.observed_at = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)

    first = create_security_event(first_payload, db)

    repeated_payload = event_payload()
    repeated_payload.observed_at = datetime(2026, 12, 24, 11, 0, tzinfo=timezone.utc)
    repeated = create_security_event(repeated_payload, db)

    assert repeated.id != first.id


def test_event_queries_support_type_source_and_dates(db):
    event = create_security_event(event_payload(), db)
    from app.api.security import list_security_events

    events = list_security_events(
        severity="medium",
        event_type="test",
        source="manual_test",
        observed_after=datetime(2020, 1, 1, tzinfo=timezone.utc),
        observed_before=datetime.now(timezone.utc),
        limit=100,
        offset=0,
        db=db,
    )
    assert event in events


def test_full_comparison_event_persistence_cycle(db):
    differences = compare_snapshots(
        {
            "process_collection_status": "complete",
            "processes": [],
            "network_connections": [],
            "collected_at": "2026-12-24T10:00:00Z",
        },
        {
            "process_collection_status": "complete",
            "processes": [
                {
                    "pid": 208,
                    "name": "code",
                    "create_time": "2026-12-24T10:00:00Z",
                    "executable": "/usr/bin/code",
                }
            ],
            "network_connections": [],
            "collected_at": "2026-12-24T10:01:00Z",
        },
    )

    event_dicts = differences_to_events(differences)
    assert event_dicts

    created_count = 0
    deduplicated_count = 0
    for event_data in event_dicts:
        created, _event = persist_event_data(db, event_data)
        created_count += int(created)
        deduplicated_count += int(not created)
    db.commit()

    assert created_count == 1
    assert deduplicated_count == 0

    created_again = 0
    deduplicated_again = 0
    for event_data in event_dicts:
        created, _event = persist_event_data(db, event_data)
        created_again += int(created)
        deduplicated_again += int(not created)
    db.commit()

    assert created_again == 0
    assert deduplicated_again == 1
