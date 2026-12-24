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
