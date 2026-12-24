from datetime import datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.investigation import Investigation
from app.models.security_event import SecurityEvent
from app.monitoring.detections import differences_to_events


router = APIRouter(prefix="/security", tags=["Security evidence"])


class SecurityEventCreate(BaseModel):
    event_type: str = Field(min_length=1, max_length=80)
    source: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=1000)
    severity: Literal["informational", "low", "medium", "high", "critical"] = "informational"
    observed_at: datetime
    details: dict = Field(default_factory=dict)


class SecurityEventResponse(SecurityEventCreate):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    created_at: datetime


class InvestigationCreate(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    question: str = Field(min_length=1, max_length=1000)
    event_ids: list[UUID] = Field(default_factory=list)


class InvestigationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    title: str
    question: str
    status: str
    summary: str | None
    created_at: datetime
    completed_at: datetime | None
    confirmed_by: str | None
    confirmed_at: datetime | None


class InvestigationComplete(BaseModel):
    summary: str = Field(min_length=1, max_length=4000)
    confirmed: bool = False
    confirmed_by: str | None = Field(default=None, max_length=120)


@router.get("/events", response_model=list[SecurityEventResponse])
def list_security_events(
    severity: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[SecurityEvent]:
    query = db.query(SecurityEvent)
    if severity:
        query = query.filter(SecurityEvent.severity == severity)
    return query.order_by(SecurityEvent.observed_at.desc()).limit(limit).all()


@router.post("/events", response_model=SecurityEventResponse, status_code=status.HTTP_201_CREATED)
def create_security_event(payload: SecurityEventCreate, db: Session = Depends(get_db)) -> SecurityEvent:
    for existing in db.query(SecurityEvent).filter(
        SecurityEvent.event_type == payload.event_type,
        SecurityEvent.source == payload.source,
        SecurityEvent.title == payload.title,
    ).all():
        if existing.details == payload.details:
            return existing
    event = SecurityEvent(**payload.model_dump())
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


@router.post("/investigations", response_model=InvestigationResponse, status_code=status.HTTP_201_CREATED)
def create_investigation(payload: InvestigationCreate, db: Session = Depends(get_db)) -> Investigation:
    unique_event_ids = list(dict.fromkeys(payload.event_ids))
    events = db.query(SecurityEvent).filter(SecurityEvent.id.in_(unique_event_ids)).all() if unique_event_ids else []
    found_ids = {event.id for event in events}
    missing_ids = [event_id for event_id in unique_event_ids if event_id not in found_ids]
    if missing_ids:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown security event IDs: {', '.join(str(item) for item in missing_ids)}",
        )
    investigation = Investigation(title=payload.title, question=payload.question, status="pending")
    investigation.events = events
    db.add(investigation)
    db.commit()
    db.refresh(investigation)
    return investigation


@router.get("/investigations", response_model=list[InvestigationResponse])
def list_investigations(db: Session = Depends(get_db)) -> list[Investigation]:
    return db.query(Investigation).order_by(Investigation.created_at.desc()).all()


@router.post("/investigations/{investigation_id}/complete", response_model=InvestigationResponse)
def complete_investigation(
    investigation_id: UUID,
    payload: InvestigationComplete,
    db: Session = Depends(get_db),
) -> Investigation:
    investigation = db.get(Investigation, investigation_id)
    if investigation is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    if not payload.confirmed:
        raise HTTPException(
            status_code=409,
            detail="Human confirmation is required to complete this investigation",
        )
    if not payload.confirmed_by:
        raise HTTPException(
            status_code=422,
            detail="confirmed_by is required when confirmed=true",
        )
    investigation.status = "completed"
    investigation.summary = payload.summary
    investigation.completed_at = datetime.now().astimezone()
    investigation.confirmed_by = payload.confirmed_by
    investigation.confirmed_at = datetime.now().astimezone()
    db.commit()
    db.refresh(investigation)
    return investigation


class DifferencesPayload(BaseModel):
    differences: dict


@router.post("/detections/analyze")
def analyze_differences(payload: DifferencesPayload) -> dict:
    events = differences_to_events(payload.differences)
    return {"event_count": len(events), "events": events}
