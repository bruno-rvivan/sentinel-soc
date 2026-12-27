from datetime import datetime, timedelta, timezone

from sqlalchemy import and_
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.database import SessionLocal
from app.models.security_event import SecurityEvent
from app.monitoring.detections import differences_to_events


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def find_duplicate_event(db: Session, event_data: dict, window_seconds: int | None = None) -> SecurityEvent | None:
    window = window_seconds if window_seconds is not None else settings.event_dedup_window_seconds
    observed_at = _as_utc(event_data["observed_at"])

    candidates = db.query(SecurityEvent).filter(
        and_(
            SecurityEvent.event_type == event_data["event_type"],
            SecurityEvent.source == event_data["source"],
            SecurityEvent.title == event_data["title"],
        )
    ).all()

    cutoff = observed_at - timedelta(seconds=window)
    for candidate in candidates:
        candidate_time = _as_utc(candidate.observed_at)
        if candidate.details == event_data["details"] and cutoff <= candidate_time <= observed_at:
            return candidate
    return None


def persist_event_data(
    db: Session, event_data: dict, window_seconds: int | None = None
) -> tuple[bool, SecurityEvent | None]:
    existing = find_duplicate_event(db, event_data, window_seconds)
    if existing is not None:
        return False, existing
    event = SecurityEvent(**event_data)
    db.add(event)
    db.flush()
    return True, event


def persist_event_dicts(event_dicts: list[dict], window_seconds: int | None = None) -> tuple[int, int]:
    db = SessionLocal()
    try:
        inserted = 0
        deduplicated = 0
        for event_data in event_dicts:
            created, _event = persist_event_data(db, event_data, window_seconds)
            if created:
                inserted += 1
            else:
                deduplicated += 1
        db.commit()
        return inserted, deduplicated
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def persist_difference_events(differences: dict) -> tuple[int, int]:
    return persist_event_dicts(differences_to_events(differences))
