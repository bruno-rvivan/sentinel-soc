from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.models.security_event import SecurityEvent


def list_alerts(
    db: Session,
    skip: int = 0,
    limit: int = 100,
    severity: str | None = None,
    hours: int | None = None,
):
    query = db.query(SecurityEvent).filter(
        SecurityEvent.severity.in_(["medium", "high", "critical"])
    )
    query = query.order_by(SecurityEvent.observed_at.desc())
    if severity is not None:
        query = query.filter(SecurityEvent.severity == severity)
    if hours is not None:
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=hours)
        query = query.filter(SecurityEvent.observed_at >= cutoff)
    return query.offset(skip).limit(limit).all()


def get_event_details(db: Session, event_id: str):
    return db.query(SecurityEvent).filter(SecurityEvent.id == event_id).first()


def list_events(
    db: Session,
    skip: int = 0,
    limit: int = 100,
    severity: str | None = None,
    event_type: str | None = None,
    hours: int | None = None,
):
    query = db.query(SecurityEvent).order_by(SecurityEvent.observed_at.desc())
    if severity is not None:
        query = query.filter(SecurityEvent.severity == severity)
    if event_type is not None:
        query = query.filter(SecurityEvent.event_type == event_type)
    if hours is not None:
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=hours)
        query = query.filter(SecurityEvent.observed_at >= cutoff)
    return query.offset(skip).limit(limit).all()


def search_processes(
    db: Session,
    query_str: str,
    skip: int = 0,
    limit: int = 100,
    name: str | None = None,
    pid: int | None = None,
):
    events = db.query(SecurityEvent).order_by(SecurityEvent.observed_at.desc()).all()
    needle = query_str.lower()
    matches = []
    for event in events:
        details = event.details if isinstance(event.details, dict) else {}
        process_name = str(details.get("name") or "")
        executable = str(details.get("executable") or "")
        process_pid = details.get("pid")
        if name is not None and process_name != name:
            continue
        if pid is not None and process_pid != pid:
            continue
        if needle in process_name.lower() or needle in executable.lower():
            matches.append(event)
            if len(matches) >= skip + limit:
                break
    return matches[skip:skip + limit]


def summarize_activity(db: Session, hours: int = 24):
    since_time = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=hours)
    total_events = db.query(SecurityEvent).filter(
        SecurityEvent.observed_at >= since_time
    ).count()
    total_alerts = db.query(SecurityEvent).filter(
        SecurityEvent.observed_at >= since_time,
        SecurityEvent.severity.in_(["medium", "high", "critical"]),
    ).count()
    return {
        "total_events": total_events,
        "total_alerts": total_alerts,
        "since": since_time.isoformat(),
    }


def get_current_snapshot(db: Session):
    event = db.query(SecurityEvent).filter(
        SecurityEvent.source.in_(["process_snapshot", "network_snapshot"])
    ).order_by(SecurityEvent.observed_at.desc()).first()
    if event is None:
        return None
    return {
        "timestamp": event.observed_at.isoformat(),
        "event_type": event.event_type,
        "details": event.details,
    }
