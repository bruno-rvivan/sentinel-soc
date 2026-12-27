from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy.orm import Session

from app.db.database import SessionLocal
from app.models.security_event import SecurityEvent


def _serialize_event(event: SecurityEvent) -> dict:
    return {
        "id": str(event.id),
        "event_type": event.event_type,
        "source": event.source,
        "title": event.title,
        "description": event.description,
        "severity": event.severity,
        "observed_at": event.observed_at.isoformat(),
        "details": event.details,
    }


def _cutoff(hours: int) -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=hours)


def list_alerts(
    skip: int = 0,
    limit: int = 100,
    severity: str | None = None,
    hours: int | None = 24,
):
    with SessionLocal() as db:
        query = db.query(SecurityEvent).filter(SecurityEvent.event_type == "alert")
        query = query.order_by(SecurityEvent.observed_at.desc())
        if severity is not None:
            query = query.filter(SecurityEvent.severity == severity)
        if hours is not None:
            query = query.filter(SecurityEvent.observed_at >= _cutoff(hours))
        events = query.offset(skip).limit(limit).all()
        return [_serialize_event(event) for event in events]


def get_event_details(event_id: str):
    try:
        parsed_id = UUID(str(event_id))
    except ValueError:
        return {"error": "Evento nao encontrado"}

    with SessionLocal() as db:
        event = db.query(SecurityEvent).filter(SecurityEvent.id == parsed_id).first()
        return _serialize_event(event) if event is not None else {"error": "Evento nao encontrado"}


def list_events(
    skip: int = 0,
    limit: int = 100,
    severity: str | None = None,
    event_type: str | None = None,
    hours: int | None = 24,
):
    with SessionLocal() as db:
        query = db.query(SecurityEvent).filter(SecurityEvent.event_type != "alert")
        query = query.order_by(SecurityEvent.observed_at.desc())
        if severity is not None:
            query = query.filter(SecurityEvent.severity == severity)
        if event_type is not None:
            query = query.filter(SecurityEvent.event_type == event_type)
        if hours is not None:
            query = query.filter(SecurityEvent.observed_at >= _cutoff(hours))
        events = query.offset(skip).limit(limit).all()
        return [_serialize_event(event) for event in events]


def search_processes(
    query_str: str,
    skip: int = 0,
    limit: int = 100,
    name: str | None = None,
    pid: int | None = None,
):
    needle = query_str.lower()
    with SessionLocal() as db:
        events = db.query(SecurityEvent).order_by(SecurityEvent.observed_at.desc()).all()
        matches = []
        related_pids = set()

        for event in events:
            details = event.details if isinstance(event.details, dict) else {}
            process_name = str(details.get("name") or "")
            executable = str(details.get("executable") or "")
            process_pid = details.get("pid")
            if name is not None and process_name != name:
                continue
            if pid is not None and process_pid != pid:
                continue
            if (
                needle in process_name.lower()
                or needle in executable.lower()
                or needle in str(process_pid).lower()
            ):
                matches.append(event)
                if process_pid is not None:
                    related_pids.add(str(process_pid))

        if not matches:
            return []

        matched_ids = {event.id for event in matches}
        for event in events:
            if event.id in matched_ids:
                continue
            details = event.details if isinstance(event.details, dict) else {}
            if str(details.get("pid")) in related_pids:
                matches.append(event)

        unique_matches = []
        seen_ids = set()
        for event in matches:
            if event.id not in seen_ids:
                seen_ids.add(event.id)
                unique_matches.append(event)
        return [
            _serialize_event(event)
            for event in unique_matches[skip:skip + limit]
        ]


def summarize_activity(hours: int = 24):
    since_time = _cutoff(hours)
    with SessionLocal() as db:
        alert_rows = db.query(SecurityEvent).filter(
            SecurityEvent.event_type == "alert",
            SecurityEvent.observed_at >= since_time,
        ).all()
        event_rows = db.query(SecurityEvent).filter(
            SecurityEvent.event_type != "alert",
            SecurityEvent.observed_at >= since_time,
        ).all()

        alerts_by_severity = {}
        for event in alert_rows:
            alerts_by_severity[event.severity] = alerts_by_severity.get(event.severity, 0) + 1

        events_by_type = {}
        for event in event_rows:
            events_by_type[event.event_type] = events_by_type.get(event.event_type, 0) + 1

        return {
            "alerts_by_severity": alerts_by_severity,
            "events_by_type": events_by_type,
            "since": since_time.isoformat(),
        }


def get_current_snapshot():
    with SessionLocal() as db:
        event = db.query(SecurityEvent).filter(
            SecurityEvent.source.in_(["process_snapshot", "network_snapshot"])
        ).order_by(SecurityEvent.observed_at.desc()).first()
        return _serialize_event(event) if event is not None else None


TOOLS = [
    list_alerts,
    get_event_details,
    list_events,
    search_processes,
    summarize_activity,
    get_current_snapshot,
]
