from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.monitoring.comparator import comparator

from app.core.config import settings
from app.db.session import get_db
from app.monitoring.detections import differences_to_events
from app.monitoring.persistence import persist_event_data

router = APIRouter(prefix="/comparator", tags=["Snapshot comparison"])


class ComparatorRequest(BaseModel):
    snapshot1: dict | None = None
    snapshot2: dict | None = None


@router.post("/compare")
def compare_snapshots(
    request: ComparatorRequest = ComparatorRequest(),
    process_limit: int | None = Query(default=None, ge=1),
    connection_limit: int | None = Query(default=None, ge=1),
    persist: bool = False,
    db: Session = Depends(get_db),
) -> dict:
    """Compare two snapshots of processes and network connections."""
    differences = comparator(
        request.snapshot1,
        request.snapshot2,
        process_limit,
        connection_limit,
    )
    if persist:
        for event_data in differences_to_events(differences):
            persist_event_data(db, event_data)
        db.commit()
    return differences