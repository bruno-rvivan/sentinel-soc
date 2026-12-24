from fastapi import APIRouter, Query

from app.core.config import settings
from app.monitoring.system import collect_system_snapshot


router = APIRouter(prefix="/system", tags=["System monitoring"])


@router.get("/snapshot")
def system_snapshot(
    process_limit: int = Query(default=settings.process_limit, ge=1, le=500),
    connection_limit: int = Query(default=settings.connection_limit, ge=1, le=1000),
) -> dict:
    """Read-only snapshot of processes and network connections."""
    return collect_system_snapshot(process_limit, connection_limit)
