from fastapi import FastAPI

from app.api.health import router as health_router
from app.api.system import router as system_router
from app.api.comparator import router as comparator_router
from app.api.security import router as security_router
from app.core.config import settings

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    debug=settings.debug,
    description="Personal Linux security assistant. Initial monitoring endpoints are read-only.",
)
app.include_router(health_router)
app.include_router(system_router)
app.include_router(comparator_router)
app.include_router(security_router)
