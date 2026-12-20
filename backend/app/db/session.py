from collections.abc import Generator

from sqlalchemy.orm import Session

from app.db.database import SessionLocal


def get_db() -> Generator[Session, None, None]:
    """Provide one short-lived database session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
