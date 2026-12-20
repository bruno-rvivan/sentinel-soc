from sqlalchemy import create_engine

from app.core.config import settings

from sqlalchemy import URL

database_url = URL.create(
    drivername="postgresql+psycopg",
    username=settings.postgres_user,
    password=settings.postgres_password,
    host="127.0.0.1",
    port=5433,
    database=settings.postgres_db,
)

engine = create_engine(database_url, echo=settings.debug, future=True)