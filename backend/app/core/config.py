from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DATABASE_PATH = BACKEND_DIR / "data" / "sentinel.db"


class Settings(BaseSettings):
    app_name: str = "Sentinel"
    app_version: str = "0.2.0"
    debug: bool = False
    database_url: str = f"sqlite:///{DEFAULT_DATABASE_PATH.as_posix()}"

    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR.parent / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    process_limit: int = 100
    connection_limit: int = 200
    monitoring_interval: int = 30  # segundos

    argp_process_limit: int = 30
    argp_connection_limit: int = 200

settings = Settings()
