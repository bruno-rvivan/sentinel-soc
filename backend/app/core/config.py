from pathlib import Path

from pydantic import field_validator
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

    groq_api_key: str | None = None
    groq_model: str = "openai/gpt-oss-120b"
    groq_temperature: float = 0.2
    groq_max_tokens: int = 1024

    process_limit: int = 100
    connection_limit: int = 200
    monitoring_interval: int = 30  # segundos

    detection_allowlist: list[str] = []  # caminhos de executáveis confiáveis
    event_dedup_window_seconds: int = 300

    @field_validator("database_url", mode="before")
    @classmethod
    def resolve_relative_sqlite_url(cls, value):
        if isinstance(value, str) and value.startswith("sqlite:///"):
            database = value.removeprefix("sqlite:///")
            if database not in (":memory:", ""):
                path = Path(database).expanduser()
                if not path.is_absolute():
                    path = (BACKEND_DIR / path).resolve()
                return f"sqlite:///{path.as_posix()}"
        return value

settings = Settings()
