from functools import lru_cache
from pydantic import BaseSettings, Field


class Settings(BaseSettings):
    app_name: str = Field(default="API Abuse Detection Service")
    environment: str = Field(default="development")
    database_url: str = Field(default="sqlite:///./data.db")
    rate_limit_threshold: int = Field(default=120)
    rate_limit_window_seconds: int = Field(default=60)
    restricted_endpoints: list[str] = Field(default_factory=lambda: ["/admin", "/internal", "/config", "/debug"])
    restricted_endpoint_threshold: int = Field(default=5)
    credential_stuffing_threshold: int = Field(default=10)
    payload_size_threshold: int = Field(default=1_000_000)

    class Config:
        env_file = ".env"
        case_sensitive = False


@lru_cache()
def get_settings() -> Settings:
    return Settings()
