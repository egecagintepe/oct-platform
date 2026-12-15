"""Application configuration via environment variables (no hardcoded secrets)."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=".env", extra="ignore")

    env: str = "development"
    edition: str = "community"  # community | enterprise
    web_port: int = 18400
    api_port: int = 18401

    db_host: str = "postgres"
    db_port: int = 5432
    db_name: str = "sentinel"
    db_user: str = "sentinel_app"
    db_password: str = ""

    session_secret: str = ""
    bootstrap_admin_user: str = "admin"
    bootstrap_token: str = ""
    cookie_secure: bool = False
    cors_origins: str = "http://127.0.0.1:18400,http://localhost:18400"

    oidc_enabled: bool = False
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_redirect_uri: str = "http://127.0.0.1:18400/api/v1/auth/oidc/callback"

    egress_proxy: str = ""
    fetch_timeout_seconds: int = 45
    max_feed_bytes: int = 104_857_600  # 100 MiB

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "sentinel@example.local"

    @property
    def database_url(self) -> str:
        return (
            f"postgresql+psycopg://{self.db_user}:{self.db_password}"
            f"@{self.db_host}:{self.db_port}/{self.db_name}"
        )

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
