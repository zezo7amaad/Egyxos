from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Egyxos"
    app_subtitle: str = "AI-Assisted Web Reconnaissance and Vulnerability Assessment Platform"
    app_version: str = "2.0.0"
    database_url: str = "sqlite:///./egyxos.db"
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-2.5-flash"
    ollama_url: str | None = None
    ollama_model: str = "llama3.2"
    shodan_api_key: str | None = None
    lab_mode: bool = True
    demo_mode: bool = True
    default_rate_limit_rps: float = 5.0
    request_timeout_seconds: float = 10.0
    reports_dir: str = "reports"

    model_config = SettingsConfigDict(env_file=".env", env_prefix="", extra="ignore")


@lru_cache
def get_settings() -> Settings:
    return Settings()
