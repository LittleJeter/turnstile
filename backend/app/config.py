from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TURNSTILE_", env_file=".env", extra="ignore")

    app_name: str = "Turnstile"
    env: str = "development"
    database_url: str = f"sqlite:///{BACKEND_DIR / 'turnstile.db'}"
    seed_on_startup: bool = True
    max_upload_mb: int = 5
    correlation_window_minutes: int = 60
    cors_origins: str = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:8000"
    rules_dir: Path = BACKEND_DIR / "detections" / "rules"
    rule_tests_dir: Path = BACKEND_DIR / "detections" / "tests"
    require_auth: bool = False
    api_keys_json: str = ""
    rate_limit_per_minute: int = 120

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()
