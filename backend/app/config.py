from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AEGISID_", env_file=".env", extra="ignore")

    app_name: str = "AegisID Cloud ITDR"
    database_url: str = "sqlite:///./aegisid.db"
    seed_on_startup: bool = True
    max_upload_mb: int = 10
    correlation_window_minutes: int = 60
    cors_origins: str = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173"
    rules_dir: Path = Path(__file__).resolve().parent.parent / "detections" / "rules"
    rule_tests_dir: Path = Path(__file__).resolve().parent.parent / "detections" / "tests"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()
