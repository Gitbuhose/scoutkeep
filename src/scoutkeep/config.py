"""Settings from environment variables (prefix SCOUTKEEP_), alternatively from a config file.

The config file is SCOUTKEEP_CONFIG, by default /etc/scoutkeep/config.env (the LXC install); it is
skipped when missing. Environment variables win over the file. Docker passes the variables from
compose.yaml. The app itself knows nothing about either way of running.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_CONFIG = "/etc/scoutkeep/config.env"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SCOUTKEEP_", extra="ignore")

    # Database, icons and fingerprint cache live here (a volume in Docker).
    data_dir: Path = Path("/var/lib/scoutkeep")
    # Empty: SQLite file in data_dir. MySQL: mysql+pymysql://user:password@host/scoutkeep
    database_url: str = ""

    web_host: str = "0.0.0.0"
    web_port: int = 8080

    # Full range scan and the more frequent status check of known services, in seconds.
    scan_interval: int = 3600
    status_interval: int = 60

    log_level: str = "INFO"

    @field_validator("log_level")
    @classmethod
    def _upper(cls, v: str) -> str:
        return v.strip().upper()

    @property
    def db_url(self) -> str:
        return self.database_url or f"sqlite:///{self.data_dir / 'scoutkeep.db'}"


@lru_cache
def get_settings() -> Settings:
    path = os.environ.get("SCOUTKEEP_CONFIG", DEFAULT_CONFIG)
    return Settings(_env_file=path if os.access(path, os.R_OK) else None)
