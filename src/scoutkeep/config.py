"""Settings from environment variables (prefix SCOUTKEEP_), alternatively from a config file.

The config file is SCOUTKEEP_CONFIG, by default /etc/scoutkeep/config.env (the LXC install); it is
skipped when missing. Environment variables win over the file. Docker passes the variables from
compose.yaml. The app itself knows nothing about either way of running.
"""

from __future__ import annotations

import logging
import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

log = logging.getLogger(__name__)

THEMES = ("warm", "leitstand")
DEFAULT_CONFIG = "/etc/scoutkeep/config.env"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SCOUTKEEP_", extra="ignore")

    # Database, icons and fingerprint cache live here (a volume in Docker).
    data_dir: Path = Path("/var/lib/scoutkeep")
    # Empty: SQLite file in data_dir. MySQL: mysql+pymysql://user:password@host/scoutkeep
    database_url: str = ""

    web_host: str = "0.0.0.0"
    web_port: int = 8080

    # Address(es) of a reverse proxy, comma separated: only from there are X-Forwarded-For and
    # X-Forwarded-Proto believed (client address for the login throttle, https for the login cookie).
    trusted_proxies: str = "127.0.0.1"
    # Host names under which the UI is opened, separated by commas, e.g. scout.example.com;
    # .example.com means every name under it, * turns the check off. Not needed for IP addresses and
    # for names that exist only locally (one word, .local, .lan, .internal, .home.arpa).
    allowed_hosts: str = ""
    # Pages that may show ScoutKeep in a frame, e.g. https://home.example.com (several separated by
    # commas). Empty: none.
    frame_ancestors: str = ""

    # Full range scan and the more frequent status check of known services, in seconds.
    scan_interval: int = 3600
    status_interval: int = 60

    # Dashboard readable without login (ScoutKeep runs internally). Everything else needs the admin.
    public_dashboard: bool = True
    # Look of the UI for browsers that have not chosen one under Settings.
    theme: Literal["warm", "leitstand"] = "warm"
    # Time zone for times in the UI, e.g. Europe/Berlin. Empty: the system's (in Docker: UTC).
    timezone: str = ""
    # Where library icons come from: the homarr-labs/dashboard-icons collection, <icon_url>/svg/<slug>.svg
    # or else <icon_url>/png/<slug>.png. The web process fetches each icon once and keeps it in
    # data_dir/icons. Empty turns library icons off (favicon or letter instead).
    icon_url: str = "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons"

    log_level: str = "INFO"

    @field_validator("log_level")
    @classmethod
    def _upper(cls, v: str) -> str:
        return v.strip().upper()

    @field_validator("theme", mode="before")
    @classmethod
    def _theme(cls, v: object) -> object:
        v = v.strip().lower() if isinstance(v, str) else v
        if v and v not in THEMES:  # a typo in the look must not stop the scanner
            log.warning("SCOUTKEEP_THEME=%s is not known (%s), using warm", v, ", ".join(THEMES))
        return v if v in THEMES else "warm"

    @property
    def db_url(self) -> str:
        return self.database_url or f"sqlite:///{self.data_dir / 'scoutkeep.db'}"


@lru_cache
def get_settings() -> Settings:
    path = os.environ.get("SCOUTKEEP_CONFIG", DEFAULT_CONFIG)
    return Settings(_env_file=path if os.access(path, os.R_OK) else None)
