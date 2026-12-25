"""Entry point of the scoutkeep-web process."""

from __future__ import annotations

import logging

import uvicorn

from ..config import get_settings


def main() -> None:
    s = get_settings()
    logging.basicConfig(level=s.log_level, format="%(levelname)s %(name)s: %(message)s")
    uvicorn.run(
        "scoutkeep.web.app:create_app",
        factory=True,
        host=s.web_host,
        port=s.web_port,
        log_level=s.log_level.lower(),
        proxy_headers=True,
        forwarded_allow_ips=s.trusted_proxies,
        timeout_graceful_shutdown=5,  # open event streams would otherwise hold up a restart
    )


if __name__ == "__main__":
    main()
