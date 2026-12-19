# Build from the repository root: docker build -f deploy/docker/Dockerfile .
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    SCOUTKEEP_DATA_DIR=/var/lib/scoutkeep

RUN groupadd --system --gid 10001 scoutkeep \
 && useradd --system --uid 10001 --gid scoutkeep --home-dir /nonexistent --shell /usr/sbin/nologin scoutkeep \
 && install -d -o scoutkeep -g scoutkeep /var/lib/scoutkeep

WORKDIR /opt/scoutkeep
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
ARG EXTRAS=mysql
RUN pip install --no-cache-dir ".[${EXTRAS}]"

USER scoutkeep
VOLUME /var/lib/scoutkeep
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('SCOUTKEEP_WEB_PORT', '8080'), timeout=4)"
CMD ["scoutkeep-web"]
