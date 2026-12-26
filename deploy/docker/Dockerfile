# Build from the repository root: docker build -f deploy/docker/Dockerfile .
FROM python:3.13-slim

LABEL org.opencontainers.image.title="ScoutKeep" \
      org.opencontainers.image.source="https://github.com/Gitbuhose/scoutkeep" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    SCOUTKEEP_DATA_DIR=/var/lib/scoutkeep

RUN groupadd --system --gid 10001 scoutkeep \
 && useradd --system --uid 10001 --gid scoutkeep --home-dir /nonexistent --shell /usr/sbin/nologin scoutkeep \
 && install -d -o scoutkeep -g scoutkeep /var/lib/scoutkeep

WORKDIR /opt/scoutkeep
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY deploy/constraints.py ./deploy/
COPY src ./src
ARG EXTRAS=mysql
# the versions of uv.lock, the ones the tests ran with
RUN python deploy/constraints.py > /tmp/constraints.txt \
 && pip install --no-cache-dir --constraint /tmp/constraints.txt ".[${EXTRAS}]" \
 && rm /tmp/constraints.txt

USER scoutkeep
VOLUME /var/lib/scoutkeep
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('SCOUTKEEP_WEB_PORT', '8080'), timeout=4)"
CMD ["scoutkeep-web"]
