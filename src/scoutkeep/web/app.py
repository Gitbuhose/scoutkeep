"""The web UI and its JSON endpoints."""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import select

from .. import __version__, db
from ..models import WorkerHeartbeat
from .i18n import pick_lang, translator

HERE = Path(__file__).parent
templates = Jinja2Templates(directory=HERE / "templates")

# The worker beats every 15 s; after this long without a beat it counts as not running.
WORKER_STALE = timedelta(seconds=60)


def worker_status() -> dict:
    with db.session() as s:
        row = s.scalars(select(WorkerHeartbeat).where(WorkerHeartbeat.name == "scanner")).first()
    if row is None:
        return {"running": False, "seen_at": None, "version": None}
    now = datetime.now(UTC).replace(tzinfo=None)
    return {"running": now - row.seen_at < WORKER_STALE, "seen_at": row.seen_at, "version": row.version}


def create_app(migrate: bool = True) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if migrate:
            db.migrate()
        yield

    app = FastAPI(title="ScoutKeep", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    def render(request: Request, name: str, **ctx: object) -> HTMLResponse:
        lang = pick_lang(
            request.headers.get("accept-language"),
            request.query_params.get("lang") or request.cookies.get("lang"),
        )
        resp = templates.TemplateResponse(
            request, name, {"t": translator(lang), "lang": lang, "version": __version__, **ctx}
        )
        if request.query_params.get("lang") == lang:
            resp.set_cookie("lang", lang, max_age=365 * 86400, samesite="lax")
        return resp

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        return render(request, "index.html", worker=worker_status())

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        w = worker_status()
        return JSONResponse({"status": "ok", "version": __version__, "worker_running": w["running"]})

    return app
