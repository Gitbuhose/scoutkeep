"""Guards in front of the app: the size of a request, the host name it asks for, and the security
headers of every answer.

Plain ASGI middleware, not routes: a request that is refused here is answered before its body is read,
whoever sent it.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import time
from collections.abc import Awaitable, Callable

from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

log = logging.getLogger(__name__)

# Enough for every form and for the order of the tiles; only the backup file may be larger.
MAX_BODY = 1024 * 1024

# Names nobody can register on the internet: ScoutKeep answers under them without being told.
LOCAL_SUFFIXES = (".local", ".lan", ".internal", ".home.arpa", ".localhost")

ORIGIN = re.compile(r"https?://[A-Za-z0-9.*\-]+(:[0-9*]+)?")


def parse_origins(text: str) -> tuple[str, ...]:
    """SCOUTKEEP_FRAME_ANCESTORS: the pages that may show ScoutKeep in a frame, as http(s)://name[:port],
    separated by commas or spaces. What is spelled otherwise is left out (and named in the log)."""
    found = []
    for origin in text.replace(",", " ").split():
        origin = origin.rstrip("/")
        if ORIGIN.fullmatch(origin):
            found.append(origin)
        else:
            log.warning("SCOUTKEEP_FRAME_ANCESTORS: %r is not http(s)://name[:port], left out", origin[:100])
    return tuple(found)


def security_headers(frame_ancestors: tuple[str, ...] = ()) -> dict[str, str]:
    """Scripts only from our own files (none inline); nothing may put the UI into a frame, except the
    pages named in the settings."""
    frames = " ".join(("'self'", *frame_ancestors)) if frame_ancestors else "'none'"
    headers = {
        "content-security-policy": (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            f"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors {frames}"
        ),
        "x-content-type-options": "nosniff",
        "referrer-policy": "same-origin",
    }
    if not frame_ancestors:  # the older header knows only all or nothing
        headers["x-frame-options"] = "DENY"
    return headers


class BodyLimit:
    """Refuses requests whose body is larger than allowed: at once if they say so (Content-Length),
    otherwise as soon as more has arrived. limit_for(scope) gives the limit of a request in bytes,
    or an answer to send instead of reading anything."""

    def __init__(self, app: ASGIApp, limit_for: Callable[[Scope], Awaitable[int | Response]]):
        self.app, self.limit_for = app, limit_for

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = await self.limit_for(scope)
        if isinstance(limit, Response):
            return await limit(scope, receive, send)
        declared = Headers(scope=scope).get("content-length")
        if declared is not None:
            if not (declared.isascii() and declared.isdigit()):
                return await PlainTextResponse("bad Content-Length", 400)(scope, receive, send)
            if int(declared) > limit:
                return await PlainTextResponse("request too large", 413)(scope, receive, send)
        seen, over, started, replaced = 0, False, False, False

        async def limited() -> Message:
            nonlocal seen, over
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit:  # a body sent in chunks, without Content-Length
                    if started:  # too late for an answer (a stream is running): as if the client left
                        return {"type": "http.disconnect"}
                    over = True
                    raise HTTPException(413, "request too large")
            return message

        async def answer(message: Message) -> None:
            # Whatever the app makes of the error above (inside other middleware it arrives as a
            # group of errors and would become a 400), the answer to such a request is a 413.
            nonlocal started, replaced
            if replaced:
                return
            if over and not started:
                if message["type"] == "http.response.start":
                    replaced = True
                    await PlainTextResponse("request too large", 413)(scope, receive, send)
                return
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited, answer)
        except Exception:
            if not over or started or replaced:
                raise
            await answer({"type": "http.response.start"})  # nobody turned the error into an answer


def host_name(header: str) -> str:
    """The name in a Host header: without the port, lower case, an IPv6 address without brackets."""
    host = header.strip().lower()
    if host.startswith("["):
        return host[1:].split("]", 1)[0]
    return host.rsplit(":", 1)[0].rstrip(".") if ":" in host else host.rstrip(".")


def host_allowed(header: str, allowed: frozenset[str]) -> bool:
    """Whether ScoutKeep answers under this Host header. Always under an IP address and under names
    that cannot be registered on the internet (one word, .local, .lan ...); under any other name only
    if it is listed. That keeps a foreign web page from reading the dashboard through a name of its
    own that points to our address (DNS rebinding)."""
    if "*" in allowed:
        return True
    host = host_name(header)
    if not host or host in allowed or any(host.endswith(a) for a in allowed if a.startswith(".")):
        return True  # no Host header at all: not a browser
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return "." not in host or host.endswith(LOCAL_SUFFIXES)


def parse_hosts(text: str) -> frozenset[str]:
    """SCOUTKEEP_ALLOWED_HOSTS: names separated by commas or spaces; .example.com means every name under
    example.com, * every name. A whole address (https://name/) and *.example.com are understood too."""
    hosts = set()
    for h in text.replace(",", " ").split():
        if h != "*":
            h = h.split("://", 1)[-1].split("/", 1)[0]
            h = host_name(h[1:] if h.startswith("*.") else h)
        if h:
            hosts.add(h)
    return frozenset(hosts)


class HostCheck:
    def __init__(self, app: ASGIApp, allowed: frozenset[str]):
        self.app, self.allowed = app, allowed
        self.logged: set[str] = set()
        self.logged_since = time.monotonic()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            header = Headers(scope=scope).get("host", "")
            if not host_allowed(header, self.allowed):
                name = "".join(c for c in host_name(header)[:100] if c.isprintable())
                if time.monotonic() - self.logged_since > 3600:
                    self.logged, self.logged_since = set(), time.monotonic()
                if name not in self.logged and len(self.logged) < 20:  # once per name and hour, 20 at most
                    self.logged.add(name)
                    log.warning(
                        "a request for the host name %r was refused; if that is your own name for "
                        "ScoutKeep, add it to SCOUTKEEP_ALLOWED_HOSTS",
                        name,
                    )
                # In both languages and not through i18n.py: this is no page of the UI, and whoever
                # reads it has not chosen a language yet.
                text = (
                    f'ScoutKeep does not answer under the name "{name}".\n'
                    "If this is your own address for ScoutKeep, add the name to SCOUTKEEP_ALLOWED_HOSTS "
                    "(see the README, Settings) and restart ScoutKeep.\n\n"
                    f'ScoutKeep antwortet nicht unter dem Namen "{name}".\n'
                    "Ist das deine eigene Adresse für ScoutKeep, trage den Namen in SCOUTKEEP_ALLOWED_HOSTS "
                    "ein (siehe README, Einstellungen) und starte ScoutKeep neu.\n"
                )
                return await PlainTextResponse(text, 400)(scope, receive, send)
        await self.app(scope, receive, send)


class SecurityHeaders:
    """Adds the security headers to every answer that does not set them itself (the icons bring their
    own stricter Content-Security-Policy)."""

    def __init__(self, app: ASGIApp, frame_ancestors: tuple[str, ...] = ()):
        self.app, self.headers = app, security_headers(frame_ancestors)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in self.headers.items():
                    if name not in headers:
                        headers[name] = value
            await send(message)

        await self.app(scope, receive, with_headers)
