"""Formatting for the UI: local times, relative times, numbers, initials, category colours."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, tzinfo
from functools import lru_cache
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ..config import get_settings
from .i18n import translator

# Category colours (text/icon colour, light tint), in the order categories are created.
PALETTE = [
    ("#c2410c", "#ffe4d4"),
    ("#0f766e", "#d5f3ee"),
    ("#be185d", "#fce1ee"),
    ("#1d4ed8", "#dde7ff"),
    ("#6d28d9", "#ebe1ff"),
    ("#a16207", "#fdf0c8"),
    ("#0e7490", "#d4f1f7"),
    ("#4d7c0f", "#e6f4d0"),
]
GREY = ("#6b7280", "#eceaf1")

DAYS = {
    "en": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"],
    "de": ["Montag", "Dienstag", "Mittwoch", "Donnerstag", "Freitag", "Samstag", "Sonntag"],
}
MONTHS = {
    "en": [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ],
    "de": [
        "Januar",
        "Februar",
        "März",
        "April",
        "Mai",
        "Juni",
        "Juli",
        "August",
        "September",
        "Oktober",
        "November",
        "Dezember",
    ],
}


@lru_cache
def _zone(name: str) -> tzinfo | None:
    if not name:
        return None
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return None


def local(dt: datetime | None) -> datetime | None:
    """Naive UTC from the database -> aware local time (SCOUTKEEP_TIMEZONE or the system's)."""
    if dt is None:
        return None
    aware = dt.replace(tzinfo=UTC)
    zone = _zone(get_settings().timezone)
    return aware.astimezone(zone) if zone else aware.astimezone()


def now_local() -> datetime:
    return local(datetime.now(UTC).replace(tzinfo=None))


def color(index: int | None) -> tuple[str, str]:
    return GREY if index is None else PALETTE[index % len(PALETTE)]


def initials(name: str) -> str:
    words = [w for w in name.replace("-", " ").replace("_", " ").split() if w[:1].isalnum()]
    if len(words) >= 2:
        return (words[0][0] + words[1][0]).upper()
    word = words[0] if words else (name or "?")
    return word[:2].upper()


class Fmt:
    """Bound to one language; available in templates as f."""

    def __init__(self, lang: str):
        self.lang = lang
        self.t = translator(lang)

    def num(self, x: float | int, digits: int = 0) -> str:
        s = f"{x:,.{digits}f}"
        if self.lang == "de":
            s = s.replace(",", "\0").replace(".", ",").replace("\0", ".")
        return s

    def time(self, dt: datetime | None) -> str:
        loc = local(dt)
        return loc.strftime("%H:%M") if loc else ""

    def date_line(self) -> str:
        n = now_local()
        day, month = DAYS[self.lang][n.weekday()], MONTHS[self.lang][n.month - 1]
        return f"{day}, {n.day}. {month}" if self.lang == "de" else f"{day}, {n.day} {month}"

    def greeting(self) -> str:
        h = now_local().hour
        if h < 11:
            return self.t("Good morning!")
        if h < 18:
            return self.t("Good day!")
        return self.t("Good evening!")

    def when(self, dt: datetime | None) -> str:
        """today 13:18, yesterday 23:18, 3 Dec 13:18."""
        loc = local(dt)
        if loc is None:
            return "–"
        today = now_local().date()
        hm = loc.strftime("%H:%M")
        if loc.date() == today:
            return self.t("today {time}", time=hm)
        if loc.date() == today - timedelta(days=1):
            return self.t("yesterday {time}", time=hm)
        month = MONTHS[self.lang][loc.month - 1][:3]
        return f"{loc.day}. {month} {hm}" if self.lang == "de" else f"{loc.day} {month} {hm}"

    def ago(self, dt: datetime | None) -> str:
        """for 5 minutes / for 3 days (German: seit 5 Minuten / seit 3 Tagen)."""
        if dt is None:
            return ""
        secs = (datetime.now(UTC).replace(tzinfo=None) - dt).total_seconds()
        if secs < 3600:
            n = max(1, int(secs // 60))
            return self.t("for {n} minute", n=n) if n == 1 else self.t("for {n} minutes", n=n)
        if secs < 86400:
            n = int(secs // 3600)
            return self.t("for {n} hour", n=n) if n == 1 else self.t("for {n} hours", n=n)
        n = int(secs // 86400)
        return self.t("for {n} day", n=n) if n == 1 else self.t("for {n} days", n=n)

    def seconds(self, start: datetime | None, end: datetime | None) -> str:
        if not start or not end:
            return "–"
        s = (end - start).total_seconds()
        return f"{self.num(s, 1)} s" if s < 120 else f"{self.num(s / 60, 1)} min"
