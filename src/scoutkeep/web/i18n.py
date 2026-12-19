"""Texts of the web UI: English is the base text, German the translation.

Templates and code call t() with the English text; a text without a German entry stays English.
tests/test_i18n.py checks that every text used in the templates has a German entry.
"""

from __future__ import annotations

LANGS = ("en", "de")

DE = {
    "Dashboard": "Dashboard",
    "Newly discovered": "Neu entdeckt",
    "Settings": "Einstellungen",
    "No services yet.": "Noch keine Dienste.",
    "Once the first scan has run, the services it finds show up under Newly discovered.": (
        "Nach dem ersten Scan erscheinen die gefundenen Dienste unter Neu entdeckt."
    ),
    "Scanner": "Scanner",
    "running": "läuft",
    "not running": "läuft nicht",
    "never seen": "noch nie gesehen",
    "last seen {t}": "zuletzt gesehen {t}",
    "Comes with a later version.": "Kommt mit einer späteren Version.",
}


def pick_lang(accept_language: str | None, wanted: str | None = None) -> str:
    """The language from ?lang= or the cookie if valid, otherwise the first match in Accept-Language."""
    if wanted in LANGS:
        return wanted
    for part in (accept_language or "").split(","):
        code = part.split(";")[0].strip().lower()[:2]
        if code in LANGS:
            return code
    return "en"


def translator(lang: str):
    def t(text: str, **kw: object) -> str:
        out = DE.get(text, text) if lang == "de" else text
        return out.format(**kw) if kw else out

    return t
