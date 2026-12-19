from __future__ import annotations

import re
from pathlib import Path

from scoutkeep.web.i18n import DE, pick_lang, translator

TEMPLATES = Path(__file__).parents[1] / "src" / "scoutkeep" / "web" / "templates"


def test_every_template_text_has_german():
    pattern = re.compile(r"""\bt\(\s*(["'])(.+?)\1""")
    texts = {m.group(2) for f in TEMPLATES.glob("*.html") for m in pattern.finditer(f.read_text())}
    assert texts, "no texts found, pattern broken?"
    assert sorted(texts - DE.keys()) == []


def test_pick_lang():
    assert pick_lang(None) == "en"
    assert pick_lang("de-AT,en;q=0.5") == "de"
    assert pick_lang("fr,en;q=0.5") == "en"
    assert pick_lang("de", wanted="en") == "en"
    assert pick_lang("de", wanted="xx") == "de"


def test_translator_formats():
    assert translator("de")("last seen {t}", t="x") == "zuletzt gesehen x"
    assert translator("en")("Scanner") == "Scanner"
