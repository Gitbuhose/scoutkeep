from __future__ import annotations

import re
from pathlib import Path

from scoutkeep.web.i18n import DE, pick_lang, translator

WEB = Path(__file__).parents[1] / "src" / "scoutkeep" / "web"


def test_every_template_text_has_german():
    """Every t("...") in the templates and in the web code (toasts, errors, times)."""
    pattern = re.compile(r"""\bt\(\s*(["'])(.+?)\1""")
    files = [*(WEB / "templates").glob("*.html"), *WEB.glob("*.py")]
    texts = {m.group(2) for f in files for m in pattern.finditer(f.read_text())}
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


def test_scanner_messages_shown_in_the_ui_have_german():
    src = (WEB.parent / "scanner" / "targets.py").read_text()
    texts = set(re.findall(r'RangeError\(\s*"(.+?)"', src))
    assert texts, "no texts found, pattern broken?"
    assert sorted(texts - DE.keys()) == []


def test_reasons_of_a_failed_scan_have_german():
    """The history shows them (scans.html)."""
    src = (WEB.parent / "discovery.py").read_text()
    texts = set(re.findall(r'NoRange\(\s*"(.+?)"', src)) | set(
        re.findall(r'"failed", utcnow\(\), "(.+?)"', src)
    )
    assert len(texts) == 3, "pattern broken?"
    assert sorted(texts - DE.keys()) == []
