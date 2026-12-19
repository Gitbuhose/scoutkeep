"""tools/private.py: finding and replacing real values and private addresses."""

from __future__ import annotations

import importlib.util
import os
import subprocess
from pathlib import Path

import pytest

_path = Path(__file__).resolve().parents[1] / "tools" / "private.py"
_spec = importlib.util.spec_from_file_location("scoutkeep_private", _path)
private = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(private)


def ip(*parts: int) -> str:
    """Build private example addresses at run time, otherwise the hook refuses this file."""
    return ".".join(map(str, parts))


TABLE = {"nas.homenet": "192.0.2.24", "homenet": "example.com", "9876": "0001"}


def test_apply_replaces_whole_words_case_insensitive() -> None:
    red = private.Redactor(TABLE)
    assert red.apply("ping NAS.Homenet") == "ping 192.0.2.24"
    assert red.apply("wiki.homenet") == "wiki.example.com"


def test_short_values_do_not_match_inside_hashes() -> None:
    red = private.Redactor(TABLE)
    assert red.findings('hash = "sha256:f0739876ba5029"') == []
    assert red.findings('label "9876"') == ["real value for 0001"]


def test_private_ipv4_but_not_documentation_ranges() -> None:
    red = private.Redactor({})
    a, b, c = ip(10, 1, 2, 3), ip(172, 20, 0, 1), ip(192, 168, 1, 9)
    text = f"a {a} b {b} c {c} d 192.0.2.46 e 198.51.100.5 f 172.32.0.1 g 1.{a}"
    assert red.findings(text) == [f"private address {a}", f"private address {b}", f"private address {c}"]


def test_load_checks_mode_and_values(tmp_path: Path) -> None:
    f = tmp_path / "private.toml"
    f.write_text('[replace]\n"homenet" = "example.com"\n')
    os.chmod(f, 0o644)
    with pytest.raises(private.PrivateError, match="chmod 600"):
        private.load(str(f))
    os.chmod(f, 0o600)
    assert private.load(str(f)) == {"homenet": "example.com"}
    f.write_text('[replace]\n"abc" = "x"\n')
    with pytest.raises(private.PrivateError, match="shorter"):
        private.load(str(f))


def test_check_msg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(private, "DEFAULT_PATH", str(tmp_path / "missing.toml"))
    msg = tmp_path / "msg"
    msg.write_text("Docs\n")
    assert private.main(["check-msg", str(msg)]) == 0
    msg.write_text(
        f"Docs\n# ------------------------ >8 ------------------------\n-old {ip(192, 168, 0, 1)}\n"
    )
    assert private.main(["check-msg", str(msg)]) == 0  # git commit -v: the diff below is not the message
    msg.write_text(f"Docs\n# {ip(192, 168, 0, 1)}\n")
    assert private.main(["check-msg", str(msg)]) == 1  # with -m git keeps comment lines
    msg.write_text(f"NAS at {ip(192, 168, 7, 46)}\n")
    assert private.main(["check-msg", str(msg)]) == 1
    assert f"private address {ip(192, 168, 7, 46)}" in capsys.readouterr().err


def test_added_lines_with_binary_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A picture in the commit must not crash the hook; plain text inside it is still checked."""

    for var in [v for v in os.environ if v.startswith("GIT_")]:
        monkeypatch.delenv(var)  # inside a hook GIT_DIR would point at the real repository

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    (tmp_path / "pic.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\xff\xfe" + f"tEXt {ip(10, 1, 2, 3)}".encode())
    (tmp_path / "text.md").write_text(f"nothing found\n++ {ip(10, 9, 9, 9)}\n")
    git("add", "pic.png", "text.md")
    monkeypatch.chdir(tmp_path)
    lines = private.added_lines()
    assert "nothing found" in lines and "pic.png" in lines
    assert private.Redactor({}).findings(lines) == [
        f"private address {ip(10, 1, 2, 3)}",
        f"private address {ip(10, 9, 9, 9)}",  # a content line starting with ++ is checked too
    ]
