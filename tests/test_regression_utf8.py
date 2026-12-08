"""Regression: on Windows the portal crashed with
    UnicodeDecodeError: 'charmap' codec can't decode byte 0x9d
because templates/index.html (UTF-8, contains e.g. '—' and the shield emoji) was read with the platform default
encoding (cp1252). These tests pin the fix and guard against the pattern coming back anywhere in the code."""
import ast
import locale
from pathlib import Path

import pytest

from conftest import ROOT

INDEX = ROOT / "portal" / "templates" / "index.html"


def test_index_contains_bytes_cp1252_cannot_decode():
    raw = INDEX.read_bytes()
    assert any(b > 0x7F for b in raw), "fixture must contain non-ASCII so the regression is meaningful"
    with pytest.raises(UnicodeDecodeError):
        raw.decode("cp1252")          # exactly the Windows failure
    raw.decode("utf-8")               # and the correct decode works


def test_portal_reads_template_as_utf8_even_if_platform_default_is_cp1252(monkeypatch, app_client):
    from socportal import main
    real = Path.read_text

    def cp1252_default(self, encoding=None, errors=None, newline=None):  # emulate Windows default
        return real(self, encoding=encoding or "cp1252", errors=errors)
    monkeypatch.setattr(Path, "read_text", cp1252_default)
    monkeypatch.setattr(locale, "getpreferredencoding", lambda *_: "cp1252")
    assert "Sentinel Core" in main.read_text_utf8(INDEX)
    r = app_client.get("/")
    assert r.status_code == 200 and "Sentinel Core" in r.text and "\u2014" in r.text


def _calls_without_encoding(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("read_text", "write_text"):
            if not any(k.arg == "encoding" for k in node.keywords):
                yield node.lineno, node.func.attr
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "open":
            if node.args and not (isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
                continue   # e.g. urllib opener.open(request): not file I/O
            mode = node.args[0].value if node.args else "r"
            if "b" not in mode and not any(k.arg == "encoding" for k in node.keywords):
                yield node.lineno, "open"


def test_no_text_io_without_explicit_encoding_in_application_code():
    offenders = []
    for d in ("portal", "playbooks", "risk-engine", "reports", "dashboards", "scripts"):
        for p in (ROOT / d).rglob("*.py"):
            offenders += [f"{p.relative_to(ROOT)}:{ln} {fn}" for ln, fn in _calls_without_encoding(p)]
    assert not offenders, "text I/O must pass encoding='utf-8': " + ", ".join(offenders)


def test_static_assets_are_utf8():
    for p in (ROOT / "portal").rglob("*"):
        if p.suffix in (".html", ".js", ".css"):
            p.read_bytes().decode("utf-8")
