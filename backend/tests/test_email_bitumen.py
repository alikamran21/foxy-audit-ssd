"""The transactional emails in bitumen (2026-10-05), with a night (2026-10-06): what has to stay true of every one.

Rendered from `app.email_templates` (stdlib only) and read from the senders' source with `ast`, so this runs
without a database. The layout is the one shell every email goes through, and its components escape everything
they are given, so rendering each component once covers what any caller can put in a message.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from app import email_templates as et

APP = Path(__file__).resolve().parents[1] / "app"
DASHES = (chr(0x2014), chr(0x2013), "&mdash;", "&ndash;", "&#8212;", "&#8211;", "&#x2014;", "&#x2013;")
#: #586 · `alert_operators_once` lays out and sends the operator alerts, so the words handed to it are email copy too.
SINKS = {"layout", "heading", "paragraph", "muted", "code_block", "button", "callout", "info_rows", "send_email",
         "alert_operators_once"}


def _every_component() -> list[dict]:
    return [et.heading("A heading"), et.paragraph("A paragraph."), et.muted("A caption."), et.code_block("042917"),
            et.button("Choose a new password", "https://app.foxyaudit.tech/?reset_token=t"),
            *(et.callout("A callout.", tone) for tone in ("info", "ok", "warn", "bad")),
            et.info_rows([("When", "just now"), ("Device", "Chrome on Windows")]), et.divider()]


def _renders() -> list[tuple[str, str]]:
    out = []
    for surface in ("customer", "staff"):
        for variant in ("full", "compact"):
            out.append(et.layout(title="Every component", preheader="All of them at once.",
                                 blocks=_every_component(), cta={"label": "Open the dashboard",
                                                                 "url": "https://app.foxyaudit.tech/"},
                                 surface=surface, variant=variant))
    return out


# ── nothing is fetched when a message opens ──────────────────────────────────

def test_no_email_fetches_anything_when_it_opens():
    """An image fetched from our server on open is a tracking pixel, and this product sells privacy; a web font
    or a stylesheet fetched on open is the same signal. Every URL in a message is a link the reader chooses to
    follow (href), and the only image source that could ever appear is an inline attachment (cid:)."""
    for html, _text in _renders():
        low = html.lower()
        for tag in ("<img", "<link", "<script", "<iframe", "<object", "<embed", "<video", "<audio",
                    "<picture", "<source", "<svg", "@import", "@font-face", "url(", "srcset=", "background="):
            assert tag not in low, f"the email can fetch something on open: {tag}"
        for m in re.finditer(r"\bsrc\s*=\s*[\"']([^\"']*)", low):
            assert m.group(1).startswith("cid:"), f"an email source that is not an inline attachment: {m.group(1)}"
        for m in re.finditer(r"https?://", low):
            assert re.search(r'href="[^"]*$', low[:m.start()]), (
                f"a URL outside an href: {low[max(0, m.start() - 60):m.start() + 40]!r}")
    src = (APP / "email_templates.py").read_text(encoding="utf-8")
    assert "LOGO_URL" not in src and ".png" not in src, "a hosted logo is back in the email templates"


# ── no em or en dash in any email ─────────────────────────────────────────────

def _strings(node) -> list[tuple[int, str]]:
    return [(n.lineno, n.value) for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def _email_copy() -> list[tuple[str, int, str]]:
    """Every string that can reach an email: the arguments of each layout(), component and send_email() call in
    backend/app, followed back through the local names they use to the assignments that fill those names (a
    subject line, a body built a few lines up). Plus every string in email_templates.py but its docstrings."""
    found = []
    for path in sorted(APP.rglob("*.py")):
        rel = path.relative_to(APP.parent).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and (
                getattr(n.func, "attr", None) in SINKS or getattr(n.func, "id", None) in SINKS)]
            if not calls:
                continue
            nodes, names, seen = list(calls), set(), set()
            for c in calls:
                names |= {n.id for n in ast.walk(c) if isinstance(n, ast.Name)}
            grew = True
            while grew:
                grew = False
                for a in ast.walk(fn):
                    if id(a) in seen or not isinstance(a, (ast.Assign, ast.AnnAssign)):
                        continue
                    targets = a.targets if isinstance(a, ast.Assign) else [a.target]
                    if {t.id for t in targets if isinstance(t, ast.Name)} & names and a.value is not None:
                        seen.add(id(a))
                        nodes.append(a.value)
                        names |= {n.id for n in ast.walk(a.value) if isinstance(n, ast.Name)}
                        grew = True
            for node in nodes:
                found += [(rel, line, s) for line, s in _strings(node)]
    tmpl = ast.parse((APP / "email_templates.py").read_text(encoding="utf-8"))
    docs = {id(n.body[0].value) for n in ast.walk(tmpl)
            if isinstance(n, (ast.Module, ast.FunctionDef)) and n.body and isinstance(n.body[0], ast.Expr)}
    found += [("app/email_templates.py", n.lineno, n.value) for n in ast.walk(tmpl)
              if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs]
    return found


def test_the_copy_scan_reaches_the_email_senders():
    """The control: the scan finds the copy of emails it must see, from every kind of sender, so an empty scan
    cannot pass the test below."""
    copy = _email_copy()
    files = {f for f, _l, _s in copy}
    for f in ("app/mfa.py", "app/password_reset.py", "app/org_notifications.py", "app/user_notifications.py",
              "app/routers/auth_human.py", "app/routers/auth_staff.py", "app/routers/leads.py",
              "app/backup_check.py", "app/email_templates.py"):
        assert f in files, f"the scan no longer reaches {f}"
    text = " ".join(s for _f, _l, s in copy)
    for s in ("Reset your Foxy Audit password", "Use this one-time code", "This link expires in 1 hour",
              "Backup missed", "tamper-evident audit trails for AI"):
        assert s in text, f"the scan no longer sees {s!r}"


def test_no_email_says_anything_with_an_em_or_en_dash():
    """The owner's rule (2026-10-05, #476): no em or en dash where a person reads. Hyphens in words and between
    words stay. Rendered too, so the layout's own furniture is held to it."""
    hits = [f"{f}:{line}: {s[:80]!r}" for f, line, s in _email_copy() if any(d in s for d in DASHES)]
    assert not hits, "em or en dashes in email copy:\n" + "\n".join(hits)
    for html, text in _renders():
        for part in (html, text):
            assert not any(d in part for d in DASHES), "the rendered layout carries a dash"


# ── table layout, inline light styles, one block of night overrides ──────────

def _night_block(html: str) -> str:
    blocks = re.findall(r"<style>(.*?)</style>", html, re.S)
    assert len(blocks) == 1, f"{len(blocks)} style blocks; the email carries exactly one, its night"
    assert html.index("<style>") < html.index("</head>"), "the night block left the head"
    return blocks[0]


def test_the_layout_is_tables_and_inline_light_styles_with_one_night_block():
    """Tables and inline styles, as before; the light inline styles are the default every client starts from.
    The one <style> block holds overrides for the night and nothing else, each on an fx- class, and every class
    the HTML carries has its override: a class with no rule is a hook for a stylesheet that is not there."""
    for html, _text in _renders():
        assert "<table" in html
        for rule in ("display:grid", "display:flex", "display: grid", "display: flex"):
            assert rule not in html, f"{rule}: email clients drop it"
        css = _night_block(html)
        outside = re.sub(r"@media \(prefers-color-scheme:dark\)\{(?:[^{}]*\{[^{}]*\})*\}", "", css)
        outside = re.sub(r"\[data-og[sc][bc]\] \.fx-[a-z0-9]+\{[^{}]*\}", "", outside)
        outside = outside.replace(":root{color-scheme:light dark;supported-color-schemes:light dark;}", "")
        assert not outside, f"the style block holds more than the night: {outside[:120]!r}"
        used = set(re.findall(r'class="([^"]+)"', html))
        used = {c for group in used for c in group.split()}
        styled = set(re.findall(r"\.(fx-[a-z0-9]+)\{", css))
        assert used and all(c.startswith("fx-") for c in used), sorted(used)
        assert used <= styled, f"classes with no night rule: {sorted(used - styled)}"
        body = html[html.index("<body"):]
        for m in re.finditer(r'<(\w+)[^>]*class="[^"]*"[^>]*>', body):
            assert "style=" in m.group(0) or "bgcolor=" in m.group(0), (
                f"a classed element with no inline light style: {m.group(0)[:100]}")


def test_the_email_declares_light_and_dark():
    for html, _text in _renders():
        assert '<meta name="color-scheme" content="light dark">' in html
        assert '<meta name="supported-color-schemes" content="light dark">' in html


#: The homepage's night tokens (foxy-sale-page/index.html, #452) that the email's night may use, and the two
#: inks that stay the same at night (the fox, and the black that sits on it).
_NIGHT_ALLOWED = {"#0a0e2b", "#121a48", "#1c2a66", "#27387d", "#161d4a", "#27336f", "#243271", "#3e4c88",
                  "#6776b4", "#f5ead6", "#c7bfd6", "#f6ecc8", "#ff7a2e"}


def _night_rules(css: str, prefix: str = "") -> dict:
    """class -> {property: value} for the @media (prefers-color-scheme:dark) block, or the Outlook.com rules."""
    if prefix:
        body = css
        found = re.findall(re.escape(prefix) + r"\.(fx-[a-z0-9]+)\{([^{}]*)\}", body)
    else:
        m = re.search(r"@media \(prefers-color-scheme:dark\)\{((?:[^{}]*\{[^{}]*\})*)\}", css)
        assert m, "no prefers-color-scheme: dark block"
        found = re.findall(r"\.(fx-[a-z0-9]+)\{([^{}]*)\}", m.group(1))
    out = {}
    for cls, decls in found:
        for prop, val in re.findall(r"([a-z-]+):([^;!]+)!important;", decls):
            out.setdefault(cls, {})[prop] = val.strip().lower()
    return out


def _lum(hexc: str) -> float:
    def ch(v):
        s = v / 255
        return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4
    r, g, b = (ch(int(hexc[i:i + 2], 16)) for i in (1, 3, 5))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _ratio(a: str, b: str) -> float:
    hi, lo = sorted((_lum(a), _lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_the_night_is_the_homepages_palette_and_nothing_brown():
    """Every colour in the night overrides is one of the homepage's night tokens, or the fox. A warm brown
    (the owner's word for the old dark, 2026-10-06) cannot come back through here."""
    html, _text = _renders()[0]
    css = _night_block(html)
    values = set(re.findall(r"#[0-9a-fA-F]{6}", css))
    assert values, "the night block holds no colour"
    assert {v.lower() for v in values} <= _NIGHT_ALLOWED, sorted({v.lower() for v in values} - _NIGHT_ALLOWED)


def test_every_night_word_clears_aa_on_its_night_fill():
    """Measured pair by pair on what each class paints at night: the words on the card, the captions, the
    callouts on their own fills, the fox digits on the code cell, and the rules against the card."""
    html, _text = _renders()[0]
    for prefix in ("", "[data-ogsc] "):
        rules = _night_rules(_night_block(html))
        fg_rules = _night_rules(_night_block(html), prefix) if prefix else rules
        card = rules["fx-cell"]["background"]
        pairs = [(fg_rules["fx-ink"]["color"], card, "words on the card"),
                 (fg_rules["fx-ink2"]["color"], card, "captions on the card"),
                 (fg_rules["fx-callout"]["color"], rules["fx-callout"]["background"], "a note"),
                 (fg_rules["fx-warn"]["color"], rules["fx-warn"]["background"], "a warning"),
                 (fg_rules["fx-bad"]["color"], rules["fx-bad"]["background"], "a breach"),
                 (et.FOX, rules["fx-code"]["background"], "the code's fox digits")]
        for fg, bg, what in pairs:
            assert _ratio(fg, bg) >= 4.5, f"{prefix or '@media'} {what}: {fg} on {bg} is {_ratio(fg, bg):.2f}:1"
        assert _ratio(rules["fx-cell"]["border-color"], card) >= 3, "the night rules dissolve into the card"
    # Outlook.com's background rules match the @media block's, so the two clients get one night
    media, ogsb = _night_rules(_night_block(html)), _night_rules(_night_block(html), "[data-ogsb] ")
    assert {c: v["background"] for c, v in media.items() if "background" in v} == \
        {c: v["background"] for c, v in ogsb.items() if "background" in v}


def test_no_text_sits_on_a_fox_fill():
    """A client that darkens a message anyway lightens dark text and leaves the fox orange alone: ink on fox
    came out white on fox, 2.6:1, under Chrome's force-dark (measured 2026-10-05). So a fox cell holds a pointer
    at most, never words or a code."""
    for html, _text in _renders():
        for m in re.finditer(r'<td[^>]*background:' + et.FOX + r'[^>]*>(.*?)</td>', html, re.S):
            words = re.sub(r"<[^>]*>|&rarr;|&nbsp;", "", m.group(1)).strip()
            assert not words, f"text on a fox fill: {words!r}"


def test_the_tone_strip_is_eight_solid_cells_at_the_top_and_the_bottom():
    """The links page's dither strip as the flat colours its eight steps average to: cream to fox at the top,
    turned end for end at the foot. Step 4 is the chart colour, step 8 the fox. At night each step is the
    homepage's sky climbing to the fox, never a fox-and-navy average (those are maroon and brown)."""
    assert et.TONES[3] == et.CHART and et.TONES[7] == et.FOX and len(set(et.TONES)) == 8
    html, _text = _renders()[0]
    cells = re.findall(r'<td class="fx-t(\d)" width="12\.5%" height="10" bgcolor="(#[0-9a-f]{6})"', html)
    assert [c for _k, c in cells] == list(et.TONES) + list(et.TONES[::-1]), cells
    assert [int(k) for k, _c in cells] == list(range(1, 9)) + list(range(8, 0, -1)), cells
    night = _night_rules(_night_block(html))
    assert [night[f"fx-t{k}"]["background"] for k in range(1, 9)] == [c.lower() for c in et.NIGHT_STRIP]
    assert et.NIGHT_STRIP[-1] == et.FOX and len(set(et.NIGHT_STRIP)) == 8


def test_the_plain_text_says_what_the_html_says():
    """Text-only clients get the same message: the title the sheet shows, every block, and the foot."""
    html, text = _renders()[0]
    assert text.startswith("Every component\n")
    assert "<h1" in html and "Every component</h1>" in html
    for c in _every_component():
        assert c["t"] in text, c["t"]
    for line in (et.FOOT_LINE, et.TRANSACTIONAL, "foxyaudit.tech"):
        assert line in text and line in html
