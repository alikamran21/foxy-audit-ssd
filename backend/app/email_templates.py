"""Branded transactional email templates (dashboard P17), in bitumen (2026-10-05), with a night (2026-10-06).

One shared render helper produces the (html, text) pair for every transactional email. The look is the Bitmap
specimen of links.foxyaudit.tech, as far as email clients allow it: a cream sheet ruled in warm black, the
8-step fox tone strip at the top and the bottom (eight solid table cells, not an image), the title in Poppins
800 and the body in the system sans. Table layout and inline styles (no CSS grid), ~600px, Gmail/Outlook-safe
(VML button), with a hidden preheader and a MATCHING plaintext part.

THE NIGHT. The inline light styles are the default, and they are what every client starts from. The email
declares light and dark, and one <style> block in its head carries the dark overrides, in the homepage's night
palette (foxy-sale-page/index.html, #452), for the clients that honour them: `@media (prefers-color-scheme:
dark)` for Apple Mail and iOS, and the same rules under `[data-ogsc]` / `[data-ogsb]` for Outlook.com, which
marks the elements it recolours. The block holds overrides only, each on an `fx-` class. Gmail ignores it and
darkens on its own; the design stays readable there because no words sit on a fox fill (see code_block).

NOTHING IS FETCHED WHEN A MESSAGE OPENS: no image, no web font, no stylesheet. An image fetched from our server
on open is a tracking pixel, and this product sells privacy. So Poppins is first in the display stack but never
downloaded: it shows where the reader has it installed, and the system sans takes over everywhere else. The
desktop app's pixel fox stays out for the same reason; it could only travel inside the message as an inline
(CID) attachment, and neither `email.send_email` nor Brevo's transactional email carries one.

Every component ESCAPES its text at the boundary, so injected names / bodies / lead content can never break the
HTML. There is intentionally no raw-HTML escape hatch: our own copy is plain strings too.
"""

from __future__ import annotations

import html as _html

# The links page's tokens, unchanged.
PAPER = "#fdf0d5"    # cream
INK = "#1e1712"      # warm black: 15.7:1 on cream, 6.8:1 on fox
INK_2 = "#5c4a3a"    # captions: 7.5:1 on cream; never on fox
FOX = "#ff7a2e"      # the one accent: 6.8:1 on ink; never text on cream, and in email no text on it either
CHART = "#feb582"    # fox and cream, half and half
DISPLAY = "Poppins,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
RULE = f"1px solid {INK}"

# The homepage's night tokens (foxy-sale-page/index.html, #452), for the dark overrides only.
NIGHT_CARD = "#161d4a"   # --night-card: the sheet and its cells
NIGHT_INK = "#f5ead6"    # --night-ink: the words and the rules, 13.5:1 on the card
NIGHT_INK_2 = "#c7bfd6"  # --night-ink-2: captions, 9.1:1 on the card
NIGHT_GRID = "#27336f"   # --night-grid: the warning callout, the chart colour's night
NIGHT_SKY = "#0a0e2b"    # --night-1: the code cell, under fox digits (7.3:1)
# The night strip climbs the homepage's sky to the fox: --night-2, --night-3, --night-ghost, --night-4,
# --night-cloud, --night-cloud-hi, --moon, then the fox. Not the light strip's averages taken over the night card:
# fox and navy averaged into flat cells are maroon and brown, which is what the night is here to get rid of.
NIGHT_STRIP = ("#121a48", "#1c2a66", "#243271", "#27387d", "#3e4c88", "#6776b4", "#f6ecc8", FOX)


def _tone(k: int) -> str:
    """Step k of 8 of the links page's dither strip, as the flat colour it averages to: k/8 of the 2px dots
    are fox, the rest cream. Step 4 is CHART; step 8 is FOX."""
    return "#" + "".join(
        f"{round(int(PAPER[i:i + 2], 16) + (int(FOX[i:i + 2], 16) - int(PAPER[i:i + 2], 16)) * k / 8):02x}"
        for i in (1, 3, 5))


TONES = tuple(_tone(k) for k in range(1, 9))


def _esc(s) -> str:
    return _html.escape(str(s if s is not None else ""))


def _box(inner: str, *, pad: str = "4px 0 16px") -> str:
    """One full-width row of the body table holding a nested presentation table."""
    return (f'<tr><td style="padding:{pad};"><table role="presentation" width="100%" cellpadding="0" '
            f'cellspacing="0" border="0">{inner}</table></td></tr>')


# ── components: each returns {"h": html_fragment (a <tr>), "t": plaintext} ──
def heading(text) -> dict:
    return {"h": f'<tr><td class="fx-ink" style="padding:0 0 10px;font-family:{DISPLAY};font-size:18px;'
                 f'font-weight:700;line-height:1.3;color:{INK};">{_esc(text)}</td></tr>',
            "t": str(text)}


def paragraph(text) -> dict:
    return {"h": f'<tr><td class="fx-ink" style="padding:0 0 14px;font-family:{FONT};font-size:16px;'
                 f'line-height:1.55;color:{INK};">{_esc(text)}</td></tr>',
            "t": str(text)}


def muted(text) -> dict:
    return {"h": f'<tr><td class="fx-ink2" style="padding:0 0 12px;font-family:{FONT};font-size:13px;'
                 f'line-height:1.55;color:{INK_2};">{_esc(text)}</td></tr>',
            "t": str(text)}


def code_block(code) -> dict:
    """The code in fox on an ink cell: in a code email it is the one thing to read. Fox digits on ink, not ink on
    fox, because a client that darkens a message lightens dark text and leaves the fox alone, and ink on fox came
    out white on fox; a dark cell stays dark. At night the cell is the night sky's darkest blue."""
    return {"h": _box(f'<tr><td class="fx-code" align="center" bgcolor="{INK}" style="background:{INK};'
                      f'border:{RULE};padding:20px 12px 20px 20px;font-family:{DISPLAY};font-size:34px;'
                      f'font-weight:800;line-height:1;letter-spacing:8px;color:{FOX};">{_esc(code)}</td></tr>',
                      pad="2px 0 18px"),
            "t": f"    {code}"}


def button(label, url) -> dict:
    """A specimen line, as on the links page: a cream cell framed in ink with the label, and a fox end-cap with
    the pointer. No text on the fox itself (see code_block). VML for Outlook, which draws the framed line."""
    u, l = _esc(url), _esc(label)
    h = _box(f'<tr><td class="fx-btn" bgcolor="{PAPER}" style="background:{PAPER};border:2px solid {INK};'
             f'border-right:0;">'
             f'<!--[if mso]><v:rect xmlns:v="urn:schemas-microsoft-com:vml" '
             f'xmlns:w="urn:schemas-microsoft-com:office:word" href="{u}" '
             f'style="height:50px;v-text-anchor:middle;width:490px;" fillcolor="{PAPER}" strokecolor="{INK}" '
             f'strokeweight="2px"><w:anchorlock/><center style="color:{INK};font-family:{FONT};font-size:16px;'
             f'font-weight:700;">{l}</center></v:rect><![endif]-->'
             f'<a class="fx-ink" href="{u}" style="display:block;padding:14px 16px;font-family:{DISPLAY};'
             f'font-size:17px;font-weight:700;line-height:20px;color:{INK};text-decoration:none;mso-hide:all;">'
             f'{l}</a></td>'
             f'<td class="fx-cap" width="52" align="center" bgcolor="{FOX}" style="width:52px;background:{FOX};'
             f'border:2px solid {INK};"><a href="{u}" aria-hidden="true" tabindex="-1" '
             f'style="display:block;padding:14px 0;font-family:{FONT};font-size:20px;font-weight:700;'
             f'line-height:20px;color:{INK};text-decoration:none;">&rarr;</a></td></tr>', pad="6px 0 18px")
    return {"h": h, "t": f"{label}: {url}"}


# A callout's tone is a step on the strip's own ladder: cream, half fox, ink (and at night: card, grid, moon).
_CALLOUT = {"info": (PAPER, INK, "fx-callout"), "ok": (PAPER, INK, "fx-callout"),
            "warn": (CHART, INK, "fx-warn"), "bad": (INK, PAPER, "fx-bad")}


def callout(text, tone="info") -> dict:
    bg, fg, cls = _CALLOUT.get(tone, _CALLOUT["info"])
    return {"h": _box(f'<tr><td class="{cls}" bgcolor="{bg}" style="background:{bg};border:{RULE};'
                      f'padding:14px 16px;font-family:{FONT};font-size:15px;line-height:1.55;color:{fg};">'
                      f'{_esc(text)}</td></tr>'),
            "t": f"[{tone}] {text}"}


def info_rows(rows) -> dict:
    """Label and value, one ruled line each, like the links page's specimen lines."""
    trs = "".join(
        f'<tr><td class="fx-ink2 fx-rule" style="padding:9px 12px;{"" if i == 0 else f"border-top:{RULE};"}'
        f'font-family:{FONT};font-size:13px;line-height:1.4;color:{INK_2};">{_esc(k)}</td>'
        f'<td class="fx-ink fx-rule" align="right" style="padding:9px 12px;'
        f'{"" if i == 0 else f"border-top:{RULE};"}font-family:{DISPLAY};font-size:14px;font-weight:700;'
        f'line-height:1.4;color:{INK};word-break:break-word;">{_esc(v)}</td></tr>' for i, (k, v) in enumerate(rows))
    return {"h": f'<tr><td style="padding:4px 0 16px;"><table class="fx-box" role="presentation" width="100%" '
                 f'cellpadding="0" cellspacing="0" border="0" bgcolor="{PAPER}" style="background:{PAPER};'
                 f'border:{RULE};border-collapse:collapse;">{trs}</table></td></tr>',
            "t": "\n".join(f"{k}: {v}" for k, v in rows)}


def divider() -> dict:
    return {"h": _box(f'<tr><td class="fx-rule" height="1" style="border-top:{RULE};height:1px;font-size:0;'
                      f'line-height:0;">&nbsp;</td></tr>', pad="2px 0 16px"),
            "t": "----"}


def _strip(reverse: bool = False) -> str:
    """The tone strip at the trim edge: eight solid cells, cream to fox (turned end for end at the foot)."""
    steps = list(range(8))[::-1] if reverse else list(range(8))
    tds = "".join(f'<td class="fx-t{k + 1}" width="12.5%" height="10" bgcolor="{TONES[k]}" '
                  f'style="background:{TONES[k]};height:10px;font-size:0;line-height:10px;'
                  f'mso-line-height-rule:exactly;">&nbsp;</td>' for k in steps)
    rule = f"border-top:{RULE};" if reverse else ""
    cls = ' class="fx-rule"' if reverse else ""
    return (f'<tr><td{cls} style="padding:0;{rule}"><table role="presentation" width="100%" cellpadding="0" '
            f'cellspacing="0" border="0"><tr>{tds}</tr></table></td></tr>')


def _night_css() -> str:
    """The dark overrides: the homepage's night, on the fx- classes. Inline light stays the default."""
    bg = {"fx-sheet": NIGHT_CARD, "fx-cell": NIGHT_CARD, "fx-btn": NIGHT_CARD, "fx-box": NIGHT_CARD,
          "fx-callout": NIGHT_CARD, "fx-warn": NIGHT_GRID, "fx-bad": NIGHT_INK, "fx-code": NIGHT_SKY,
          **{f"fx-t{k + 1}": NIGHT_STRIP[k] for k in range(8)}}
    fg = {"fx-ink": NIGHT_INK, "fx-ink2": NIGHT_INK_2, "fx-callout": NIGHT_INK, "fx-warn": NIGHT_INK,
          "fx-bad": NIGHT_SKY}
    edge = ("fx-sheet", "fx-cell", "fx-rule", "fx-btn", "fx-cap", "fx-box", "fx-code", "fx-callout", "fx-warn")

    def rules(prefix_bg: str, prefix_fg: str) -> str:
        return ("".join(f"{prefix_bg}.{c}{{background:{v}!important;}}" for c, v in bg.items())
                + "".join(f"{prefix_fg}.{c}{{color:{v}!important;}}" for c, v in fg.items())
                + "".join(f"{prefix_bg}.{c}{{border-color:{NIGHT_INK}!important;}}" for c in edge))

    return (":root{color-scheme:light dark;supported-color-schemes:light dark;}"
            "@media (prefers-color-scheme:dark){" + rules("", "") + "}"
            + rules("[data-ogsb] ", "[data-ogsc] "))


FOOT_LINE = "Foxy Audit: tamper-evident audit trails for AI."
TRANSACTIONAL = "This is a transactional message about your account."


def layout(*, title: str, preheader: str, blocks: list, cta: dict | None = None,
           surface: str = "customer", variant: str = "full") -> tuple[str, str]:
    """Assemble components into the branded shell. Returns (html, text).

    blocks: list of component dicts. cta: optional {"label", "url"} rendered as a button after blocks.
    surface: "customer" | "staff" (masthead label). variant: "full" | "compact" (body padding).
    The title is the sheet's heading, so a caller never repeats it as a heading() block."""
    blocks = list(blocks)
    if cta:
        blocks.append(button(cta["label"], cta["url"]))
    body_h = "".join(b["h"] for b in blocks)
    body_t = "\n\n".join(b["t"] for b in blocks if b.get("t"))
    tagline = "Internal ops" if surface == "staff" else "Compliance & audit"
    pad = "16px 20px 6px" if variant == "compact" else "22px 24px 8px"
    cell = f'class="fx-cell" bgcolor="{PAPER}" style="background:{PAPER};border-top:{RULE};'
    html = (
        f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta name="x-apple-disable-message-reformatting">'
        f'<meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark">'
        f'<title>{_esc(title)}</title><style>{_night_css()}</style></head>'
        f'<body style="margin:0;padding:0;">'
        f'<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;opacity:0;">{_esc(preheader)}</div>'
        f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">'
        f'<tr><td align="center" style="padding:24px 10px;">'
        f'<table class="fx-sheet" role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" '
        f'bgcolor="{PAPER}" style="width:100%;max-width:600px;background:{PAPER};border:{RULE};">'
        f'{_strip()}'
        f'<tr><td {cell}padding:0;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
        f'border="0"><tr>'
        f'<td class="fx-ink" style="padding:14px 20px;font-family:{DISPLAY};font-size:18px;font-weight:800;'
        f'line-height:1;letter-spacing:0.5px;text-transform:uppercase;color:{INK};">Foxy Audit</td>'
        f'<td class="fx-ink2 fx-rule" align="right" style="padding:14px 20px;border-left:{RULE};'
        f'font-family:{FONT};font-size:11px;line-height:1.3;letter-spacing:1px;text-transform:uppercase;'
        f'color:{INK_2};">{_esc(tagline)}</td>'
        f'</tr></table></td></tr>'
        f'<tr><td {cell}padding:22px 24px 18px;"><h1 class="fx-ink" style="margin:0;font-family:{DISPLAY};'
        f'font-size:26px;font-weight:800;line-height:1.15;letter-spacing:-0.3px;color:{INK};">{_esc(title)}</h1>'
        f'</td></tr>'
        f'<tr><td {cell}padding:{pad};"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
        f'border="0">{body_h}</table></td></tr>'
        f'<tr><td class="fx-cell fx-ink2" bgcolor="{PAPER}" style="background:{PAPER};border-top:{RULE};'
        f'padding:14px 24px 16px;font-family:{FONT};font-size:12px;line-height:1.6;'
        f'color:{INK_2};">{_esc(FOOT_LINE)}<br>'
        f'<a class="fx-ink" href="https://foxyaudit.tech" style="color:{INK};text-decoration:underline;">'
        f'foxyaudit.tech</a>&nbsp;&middot;&nbsp;{_esc(TRANSACTIONAL)}</td></tr>'
        f'{_strip(reverse=True)}'
        f'</table></td></tr></table></body></html>'
    )
    text = f"{title}\n\n{body_t}\n\n-- \n{FOOT_LINE}\nfoxyaudit.tech\n{TRANSACTIONAL}"
    return html, text
