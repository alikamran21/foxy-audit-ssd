"""`foxy attack` report.pdf: a standard-library PDF 1.4 writer for the report's words.

A4, the standard fonts Helvetica, Helvetica-Bold and Courier (WinAnsiEncoding, so nothing is embedded), word wrap by
Adobe's glyph widths, "page N of M" on every page, Flate-compressed content streams. The same report gives the same
bytes (the creation date is the report's `made_at`). Rework 1 (F8 Amendment 12, R11 b): a character it cannot print
(outside cp1252, NUL and the control characters) is shown as its code point, <U+4E2D> (<U+1F600> above U+FFFF), and
never breaks the file; a backslash is printed as it is, so a Windows path reads as written. Python 3.9 compatible,
standard library only.
"""
from __future__ import annotations

import re
import zlib
from datetime import datetime, timedelta

from .page import _model

#: Rework 1 (R11 b) · the line when characters are shown as codes.
CODES = ("{n} characters outside this PDF's letters are shown as codes such as {code}; report.json and report.html "
         "hold them whole.")

PRODUCER = "foxy attack"
TITLE = "Foxy Audit \u00b7 attack"

# The Helvetica and Helvetica-Bold widths below are derived from Adobe's core-14 AFM files (Helvetica.afm,
# Helvetica-Bold.afm), as bundled with the "Font Metrics for the 14 PDF Core Fonts" readme:
#   Copyright (c) 1985, 1987, 1989, 1990, 1997 Adobe Systems Incorporated.  All Rights Reserved.
#   "This file and the 14 PostScript(R) AFM files it accompanies may be used, copied, and distributed for any purpose
#   and without charge, with or without modification, provided that all copyright notices are retained; that the AFM
#   files are not distributed without this file; that all modifications to this file or any of the AFM files are
#   prominently noted in the modified file(s); and that this paragraph is not modified. Adobe Systems has no
#   responsibility or obligation to support the use of the AFM files."
# Modification noted: only the advance widths, indexed by cp1252 code 32..255, are kept here (a table of numbers).
# Courier is 600 on every glyph. The PDF embeds no font; the viewer supplies its own Helvetica and Courier.
_WH = (  # codes 32..255
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556,
    556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278,
    500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469,
    556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500,
    278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, 0, 556, 0, 222, 556, 333, 1000, 556, 556, 333,
    1000, 667, 333, 1000, 0, 611, 0, 0, 222, 222, 333, 333, 350, 556, 1000, 333, 1000, 500, 333, 944, 0, 500,
    667, 278, 333, 556, 556, 556, 556, 260, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333,
    333, 556, 537, 278, 333, 333, 365, 556, 834, 834, 834, 611, 667, 667, 667, 667, 667, 667, 1000, 722, 667,
    667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667,
    667, 611, 556, 556, 556, 556, 556, 556, 889, 500, 556, 556, 556, 556, 278, 278, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 584, 611, 556, 556, 556, 556, 500, 556, 500,
)
_WB = (  # codes 32..255
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556,
    556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278,
    556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584,
    556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556,
    333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584, 0, 556, 0, 278, 556, 500, 1000, 556, 556, 333,
    1000, 667, 333, 1000, 0, 611, 0, 0, 278, 278, 500, 500, 350, 556, 1000, 333, 1000, 556, 333, 944, 0, 500,
    667, 278, 333, 556, 556, 556, 556, 280, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333,
    333, 611, 556, 278, 333, 333, 365, 556, 834, 834, 834, 611, 722, 722, 722, 722, 722, 722, 1000, 722, 667,
    667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667,
    667, 611, 556, 556, 556, 556, 556, 556, 889, 556, 556, 556, 556, 556, 278, 278, 278, 278, 611, 611, 611,
    611, 611, 611, 611, 584, 611, 611, 611, 611, 611, 556, 611, 556,
)

PAGE_W, PAGE_H = 595.28, 841.89
MARGIN = 50.0
_FONTS = {"F1": "Helvetica", "F2": "Helvetica-Bold", "F3": "Courier"}


def _widths():
    ok, w = {}, {}
    for code in range(32, 256):
        try:
            ch = bytes([code]).decode("cp1252")
        except UnicodeDecodeError:
            continue
        if code == 0x7F:
            continue
        ok[ch] = code
    w["F1"] = {ch: _WH[c - 32] for ch, c in ok.items()}
    w["F2"] = {ch: _WB[c - 32] for ch, c in ok.items()}
    w["F3"] = {ch: 600 for ch in ok}
    return w


_W = _widths()


def show(text, counter=None):
    """Make text safe for cp1252: a character it cannot print becomes its code point, <U+4E2D>; a backslash stays as
    it is. Newline is kept, a tab becomes four spaces, CRLF is one newline. `counter` is [count, first code shown]."""
    text = text.replace("\r\n", "\n").replace("\t", "    ")
    if text.isascii() and text.isprintable():
        return text
    out = []
    for ch in text:
        if ch == "\n" or ch in _W["F1"]:
            out.append(ch)
            continue
        code = "<U+%04X>" % ord(ch)
        out.append(code)
        if counter is not None:
            counter[0] += 1
            if counter[1] is None:
                counter[1] = code
    return "".join(out)


def _pdf_str(s):
    b = s.encode("cp1252")
    return b.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


def _meta_str(s):
    if s.isascii() and s.isprintable():
        return b"(" + _pdf_str(s) + b")"
    return b"<" + (b"\xfe\xff" + s.encode("utf-16-be", "replace")).hex().encode() + b">"


def _creation(made_at):
    """D:YYYYMMDDHHMMSSZ from an ISO time (any offset moved to UTC), or None when made_at is not one."""
    m = re.match(r"\s*(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?\s*$",
                 str(made_at or ""))
    if not m:
        return None
    try:
        when = datetime(*[int(x) for x in m.groups()[:6]])
    except ValueError:
        return None
    tz = m.group(7)
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        when -= sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
    return when.strftime("%Y%m%d%H%M%S") + "Z"


class _Doc:
    def __init__(self, made_at=None):
        self.created = _creation(made_at)
        self.pages = [[]]            # each page: list of (font, size, x, y, text)
        self.y = PAGE_H - MARGIN
        self.counter = [0, None]

    def _need(self, h):
        if self.y - h < MARGIN + 14:
            self.pages.append([])
            self.y = PAGE_H - MARGIN

    def _wrap(self, text, font, size, width):
        wt = _W[font]
        k = size / 1000.0
        space = wt[" "] * k
        lines = []
        for para in text.split("\n"):
            cur, curw = None, 0.0
            for word in para.split(" "):
                ww = sum([wt[c] for c in word]) * k
                if cur is not None and curw + space + ww <= width:
                    cur += " " + word
                    curw += space + ww
                    continue
                if cur is not None:
                    lines.append(cur)
                while ww > width:        # a run wider than the line: wrap by characters
                    n, w = 0, 0.0
                    for c in word:
                        cw = wt[c] * k
                        if w + cw > width and n:
                            break
                        w += cw
                        n += 1
                    lines.append(word[:n])
                    word = word[n:]
                    ww = sum([wt[c] for c in word]) * k
                cur, curw = word, ww
            lines.append(cur)
        return lines

    def text(self, text, font="F1", size=9.5, indent=0.0, gap=0.0, keep=2, hold=0.0, raw=False):
        """Draw text. `hold` is height that must fit below the first lines (a heading stays with what follows)."""
        lead = size * 1.25
        lines = self._wrap(text if raw else show(text, self.counter), font, size, PAGE_W - 2 * MARGIN - indent)
        self._need(gap + lead * min(len(lines), keep) + hold)
        self.y -= gap
        for ln in lines:
            self._need(lead)
            self.y -= lead
            if ln.strip():
                self.pages[-1].append((font, size, MARGIN + indent, self.y, ln))

    def build(self):
        total = len(self.pages)
        objs = {}
        first = 7                        # 1 catalog, 2 pages, 3-5 fonts, 6 info, then page and content pairs
        kids = []
        for i, page in enumerate(self.pages):
            ops, cur = [], None
            for font, size, x, y, t in page:
                if (font, size) != cur:
                    cur = (font, size)
                    ops.append(b"/%s %g Tf" % (font.encode(), size))
                ops.append(b"1 0 0 1 %.2f %.2f Tm (%s) Tj" % (x, y, _pdf_str(t)))
            foot = "page %d of %d" % (i + 1, total)
            ops.append(b"/F1 8 Tf 1 0 0 1 %.2f %.2f Tm (%s) Tj" % (PAGE_W / 2 - 22, MARGIN - 14, foot.encode()))
            stream = zlib.compress(b"BT\n" + b"\n".join(ops) + b"\nET", 6)
            pid, cid = first + 2 * i, first + 2 * i + 1
            kids.append(b"%d 0 R" % pid)
            objs[pid] = (b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Contents %d 0 R >>"
                         % (PAGE_W, PAGE_H, cid))
            objs[cid] = (b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream)) + stream + b"\nendstream"
        objs[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objs[2] = (b"<< /Type /Pages /Count %d /Kids [%s] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> >>"
                   % (total, b" ".join(kids)))
        for fid, key in ((3, "F1"), (4, "F2"), (5, "F3")):
            objs[fid] = (b"<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>"
                         % _FONTS[key].encode())
        info = b"<< /Title " + _meta_str(TITLE) + b" /Producer (" + PRODUCER.encode() + b")"
        if self.created:
            info += b" /CreationDate (D:" + self.created.encode() + b")"
        objs[6] = info + b" >>"
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offs = {}
        for i in sorted(objs):
            offs[i] = len(out)
            out += b"%d 0 obj\n" % i + objs[i] + b"\nendobj\n"
        size = max(objs) + 1
        xref = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % size
        for i in range(1, size):
            out += b"%010d 00000 n \n" % offs[i]
        out += b"trailer\n<< /Size %d /Root 1 0 R /Info 6 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (size, xref)
        return bytes(out)


def _ops(items):
    """The model as drawing steps: (text, font, size, indent, gap, keep, hold, raw)."""
    ops = [(TITLE, "F2", 18.0, 0.0, 0.0, 2, 30.0, False)]
    prev = None
    for it in items:
        kind = it[0]
        if kind == "action" and prev != "action":
            ops.append(("actions:", "F2", 8.5, 6.0, 4.0, 1, 24.0, False))
        prev = kind
        if kind == "lines":
            for ln in it[1]:
                ops.append((ln, "F3", 8.5, 0.0, 0.0, 1, 0.0, False))
            if it[1]:
                ops.append(("", "F1", 4.0, 0.0, 0.0, 1, 0.0, False))
        elif kind == "fact":
            ops.append(("%s: %s" % (it[1], it[2]), "F1", 9.5, 0.0, 0.0, 1, 0.0, False))
        elif kind == "raw":
            ops.append((it[1], "F1", 9.5, 0.0, 0.0, 1, 0.0, True))
        elif kind == "attack":
            ops.append((it[1], "F2", 11.0, 0.0, 12.0, 2, 40.0, False))
        elif kind == "field":
            ops.append((it[1] + ":", "F2", 8.5, 6.0, 4.0, 1, 24.0, False))
            ops.append((it[2], "F3", 8.0, 12.0, 0.0, 2, 0.0, False))
        elif kind == "action":
            ops.append((it[1], "F1", 9.0, 6.0, 2.0, 1, 0.0, False))
        elif kind == "note":
            ops.append((it[1], "F1", 9.0, 0.0, 12.0, 2, 0.0, False))
    return ops


def render(report: dict, plan: list, summary: list) -> bytes:
    items = _model(report, plan, summary)
    count = [0, None]
    for op in _ops(items):                       # pass one: how many characters will be shown as codes
        show(op[0], count)
    if count[0]:
        line = CODES.format(n=count[0], code=count[1])
        at = next((i for i, it in enumerate(items) if it[0] in ("attack", "note")), len(items))
        items.insert(at, ("raw", line))
    made = report.get("made_at") if isinstance(report, dict) else None
    doc = _Doc(made)
    for text, font, size, indent, gap, keep, hold, raw in _ops(items):
        doc.text(text, font, size, indent, gap, keep, hold, raw)
    return doc.build()
