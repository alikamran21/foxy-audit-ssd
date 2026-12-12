"""Lane intern part B · the PDF and Word files the internship tests send, each built here, in memory, by the test
itself: no applicant's file, real or made up, is kept in the repository (foxy-extras `plans/sale-page-internships.md`,
section 8 and Amendment 1's A1.4).

`docx()` writes a minimal Word document laid out as Word lays one out (`[Content_Types].xml`, `_rels/.rels`,
`word/document.xml`, its relationships), and takes the pieces a test changes (`document(ns=STRICT_W)` for Strict
Open XML). `pdf()` writes a minimal PDF with a cross-reference table and `%%EOF`; `stream()` and `objstm()` write its
streams; `pdf_xref_stream()` one whose cross-reference is a stream, `incremental()` an update after one, and
`tamper_table()` a table row naming another offset (server rework 1, Amendment 4). `patch_name()` and `flag_encrypted()`
change an archive's bytes where `zipfile` will not write what a test needs (a backslash or a control character in a
name, an encrypted entry)."""

from __future__ import annotations

import io
import struct
import warnings
import zipfile
import zlib

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_RELS = "http://schemas.openxmlformats.org/package/2006/relationships"
TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"
WORD_MAIN = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
DOCM_MAIN = "application/vnd.ms-word.document.macroEnabled.main+xml"
DOTX_MAIN = "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"

_XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'


def content_types(main_type: str = WORD_MAIN, overrides: tuple = (), defaults: tuple = ()) -> bytes:
    """`[Content_Types].xml`: the two defaults Word writes, the main part's override, and any others given as
    (part name, content type) pairs; `defaults` as (extension, content type) pairs."""
    d = "".join(f'<Default Extension="{e}" ContentType="{t}"/>' for e, t in
                (("rels", "application/vnd.openxmlformats-package.relationships+xml"), ("xml", "application/xml"))
                + tuple(defaults))
    o = "".join(f'<Override PartName="{p}" ContentType="{t}"/>' for p, t in
                (("/word/document.xml", main_type),) + tuple(overrides))
    return (_XML + f'<Types xmlns="{TYPES}">{d}{o}</Types>').encode()


def rels(items: tuple = ()) -> bytes:
    """A relationships part: (id, type, target) or (id, type, target, "External")."""
    out = []
    for it in items:
        mode = f' TargetMode="{it[3]}"' if len(it) > 3 else ""
        out.append(f'<Relationship Id="{it[0]}" Type="{it[1]}" Target="{it[2]}"{mode}/>')
    return (_XML + f'<Relationships xmlns="{PKG_RELS}">{"".join(out)}</Relationships>').encode()


def paragraph(text: str) -> str:
    return f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>"


def field(*code_runs: str, result: str = "result") -> str:
    """A complex field: begin, one `instrText` run per piece of its code (Word splits a code across runs), separate,
    its shown result, end."""
    runs = "".join(f'<w:r><w:instrText xml:space="preserve">{c}</w:instrText></w:r>' for c in code_runs)
    return ('<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r>' + runs
            + '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
            + f'<w:r><w:t>{result}</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')


def document(body: str = "", ns: str = W) -> bytes:
    """`word/document.xml`; `ns` is WordprocessingML's namespace (STRICT_W for a Strict document)."""
    body = body or (paragraph("A test document built by the test, not an applicant's") + paragraph("Skills: HTML/CSS/JS, Python"))
    return (_XML + f'<w:document xmlns:w="{ns}" xmlns:r="{R}"><w:body>{body}<w:sectPr/></w:body></w:document>').encode()


#: Strict Open XML's namespaces (Word's "Strict Open XML Document"), as Word's own Strict save writes them
STRICT_W = "http://purl.oclc.org/ooxml/wordprocessingml/main"
STRICT_REL = "http://purl.oclc.org/ooxml/officeDocument/relationships/"


def docx(*, body: str = "", main_type: str = WORD_MAIN, overrides: tuple = (), defaults: tuple = (),
         doc_rels: tuple = (), extra: dict | None = None, drop: tuple = (), replace: dict | None = None,
         compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    """A Word document in memory. `extra` adds entries (name -> bytes) after the main ones, `drop` leaves named
    entries out, `replace` swaps an entry's bytes. The main entries come first, as Word writes them, so a local
    header named `word/` is in the first 4 KB."""
    parts = {
        "[Content_Types].xml": content_types(main_type, overrides, defaults),
        "_rels/.rels": rels((("rId1", REL + "officeDocument", "word/document.xml"),)),
        "word/document.xml": document(body),
        "word/_rels/document.xml.rels": rels(doc_rels),
    }
    parts.update(replace or {})
    buf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")            # a duplicate name is what one test is for
        with zipfile.ZipFile(buf, "w", compression) as z:
            for name, data in list(parts.items()) + list((extra or {}).items()):
                if name not in drop:
                    z.writestr(name, data)
    return buf.getvalue()


def docx_entries(entries: list) -> bytes:
    """An archive of exactly these (name, bytes) entries, in order (duplicates allowed)."""
    buf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for name, data in entries:
                z.writestr(name, data)
    return buf.getvalue()


def patch_name(data: bytes, old: str, new: str) -> bytes:
    """Rename an entry by its bytes, in its local header and in the central directory (the same length, so no offset
    moves): how a name `zipfile` will not write (a backslash, a control character) gets into an archive."""
    o, n = old.encode(), new.encode()
    assert len(o) == len(n) and data.count(o) >= 2, "the name must appear in both headers, at the same length"
    return data.replace(o, n)


def flag_encrypted(data: bytes, name: str) -> bytes:
    """Set the 'encrypted' bit (general purpose flag bit 0) of one entry in its local header and its central
    directory record, as a password-protected archive has it."""
    b = bytearray(data)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        info = z.getinfo(name)
    off = info.header_offset                                   # local header: flags at +6
    struct.pack_into("<H", b, off + 6, struct.unpack_from("<H", b, off + 6)[0] | 1)
    pos = b.find(b"PK\x01\x02")
    while pos != -1:                                           # central directory: flags at +8, name at +46
        nlen = struct.unpack_from("<H", b, pos + 28)[0]
        if bytes(b[pos + 46:pos + 46 + nlen]) == name.encode():
            struct.pack_into("<H", b, pos + 8, struct.unpack_from("<H", b, pos + 8)[0] | 1)
        pos = b.find(b"PK\x01\x02", pos + 4)
    return bytes(b)


# ───────────────────────────────────────────── PDF ─────────────────────────────────────────────

def stream(data: bytes, extra: bytes = b"", flate: bool = True) -> bytes:
    """An object's body that is a stream: its dictionary (`/Length`, `/Filter /FlateDecode` unless `flate` is False,
    and `extra`), then the data."""
    raw = zlib.compress(data) if flate else data
    filt = b" /Filter /FlateDecode" if flate else b""
    return b"<< /Length %d%s %s >>\nstream\n" % (len(raw), filt, extra) + raw + b"\nendstream"


def objstm(objects: list, flate: bool = True, filter_name: bytes | None = None) -> bytes:
    """An object stream (`/Type /ObjStm`) holding (number, body) pairs, Flate-compressed unless `flate` is False;
    `filter_name` names another filter instead (its data then left as it is)."""
    header, bodies, off = [], b"", 0
    for num, body in objects:
        header.append(b"%d %d" % (num, off))
        bodies += body + b"\n"
        off = len(bodies)
    head = b" ".join(header) + b"\n"
    content = head + bodies
    extra = b"/Type /ObjStm /N %d /First %d" % (len(objects), len(head))
    if filter_name is not None:
        return (b"<< /Length %d /Filter /%s %s >>\nstream\n" % (len(content), filter_name, extra)
                + content + b"\nendstream")
    return stream(content, extra, flate)


PAGE_TEXT = b"BT /F1 12 Tf 72 720 Td (A test document: Node/JS, HTML/CSS) Tj ET"


def pdf_objects(content: bytes = PAGE_TEXT, catalog_extra: bytes = b"", page_extra: bytes = b"") -> list:
    """The five objects of a one-page PDF with one line of text in a Flate-compressed content stream."""
    return [
        b"<< /Type /Catalog /Pages 2 0 R %s>>" % catalog_extra,
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> %s>>" % page_extra,
        stream(content),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]


def pdf(objects: list | None = None, *, trailer_extra: bytes = b"", header: bytes = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n",
        eof: bytes = b"%%EOF\n", tail: bytes = b"") -> bytes:
    """A PDF of these objects (numbered from 1), with a cross-reference table, a trailer naming object 1 as the
    catalog, `startxref` and `eof`; `tail` is written after it."""
    objects = pdf_objects() if objects is None else objects
    out, offsets = bytearray(header), []
    for i, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for o in offsets:
        out += b"%010d 00000 n \n" % o
    out += b"trailer\n<< /Size %d /Root 1 0 R %s>>\nstartxref\n%d\n" % (len(objects) + 1, trailer_extra, xref)
    return bytes(out) + eof + tail


def pdf_xref_stream(objects: list | None = None, *, png_up: bool = False, tamper: dict | None = None,
                    compressed: dict | None = None) -> bytes:
    """A PDF of these objects (numbered from 1) whose cross-reference is a stream, the next object, `startxref`
    pointing at it, as most writers since PDF 1.5 write one: `/W [1 4 1]`, entry 0 free; `png_up` writes its rows
    PNG-Up-filtered (`/Predictor 12`); `tamper` maps an object number to the offset written for it instead;
    `compressed` maps the numbers after the stream's own (in order, none skipped) to the (object stream, index) a
    type-2 entry names for each (server rework 2, Amendment 5)."""
    objects = pdf_objects() if objects is None else objects
    out, offsets = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"), []
    for i, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    at = len(out)
    offsets.append(at)
    rows = [bytes([0, 0, 0, 0, 0, 0xFF])]
    for n, off in enumerate(offsets, start=1):
        rows.append(bytes([1]) + (tamper or {}).get(n, off).to_bytes(4, "big") + bytes([0]))
    for n, (holder, index) in sorted((compressed or {}).items()):
        assert n == len(rows), "the compressed entries follow the stream's own number, none skipped"
        rows.append(bytes([2]) + holder.to_bytes(4, "big") + bytes([index]))
    parms, size = b"", len(rows)
    if png_up:
        prev, enc = bytes(6), b""
        for r in rows:
            enc += b"\x02" + bytes((a - b) & 0xFF for a, b in zip(r, prev))
            prev = r
        rows, parms = [enc], b" /DecodeParms << /Predictor 12 /Columns 6 >>"
    data = zlib.compress(b"".join(rows))
    out += (b"%d 0 obj\n<< /Type /XRef /Size %d /W [1 4 1] /Root 1 0 R /Filter /FlateDecode /Length %d%s >>\nstream\n"
            % (len(objects) + 1, size, len(data), parms)) + data + b"\nendstream\nendobj\n"
    return bytes(out + b"startxref\n%d\n%%%%EOF\n" % at)


def incremental(base: bytes, objects: dict, *, tamper: dict | None = None) -> bytes:
    """`base` with one incremental update after it: `objects` (number -> body) written, then a cross-reference table
    for them whose trailer's `/Prev` is the base's last `startxref`, as an editor saving changes writes one; `tamper`
    maps a number to the offset written for it instead."""
    prev = int(base.rsplit(b"startxref", 1)[1].split()[0])
    out, offs = bytearray(base), {}
    for n, body in objects.items():
        offs[n] = len(out)
        out += b"%d 0 obj\n" % n + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n"
    for n in sorted(offs):
        out += b"%d 1\n%010d 00000 n \n" % (n, (tamper or {}).get(n, offs[n]))
    out += b"trailer\n<< /Size %d /Root 1 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n" % (max(offs) + 1, prev, xref)
    return bytes(out)


def tamper_table(data: bytes, number: int, offset: int) -> bytes:
    """A PDF from `pdf()` with its table's row for `number` naming `offset` (the same width, so nothing moves)."""
    head, table = data.split(b"\nxref\n", 1)
    rows = table.split(b"\n")
    rows[1 + number] = b"%010d 00000 n " % offset                # rows[0] is the subsection, rows[1] object 0
    return head + b"\nxref\n" + b"\n".join(rows)
