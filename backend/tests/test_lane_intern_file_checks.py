"""Lane intern part B (server) · B12, the file checks (foxy-extras `plans/sale-page-internships.md`, Amendment 1's
A1.4 and A1.6).

`app.file_checks.check(data)` reads one uploaded file in memory with the standard library only and answers its kind,
`pdf` or `docx`, or refuses it with `Refused(code, rule)`. The code is what the applicant is told (A1.6: `kind`,
`size`, `empty`, `active`, `password`, `unreadable`); the rule is which check refused, so each test here holds its own
rule, and a mutant of one rule cannot pass by a neighbour refusing the same file. Every file is built by the test
(`tests/intern_files.py`); none is an applicant's.

The code for each rule (A1.6's "active content" is any check of A1.4 2 or 3 but a password and an unreadable file):
- kind: not a PDF (`%PDF-` at byte 0) or a Word document (a ZIP holding `word/` entries); size: over 5 MB (5 MiB, as
  the avatar's "5 MB"); empty: no bytes.
- password: a PDF's `/Encrypt`, an encrypted ZIP entry, or Word's password wrapper (a compound file holding
  `EncryptedPackage`).
- unreadable: a ZIP or an XML part that cannot be read, `[Content_Types].xml` or `word/document.xml` missing, a
  compression other than stored or deflate, a PDF with no `%%EOF` in its last 1,024 bytes, an object stream with a
  filter other than Flate or none, a stream that fails to decompress, nesting deeper than any real file has.
- active: everything else A1.4 refuses.

Red at 4efe1395: 111 of 111, each on `app.file_checks does not exist`. Falsification at 1109ea31 (foxy-extras
`evidence/intern/part-b-server/`): 68 mutants of the checker, one per rule and per name, field and binary word, each
killed by its designed test. Measured both ways: every real PDF and DOCX in foxy-extras (48 PDFs and 34 DOCX pass; one
real PDF with a `file://` link refused, as A1.4 refuses), four CVs made on the laptop by Chrome, Edge and Word, and
Word's own password-protected .docx and .docm (refused as `password` and `active`).

Server rework 1 (Amendment 4, section 4 below): 53 tests more for RB1 to RB6, MAIN's attack files among them. Red at
the rebased tip 62512c54: 45 failed, each for its own reason (an attack let through, another rule refusing it, a worst
case passed after 1 to 5.9 s of CPU, a budget missing), seven green as controls (the real files' `/S` that is no
action, a section no reader follows, a field nested after its first word, Word's Strict save, the package's
relationship forms, an outside main document refused by the outside-target rule); the predictor by reference red at
ce2cf956. Falsification at 18596ff7: 40 mutants, F69 to F108, each killed by its designed test; F81 (PNG Up left
undone) survived until the predictor test held a wrong offset read through it (90ae523b). The corpus measured again:
every real PDF and DOCX in foxy-extras passes as before (foxy-extras `evidence/intern/part-b-server-rework1/`).

Server rework 2 (Amendment 5, section 5 below): 40 tests more for RC1 to RC7 and RC9, MAIN's cases among them, and
the Word budget's test counting `=` too. Red at 3d93ea8a: 35 failed, each for its own reason (an attack let through;
5,000 digits raising ValueError out of `check()`; MAIN's 80,000 references passing after 98.4 s of CPU; the walk not
charged; nested shapes passing while holding 94 to 425 MB; a budget missing), three green as controls (20 digits read,
the real files' formula field, web, mail and bookmark HYPERLINKs). Written with the battery: many objects and a code
past 32 words (red at 3d93ea8a), a reference cycle (a control, green there); RC7's page case written after the fix
(1fea1807), red at 3d93ea8a. Falsification at 1fea1807: 34 mutants, F109 to F142, each killed by its designed test (a
first run read stale bytecode: rerun with every `__pycache__` cleared and `python -B`). The corpus measured again:
every real PDF and DOCX in foxy-extras gives the result it gave (foxy-extras
`evidence/intern/part-b-server-rework2/`).

Server rework 3 (Amendment 6, section 6 below): 26 tests more for RD1 to RD5, MAIN's cases among them, and two found
measuring RD1's bound (distinct names in Word's own 73-character namespace; one element's attributes). Red at 906918a1:
22 failed, each for its own reason (MAIN's namespace file passing at 602 MB; a namespace past the bound let through in
each form and part; distinct names passing at 185 and 159 MB, one element's attributes at 227 MB; deleted field code
and a type glued to its argument let through; cross-reference rows held in a list, 123 and 17 MB; nothing logged; a
budget missing), four green as controls (a part at the name and attribute bounds, deleted code safe either way, a
glued web link, free rows). The markup budget's test fills the budget with elements of 1,000 attributes now, one
element holding at most 1,024. Falsification at f1bc50c6: 21 mutants, F143 to F163; 20 killed by their designed tests,
and F158 (the type read from `split()[0]` dropped, Word's first word kept) equivalent: a first run of non-spaces with
no quote is Word's first word, one with a quote names no type, and `re`'s `\\s` is `str.split()`'s whitespace at every
code point. The corpus measured again: the same result for every file (foxy-extras
`evidence/intern/part-b-server-rework3/`).

Server rework 4 (Amendment 7, section 7 below): 27 tests more for RE1 and RE2, MAIN's cases among them; the UTF-16
doctype case moved from the DTD test to the encoding test, and rework 3's kept tracked change of a page field is a
refused case now (254 in all). Red at 11820c87: 23 failed, each for its own reason (UTF-16 parts passing at 377 MB or
refused only by `docx.names` after the parse; other encodings refused by another rule or let through; MAIN's decoys
passing at 602 and 802 MB; nothing refused inside the parse; tracked-change fields and quoted first words let
through), four green as controls (UTF-8 in any case, with no declaration or with its own mark; a field beside a tracked
change). Falsification at e2d1653f: 16 mutants, F164 to F179; 15 killed by their designed tests, and F169 (the zero
bytes dropped again before the byte checks) equivalent: a part holding a zero byte is refused before that line. The
decoy test fails when the part reaches the parser at all, so the parse's own line (RE1 c) cannot stand in for the check
before it (RE1 b); the parse's test calls the parse directly, so the check before it cannot stand in for it. The corpus
measured again: the same result for every file (foxy-extras `evidence/intern/part-b-server-rework4/`)."""

from __future__ import annotations

import io
import zipfile
import zlib

import pytest

from tests import intern_files as F

REL = F.REL


def _checks():
    try:
        from app import file_checks
    except ImportError as exc:                  # the base has no checker: each test fails, none errors at collection
        pytest.fail(f"app.file_checks does not exist ({exc})")
    return file_checks


def _refused(data: bytes):
    fc = _checks()
    with pytest.raises(fc.Refused) as caught:
        fc.check(data)
    return caught.value.code, caught.value.rule


def _passes(data: bytes, kind: str) -> None:
    fc = _checks()
    try:
        got = fc.check(data)
    except fc.Refused as exc:
        pytest.fail(f"refused ({exc.code}, {exc.rule}), but this file is a plain {kind}")
    assert got == kind


# ───────────────────────────────────────── 1. kind and size ─────────────────────────────────────────

def test_a_plain_pdf_and_a_plain_word_document_pass_and_their_kind_is_read_from_their_bytes() -> None:
    _passes(F.pdf(), "pdf")
    _passes(F.docx(), "docx")


def test_an_empty_file_is_refused_as_empty() -> None:
    assert _refused(b"") == ("empty", "empty")


def test_a_file_over_5_mb_is_refused_and_one_of_exactly_5_mb_is_read() -> None:
    fc = _checks()
    assert fc.MAX_FILE_BYTES == 5 * 1024 * 1024
    base = F.pdf()
    exact = base[:-6] + b" " * (fc.MAX_FILE_BYTES - len(base)) + base[-6:]   # padded before %%EOF, which stays last
    assert len(exact) == fc.MAX_FILE_BYTES
    _passes(exact, "pdf")
    assert _refused(exact + b" ") == ("size", "size")


@pytest.mark.parametrize("data", [
    b"\x89PNG\r\n\x1a\n" + b"\x00" * 64,                                       # a PNG renamed .pdf
    b"GIF89a" + b"\x00" * 64,
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 504,                       # a Word 97 .doc (or .xls, .ppt, .msg)
    b"\x0bTest Owner " + b"\x00" * 150,                                        # a Word lock file, ~$name.docx
    b"Experience\n2024 to 2026\n",                                             # plain text
    b"\r\n%PDF-1.7\n" + F.pdf()[9:],                                           # two bytes before %PDF-
], ids=["png", "gif", "ole2", "word-lock-file", "text", "junk-before-pdf"])
def test_a_file_that_is_not_a_pdf_or_a_word_document_by_its_bytes_is_refused_as_kind(data) -> None:
    assert _refused(data) == ("kind", "kind")


def test_a_zip_that_is_a_spreadsheet_a_deck_or_a_plain_archive_is_refused_as_kind() -> None:
    xlsx = F.docx_entries([("[Content_Types].xml", b"<Types/>"), ("xl/workbook.xml", b"<workbook/>")])
    pptx = F.docx_entries([("[Content_Types].xml", b"<Types/>"), ("ppt/presentation.xml", b"<p/>")])
    plain = F.docx_entries([("notes.txt", b"hello")])
    for data in (xlsx, pptx, plain):
        assert _refused(data) == ("kind", "kind")


def _entries(data: bytes) -> list:
    z = zipfile.ZipFile(io.BytesIO(data))
    return [(i.filename, z.read(i)) for i in z.infolist()]


def test_the_kind_comes_from_the_content_wherever_word_s_entries_sit_in_the_archive() -> None:
    """A Word document whose first entry is a 20 KB thumbnail is still a Word document (Step 0's 4 KB window would
    have refused it; the structure decides)."""
    data = F.docx_entries([("docProps/thumbnail.jpeg", bytes(range(256)) * 80)] + _entries(F.docx()))
    _passes(data, "docx")


def test_word_s_password_wrapper_is_refused_as_a_password() -> None:
    """Word saves a password-protected .docx as a compound file holding the streams `EncryptionInfo` and
    `EncryptedPackage` (MS-OFFCRYPTO 2.3.4); a plain .doc has neither."""
    name = "EncryptedPackage".encode("utf-16-le")
    data = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 504 + b"\x00" * 64 + name + b"\x00" * 200
    assert _refused(data) == ("password", "ole.encrypted")


# ───────────────────────────────────────────── 2. DOCX ─────────────────────────────────────────────

def test_a_macro_document_or_a_template_renamed_docx_is_refused() -> None:
    assert _refused(F.docx(main_type=F.DOCM_MAIN)) == ("active", "docx.main")
    assert _refused(F.docx(main_type=F.DOTX_MAIN)) == ("active", "docx.main")


def test_a_document_whose_main_part_has_no_override_is_refused() -> None:
    no_override = F.content_types().replace(
        f'<Override PartName="/word/document.xml" ContentType="{F.WORD_MAIN}"/>'.encode(), b"")
    assert _refused(F.docx(replace={"[Content_Types].xml": no_override})) == ("active", "docx.main")


@pytest.mark.parametrize("kw", [
    {"extra": {"word/vbaProject.xml": b"<x/>"}},                                                   # vbaProject, by name
    {"defaults": (("bin", "application/vnd.ms-office.vbaProject"),)},                              # vbaProject, by type
    {"extra": {"word/vbaData.xml": b"<x/>"}},                                                      # vbaData
    {"extra": {"word/activeX/activeX1.xml": b"<x/>"}},                                             # activeX
    {"overrides": (("/word/media/o.xml", "application/vnd.openxmlformats-officedocument.oleObject"),)},  # oleObject
    {"extra": {"word/embeddings/Microsoft_Excel_Worksheet.xlsx": b"PK"}},                          # embeddings/
    {"extra": {"word/printerSettings/printerSettings1.bin": b"\x00" * 8}},                         # a .bin entry
], ids=["vbaProject-name", "vbaProject-type", "vbaData", "activeX", "oleObject-type", "embeddings", "bin"])
def test_a_macro_activex_ole_embedded_or_binary_part_is_refused(kw) -> None:
    assert _refused(F.docx(**kw)) == ("active", "docx.binary")


def test_an_embedded_document_altchunk_is_refused() -> None:
    data = F.docx(doc_rels=(("rId9", REL + "aFChunk", "afchunk.htm"),), extra={"word/afchunk.htm": b"<html></html>"})
    assert _refused(data) == ("active", "docx.altchunk")


@pytest.mark.parametrize("rel", [
    ("rId9", REL + "attachedTemplate", "https://example.com/t.dotm", "External"),       # an outside template
    ("rId9", REL + "image", "https://example.com/p.png", "External"),                     # a linked picture
    ("rId9", REL + "oleObject", "file:///C:/x.xlsx", "External"),                         # a linked OLE object
    ("rId9", REL + "subDocument", "https://example.com/s.docx", "External"),
    ("rId9", REL + "hyperlink", "file:///C:/Windows/System32/calc.exe", "External"),       # a link to a file
    ("rId9", REL + "hyperlink", "\\\\server\\share\\x.docx", "External"),                 # a share
    ("rId9", REL + "hyperlink", "javascript:alert(1)", "External"),
], ids=["template", "image", "ole", "subdoc", "hyperlink-file", "hyperlink-share", "hyperlink-javascript"])
def test_an_outside_target_that_is_not_a_web_or_mail_link_is_refused(rel) -> None:
    assert _refused(F.docx(doc_rels=(rel,))) == ("active", "docx.external")


def test_web_and_mail_links_are_kept() -> None:
    _passes(F.docx(doc_rels=(
        ("rId7", REL + "hyperlink", "https://github.com/", "External"),
        ("rId8", REL + "hyperlink", "HTTP://example.com/a?b=c", "External"),
        ("rId9", REL + "hyperlink", "mailto:someone@example.com", "External"),
    )), "docx")


@pytest.mark.parametrize("code_runs", [
    ("DDE", "AUTO c:\\\\windows\\\\system32\\\\cmd.exe \"/k calc\""),   # split across runs, as Word splits it
    ("INCLUDE", "TEXT \"https://example.com/x.docx\" "),              # neither half is a field's name alone
    (" DDE c:\\\\x.exe \"a\" ",),
    (" ddeauto c:\\\\x.exe ",),                                       # field names read in any case
    (" INCLUDETEXT \"https://example.com/x.docx\" ",),
    (" INCLUDEPICTURE \"https://example.com/p.png\" \\d ",),
    (" LINK Excel.Sheet.8 \"c:\\\\x.xls\" ",),
    (" IMPORT \"https://example.com/p.png\" ",),
], ids=["DDEAUTO-split", "INCLUDETEXT-split", "DDE", "ddeauto", "INCLUDETEXT", "INCLUDEPICTURE", "LINK", "IMPORT"])
def test_a_field_that_fetches_or_runs_something_is_refused(code_runs) -> None:
    assert _refused(F.docx(body=F.field(*code_runs))) == ("active", "docx.field")


def test_a_simple_field_that_fetches_is_refused() -> None:
    body = '<w:p><w:fldSimple w:instr=" INCLUDETEXT &quot;c:\\\\x.docx&quot; "><w:r><w:t>x</w:t></w:r></w:fldSimple></w:p>'
    assert _refused(F.docx(body=body)) == ("active", "docx.field")


def test_ordinary_fields_are_kept_hyperlink_page_and_a_date() -> None:
    """HYPERLINK names LINK only inside its own word: a field is judged by its type, its code's first word."""
    _passes(F.docx(body=F.field(" HYPER", "LINK \"https://example.com/\" ") + F.field(" PAGE ") + F.field(" DATE ")),
            "docx")


@pytest.mark.parametrize("part,data", [
    ("word/document.xml", b'<?xml version="1.0"?><!DOCTYPE w:document [<!ENTITY a "b">]><w:document/>'),
    ("word/_rels/document.xml.rels", b'<?xml version="1.0"?><!ENTITY x SYSTEM "file:///etc/passwd"><Relationships/>'),
], ids=["doctype", "entity"])
def test_an_xml_part_with_a_doctype_or_an_entity_is_refused_before_it_is_parsed(part, data) -> None:
    assert _refused(F.docx(replace={part: data})) == ("active", "docx.dtd")


def test_xml_parts_over_20_mb_decompressed_in_all_are_refused_as_a_zip_bomb() -> None:
    fc = _checks()
    assert fc.DOCX_XML_BUDGET == 20 * 1024 * 1024
    pad = b" " * (fc.DOCX_XML_BUDGET + 1)
    bomb = F.docx(extra={"word/styles.xml": b'<?xml version="1.0"?><w:styles xmlns:w="' + F.W.encode() + b'">'
                         + pad + b"</w:styles>"})
    assert len(bomb) < 100_000, "the bomb is small on the wire, as one is"
    assert _refused(bomb) == ("active", "docx.bomb")


@pytest.mark.parametrize("old,new", [
    ("word/zz/../a.xml", "word/zz/../a.xml"),                 # a parent step (written as it is)
    ("Xword/a.xml", "/word/a.xml"),                           # absolute
    ("word_a.xml", "word\\a.xml"),                            # a backslash
    ("Xc/word.xml", "C:/word.xml"),                           # a drive letter
    ("word/aZ.xml", "word/a\x01.xml"),                        # a control character
], ids=["dotdot", "absolute", "backslash", "drive", "control"])
def test_an_entry_name_that_climbs_out_or_carries_a_control_character_is_refused(old, new) -> None:
    data = F.docx(extra={old: b"<x/>"})
    if old != new:
        data = F.patch_name(data, old, new)
    assert _refused(data) == ("active", "docx.name")


def test_two_entries_with_one_name_are_refused_in_any_case() -> None:
    same = F.docx_entries(_entries(F.docx(extra={"word/styles.xml": b"<x/>"})) + [("word/styles.xml", b"<y/>")])
    assert _refused(same) == ("active", "docx.duplicate")
    case = F.docx(extra={"word/styles.xml": b"<x/>", "word/Styles.xml": b"<y/>"})
    assert _refused(case) == ("active", "docx.duplicate")


def test_more_than_500_entries_are_refused_and_500_are_read() -> None:
    fc = _checks()
    assert fc.DOCX_MAX_ENTRIES == 500
    base = len(zipfile.ZipFile(io.BytesIO(F.docx())).infolist())
    filler = {f"word/media/i{n}.png": b"x" for n in range(500 - base)}
    _passes(F.docx(extra=filler), "docx")
    filler["word/media/one-more.png"] = b"x"
    assert _refused(F.docx(extra=filler)) == ("active", "docx.entries")


def test_an_encrypted_entry_is_refused_as_a_password() -> None:
    data = F.flag_encrypted(F.docx(extra={"word/styles.xml": b"<x/>"}), "word/styles.xml")
    assert _refused(data) == ("password", "docx.encrypted")


def test_a_compression_other_than_stored_or_deflate_is_refused_as_unreadable() -> None:
    buf = io.BytesIO(F.docx())
    with zipfile.ZipFile(buf, "a") as z:
        z.writestr(zipfile.ZipInfo("word/styles.xml"), b"<x/>", compress_type=zipfile.ZIP_BZIP2)
    assert _refused(buf.getvalue()) == ("unreadable", "docx.method")


def test_a_stored_entry_is_read() -> None:
    _passes(F.docx(compression=zipfile.ZIP_STORED), "docx")


def test_a_damaged_part_is_refused_as_unreadable() -> None:
    data = bytearray(F.docx(compression=zipfile.ZIP_STORED))
    at = data.find(b"<w:body>")
    data[at + 1] ^= 0x20                                         # one byte changed: its CRC no longer matches
    assert _refused(bytes(data)) == ("unreadable", "docx.corrupt")


def test_a_part_that_is_not_xml_is_refused_as_unreadable() -> None:
    assert _refused(F.docx(replace={"word/document.xml": b"<w:document><w:body>"})) == ("unreadable", "docx.xml")


def test_an_archive_without_its_content_types_or_its_document_is_refused_as_unreadable() -> None:
    assert _refused(F.docx(drop=("[Content_Types].xml",))) == ("unreadable", "docx.content_types")
    data = F.docx(drop=("word/document.xml",), extra={"word/styles.xml": b"<x/>"})
    assert _refused(data) == ("unreadable", "docx.document")


def test_a_damaged_archive_that_starts_like_one_is_refused_as_unreadable() -> None:
    assert _refused(b"PK\x03\x04" + b"\x00" * 200) == ("unreadable", "docx.zip")


# ───────────────────────────────────────────── 3. PDF ─────────────────────────────────────────────

def _with_catalog(extra: bytes) -> bytes:
    return F.pdf(F.pdf_objects(catalog_extra=extra))


def test_names_inside_strings_and_longer_names_are_not_refused() -> None:
    """`(Node/JS)` is text, not a name, on a compressed page (read loosely) and in the open (read as objects), nested
    and escaped parentheses too; and `/JSON` is not `/JS`."""
    _passes(F.pdf(F.pdf_objects(content=b"BT /F1 12 Tf (HTML/CSS/JS and /JavaScript) Tj ET")), "pdf")
    _passes(_with_catalog(b"/Title (Node/JS (and /JavaScript) \\) /XFA /EmbeddedFile) "), "pdf")
    _passes(_with_catalog(b"/JSON (x) /XFAX 1 /JSX <4a53> "), "pdf")


def test_ordinary_s_entries_are_kept_tagged_structure_a_transparency_group_page_labels_and_safe_actions() -> None:
    _passes(F.pdf(F.pdf_objects(
        catalog_extra=b"/StructTreeRoot << /K << /S /P /Pg 3 0 R /K 0 >> >> /PageLabels << /Nums [0 << /S /D >>] >> "
                      b"/OpenAction << /S /GoTo /D [3 0 R /Fit] >> ",
        page_extra=b"/Group << /S /Transparency /CS /DeviceRGB >> /Annots [<< /Type /Annot /Subtype /Link "
                   b"/Rect [0 0 1 1] /A << /S /URI /URI (https://github.com/) >> >> << /Type /Annot /Subtype /Link "
                   b"/Rect [0 0 1 1] /A << /S /Named /N /NextPage >> >>] ")), "pdf")


@pytest.mark.parametrize("name", [b"JS", b"JavaScript", b"EmbeddedFile", b"EmbeddedFiles", b"FileAttachment",
                                  b"RichMedia", b"XFA"])
def test_each_refused_name_is_refused_wherever_it_stands(name) -> None:
    assert _refused(_with_catalog(b"/Extra << /%s 1 >> " % name)) == ("active", "pdf.name")


def test_a_pdf_opening_with_javascript_is_refused() -> None:
    assert _refused(_with_catalog(b"/OpenAction << /S /JavaScript /JS (app.alert(1)) >> ")) == ("active", "pdf.name")


def test_a_name_written_with_hex_escapes_is_read_as_its_letters() -> None:
    assert _refused(_with_catalog(b"/OpenAction << /S /J#61vaScript /J#53 (app.alert(1)) >> ")) == ("active", "pdf.name")


def test_javascript_inside_an_object_stream_is_refused() -> None:
    objs = F.pdf_objects() + [F.objstm([(7, b"<< /S /JavaScript /JS (app.alert(1)) >>")])]
    assert _refused(F.pdf(objs)) == ("active", "pdf.name")


def test_an_object_stream_with_no_filter_is_read_too() -> None:
    objs = F.pdf_objects() + [F.objstm([(7, b"<< /S /Launch /F (calc.exe) >>")], flate=False)]
    assert _refused(F.pdf(objs)) == ("active", "pdf.action")


def test_a_name_in_any_flate_stream_is_read_like_one_in_the_open() -> None:
    assert _refused(F.pdf(F.pdf_objects(content=b"/Extra << /JavaScript 1 >> BDC EMC"))) == ("active", "pdf.name")


def test_an_action_dictionary_in_a_page_s_compressed_content_is_refused() -> None:
    assert _refused(F.pdf(F.pdf_objects(content=b"/Span << /S /Launch /F (x) >> BDC EMC"))) == ("active", "pdf.action")


@pytest.mark.parametrize("extra", [b"/Type /XObject /Subtype /Image /Width 8 /Height 8 /BitsPerComponent 8",
                                   b"/Length1 64", b"/Subtype /OpenType", b"/Type /XRef /Size 3 /W [1 1 1]",
                                   b"/Type /Metadata /Subtype /XML"],
                         ids=["image", "fontfile2", "fontfile3", "xref", "metadata"])
def test_a_picture_a_font_program_cross_references_and_metadata_are_not_read_as_pdf_syntax(extra) -> None:
    """No reader reads these bytes as objects or operators, so no dictionary hides in them; read as a page, a real
    Chrome-printed deck's pictures came to 527 MB and seven real PDFs were refused as bombs (the module's
    `_not_pdf_syntax`). Bytes that would be refused on a page pass here."""
    pixels = b"<< /S /JavaScript /JS (x) >> /Launch " * 4
    _passes(F.pdf(F.pdf_objects() + [F.stream(pixels, extra)]), "pdf")


def test_a_picture_over_the_budget_is_not_decompressed_so_it_is_no_bomb() -> None:
    fc = _checks()
    big = F.stream(b"\x00" * (fc.PDF_INFLATE_BUDGET + 1), b"/Type /XObject /Subtype /Image /Width 1 /Height 1")
    _passes(F.pdf(F.pdf_objects() + [big]), "pdf")


def test_an_inline_picture_s_bytes_on_a_page_are_stepped_over() -> None:
    page = b"q BI /W 4 /H 4 /BPC 8 /CS /G ID \x00/JS(\x01 /JavaScript \x02 EI Q BT /F1 12 Tf (ok) Tj ET"
    _passes(F.pdf(F.pdf_objects(content=page)), "pdf")


@pytest.mark.parametrize("action", [b"Launch", b"SubmitForm", b"ImportData", b"GoToR", b"GoToE", b"Hide",
                                    b"ResetForm", b"Sound", b"Movie", b"Rendition", b"SetOCGState", b"Thread",
                                    b"Trans", b"GoTo3DView", b"GoToDp", b"RichMediaExecute"])
def test_any_action_but_goto_uri_and_named_is_refused(action) -> None:
    assert _refused(_with_catalog(b"/OpenAction << /S /%s /F (x) >> " % action)) == ("active", "pdf.action")


def test_a_launch_action_in_an_object_stream_is_refused() -> None:
    objs = F.pdf_objects() + [F.objstm([(7, b"<< /Type /Action /S /Launch /F (cmd.exe) >>")])]
    assert _refused(F.pdf(objs)) == ("active", "pdf.action")


@pytest.mark.parametrize("uri", [b"(file:///C:/Windows/System32/calc.exe)", b"(javascript:alert(1))",
                                 b"(data:text/html,x)", b"(x.html)", b"<66696c653a2f2f2f633a2f78>",
                                 b"(fi\\154e:///c:/x)", b"9 0 R"],
                         ids=["file", "javascript", "data", "relative", "hex-file", "octal-file", "indirect"])
def test_a_uri_that_is_not_a_web_or_mail_link_is_refused(uri) -> None:
    assert _refused(_with_catalog(b"/OpenAction << /S /URI /URI %s >> " % uri)) == ("active", "pdf.uri")


def test_web_and_mail_uris_are_kept() -> None:
    """And a web link written with an escape or in hexadecimal is read as the link it is."""
    for uri in (b"(https://example.com/)", b"(http://example.com/)", b"(mailto:a@example.com)", b"(HTTPS://X.ORG)",
                b"(ht\\164ps://example.com/)", b"<68747470733a2f2f782e6f7267>"):
        _passes(_with_catalog(b"/OpenAction << /S /URI /URI %s >> " % uri), "pdf")


def test_an_encrypted_pdf_is_refused_as_a_password() -> None:
    data = F.pdf(trailer_extra=b"/Encrypt << /Filter /Standard /V 2 /R 3 /O <00> /U <00> /P -4 >> ")
    assert _refused(data) == ("password", "pdf.encrypt")


def test_a_pdf_with_no_end_marker_in_its_last_1024_bytes_is_refused_as_unreadable() -> None:
    assert _refused(F.pdf(eof=b"")) == ("unreadable", "pdf.eof")
    assert _refused(F.pdf(tail=b" " * 1025)) == ("unreadable", "pdf.eof")
    _passes(F.pdf(tail=b" " * 1000), "pdf")


def test_an_object_stream_with_another_filter_or_that_does_not_decompress_is_refused_as_unreadable() -> None:
    hexed = F.pdf(F.pdf_objects() + [F.objstm([(7, b"<< /A 1 >>")], filter_name=b"ASCIIHexDecode")])
    assert _refused(hexed) == ("unreadable", "pdf.objstm_filter")
    broken = F.pdf(F.pdf_objects() + [b"<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length 12 >>\nstream\n"
                                       b"not deflate!\nendstream"])
    assert _refused(broken) == ("unreadable", "pdf.inflate")


def test_more_than_50_mb_decompressed_in_all_is_refused_and_less_is_read() -> None:
    fc = _checks()
    assert fc.PDF_INFLATE_BUDGET == 50 * 1024 * 1024
    near = F.pdf(F.pdf_objects() + [F.objstm([(7, b"<< /A 1 >>" + b" " * (fc.PDF_INFLATE_BUDGET - 4096))])])
    _passes(near, "pdf")
    over = F.pdf(F.pdf_objects() + [F.objstm([(7, b"<< /A 1 >>" + b" " * (fc.PDF_INFLATE_BUDGET + 1))])])
    assert len(over) < 200_000
    assert _refused(over) == ("active", "pdf.bomb")


def test_nesting_deeper_than_any_real_file_is_refused_as_unreadable_not_a_crash() -> None:
    assert _refused(_with_catalog(b"/Deep " + b"[" * 100_000 + b"]" * 100_000 + b" ")) == ("unreadable", "pdf.depth")


def test_the_checker_imports_the_standard_library_only() -> None:
    """A1.4: no new dependency. Every import of the module is a standard library module."""
    import ast
    import pathlib
    import sys
    src = pathlib.Path(_checks().__file__).read_text(encoding="utf-8")
    names = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Import):
            names.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            names.add(node.module.split(".")[0])
    assert names and names <= set(sys.stdlib_module_names) | {"__future__"}, names - set(sys.stdlib_module_names)


# ─────────────────────────── 4. Server rework 1 (Amendment 4): MAIN's attacks, RB1 to RB6 ───────────────────────────
# MAIN built each of these as a file at the gate (foxy-extras `evidence/intern/part-b-server-gate/probe_checks.py`):
# every one passed `check()`. Here as they are, or tightened.

def _opening(action_body: bytes, *more: tuple) -> bytes:
    """A PDF whose catalog opens object 7 (`/OpenAction 7 0 R`) with this body, and any (number, body) objects more,
    numbered as given (the five plain objects first)."""
    objs = dict(enumerate(F.pdf_objects(catalog_extra=b"/OpenAction 7 0 R "), start=1))
    objs[7] = action_body
    objs.update(dict(more))
    return F.pdf([objs.get(n, b"null") for n in range(1, max(objs) + 1)])


# RB1 · a dictionary read as a reader reads it

@pytest.mark.parametrize("body", [
    b"<< 0 /S /Launch /F (cmd.exe) >>",                       # MAIN's R1: pdf.js skips the 0 and reads /S /Launch
    b"<< 0 /S /URI /URI (file://attacker/share/x) >>",        # R1b
    b"<< /S /GoTo /D >>",                                     # an odd count
    b"<< /X 1 2 /S /Launch >>",                               # `2` where a key stands
    b"<< (k) /S /Launch /F (x) >>",                           # a string where a key stands
    b"<< 0 /S /Launch 0 >>",                                  # even, every pair misread: (0 /S), (/Launch 0)
], ids=["R1-number-first", "R1b", "odd", "number-key", "string-key", "even-misaligned"])
def test_a_dictionary_with_anything_but_a_name_where_a_key_stands_or_an_odd_count_is_refused(body) -> None:
    assert _refused(_opening(body)) == ("active", "pdf.dict")


def test_a_misaligned_dictionary_is_refused_in_an_object_stream_and_on_a_page_too() -> None:
    hidden = F.pdf(F.pdf_objects() + [F.objstm([(7, b"<< 0 /S /Launch /F (cmd.exe) >>")])])
    assert _refused(hidden) == ("active", "pdf.dict")
    assert _refused(F.pdf(F.pdf_objects(content=b"/Span << 0 /S /Launch >> BDC EMC"))) == ("active", "pdf.dict")


@pytest.mark.parametrize("target", [b"/GoToR", b"/Launch"], ids=["R2-GoToR", "R2b-Launch"])
def test_an_s_given_by_reference_is_resolved_and_refused_when_it_names_an_action(target) -> None:
    """MAIN's R2 and R2b: `/S 9 0 R` with object 9 the action's name; a reader resolves the reference."""
    assert _refused(_opening(b"<< /S 9 0 R /F (\\\\\\\\attacker\\\\share\\\\x.pdf) >>", (9, target))) == \
        ("active", "pdf.action")


def test_an_s_by_reference_is_followed_into_an_object_stream_and_through_a_reference() -> None:
    in_stream = _opening(b"<< /S 9 0 R /F (cmd.exe) >>", (8, F.objstm([(9, b"/Launch")])))
    assert _refused(in_stream) == ("active", "pdf.action")
    chained = _opening(b"<< /S 9 0 R /F (cmd.exe) >>", (9, b"10 0 R"), (10, b"/Launch"))
    assert _refused(chained) == ("active", "pdf.action")


def test_an_s_that_names_no_refused_action_is_kept_a_number_a_glyph_s_drawing_and_a_safe_action() -> None:
    """Measured on the real PDFs in foxy-extras: 10 carry `/S` as a number (a linearized file's hint stream, the
    shared-object table's offset) and 2 as a reference (a Type 3 font's `/CharProcs`, the drawing of the glyph `S`):
    neither is an action, and all 12 pass. A reference that leads to GoTo, or to nothing, is no refused action."""
    hint = F.stream(b"\x00" * 16, b"/S 4 /I 8")
    glyphs = b"<< /Type /Font /Subtype /Type3 /CharProcs << /S 9 0 R /a 9 0 R >> >>"
    _passes(_opening(b"<< /S /GoTo /D [3 0 R /Fit] >>", (8, hint), (9, F.stream(b"0 0 d0 0 0 1 1 re f")),
                     (10, glyphs)), "pdf")
    _passes(_opening(b"<< /S 9 0 R /D [3 0 R /Fit] >>", (9, b"/GoTo")), "pdf")
    _passes(_opening(b"<< /S 99 0 R >>"), "pdf")


def test_a_repeated_s_is_judged_at_each_place() -> None:
    """A reader that keeps a key's first value reads `/S /Launch` here, one that keeps its last `/S /GoTo`."""
    assert _refused(_opening(b"<< /S /Launch /S /GoTo /F (cmd.exe) >>")) == ("active", "pdf.action")


# RB2 · nothing the checker does not read can hold an object a reader finds

@pytest.mark.parametrize("key", [b"Type", b"Subtype", b"Filter", b"DecodeParms", b"N", b"First"])
def test_a_stream_whose_reading_keys_are_given_by_reference_is_refused(key) -> None:
    """RB2 a, MAIN's R3 among them (an object stream whose `/Filter` is `12 0 R`, object 12 `/FlateDecode`)."""
    entries = {b"Type": b"/ObjStm", b"Subtype": b"/Image", b"Filter": b"/FlateDecode", b"DecodeParms": b"<< >>",
               b"N": b"1", b"First": b"4"}
    data = zlib.compress(b"7 0 << /S /JavaScript /JS (x) >>")
    keys = b" ".join(b"/%s %s" % (k, b"12 0 R" if k == key else v) for k, v in entries.items() if k != b"Subtype")
    if key == b"Subtype":
        keys += b" /Subtype 12 0 R"
    body = b"<< %s /Length %d >>\nstream\n" % (keys, len(data)) + data + b"\nendstream"
    assert _refused(_opening(b"<< /S /GoTo /D [3 0 R /Fit] >>", (8, body), (12, entries[key]))) == \
        ("active", "pdf.stream_ref")


def test_a_stream_with_n_and_first_is_read_as_an_object_stream_whatever_it_calls_itself() -> None:
    """RB2 b, MAIN's R3b: `/N` and `/First`, no `/Type /ObjStm`, marked as a picture: a reader that finds object 7 in
    it by the cross-reference reads it as an object stream, so the checker does too."""
    content = b"7 0 << /S /Launch /F (cmd.exe) >>"
    data = zlib.compress(content)
    body = b"<< /N 1 /First 4 /Subtype /Image /Filter /FlateDecode /Length %d >>\nstream\n" % len(data) + data + \
        b"\nendstream"
    assert _refused(F.pdf(F.pdf_objects() + [body])) == ("active", "pdf.action")


def test_a_stream_read_as_pdf_syntax_with_a_predictor_is_refused() -> None:
    """RB2 c: no real file in foxy-extras has a predictor on a stream read as PDF syntax (the census: only on
    cross-reference streams, `/Predictor 12`), so one is refused rather than read wrong."""
    parms = b"/DecodeParms << /Predictor 12 /Columns 5 >>"
    objstm = F.objstm([(7, b"<< /A 1 >>")]).replace(b"/Type /ObjStm", parms + b" /Type /ObjStm")
    assert _refused(F.pdf(F.pdf_objects() + [objstm])) == ("unreadable", "pdf.predictor")
    page = F.pdf(F.pdf_objects()).replace(b"/Filter /FlateDecode", b"/Filter /FlateDecode " + parms, 1)
    assert _refused(page) == ("unreadable", "pdf.predictor")


def test_a_predictor_given_by_reference_is_refused_too() -> None:
    """A reader resolves `/Predictor 7 0 R` to 12 and undoes it; read as no predictor, the checker would read other
    bytes than the reader."""
    parms = b"/DecodeParms << /Predictor 7 0 R /Columns 5 >>"
    objstm = F.objstm([(9, b"<< /A 1 >>")]).replace(b"/Type /ObjStm", parms + b" /Type /ObjStm")
    assert _refused(F.pdf(F.pdf_objects() + [objstm, b"12"])) == ("unreadable", "pdf.predictor")


def test_a_cross_reference_stream_is_read_with_its_png_predictor_undone() -> None:
    """Read through the predictor, its entries say where each object is: a wrong one is refused. (Left undone, PNG
    Up turns every row after the first into a free entry, its type byte 1 minus 1, so nothing would be checked: the
    battery's survivor F81, until this test held a wrong offset.)"""
    _passes(F.pdf_xref_stream(), "pdf")
    _passes(F.pdf_xref_stream(png_up=True), "pdf")
    assert _refused(F.pdf_xref_stream(png_up=True, tamper={4: 5})) == ("active", "pdf.hidden_object")


def _literal_hidden() -> bytes:
    """MAIN's R4: object 7 written inside a balanced literal string, the cross-reference pointing at it, the catalog
    opening it."""
    body = bytearray(b"%PDF-1.7\n")
    offs = {}
    offs[1] = len(body)
    body += b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 7 0 R >>\nendobj\n"
    offs[2] = len(body)
    body += b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
    offs[3] = len(body)
    body += b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n"
    offs[4] = len(body)
    body += b"4 0 obj\n(pad "
    offs[7] = len(body)
    body += b"7 0 obj << /S /JavaScript /JS (x) >> endobj)\nendobj\n"
    xref = len(body)
    body += b"xref\n0 8\n0000000000 65535 f \n"
    for i in range(1, 8):
        body += (b"%010d 00000 n \n" % offs[i]) if i in offs else b"0000000000 65535 f \n"
    body += b"trailer\n<< /Size 8 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % xref
    return bytes(body)


def test_an_object_where_the_reading_steps_over_it_is_refused() -> None:
    """RB2 d: MAIN's R4 (inside a literal string), and inside a comment and a picture's bytes, where a reader
    rebuilding the file would find it."""
    assert _refused(_literal_hidden()) == ("active", "pdf.hidden_object")
    comment = F.pdf(F.pdf_objects(catalog_extra=b"\n% 7 0 obj << /S /Launch /F (x) >> endobj\n"))
    assert _refused(comment) == ("active", "pdf.hidden_object")
    picture = F.stream(b"\n7 0 obj << /S /Launch /F (x) >> endobj\n", b"/Type /XObject /Subtype /Image", flate=False)
    assert _refused(F.pdf(F.pdf_objects() + [picture])) == ("active", "pdf.hidden_object")


def test_an_id_at_the_top_level_is_a_word_not_a_picture_whose_bytes_are_stepped_over() -> None:
    """Inline pictures live on a page; read in the open, `ID` used to start a skip to `EI` that hid what lay
    between (the review's top-level `ID ... EI` run)."""
    assert _refused(_opening(b"<< /S /Launch /F (x) ID >> EI")) == ("active", "pdf.dict")
    assert _refused(F.pdf(F.pdf_objects() + [b"[ID << /S /Launch /F (x) >> EI]"])) == ("active", "pdf.action")


def test_each_offset_of_each_cross_reference_section_a_reader_follows_starts_an_object_read() -> None:
    """RB2 d: the table `startxref` names, each section `/Prev` names (an incremental update's), and a
    cross-reference stream: an offset that starts no object read is refused, on any of them."""
    plain = F.pdf()
    assert _refused(F.tamper_table(plain, 3, 5)) == ("active", "pdf.hidden_object")
    updated = F.incremental(F.tamper_table(plain, 3, 5), {6: b"<< /A 1 >>"})
    assert _refused(updated) == ("active", "pdf.hidden_object"), "the earlier section, reached by /Prev"
    assert _refused(F.incremental(plain, {6: b"<< /A 1 >>"}, tamper={6: 5})) == ("active", "pdf.hidden_object")
    assert _refused(F.pdf_xref_stream(png_up=True, tamper={3: 5})) == ("active", "pdf.hidden_object")
    _passes(F.incremental(plain, {6: b"<< /A 1 >>"}), "pdf")


def test_a_cross_reference_section_no_reader_follows_is_not_read() -> None:
    """Six real papers in foxy-extras carry an old cross-reference stream a later rewrite left behind, its offsets
    stale; `startxref` names the rewrite's table, so no reader reads the old stream, and the files pass."""
    stale = F.stream(bytes([1, 0, 0, 0, 5, 0]) * 6, b"/Type /XRef /Size 6 /W [1 4 1]")
    _passes(F.pdf(F.pdf_objects() + [stale]), "pdf")


def test_each_object_an_object_stream_lists_starts_where_the_reading_found_a_value() -> None:
    """An object stream's header says where each object starts; one that starts inside a string the reading took
    whole would be read by a reader and never by the checker."""
    content = b"7 0 8 7\n(x << /S /Launch /F (cmd.exe) >> )\n"
    data = zlib.compress(content)
    body = b"<< /Type /ObjStm /N 2 /First 8 /Filter /FlateDecode /Length %d >>\nstream\n" % len(data) + data + \
        b"\nendstream"
    assert _refused(F.pdf(F.pdf_objects() + [body])) == ("active", "pdf.hidden_object")
    _passes(F.pdf(F.pdf_objects() + [F.objstm([(7, b"12"), (8, b"13"), (9, b"<< /A 1 >>"), (10, b"/Name")])]), "pdf")


# RB3 · every XML part of a Word document is read

def test_a_body_kept_in_another_part_and_named_by_the_package_is_refused() -> None:
    """MAIN's D1: the body in `word/main.dat`, typed as Word's document by a Default, `_rels/.rels` naming it, a
    clean decoy `word/document.xml`."""
    dde = F.paragraph("x") + '<w:p><w:fldSimple w:instr="DDEAUTO c:\\\\x.exe &quot;/k calc&quot;"/></w:p>'
    data = F.docx(defaults=(("dat", F.WORD_MAIN),), extra={"word/main.dat": F.document(dde)},
                  replace={"_rels/.rels": F.rels((("rId1", F.REL + "officeDocument", "word/main.dat"),))})
    assert _refused(data) == ("active", "docx.office_document")


def test_every_part_typed_as_xml_is_read_whatever_its_name() -> None:
    dde = '<w:p><w:fldSimple w:instr="DDEAUTO c:\\\\x.exe"/></w:p>'
    by_default = F.docx(defaults=(("dat", "application/xml"),), extra={"word/notes.dat": F.document(dde)})
    assert _refused(by_default) == ("active", "docx.field")
    by_override = F.docx(overrides=(("/word/notes.bin2", "text/xml"),), extra={"word/notes.bin2": F.document(dde)})
    assert _refused(by_override) == ("active", "docx.field")


@pytest.mark.parametrize("rels,rule", [
    ((), "docx.office_document"),                                                        # none names the document
    ((("rId1", F.REL + "officeDocument", "word/other.xml"),), "docx.office_document"),
    ((("rId1", F.REL + "officeDocument", "word/document.xml"), ("rId2", F.REL + "officeDocument", "word/b.xml")),
     "docx.office_document"),
    ((("rId1", F.REL + "officeDocument", "https://example.com/d.xml", "External"),), "docx.external"),
], ids=["none", "elsewhere", "two", "outside"])
def test_the_package_names_word_s_main_document_and_nothing_else(rels, rule) -> None:
    """(An outside main document was refused before, by the outside-target rule: a control here.)"""
    extra = {"word/other.xml": F.document(), "word/b.xml": F.document()}
    data = F.docx(replace={"_rels/.rels": F.rels(rels)}, extra=extra)
    assert _refused(data) == ("active", rule)


def test_a_package_without_its_own_relationships_is_refused() -> None:
    """With no `_rels/.rels` Word opens nothing; no part can be said to be the one a reader opens."""
    assert _refused(F.docx(drop=("_rels/.rels",))) == ("active", "docx.office_document")


def test_the_package_s_relationships_may_be_written_as_word_and_strict_write_them() -> None:
    for target in ("word/document.xml", "/word/document.xml", "./word/document.xml"):
        for rel in (F.REL, F.STRICT_REL):
            _passes(F.docx(replace={"_rels/.rels": F.rels((("rId1", rel + "officeDocument", target),))}), "docx")


# RB4 · a field judged by what Word evaluates

def test_a_field_whose_type_a_nested_field_builds_is_refused() -> None:
    """MAIN's D2: `{ {QUOTE 68 68 69 65 85 84 79} "C:\\...\\cmd.exe" "/c calc" }`, which Word evaluates to DDEAUTO."""
    nested = ('<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:fldChar w:fldCharType="begin"/></w:r>'
              '<w:r><w:instrText>QUOTE 68 68 69 65 85 84 79</w:instrText></w:r>'
              '<w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>'
              '<w:r><w:instrText> "C:\\\\Windows\\\\System32\\\\cmd.exe" "/c calc"</w:instrText></w:r>'
              '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')
    assert _refused(F.docx(body=nested)) == ("active", "docx.field")
    blank_first = nested.replace("<w:r><w:fldChar w:fldCharType=\"begin\"/></w:r><w:r><w:fldChar",
                                 "<w:r><w:fldChar w:fldCharType=\"begin\"/></w:r><w:r><w:instrText> </w:instrText>"
                                 "</w:r><w:r><w:fldChar", 1)
    assert _refused(F.docx(body=blank_first)) == ("active", "docx.field"), "spaces are no first word"


def test_a_field_nested_after_its_parent_s_first_word_is_kept() -> None:
    body = ('<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> IF </w:instrText></w:r>'
            '<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> PAGE </w:instrText></w:r>'
            '<w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>1</w:t></w:r>'
            '<w:r><w:fldChar w:fldCharType="end"/></w:r><w:r><w:instrText> = 1 "one" "more"</w:instrText></w:r>'
            '<w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>one</w:t></w:r>'
            '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')
    _passes(F.docx(body=body), "docx")


@pytest.mark.parametrize("code", [' DATABASE \\d "c:\\\\x.mdb" ', ' INCLUDE "c:\\\\x.docx" ', ' include "x.docx" '],
                         ids=["DATABASE", "INCLUDE", "include"])
def test_database_and_include_are_fields_that_fetch(code) -> None:
    """Measured on the laptop's Word, 2026-12-08: INCLUDE (its field type 36) brought the named document's text in
    as INCLUDETEXT did, and DATABASE (78) opened the named file as a data source, each after Word's notice that the
    document "contains fields that can share data with external files"."""
    assert _refused(F.docx(body=F.field(code))) == ("active", "docx.field")


def test_a_field_s_code_in_a_tracked_deletion_is_read_as_code() -> None:
    body = ('<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:delInstrText> DDEAUTO c:\\\\x.exe '
            '</w:delInstrText></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')
    assert _refused(F.docx(body=body)) == ("active", "docx.field")


# RB5 · Strict Open XML

def test_fields_in_strict_open_xml_are_judged_as_in_transitional() -> None:
    """MAIN's D3: a `fldSimple` DDEAUTO in the Strict namespace; and a complex field there."""
    simple = '<w:p><w:fldSimple w:instr="DDEAUTO c:\\\\x.exe &quot;/k calc&quot;"/></w:p>'
    assert _refused(F.docx(replace={"word/document.xml": F.document(simple, ns=F.STRICT_W)})) == \
        ("active", "docx.field")
    complex_ = F.field(" INCLUDETEXT \"https://example.com/x.docx\" ")
    assert _refused(F.docx(replace={"word/document.xml": F.document(complex_, ns=F.STRICT_W)})) == \
        ("active", "docx.field")


def test_a_plain_strict_document_passes_as_word_s_own_strict_save_did() -> None:
    """Word's own "Strict Open XML Document" save (FileFormat 24, the laptop, 2026-12-08) passed, a PAGE field and a
    web link in it (foxy-extras `evidence/intern/part-b-server-rework1/`); this one is laid out as that file is."""
    strict = F.docx(replace={"word/document.xml": F.document(F.paragraph("A test document") + F.field(" PAGE "),
                                                            ns=F.STRICT_W),
                             "_rels/.rels": F.rels((("rId1", F.STRICT_REL + "officeDocument", "word/document.xml"),))},
                    doc_rels=(("rId9", F.STRICT_REL + "hyperlink", "https://example.com/", "External"),))
    _passes(strict, "docx")


# RB6 · bounded time and memory on the public route

def _cpu_check(data: bytes):
    """The check's answer and this thread's CPU seconds (not the wall clock: a busy laptop running every suite at
    once slows the clock, not the work)."""
    import time
    fc = _checks()
    t = time.thread_time()
    try:
        got = fc.check(data)
    except fc.Refused as exc:
        got = (exc.code, exc.rule)
    return got, time.thread_time() - t


def _in_objstm(payload: bytes) -> bytes:
    content = b"7 0\n" + payload
    return F.pdf(F.pdf_objects() + [F.stream(content, b"/Type /ObjStm /N 1 /First 4")])


@pytest.mark.parametrize("payload,expected", [
    (b"[" + b"/a" * 2_100_000 + b"]", ("active", "pdf.work")),              # MAIN's R8: names, 2.1 million
    (b"[" + b"<</S/GoTo>>" * 550_000 + b"]", ("active", "pdf.work")),       # small dictionaries, 2.2 million tokens
    (b"(" * 2_100_000, ("active", "pdf.work")),                             # one string nested 2.1 million deep
    (b"[" * 100_000, ("unreadable", "pdf.depth")),                          # the deepest nesting, refused at 257
], ids=["names", "dictionaries", "parentheses", "nesting"])
def test_each_pdf_worst_case_ends_within_its_work_budget(payload, expected) -> None:
    """Each just past PDF_WORK_BUDGET, so it is refused within the budget: the reading stops at the budget whatever
    lies past it, the 48 MB cases too (measured in foxy-extras `evidence/intern/part-b-server-rework1/`: 1.1 to 2.2 s
    and at most 103 MB on the laptop; 25 to 56 s before, MAIN's 48 MB case not done in 600 s). Under 5 s of CPU."""
    got, cpu = _cpu_check(_in_objstm(payload))
    assert got == expected and cpu < 5.0, (got, f"{cpu:.1f} s of CPU")


def test_a_long_array_of_numbers_is_read_as_one_token() -> None:
    """4 MB of `0 ` in the open, a file under 5 MB: 2 million tokens took 5.8 s before (and the run's regex 1.2 GB
    of memory, until its repeat was made possessive)."""
    data = F.pdf(F.pdf_objects() + [b"[" + b"0 " * (2 * 1024 * 1024 - 1024) + b"]"])
    got, cpu = _cpu_check(data)
    assert got == "pdf" and cpu < 1.5, (got, cpu)


def _peak(data: bytes) -> tuple:
    """The check's answer and Python's peak memory during it (the file built before, so not counted)."""
    import tracemalloc
    fc = _checks()
    tracemalloc.start()
    try:
        try:
            got = fc.check(data)
        except fc.Refused as exc:
            got = (exc.code, exc.rule)
        return got, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def test_a_long_array_keeps_only_its_last_items_so_memory_follows_the_work() -> None:
    """300,000 names in one array, in the open: kept, they cost 300,000 entries; past PDF_ARRAY_KEEP an array keeps
    its last two."""
    fc = _checks()
    assert fc.PDF_ARRAY_KEEP == 1024
    got, peak = _peak(F.pdf(F.pdf_objects() + [b"[" + b"/a " * 300_000 + b"]"]))
    assert got == "pdf" and peak < 1_500_000, (got, peak)


def test_a_long_string_keeps_only_its_start() -> None:
    """A 4.5 MB string in the open: a URI is judged by its start, so a string keeps its first PDF_STRING_KEEP bytes."""
    fc = _checks()
    assert fc.PDF_STRING_KEEP == 4096
    got, peak = _peak(F.pdf(F.pdf_objects() + [b"(" + b"x" * (4_500_000) + b")"]))
    assert got == "pdf" and peak < 1_000_000, (got, peak)


def test_a_word_document_of_more_markup_than_the_budget_is_refused_before_it_is_parsed() -> None:
    """19 MB of tiny elements took 2.4 s and 321 MB of Python's memory before rework 1. Every `<` and, since rework 2
    (RC6), every `=` of every XML part counts, the XML declarations too: DOCX_MAX_MARKUP, 400,000 (the real files'
    most is 125,801: 66,648 `<` and 59,153 `=`; an element with its own attribute name costs about 540 bytes parsed,
    so the budget holds the worst shape near 108 MB)."""
    fc = _checks()
    assert fc.DOCX_MAX_MARKUP == 400_000
    whole = sum(z.count(b"<") + z.count(b"=") for z in (
        F.content_types(), F.rels((("rId1", F.REL + "officeDocument", "word/document.xml"),)),
        F.document("<w:p/>"), F.rels(())))
    room = fc.DOCX_MAX_MARKUP - whole
    _passes(F.docx(body="<w:p/>" * (room + 1)), "docx")
    assert _refused(F.docx(body="<w:p/>" * (room + 2))) == ("active", "docx.elements")
    # attributes count to the last `=`: elements of 1,000 each (one element holds at most DOCX_MAX_ATTRIBUTES since
    # rework 3, the same 1,000 names in each, as DOCX_MAX_NAMES bounds a part's), the last element one `=` short
    def element(n: int) -> str:
        return "<w:p " + " ".join(f'a{i}=""' for i in range(n)) + "/>"

    k, rest = divmod(room, 1001)                                   # the body has room + 1, as above
    _passes(F.docx(body=element(1000) * k + element(rest)), "docx")
    assert _refused(F.docx(body=element(1000) * k + element(rest + 1))) == ("active", "docx.elements")
    got, cpu = _cpu_check(F.docx(body="<w:p/>" * (19 * 1024 * 1024 // 6)))
    assert got == ("active", "docx.elements") and cpu < 1.0, (got, cpu)


def test_a_dictionary_of_more_items_than_any_real_file_has_is_refused() -> None:
    """Keys and values are held until a dictionary closes: past PDF_DICT_MAX_ITEMS (4,096; the real files' most is
    166) it is refused, so one dictionary cannot hold the whole budget's worth of values."""
    fc = _checks()
    items = fc.PDF_DICT_MAX_ITEMS // 2
    _passes(_in_objstm(b"<<" + b"".join(b"/k%d 1 " % i for i in range(items)) + b">>"), "pdf")
    assert _refused(_in_objstm(b"<<" + b"".join(b"/k%d 1 " % i for i in range(items + 1)) + b">>")) == \
        ("active", "pdf.work")


def test_the_budgets_are_the_measured_ones() -> None:
    """The numbers RB6's measurements chose (foxy-extras `evidence/intern/part-b-server-rework1/`), and rework 2's
    (`evidence/intern/part-b-server-rework2/`): RC4's digits, RC6's markup, RC7's values held and object streams."""
    fc = _checks()
    assert (fc.PDF_WORK_BUDGET, fc.PDF_DICT_MAX_ITEMS, fc.PDF_XREF_MAX) == (2_000_000, 4096, 2 * 1024 * 1024)
    assert (fc.PDF_MAX_DIGITS, fc.DOCX_MAX_MARKUP, fc.PDF_HELD_MAX, fc.PDF_OBJSTM_MAX) == \
        (20, 400_000, 262_144, 65_536)
    # rework 3's (`evidence/intern/part-b-server-rework3/`): RD1's namespace, names a part makes, `=` between two `<`
    assert (fc.DOCX_NAMESPACE_MAX, fc.DOCX_MAX_NAMES, fc.DOCX_MAX_ATTRIBUTES) == (1024, 4096, 1024)


# ─────────────────────── 5. Server rework 2 (Amendment 5): MAIN's cases, RC1 to RC7 and RC9 ───────────────────────
# MAIN built each of these as a file at rework 1's gate (foxy-extras `evidence/intern/part-b-server-rework1-gate/
# probe_rework1.py`): each passed `check()`, or raised out of it. Here as they are, or tightened.

def _with_table(objects: list, catalog_extra: bytes = b"") -> bytes:
    """MAIN's `with_table`: a PDF with a classic cross-reference table over objects 1, 3, 4 and `objects`, each given
    as (number, its bytes from `n 0 obj` to `endobj` or to wherever it stops)."""
    cat = b"1 0 obj\n<< /Type /Catalog /Pages 3 0 R %s>>\nendobj\n" % catalog_extra
    pages = (b"3 0 obj\n<< /Type /Pages /Kids [4 0 R] /Count 1 >>\nendobj\n"
             b"4 0 obj\n<< /Type /Page /Parent 3 0 R /MediaBox [0 0 612 792] >>\nendobj\n")
    out, offs = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"), {}
    for n, body in [(1, cat), (3, pages)] + objects:
        offs[n] = len(out)
        out += body
    offs[4] = offs[3] + pages.index(b"4 0 obj")
    size, x = max(offs) + 1, len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % size
    for i in range(1, size):
        out += (b"%010d 00000 n \n" % offs[i]) if i in offs else b"0000000000 65535 f \n"
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (size, x)
    return bytes(out)


# RC1 · the /S walk bounded

def _s_through_one_object(n: int, key: bytes = b"S") -> bytes:
    """MAIN's review 1 (`f1`): object 1 written n times, each a reference to a different object, then n objects
    `<< /S 1 0 R >>`; `key` names another key instead, for the same reading with no /S in it."""
    body = bytearray(b"%PDF-1.7\n")
    for k in range(n):
        body += b"1 0 obj %d 0 R endobj\n" % (100 + k)
    for _ in range(n):
        body += b"9 0 obj << /%s 1 0 R >> endobj\n" % key
    return bytes(body + b"%%EOF\n")


def test_an_s_walk_follows_each_object_once_so_80000_references_end_within_5_s() -> None:
    """MAIN's 80,000 case, 4.4 MB: 160 s at 3d93ea8a (each /S walked object 1's 80,000 references again; live, two
    such files held both check slots for 78 and 82 s). Each object is resolved once now: under 5 s of CPU, and it
    passes, no reference leading to an action."""
    got, cpu = _cpu_check(_s_through_one_object(80_000))
    assert got == "pdf" and cpu < 5.0, (got, f"{cpu:.1f} s of CPU")


def test_each_step_of_the_s_walk_is_charged_to_the_work_budget() -> None:
    """With /T for /S the file is read the same way and no walk is made; with /S the walk follows object 1's n
    references, one unit of PDF_WORK_BUDGET each at least."""
    fc = _checks()

    def work(data: bytes) -> int:
        reading = fc._Pdf(data)
        reading.check()
        return reading.work

    n = 3000
    assert work(_s_through_one_object(n)) - work(_s_through_one_object(n, b"T")) >= n


def test_a_reference_cycle_behind_an_s_ends_and_passes() -> None:
    """Each object is followed once, so a cycle of references (9 names 10, 10 names 9) ends the walk, and neither
    names an action. (A control, green at 3d93ea8a too: written with the battery, where a walk that follows an object
    again loops until the budget refuses the file.)"""
    _passes(_opening(b"<< /S 9 0 R /F (cmd.exe) >>", (9, b"10 0 R"), (10, b"9 0 R")), "pdf")


def test_an_s_chain_longer_than_64_is_followed_to_its_end() -> None:
    """Rework 1 followed at most 64 objects from each /S; with each object resolved once the walk needs no such cap,
    so a chain of 100 references is followed to the action at its end."""
    chain = [(9 + k, b"%d 0 R" % (10 + k)) for k in range(100)]
    assert _refused(_opening(b"<< /S 9 0 R /F (cmd.exe) >>", *chain, (109, b"/Launch"))) == ("active", "pdf.action")


# RC2 · an object stream read whatever its /Type, and each compressed entry checked

def _xref_typed_object_stream() -> bytes:
    """MAIN's review 2 (`f2`): stream 2 says /Type /XRef but carries /N and /First and object 5, a Launch action; a real
    cross-reference stream (6) maps 5 into 2 with a type-2 entry; the catalog's /OpenAction is 5 0 R."""
    cat = b"1 0 obj\n<< /Type /Catalog /Pages 3 0 R /OpenAction 5 0 R >>\nendobj\n"
    pages = (b"3 0 obj\n<< /Type /Pages /Kids [4 0 R] /Count 1 >>\nendobj\n"
             b"4 0 obj\n<< /Type /Page /Parent 3 0 R /MediaBox [0 0 612 792] >>\nendobj\n")
    inner = zlib.compress(b"5 0 << /S /Launch /F (calc.exe) >>")
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offs = {1: len(out)}
    out += cat
    offs[2] = len(out)
    out += (b"2 0 obj\n<< /Type /XRef /N 1 /First 4 /Filter /FlateDecode /Length %d >>\nstream\n" % len(inner) + inner
            + b"\nendstream\nendobj\n")
    offs[3] = len(out)
    out += pages
    offs[4] = offs[3] + pages.index(b"4 0 obj")
    offs[6] = len(out)
    rows = b""
    for i in range(7):
        if i == 0:
            rows += bytes([0]) + (0).to_bytes(4, "big") + (65535).to_bytes(2, "big")
        elif i == 5:
            rows += bytes([2]) + (2).to_bytes(4, "big") + (0).to_bytes(2, "big")
        else:
            rows += bytes([1]) + offs[i].to_bytes(4, "big") + (0).to_bytes(2, "big")
    out += (b"6 0 obj\n<< /Type /XRef /Size 7 /W [1 4 2] /Root 1 0 R /Length %d >>\nstream\n" % len(rows) + rows
            + b"\nendstream\nendobj\n")
    out += b"startxref\n%d\n%%%%EOF\n" % offs[6]
    return bytes(out)


def test_a_stream_typed_as_a_cross_reference_stream_with_n_and_first_is_read_as_an_object_stream() -> None:
    """RB2 b read any stream with /N and /First as an object stream, unless it said /Type /XRef: then it was kept for
    the chain alone and its objects never read. Read as an object stream first now, whatever else it says (no real
    file has such a stream: the census found none in 52 PDFs)."""
    assert _refused(_xref_typed_object_stream()) == ("active", "pdf.action")


def test_each_compressed_entry_names_an_object_stream_read_and_an_index_it_holds() -> None:
    """A cross-reference stream's type-2 entry (an object kept in an object stream), on the chain a reader follows:
    the stream it names must be one this reading read as an object stream, and the index one under its /N. The real
    files' 23,677 such entries, in 22 PDFs, all are."""
    objs = F.pdf_objects() + [F.objstm([(8, b"<< /A 1 >>")])]          # object 6 holds object 8
    _passes(F.pdf_xref_stream(objs, compressed={8: (6, 0)}), "pdf")
    assert _refused(F.pdf_xref_stream(objs, compressed={8: (6, 1)})) == ("active", "pdf.hidden_object"), "past /N"
    assert _refused(F.pdf_xref_stream(objs, compressed={8: (5, 0)})) == ("active", "pdf.hidden_object"), "a font"
    assert _refused(F.pdf_xref_stream(objs, compressed={8: (60, 0)})) == ("active", "pdf.hidden_object"), "none"


# RC3 · an object recorded whatever closes it

_HELD_OPEN = (b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction 8 0 R >>\nendobj\n"
              b"8 0 obj\n<< /S 7 0 R /F (calc.exe) >>\nendobj\n7 0 obj\n/Launch\n")


@pytest.mark.parametrize("data", [
    _with_table([(7, b"7 0 obj\n/Launch\n"), (8, b"8 0 obj\n<< /S 7 0 R /F (calc.exe) >>\nendobj\n")],
                b"/OpenAction 8 0 R "),                                            # MAIN's review 3 (`f3`)
    _with_table([(8, b"8 0 obj\n<< /S 7 0 R /F (calc.exe) >>\nendobj\n"), (7, b"7 0 obj\n/Launch\n")],
                b"/OpenAction 8 0 R "),
    _HELD_OPEN + b"trailer\n<< /Root 1 0 R >>\n%%EOF\n",
    _HELD_OPEN + b"startxref\n9\n%%EOF\n",
    _HELD_OPEN + b"%%EOF\n",
], ids=["next-obj", "xref", "trailer", "startxref", "end"])
def test_an_object_with_no_endobj_is_recorded_when_what_comes_next_closes_it(data) -> None:
    """An object was recorded only at its `endobj`: `7 0 obj /Launch` closed by the next object, by `xref`, `trailer`,
    `startxref` or the end of the file was lost, and an /S naming it resolved to nothing (with `endobj` it was
    refused). A reader reads its value whatever closes it."""
    assert _refused(data) == ("active", "pdf.action")


def test_an_object_is_read_by_every_value_in_it_so_its_first_counts() -> None:
    """A reader takes the one value after `n g obj`; recorded at `endobj`, the last value stood for the object, so
    `/Launch /GoTo` was read as GoTo (found writing RC3's test)."""
    assert _refused(_opening(b"<< /S 9 0 R /F (cmd.exe) >>", (9, b"/Launch /GoTo"))) == ("active", "pdf.action")


# RC4 · check() raises nothing but Refused

_LONG = b"9" * 5000


def _xref_stream_w(w: bytes) -> bytes:
    data = F.pdf_xref_stream()
    assert data.count(b"/W [1 4 1]") == 1
    return data.replace(b"/W [1 4 1]", b"/W [" + w + b"]")


@pytest.mark.parametrize("data", [
    _with_table([(7, b"7 0 obj\n<< /Length " + _LONG + b" >>\nstream\nabc\nendstream\nendobj\n")]),  # MAIN's `f4`
    F.pdf().rsplit(b"startxref\n", 1)[0] + b"startxref\n" + _LONG + b"\n%%EOF\n",
    F.pdf(F.pdf_objects() + [F.stream(_LONG + b" 0\n1", b"/Type /ObjStm /N 1 /First %d" % (len(_LONG) + 3))]),
    F.pdf().replace(b"xref\n0 6\n", b"xref\n0 " + _LONG + b"\n"),
    F.pdf().replace(b"0000000000 65535 f \n%010d" % F.pdf().index(b"1 0 obj"),
                    b"0000000000 65535 f \n" + _LONG),
    _xref_stream_w(b"1 4 123456789012345678901"),
    F.pdf(F.pdf_objects() + [b"<< /A 123456789012345678901 0 R >>"]),
], ids=["length", "startxref", "objstm-header", "xref-count", "xref-offset", "w", "reference"])
def test_a_whole_number_longer_than_20_digits_is_refused_before_it_is_read(data) -> None:
    """MAIN's review 4: Python's int() raises past 4,300 digits (3.11 on; the image is 3.13), so a /Length of 5,000
    digits raised ValueError out of `check()`, a 500 for an upload. Every whole number the reading turns into a
    number is refused past 20 digits first (`unreadable`), at each place it is read: the real files' longest is 10."""
    assert _refused(data) == ("unreadable", "pdf.number")


def test_a_whole_number_of_20_digits_is_read() -> None:
    _passes(_with_table([(7, b"7 0 obj\n<< /Length 00000000000000000003 >>\nstream\nabc\nendstream\nendobj\n")]),
            "pdf")


def test_check_refuses_a_file_as_unreadable_whatever_else_fails_in_its_reading(monkeypatch) -> None:
    """RC4: whatever fails inside a reading, `check()` refuses the file (`unreadable`, rule `internal`), so a file
    never makes the route answer 500; the refusal is raised outside the failure's handler, so it carries none of it."""
    fc = _checks()

    def fails(*args, **kwargs):
        raise ValueError("a failure whose words hold the file's bytes: %PDF-1.7")

    monkeypatch.setattr(fc._Pdf, "_read", fails)
    monkeypatch.setattr(fc, "_check_fields", fails)
    for data in (F.pdf(), F.docx()):
        with pytest.raises(fc.Refused) as caught:
            fc.check(data)
        assert (caught.value.code, caught.value.rule) == ("unreadable", "internal")
        assert caught.value.__context__ is None and caught.value.__cause__ is None


# RC5 · a nested field inside a field's first word

def _run(code: str | None = None, kind: str | None = None) -> str:
    """MAIN's `run`: one `instrText` run, or a `fldChar` run of `kind`."""
    if kind is not None:
        return f'<w:r><w:fldChar w:fldCharType="{kind}"/></w:r>'
    return f'<w:r><w:instrText xml:space="preserve">{code}</w:instrText></w:r>'


def test_a_nested_field_inside_a_field_s_first_word_is_refused() -> None:
    """MAIN's review 5 (`F5`): `LIN`, then `{ QUOTE "K" }`, then a UNC path: the parent's first word is finished by
    the nested field's result, so Word reads LINK; RB4 refused a nested field only while the parent's code was blank.
    A nested field before the first word's end (no space yet after its first letter) is refused, a `fldSimple` too."""
    unc = _run(' "\\\\\\\\evil\\\\s\\\\x.xlsx" "" ')
    complex_ = ("<w:p>" + _run(kind="begin") + _run("LIN") + _run(kind="begin") + _run(' QUOTE "K" ')
                + _run(kind="separate") + "<w:r><w:t>K</w:t></w:r>" + _run(kind="end") + unc + _run(kind="end")
                + "</w:p>")
    assert _refused(F.docx(body=complex_)) == ("active", "docx.field")
    simple = ("<w:p>" + _run(kind="begin") + _run(" LIN")
              + '<w:fldSimple w:instr=" QUOTE &quot;K&quot; "><w:r><w:t>K</w:t></w:r></w:fldSimple>'
              + unc + _run(kind="end") + "</w:p>")
    assert _refused(F.docx(body=simple)) == ("active", "docx.field")


def test_a_formula_field_with_a_nested_field_as_a_real_file_has_one_is_kept() -> None:
    """The real files hold one nested field, in a footer: `{ = { PAGE } ... }`, the parent's code ` = ` when it
    opens (the census). Its first word is finished, so it is kept."""
    body = ("<w:p>" + _run(kind="begin") + _run(" = ") + _run(kind="begin") + _run(" PAGE ") + _run(kind="separate")
            + "<w:r><w:t>1</w:t></w:r>" + _run(kind="end") + _run(" + 1 ") + _run(kind="separate")
            + "<w:r><w:t>2</w:t></w:r>" + _run(kind="end") + "</w:p>")
    _passes(F.docx(body=body), "docx")


# RC6 · Word attributes bounded

def test_a_word_document_of_more_attributes_than_the_budget_is_refused_before_it_is_parsed() -> None:
    """MAIN's review 6 (`f6`): one element of 1,600,000 attributes, 3.6 MB, passed in 3.7 s with 491 MB of Python's
    memory at 3d93ea8a, `DOCX_MAX_TAGS` counting `<` alone. An attribute has one `=`: every one counts with every
    `<`, before any part is parsed."""
    f6 = F.docx(body="<w:p " + " ".join(f'a{i}=""' for i in range(1_600_000)) + "/>")
    got, cpu = _cpu_check(f6)
    assert got == ("active", "docx.elements") and cpu < 1.0, (got, f"{cpu:.1f} s of CPU")


# RC7 · PDF memory bounded for every shape

def _many_objects(value) -> bytes:
    """As many top-level objects `n 0 obj <value(n)> endobj` as fit under 5 MB."""
    body, n = bytearray(b"%PDF-1.7\n"), 10
    while len(body) < 5 * 1024 * 1024 - 4096:
        body += b"%d 0 obj %s endobj\n" % (n, value(n))
        n += 1
    return bytes(body + b"%%EOF\n")


@pytest.mark.parametrize("build", [
    lambda: F.pdf(F.pdf_objects() + [b"[" + (b"[" + b"()" * 1000 + b"]") * 900 + b"]"]),    # MAIN's review 7 (`f7`)
    lambda: _in_objstm(b"[" + (b"[" + b"1 0 R " * 1000 + b"]") * 990 + b"]"),
    lambda: _in_objstm(b"[" + (b"<< /W [" + b"()" * 1000 + b"] >>") * 990 + b"]"),
    lambda: _in_objstm(b"<<" + b"".join(b"/a%d << /W [" % i + b"()" * 500 + b"] >>" for i in range(2000)) + b">>"),
    lambda: _many_objects(lambda n: b"%d 0 R" % (n + 1)),
    lambda: F.pdf(F.pdf_objects(content=b"[" + (b"[" + b"()" * 1000 + b"]") * 900 + b"]")),
], ids=["nested-strings", "nested-references", "arrays-of-dictionaries", "nested-dictionaries", "many-objects",
        "page"])
def test_a_reading_holds_no_more_values_than_the_budget_whatever_their_shape(build) -> None:
    """MAIN's review 7: `[[ [()x1000] x900 ]]`, 1.8 MB, passed at 3d93ea8a holding 382 MB of Python's memory (each
    array under 1,024 items kept everything; the working set rose 688 MB). Every value a reading keeps counts now,
    wherever it sits (an array's, a dictionary's, one inside another's), and so does each entry it keeps for the end
    (5 MB of objects, each a reference: each one's place and the object it names; 77 MB at 3d93ea8a): past
    PDF_HELD_MAX together, the file is refused."""
    got, peak = _peak(build())
    assert got == ("active", "pdf.held") and peak < 60_000_000, (got, f"{peak / 1e6:.0f} MB")


def test_an_object_stream_lists_and_holds_no_more_than_the_budget() -> None:
    """The real files' object streams list at most 500 objects and hold at most 501 values at their top level (the
    census); an object stream's own bookkeeping (where each value starts, its names and references) grows with
    either, so past PDF_OBJSTM_MAX (65,536) either is refused."""
    fc = _checks()
    n = fc.PDF_OBJSTM_MAX
    _passes(F.pdf(F.pdf_objects() + [F.objstm([(100 + i, b"1") for i in range(n)])]), "pdf")
    assert _refused(F.pdf(F.pdf_objects() + [F.objstm([(100 + i, b"1") for i in range(n + 1)])])) == \
        ("active", "pdf.objstm_size")
    assert _refused(_in_objstm(b"/a " * (n + 1))) == ("active", "pdf.objstm_size")


# RC9 · a HYPERLINK field's target

@pytest.mark.parametrize("code", [
    ' HYPERLINK "file:///\\\\\\\\evil\\\\share\\\\a.exe" ',            # MAIN's review 9 (`F9`)
    ' HYPERLINK "\\\\\\\\evil\\\\share\\\\a.exe" ',                     # MAIN's UNC path (`F9b`)
    " HYPERLINK file:///c:/x.exe ",
    ' HYPERLINK "other.docx" \\l "a" ',
    ' hyperlink "javascript:alert(1)" ',
    ' HYPERLINK \\o "tip" "file:///c:/x.exe" ',
    " HYPERLINK " + "\\n " * 40 + '"file:///c:/x.exe" ',              # past the 32 words read, unread: refused
], ids=["file", "unc", "bare", "relative", "javascript", "after-a-switch", "past-32-words"])
def test_a_hyperlink_field_to_anything_but_a_web_or_mail_link_is_refused(code) -> None:
    """The same link as a relationship was refused (`docx.external`) and as a field passed: a HYPERLINK field's
    target must start with `http:`, `https:` or `mailto:`, complex or simple."""
    assert _refused(F.docx(body=F.field(code))) == ("active", "docx.field")
    escaped = code.replace("&", "&amp;").replace('"', "&quot;")
    assert _refused(F.docx(body=f'<w:p><w:fldSimple w:instr="{escaped}"/></w:p>')) == ("active", "docx.field")


def test_a_hyperlink_field_to_a_web_or_mail_link_or_to_a_bookmark_alone_is_kept() -> None:
    """No HYPERLINK field is in the real files (the census); Word's table of contents writes `HYPERLINK \\l`."""
    for code in (' HYPERLINK "https://example.com/" ', ' HYPERLINK "HTTP://example.com/a" \\o "tip" ',
                 ' HYPERLINK "mailto:a@example.com" ', ' HYPERLINK \\l "_Toc1" ', ' HYPERLINK \\l "x" \\o "tip" ',
                 " HYPERLINK https://example.com/ ", " HYPERLINK "):
        _passes(F.docx(body=F.field(code)), "docx")


def test_a_hyperlink_field_whose_code_holds_a_nested_field_is_refused() -> None:
    """Word puts a nested field's result into the code before it reads the target, so a target built so cannot be
    read here: `HYPERLINK "{ QUOTE "file:///c:/x.exe" }"`, read without the nested field, has an empty target."""
    body = ("<w:p>" + _run(kind="begin") + _run(' HYPERLINK "') + _run(kind="begin")
            + _run(' QUOTE "file:///c:/x.exe" ') + _run(kind="separate") + "<w:r><w:t>file:///c:/x.exe</w:t></w:r>"
            + _run(kind="end") + _run('" ') + _run(kind="end") + "</w:p>")
    assert _refused(F.docx(body=body)) == ("active", "docx.field")


# ─────────────────────── 6. Server rework 3 (Amendment 6): MAIN's cases, RD1 to RD5 ───────────────────────
# MAIN built each of these as a file at rework 2's gate (foxy-extras `evidence/intern/part-b-server-rework2-gate/
# probe_rework2.py`): each passed `check()` at 906918a1. Here as they are, or tightened.

def _doc(body: str, root_attrs: str = "") -> bytes:
    """MAIN's `doc`: `word/document.xml` with WordprocessingML's namespace and any more root attributes."""
    return (f'<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="{F.W}"{root_attrs}><w:body>{body}'
            '</w:body></w:document>').encode()


def _with_document(document: bytes) -> bytes:
    return F.docx(replace={"word/document.xml": document})


# RD1 · Word's namespaces, and the names they make, bounded

#: Word's own longest namespace, as the real files write it (the census: 73 characters, `docProps/app.xml`)
_REAL_LONGEST_NS = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"
#: the bounds `test_the_budgets_are_the_measured_ones` pins, written here so each test is red at 906918a1 by what
#: that code let through, not by a name it lacked
_NS_MAX, _NAMES_MAX, _ATTRS_MAX = 1024, 4096, 1024


def test_a_namespace_longer_than_its_bound_is_refused_before_the_part_is_parsed() -> None:
    """MAIN's review 1 (`ns_1500`): a 4,895-byte DOCX, a namespace of 200,000 characters, then 1,500 elements
    `<p:a0/>` to `<p:a1499/>`: accepted at 906918a1 holding 602 MB of Python's memory (ElementTree keeps each
    distinct `{uri}local` name, so one long namespace counts again with every local name; RC6 saw one `<` each).
    Every namespace declaration's value, as written, is at most DOCX_NAMESPACE_MAX (the real files' longest: 73)."""
    body = '<w:p><w:r><w:t>Hello</w:t></w:r></w:p>' + "".join(f"<p:a{i}/>" for i in range(1500))
    data = _with_document(_doc(body, f' xmlns:p="urn:{"a" * 200_000}"'))
    got, peak = _peak(data)
    assert got == ("active", "docx.namespace") and peak < 20_000_000, (got, f"{peak / 1e6:.0f} MB")


@pytest.mark.parametrize("declaration,where", [
    ('xmlns:p="{uri}"', "root"),
    ('xmlns="{uri}"', "element"),
    ("xmlns:p = '{uri}'", "element"),
    ('xmlns:p="{uri}"', "styles"),
    ('xmlns:p="{uri}"', "rels"),
], ids=["prefixed", "default", "single-quoted", "another-part", "relationships"])
def test_a_namespace_of_the_bound_is_read_and_one_past_it_refused_in_any_form_and_any_part(declaration, where) -> None:
    def build(uri: str) -> bytes:
        decl = declaration.format(uri=uri)
        if where == "root":
            return _with_document(_doc(F.paragraph("x"), " " + decl))
        if where == "element":
            return _with_document(_doc(F.paragraph("x") + f"<w:p {decl}/>"))
        if where == "styles":
            styles = f'<?xml version="1.0" encoding="UTF-8"?><w:styles xmlns:w="{F.W}" {decl}/>'.encode()
            return F.docx(extra={"word/styles.xml": styles})
        rels = (f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{F.PKG_RELS}" {decl}/>').encode()
        return F.docx(replace={"word/_rels/document.xml.rels": rels})

    _passes(build("urn:" + "a" * (_NS_MAX - 4)), "docx")
    assert _refused(build("urn:" + "a" * (_NS_MAX - 3))) == ("active", "docx.namespace")


def test_a_namespace_s_length_is_counted_as_written_so_character_references_count_in_full() -> None:
    """A6.3: the raw length. `&#97;` is one letter to the parser and five as written; the bound reads what is written,
    so a namespace cannot be made long out of short-looking references, nor short out of long ones."""
    refs = "&#97;" * ((_NS_MAX // 5) + 1)                                    # 205 letters, 1,025 as written
    assert _refused(_with_document(_doc(F.paragraph("x"), f' xmlns:p="urn:{refs}"'))) == ("active", "docx.namespace")


@pytest.mark.parametrize("build", [
    lambda: "".join(f"<p:a{i}/>" for i in range(390_000)),
    lambda: "".join("<w:p " + " ".join(f'p:a{30 * k + j}=""' for j in range(30)) + "/>" for k in range(12_000)),
], ids=["elements", "attributes"])
def test_a_part_of_more_distinct_names_than_its_bound_is_refused_as_it_is_parsed(build) -> None:
    """Found measuring RD1's bound (foxy-extras `evidence/intern/part-b-server-rework3/`): a namespace bound alone does
    not bound the memory. In Word's own longest namespace (73 characters), 390,000 distinct names as elements, or
    360,000 as attributes spread over elements, passed at 906918a1 holding 185 and 159 MB (RC6 counts each once).
    The distinct names a part's parse makes (each element's and each attribute's, expanded) are counted as it goes:
    past DOCX_MAX_NAMES (the real files' most in one part: 156) the part is refused."""
    data = _with_document(_doc(build(), f' xmlns:p="{_REAL_LONGEST_NS}"'))
    got, peak = _peak(data)
    assert got == ("active", "docx.names") and peak < 60_000_000, (got, f"{peak / 1e6:.0f} MB")


def test_an_element_of_more_attributes_than_its_bound_is_refused_before_the_part_is_parsed() -> None:
    """The parser makes every one of an element's attribute names before anything sees the element, so a count kept
    while parsing comes too late for one element: 390,000 distinct attributes in Word's longest namespace on one
    element passed at 906918a1 holding 227 MB. The `=` between two `<` (an element's attributes, and any text after
    it) are at most DOCX_MAX_ATTRIBUTES (the real files' most: 39), counted before the parse."""
    data = _with_document(_doc("<w:p " + " ".join(f'p:a{i}=""' for i in range(390_000)) + "/>",
                               f' xmlns:p="{_REAL_LONGEST_NS}"'))
    got, peak = _peak(data)
    assert got == ("active", "docx.attributes") and peak < 60_000_000, (got, f"{peak / 1e6:.0f} MB")


def test_a_part_of_the_name_and_attribute_bounds_is_read() -> None:
    names = "".join(f"<p:a{i}/>" for i in range(_NAMES_MAX - 10))            # with the part's own few names
    attrs = "<w:p " + " ".join(f'p:b{i}=""' for i in range(_ATTRS_MAX)) + "/>"
    _passes(_with_document(_doc(names, f' xmlns:p="{_REAL_LONGEST_NS}"')), "docx")
    _passes(_with_document(_doc(attrs, f' xmlns:p="{_REAL_LONGEST_NS}"')), "docx")


# RD2 · a field's code judged with its deleted text and without it

def _deleted(code: str) -> str:
    return ('<w:del w:id="1" w:author="x" w:date="2026-01-01T00:00:00Z"><w:r><w:delInstrText xml:space="preserve">'
            f"{code}</w:delInstrText></w:r></w:del>")


@pytest.mark.parametrize("body", [
    "<w:p>" + _run(kind="begin") + _deleted("X ") + _run(kind="begin") + _run(' QUOTE "DDEAUTO" ')
    + _run(kind="separate") + "<w:r><w:t>DDEAUTO</w:t></w:r>" + _run(kind="end")
    + _run(' c:\\\\windows\\\\system32\\\\cmd.exe "/k calc" ') + _run(kind="separate") + "<w:r><w:t>x</w:t></w:r>"
    + _run(kind="end") + "</w:p>",
    "<w:p>" + _run(kind="begin") + _run(" HYPERLINK ") + _deleted('"http://ok" ') + _run('"file:///c:/evil.exe" ')
    + _run(kind="separate") + "<w:r><w:t>x</w:t></w:r>" + _run(kind="end") + "</w:p>",
    "<w:p>" + _run(kind="begin") + _deleted("QUOTE ") + _run('INCLUDETEXT "\\\\\\\\evil\\\\s\\\\x.docx" ')
    + _run(kind="separate") + "<w:r><w:t>x</w:t></w:r>" + _run(kind="end") + "</w:p>",
], ids=["deleted-first-word-then-nested", "deleted-web-target", "deleted-quote-before-includetext"])
def test_a_field_code_is_judged_with_its_deleted_text_and_without_it(body) -> None:
    """MAIN's review 2 (`del_dde`, `del_hyper`, `del_include`): deleted code (`delInstrText`) was read as code, so a
    deleted `X ` finished the parent's first word before a nested QUOTE built DDEAUTO, a deleted web target stood
    before a live `file:` one, and a deleted `QUOTE ` hid a live INCLUDETEXT; all three passed at 906918a1. Rework 3
    read each code twice, with its deleted text and without it; rework 4 (RE2) refuses any field with a tracked
    change, which covers all three, so the two readings went and these stay green."""
    assert _refused(F.docx(body=body)) == ("active", "docx.field")


# RD3 · a field's type read as Word reads it

@pytest.mark.parametrize("code", [
    'HYPERLINK"file:///c:/evil.exe"',                                   # MAIN's review 3 (`glued_hyper`)
    'INCLUDETEXT"\\\\\\\\evil\\\\s\\\\x.docx"',                         # MAIN's `glued_include`
    'includetext"\\\\\\\\evil\\\\s\\\\x.docx"',
    '"INCLUDETEXT" "\\\\\\\\evil\\\\s\\\\x.docx"',
], ids=["hyperlink", "includetext", "lower-case", "quoted-type"])
def test_a_field_type_glued_to_its_argument_is_read_as_word_reads_it(code) -> None:
    """The type was the code's first run of non-spaces (`split()[0]`), while Word ends a word at a quote too:
    `HYPERLINK"file:..."` and `INCLUDETEXT"\\\\evil\\..."` passed at 906918a1, complex and simple. The type is the
    first word as Word splits it (quoted or not); refused if it, or the first run of non-spaces, fetches, or is a
    HYPERLINK to anything but a web or mail link."""
    assert _refused(F.docx(body=F.field(code))) == ("active", "docx.field")
    escaped = code.replace("&", "&amp;").replace('"', "&quot;")
    assert _refused(F.docx(body=f'<w:p><w:fldSimple w:instr="{escaped}"/></w:p>')) == ("active", "docx.field")


def test_a_hyperlink_glued_to_a_web_link_is_kept() -> None:
    _passes(F.docx(body=F.field('HYPERLINK"https://example.com/"')), "docx")


# RD4 · a cross-reference stream's rows checked as they are read

def _xref_rows(kind: int, n: int = 1_900_000) -> bytes:
    """MAIN's review 4 (`xref_rows`): a cross-reference stream `/W [1 0 0]` whose n one-byte rows are all of type
    `kind`, compressed to about 2 KB."""
    cat = b"1 0 obj\n<< /Type /Catalog /Pages 3 0 R >>\nendobj\n"
    pages = (b"3 0 obj\n<< /Type /Pages /Kids [4 0 R] /Count 1 >>\nendobj\n"
             b"4 0 obj\n<< /Type /Page /Parent 3 0 R /MediaBox [0 0 612 792] >>\nendobj\n")
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n") + cat + pages
    rows = zlib.compress(bytes([kind]) * n, 9)
    x = len(out)
    out += (b"6 0 obj\n<< /Type /XRef /Size %d /W [1 0 0] /Root 1 0 R /Filter /FlateDecode /Length %d >>\nstream\n"
            % (n, len(rows))) + rows + b"\nendstream\nendobj\n"
    out += b"startxref\n%d\n%%%%EOF\n" % x
    return bytes(out)


@pytest.mark.parametrize("kind,expected", [
    (2, ("active", "pdf.hidden_object")),
    (1, ("active", "pdf.hidden_object")),
    (0, "pdf"),
], ids=["type-2", "type-1", "type-0"])
def test_a_cross_reference_stream_s_rows_are_checked_as_they_are_read(kind, expected) -> None:
    """MAIN's review 4, a regression of RC2: every type-2 row of a 2,199-byte file was put in a list before any was
    checked, 124 MB at 906918a1 (4 MB at 3d93ea8a); the type-1 offsets' list held 17 MB. Each row is checked as it
    is decoded now, refused at the first bad one, and no list of rows is made. (Type 0, free entries, 4 MB at both:
    a control.)"""
    got, peak = _peak(_xref_rows(kind))
    assert got == expected and peak < 10_000_000, (got, f"{peak / 1e6:.0f} MB")


# RD5 · the catch-all leaves a trace

@pytest.mark.parametrize("failure", [ValueError("a failure whose words hold the file's bytes: %PDF-1.7 cv.pdf"),
                                     MemoryError("%PDF-1.7 cv.pdf")], ids=["value-error", "memory-error"])
def test_a_failure_inside_a_reading_is_logged_by_its_class_name_alone(monkeypatch, caplog, failure) -> None:
    """RC4's catch-all refused with nothing logged, so an operator never learnt a reading had failed. It logs the
    failure's class name now, and nothing else (no message, no byte, no file name), as `_store` does, a MemoryError
    too; the refusal is as before."""
    import logging
    fc = _checks()

    def fails(*args, **kwargs):
        raise failure

    monkeypatch.setattr(fc._Pdf, "_read", fails)
    caplog.set_level(logging.DEBUG)
    with pytest.raises(fc.Refused) as caught:
        fc.check(F.pdf())
    assert (caught.value.code, caught.value.rule) == ("unreadable", "internal")
    records = [r for r in caplog.records if r.name == "foxy.file_checks"]
    assert records, "nothing logged"
    text = " ".join(r.getMessage() for r in records)
    assert type(failure).__name__ in text
    assert "%PDF" not in text and "cv.pdf" not in text and "bytes" not in text


# ─────────────────────── 7. Server rework 4 (Amendment 7): MAIN's cases, RE1 and RE2 ───────────────────────
# MAIN built each of these as a file at rework 3's gate (foxy-extras `evidence/intern/part-b-server-rework3-gate/
# probe_rework3.py`): each passed `check()` at 11820c87, or was refused only after the parse built its names. Here as
# they are, or tightened.

# RE1 · Word's parts read as the parser reads them

_UNC = '"\\\\\\\\evil\\\\s\\\\x.docx"'                                # MAIN's `UNC`: "\\evil\s\x.docx" in the code


def _names_doc(n: int, root_attrs: str, encoding: str = "UTF-8") -> str:
    """MAIN's `doc(names(n), ...)`: a paragraph, then n elements `<p:a0/>` and on, in the namespace `root_attrs`
    declares."""
    body = '<w:p><w:r><w:t>Hello</w:t></w:r></w:p>' + "".join(f"<p:a{i}/>" for i in range(n))
    return (f'<?xml version="1.0" encoding="{encoding}"?><w:document xmlns:w="{F.W}"{root_attrs}><w:body>{body}'
            '</w:body></w:document>')


def _utf16_attrs(n: int) -> bytes:
    """MAIN's `utf16_attrs` (the review's R1): one UTF-16 element of n attributes, a U+3C41 (bytes `41 3C`: a `<`
    once the zero bytes go) in every 1,000th value."""
    attrs = "".join(f' p:a{i}="{chr(0x3C41) if i % 1000 == 0 else ""}"' for i in range(n))
    return _with_document(_doc(f"<w:p{attrs}/>", ' xmlns:p="urn:x"').decode().replace(
        'encoding="UTF-8"', 'encoding="UTF-16"').encode("utf-16"))


_U2241 = chr(0x2241)                                                  # bytes `41 22`: `A"` once the zero bytes go


@pytest.mark.parametrize("data", [
    lambda: _with_document(_names_doc(1500, f' xmlns:p="urn:{_U2241 * 50_000}"', "UTF-16").encode("utf-16")),
    lambda: _with_document(_names_doc(1500, f' xmlns:p="urn:{_U2241 * 50_000}"', "UTF-16")
                           .split("?>", 1)[1].encode("utf-16-le")),
    lambda: _utf16_attrs(50_000),
    lambda: _with_document('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE x><w:document/>'.encode("utf-16")),
    lambda: _with_document('<?xml version="1.0" encoding="UTF-32"?><w:document/>'.encode("utf-32")),
    lambda: _with_document(b"\xff\xfe" + _doc(F.paragraph("x"))),
    lambda: _with_document(_doc(F.paragraph("x\x00y"))),
    lambda: _with_document(_doc(F.paragraph("caf\xe9")).replace(b"UTF-8", b"ISO-8859-1")
                           .replace("caf\xe9".encode(), "caf\xe9".encode("latin-1"))),
    lambda: F.docx(replace={"word/_rels/document.xml.rels": (
        f'<?xml version="1.0" encoding="windows-1252"?><Relationships xmlns="{F.PKG_RELS}"/>').encode()}),
], ids=["utf16-1500", "utf16-no-mark-no-declaration", "utf16-attributes", "utf16-doctype", "utf32",
        "utf16-mark-before-utf8", "zero-byte-in-utf8", "declared-latin1", "declared-cp1252-in-relationships"])
def test_an_xml_part_in_any_encoding_but_utf_8_is_refused_before_it_is_parsed(data) -> None:
    """MAIN's M2 (`utf16_1500`): the checker dropped a part's zero bytes and read what was left, while the parser reads
    UTF-16; a namespace of U+2241 (`41 22`) read as `A"` and ended at once, so 50,000 characters passed, 377 MB at
    11820c87. The review's R1 (`r1_utf16_attrs`): U+3C41 read as a `<`, so 50,000 attributes on one element were
    refused only by `docx.names`, after the parse had built them. Every XML part is UTF-8 now, the text every byte
    check reads being the text the parser reads: refused (`unreadable`, `docx.encoding`) before any parse if it starts
    with a UTF-16 or UTF-32 byte order mark, holds a zero byte (expat reads UTF-16 with neither a mark nor a
    declaration), or declares any encoding but UTF-8. The real files: all 691 parts declare UTF-8, none has a byte
    order mark or a zero byte (the census)."""
    got, peak = _peak(data())
    assert got == ("unreadable", "docx.encoding") and peak < 20_000_000, (got, f"{peak / 1e6:.0f} MB")


@pytest.mark.parametrize("document", [
    _doc(F.paragraph("caf\xe9")).replace(b"UTF-8", b"utf-8"),
    _doc(F.paragraph("x")).split(b"?>", 1)[1],
    b"\xef\xbb\xbf" + _doc(F.paragraph("x")),
], ids=["lower-case-utf-8", "no-declaration", "utf-8-mark"])
def test_an_xml_part_in_utf_8_is_read_whatever_its_case_mark_or_declaration(document) -> None:
    _passes(_with_document(document), "docx")


def _decoy(n: int, uri_len: int) -> bytes:
    """MAIN's `decoy` (M1): an attribute whose value is `xmlns=`. A search that consumes its matches matched from it
    to the real declaration's opening quote and went on after it, so the real value was never measured."""
    return _names_doc(n, f' x="xmlns=" xmlns:p="urn:{"a" * uri_len}"').encode()


@pytest.mark.parametrize("n,uri_len", [(1500, 200_000), (4000, 100_000)], ids=["decoy-1500", "decoy-4000"])
def test_a_namespace_is_judged_at_its_own_place_so_a_decoy_cannot_hide_it(monkeypatch, n, uri_len) -> None:
    """MAIN's M1: `decoy_1500` (4,905 bytes) passed at 11820c87 holding 602 MB, `decoy_4000` about 800 MB. Each
    `xmlns` is judged at its own place, not where the last match ended, so a value elsewhere never swallows a real
    declaration; and it is judged before the parse: this test fails if the part reaches the parser at all, so the
    parse's own line (RE1 c, the next test) cannot stand in for this one."""
    fc = _checks()
    parsed = []
    parse = fc._parse

    def spy(data):
        parsed.append(b"urn:aaaa" in data)
        return parse(data)

    monkeypatch.setattr(fc, "_parse", spy)
    got, peak = _peak(_with_document(_decoy(n, uri_len)))
    assert got == ("active", "docx.namespace") and peak < 20_000_000, (got, f"{peak / 1e6:.0f} MB")
    assert not any(parsed), "the part was parsed: the namespace was not judged before the parse"


def test_a_namespace_past_its_bound_is_refused_inside_the_parse_too() -> None:
    """RE1 (c), the second line: the tree builder's `start_ns` refuses a namespace, as the parser decoded it, longer
    than DOCX_NAMESPACE_MAX. MAIN measured it alone refusing `decoy_1500` at 1 MB. The part is handed straight to the
    parse here, so the check before it (RE1 b, the test above) cannot stand in for this one. A namespace of the
    bound parses."""
    import tracemalloc
    fc = _checks()
    tracemalloc.start()
    try:
        with pytest.raises(fc.Refused) as caught:
            fc._parse(_decoy(1500, 200_000))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert (caught.value.code, caught.value.rule) == ("active", "docx.namespace")
    assert peak < 5_000_000, f"{peak / 1e6:.0f} MB"
    fc._parse(_doc(F.paragraph("x"), f' xmlns:p="urn:{"a" * (_NS_MAX - 4)}"'))


# RE2 · a field with a tracked change is refused

_TRACK = 'w:id="1" w:author="x" w:date="2026-01-01T00:00:00Z"'


def _fc(kind: str) -> str:
    return f'<w:r><w:fldChar w:fldCharType="{kind}"/></w:r>'


def _tracked(change: str, inner: str) -> str:
    return f"<w:{change} {_TRACK}>{inner}</w:{change}>"


_RESULT = "<w:r><w:t>x</w:t></w:r>"


@pytest.mark.parametrize("body", [
    "<w:p>" + _fc("begin") + _run("INCLUDE") + _tracked("ins", _run("X")) + _run(f"TEXT {_UNC} ") + _fc("separate")
    + _RESULT + _fc("end") + "</w:p>",
    "<w:p>" + _fc("begin") + _tracked("del", _fc("separate")) + _run(f"INCLUDETEXT {_UNC} ") + _fc("separate")
    + _RESULT + _fc("end") + "</w:p>",
    "<w:p>" + _tracked("moveFrom", _fc("begin") + _run(" PAGE ") + _fc("separate") + _RESULT + _fc("end")) + "</w:p>",
    "<w:p>" + _tracked("moveTo", _fc("begin") + _run(" PAGE ") + _fc("separate") + _RESULT + _fc("end")) + "</w:p>",
    "<w:p>" + _tracked("ins", '<w:fldSimple w:instr=" PAGE "><w:r><w:t>1</w:t></w:r></w:fldSimple>') + "</w:p>",
    "<w:p>" + _fc("begin") + '<w:r><w:delInstrText xml:space="preserve"> PAGE </w:delInstrText></w:r>'
    + _fc("separate") + _RESULT + _fc("end") + "</w:p>",
    "<w:p>" + _fc("begin") + _tracked("del", _run(" DATE ").replace("instrText", "delInstrText")) + _run(" PAGE ")
    + _fc("separate") + "<w:r><w:t>1</w:t></w:r>" + _fc("end") + "</w:p>",
], ids=["inserted-x-makes-includetext", "deleted-separate", "move-from", "move-to", "simple-field-inserted",
        "deleted-code-outside-a-change", "deleted-date-live-page"])
def test_a_field_with_a_tracked_change_is_refused(body) -> None:
    """MAIN's review 2 (`r2_ins_reject`): `INCLUDE`, an inserted `X`, `TEXT "\\\\evil..."`; rejecting the insertion
    makes INCLUDETEXT. Review 4 (`r4_del_separate`): a `separate` inside a deletion, so the empty code before it was
    judged and the live INCLUDETEXT after it never was; accepting the deletion leaves INCLUDETEXT. Both passed at
    11820c87 (and at 3d93ea8a). A field is refused when any of its parts (`fldChar`, `instrText`, `delInstrText`,
    `fldSimple`) sits inside an insertion, a deletion or a move, or a `delInstrText` stands anywhere: a reviewer's
    choice can change what it does. Rework 3's case of a tracked change of a page number field (deleted DATE, live
    PAGE) was kept; it is refused now, by this rule's own words. No real file holds one (the census)."""
    assert _refused(F.docx(body=body)) == ("active", "docx.field")


def test_a_field_with_a_tracked_change_is_refused_in_strict_open_xml_too() -> None:
    body = "<w:p>" + _tracked("ins", _fc("begin") + _run(" PAGE ") + _fc("separate") + _RESULT + _fc("end")) + "</w:p>"
    assert _refused(F.docx(replace={"word/document.xml": F.document(body, ns=F.STRICT_W)})) == ("active", "docx.field")


def test_a_tracked_change_beside_a_field_and_a_field_outside_any_change_are_kept() -> None:
    """A control: a plain HYPERLINK to a web link outside any tracked change, beside an inserted run of text."""
    body = (F.field(' HYPERLINK "https://example.com/" ') + "<w:p>" + _tracked("ins", "<w:r><w:t>new</w:t></w:r>")
            + "</w:p>")
    _passes(F.docx(body=body), "docx")


@pytest.mark.parametrize("code", [
    '"INCLUDE\\TEXT" ' + _UNC + " ",                                   # MAIN's review 3 (`r3_escaped_type`)
    '"INCLUDETEXT ' + _UNC + " ",                                     # MAIN's `r3_unclosed`: the quote never closed
    '  "PAGE"',
], ids=["escaped-type", "unclosed", "quoted-page"])
def test_a_field_whose_first_word_is_quoted_is_refused(code) -> None:
    """MAIN's review 3: `"INCLUDE\\TEXT"` and an unclosed `"INCLUDETEXT` both passed at 11820c87 (and at 3d93ea8a): the
    checker read the quoted word's escapes otherwise than Word may. Word never writes a quoted type, so a code whose
    first word is quoted, after any spaces, is refused, complex and simple, with no reading of escapes. No real file
    holds one (the census: 127 codes)."""
    assert _refused(F.docx(body=F.field(code))) == ("active", "docx.field")
    escaped = code.replace("&", "&amp;").replace('"', "&quot;")
    assert _refused(F.docx(body=f'<w:p><w:fldSimple w:instr="{escaped}"/></w:p>')) == ("active", "docx.field")
