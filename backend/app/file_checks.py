"""Lane intern part B · B12, the checks every internship file passes before anything is stored (foxy-extras
`plans/sale-page-internships.md`, Amendment 1's A1.4, the owner's "have security measures so no one can upload a
malware or any malicious file", 2026-12-07; Amendment 4's server rework 1, RB1 to RB6).

The server reads each file's structure, in memory, with Python's standard library only, to refuse anything that is
not a plain PDF or Word document. It never renders, runs, converts, previews or serves a file inline, and never writes
one to a log: `Refused` carries a code and a rule, never a byte or a name of the file. This is not a virus scanner,
and nothing Foxy says claims one (A1.4 6); a scanner is a later item, when the server grows.

`check(data)` answers the kind, `pdf` or `docx`, or raises `Refused(code, rule)`. The code is what the applicant is
told (A1.6): `kind`, `size`, `empty`, `active` (macros, scripts, attached files or links to outside files),
`password` or `unreadable`. The rule names the check, for the tests (`tests/test_lane_intern_file_checks.py`).

The kind is told from the content, never from the name or the part's Content-Type: `%PDF-` at byte 0 is a PDF; a ZIP
(`PK\\x03\\x04` at byte 0) whose entries include `word/` is a Word document, then its structure decides; anything else,
a Word 97 `.doc` included (its first bytes are Excel's, PowerPoint's and Outlook's too, and it is the classic macro
carrier), is refused as `kind`. Word's own password wrapper is a compound file holding `EncryptedPackage`, refused as
`password`.

RB6, bounded on the public route: every check ends, passed or refused, within a fixed amount of work whatever the file
holds. A PDF's reading spends one unit a token (a run of numbers is one token), one a step inside a literal string and
one a byte its cross-reference streams' predictor undoes; past PDF_WORK_BUDGET it is refused (`active`, as a zip bomb
is). Arrays keep at most PDF_ARRAY_KEEP items, strings PDF_STRING_KEEP bytes, so memory follows the work. A Word
document's XML may hold at most DOCX_MAX_MARKUP of `<` and `=` in all (an element, an attribute: Amendment 5's RC6),
counted before any part is parsed; each part is parsed and dropped in turn. The numbers are the laptop's measurements
(foxy-extras `evidence/intern/part-b-server-rework1/`, `part-b-server-rework2/`).

Server rework 2 (Amendment 5, RC1 to RC7 and RC9): memory is bounded for every shape, not only flat ones. Every value a
PDF's reading holds at once counts against PDF_HELD_MAX, wherever it sits (in an array, a dictionary, one inside
another), and so does every entry the reading keeps for its end (each object's place, each reference an object makes,
each section's trailer); an object stream lists and holds at most PDF_OBJSTM_MAX. Each `/S` by reference is followed
through each object once, every step spent from the work budget. Nothing but `Refused` leaves `check()`: a whole number
past PDF_MAX_DIGITS is refused before Python reads it, and any other failure refuses the file as unreadable.

Server rework 3 (Amendment 6, RD1 to RD5): a Word part's namespaces, the `=` of one element and the distinct names its
parse makes are bounded (`_XmlParts`, `_Names`); a field's code is read with its deleted text and without it, and its
type as Word splits words; a cross-reference stream's rows are checked as they are decoded, with no list of them; a
failure inside a reading is logged by its class name alone.

Server rework 4 (Amendment 7, RE1 and RE2): a Word part is read as the parser reads it, UTF-8 alone, so every check on
its bytes sees the parser's text; each `xmlns` is judged at its own place, before the parse, and the parse refuses a
long namespace too; a field with a tracked change, or a code whose first word is quoted, is refused."""

from __future__ import annotations

import bisect
import io
import logging
import re
import zipfile
import zlib
from xml.etree import ElementTree

MAX_FILE_BYTES = 5 * 1024 * 1024               # "5 MB", as the avatar's 5 MB (account.py): 5 MiB
DOCX_MAX_ENTRIES = 500
DOCX_XML_BUDGET = 20 * 1024 * 1024             # the XML parts, decompressed, in all: past it, a zip bomb
DOCX_MAX_MARKUP = 400_000                      # every `<` and `=` in the XML parts; the real files' most is 125,801
PDF_INFLATE_BUDGET = 50 * 1024 * 1024          # every stream decompressed, in all
PDF_EOF_WINDOW = 1024                          # `%%EOF` within the file's last 1,024 bytes
PDF_MAX_DEPTH = 256                            # arrays and dictionaries inside each other; no real file comes near
PDF_WORK_BUDGET = 2_000_000                    # tokens, string steps, predictor bytes; the real files' most: 701,007
PDF_ARRAY_KEEP = 1024                          # an array's items kept (a longer one keeps its last two, for `n g R`)
PDF_DICT_MAX_ITEMS = 4096                      # a dictionary's keys and values; the real files' most is 166
PDF_STRING_KEEP = 4096                         # a string's first bytes kept (a URI is judged by its start)
PDF_XREF_MAX = 2 * 1024 * 1024                 # the cross-reference streams decoded; the real files' most: 33,069
PDF_MAX_DIGITS = 20                            # a whole number's digits, read past it by no one; the real files': 10
PDF_HELD_MAX = 262_144                         # values and entries a reading holds at once (RC7)
PDF_OBJSTM_MAX = 65_536                        # objects an object stream lists, values at its top level; real: 500
DOCX_NAMESPACE_MAX = 1024                      # a namespace declaration's value, as written; the real files': 73
DOCX_MAX_NAMES = 4096                          # distinct names one part's parse makes; the real files' most: 156
DOCX_MAX_ATTRIBUTES = 1024                     # `=` between two `<` (an element's attributes); the real files': 39

_log = logging.getLogger("foxy.file_checks")

_OLE2 = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ENCRYPTED_PACKAGE = "EncryptedPackage".encode("utf-16-le")

WORD_MAIN = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
#: RB5 · WordprocessingML's two namespaces: transitional, and Strict (Word's "Strict Open XML Document")
_W_NAMESPACES = ("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}",
                 "{http://purl.oclc.org/ooxml/wordprocessingml/main}")
_FLD_CHAR = {ns + "fldChar": ns for ns in _W_NAMESPACES}
_INSTR_TEXT = {ns + t: ns for ns in _W_NAMESPACES for t in ("instrText", "delInstrText")}
_DELETED_TEXT = frozenset(ns + "delInstrText" for ns in _W_NAMESPACES)
_FLD_SIMPLE = {ns + "fldSimple": ns for ns in _W_NAMESPACES}
#: RE2 · a tracked change: an insertion, a deletion, a move's two ends
_TRACKED = frozenset(ns + t for ns in _W_NAMESPACES for t in ("ins", "del", "moveFrom", "moveTo"))
_FIELD_PARTS = frozenset(_FLD_CHAR) | frozenset(_INSTR_TEXT) | frozenset(_FLD_SIMPLE)
_PKG_RELS = "{http://schemas.openxmlformats.org/package/2006/relationships}"
_TYPES = "{http://schemas.openxmlformats.org/package/2006/content-types}"
_BINARY_WORDS = ("vbaproject", "vbadata", "activex", "oleobject")     # in an entry's name or a content type
#: a field whose type fetches or runs something. INCLUDE (Word's field type 36) and DATABASE (78) measured on the
#: laptop's Word, 2026-12-08: both read the file they name, after Word's "fields that can share data with external
#: files" notice
_FETCHING_FIELDS = frozenset({"DDE", "DDEAUTO", "INCLUDETEXT", "INCLUDEPICTURE", "INCLUDE", "LINK", "IMPORT",
                              "DATABASE"})
_LINK_SCHEMES = ("http:", "https:", "mailto:")

#: names refused wherever they stand in a PDF, read after their `#xx` escapes are decoded
_PDF_REFUSED_NAMES = frozenset({"JS", "JavaScript", "EmbeddedFile", "EmbeddedFiles", "FileAttachment", "RichMedia",
                                "XFA"})
#: ISO 32000-2, 12.6.4.1 (Table 201), every action type. An action is a `/S` naming one of these; a `/S` that names
#: anything else is not an action (a tagged PDF's structure types, `/S /P`; a group's `/S /Transparency`; a page
#: label's `/S /D`), so the check refuses the 17 below and keeps GoTo, URI and Named.
_PDF_ACTIONS = frozenset({"GoTo", "GoToR", "GoToE", "GoToDp", "Launch", "Thread", "URI", "Sound", "Movie", "Hide",
                          "Named", "SubmitForm", "ResetForm", "ImportData", "SetOCGState", "Rendition", "Trans",
                          "GoTo3DView", "JavaScript", "RichMediaExecute"})
_PDF_ACTIONS_KEPT = frozenset({"GoTo", "URI", "Named"})
_PDF_REFUSED_ACTIONS = _PDF_ACTIONS - _PDF_ACTIONS_KEPT
#: RB2 a · a stream's keys that decide how it is read: given by reference, the checker and a reader could read the
#: stream differently, so the file is refused
_STREAM_KEYS = ("Type", "Subtype", "Filter", "DecodeParms", "N", "First")
#: the keys a closed dictionary keeps for the checks that read it; the rest are dropped as it closes
_KEPT_KEYS = frozenset({"Type", "Subtype", "Filter", "DecodeParms", "N", "First", "Length", "Length1", "Length2",
                        "Length3", "W", "Index", "Size", "Predictor", "Colors", "BitsPerComponent", "Columns",
                        "URI", "Base", "Prev", "XRefStm"})


class Refused(Exception):
    """One file refused: `code` for the applicant's words (A1.6), `rule` for which check. Neither holds the file."""

    def __init__(self, code: str, rule: str) -> None:
        super().__init__(f"{code} ({rule})")
        self.code = code
        self.rule = rule


def check(data: bytes) -> str:
    """The file's kind, `pdf` or `docx`, once every check has passed; else `Refused`, and nothing else (RC4): any other
    failure inside a reading refuses the file as unreadable, so a file never makes the route answer 500. That refusal
    is raised outside the failure's handler, so it carries none of the failure (whose words may hold the file's
    bytes). RD5 · the failure's class name alone is logged first, as `_store` does: the operator's clue, with no
    message, no byte and no name of the file in it; a MemoryError likewise."""
    try:
        return _check(data)
    except Refused:
        raise
    except Exception as exc:                           # noqa: BLE001 (any failure of a reading is the file's refusal)
        failure = type(exc).__name__
    _log.warning("a file check failed inside its reading (%s); the file is refused as unreadable", failure)
    raise Refused("unreadable", "internal")


def _check(data: bytes) -> str:
    if not data:
        raise Refused("empty", "empty")
    if len(data) > MAX_FILE_BYTES:
        raise Refused("size", "size")
    if data.startswith(b"%PDF-"):
        _Pdf(data).check()
        return "pdf"
    if data.startswith(b"PK\x03\x04"):
        _check_docx(data)
        return "docx"
    if data.startswith(_OLE2) and _ENCRYPTED_PACKAGE in data:
        raise Refused("password", "ole.encrypted")
    raise Refused("kind", "kind")


# ───────────────────────────────────────────── DOCX ─────────────────────────────────────────────

def _check_docx(data: bytes) -> None:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, EOFError, OSError):
        raise Refused("unreadable", "docx.zip") from None
    # the raw name as the archive holds it: `filename` is normalised (on Windows a backslash becomes a slash, and a NUL
    # ends it), so every rule reads `orig_filename`
    names = [i.orig_filename for i in infos]
    if not any(n.casefold().startswith("word/") for n in names):
        raise Refused("kind", "kind")                          # a spreadsheet, a deck, or a plain archive
    if len(infos) > DOCX_MAX_ENTRIES:
        raise Refused("active", "docx.entries")
    seen = set()
    for info, name in zip(infos, names):
        if (name.startswith(("/", "\\")) or ".." in name or "\\" in name or re.match(r"[A-Za-z]:", name)
                or any(ord(c) < 32 or ord(c) == 127 for c in name)):
            raise Refused("active", "docx.name")
        key = name.casefold()                                  # part names are case-insensitive (OPC)
        if key in seen:
            raise Refused("active", "docx.duplicate")
        seen.add(key)
        if info.flag_bits & 0x1:
            raise Refused("password", "docx.encrypted")
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise Refused("unreadable", "docx.method")
        if any(w in key for w in _BINARY_WORDS) or "embeddings/" in key or key.endswith(".bin"):
            raise Refused("active", "docx.binary")
    if "[content_types].xml" not in seen:
        raise Refused("unreadable", "docx.content_types")

    reader = _XmlParts(archive)
    ct_index = next(i for i, n in enumerate(names) if n.casefold() == "[content_types].xml")
    types = _content_types(_parse(reader.read(infos[ct_index])))
    # RB3 · every part whose content type is XML is read and judged, whatever its name, and every `.xml` and `.rels`
    parts = {}
    for i, (info, name) in enumerate(zip(infos, names)):
        if i != ct_index and (name.casefold().endswith((".xml", ".rels")) or _is_xml(types.of(name))):
            parts[name] = reader.read(info)
    if "word/document.xml" not in seen:
        raise Refused("unreadable", "docx.document")
    package_rels = next((n for n in parts if n.casefold() == "_rels/.rels"), None)
    if package_rels is None:
        raise Refused("active", "docx.office_document")
    for name in sorted(parts, key=lambda n: n != package_rels):          # the package's relationships first
        tree = _parse(parts.pop(name))
        _check_relationships(tree, package=name == package_rels)
        _check_fields(tree)
        del tree                                                         # each part dropped once judged


class _XmlParts:
    """The XML parts' bytes, decompressed in bounded chunks: 20 MB in all, then refused as a zip bomb; each part
    checked for a DOCTYPE or an ENTITY before anything parses it, and its markup counted against DOCX_MAX_MARKUP: each
    `<` (an element, or its end) and each `=` (an attribute has one, outside its value; an `=` in text counts too, so
    the count is never under what the parser builds). RC6, measured: an element of its own attribute name costs about
    540 bytes parsed, an attribute on one element about 256, an element alone about 88.

    RE1 · every check reads the bytes the parser reads: a part is UTF-8, or refused before anything reads it
    (`_utf_8_alone`); no zero byte is dropped.

    RD1 · ElementTree keeps each distinct expanded name `{namespace}local`, so a namespace's length counts again with
    every distinct name in it (MAIN's 4,895-byte file: a namespace of 200,000 characters and 1,500 names, 602 MB).
    Before the parse, each namespace declaration's value (`xmlns`, `xmlns:*`), as written, is at most
    DOCX_NAMESPACE_MAX (the real files' longest: 73); and the `=` between two `<`, an element's attributes, at most
    DOCX_MAX_ATTRIBUTES (the real files' most: 39), since the parser makes all of one element's names before anything
    sees it. The names a part's parse makes are counted as it goes (`_Names`). RE1 b · each `xmlns` is judged at its
    own place: the next search starts one byte past the last match's start, not at its end, so a value that holds
    `xmlns=` (a decoy) cannot swallow the declaration after it."""

    def __init__(self, archive: zipfile.ZipFile) -> None:
        self.archive = archive
        self.total = 0
        self.markup = 0

    def read(self, info) -> bytes:
        chunks = []
        try:
            with self.archive.open(info) as part:
                while True:
                    chunk = part.read(min(65536, DOCX_XML_BUDGET - self.total + 1))
                    if not chunk:
                        break
                    self.total += len(chunk)
                    if self.total > DOCX_XML_BUDGET:
                        raise Refused("active", "docx.bomb")
                    chunks.append(chunk)
        except Refused:
            raise
        except (zipfile.BadZipFile, zlib.error, EOFError, OSError, ValueError, RuntimeError, NotImplementedError):
            raise Refused("unreadable", "docx.corrupt") from None
        data = b"".join(chunks)
        _utf_8_alone(data)
        flat = data.lower()
        if b"<!doctype" in flat or b"<!entity" in flat:            # Word never writes one
            raise Refused("active", "docx.dtd")
        self.markup += flat.count(b"<") + flat.count(b"=")
        if self.markup > DOCX_MAX_MARKUP:
            raise Refused("active", "docx.elements")
        m = _NS_DECLARATION.search(flat)
        while m:
            if len(m.group(1) if m.group(1) is not None else m.group(2)) > DOCX_NAMESPACE_MAX:
                raise Refused("active", "docx.namespace")
            m = _NS_DECLARATION.search(flat, m.start() + 1)               # RE1 b: overlapping, each at its own place
        if _TOO_MANY_ATTRIBUTES in flat.translate(None, _NOT_MARKUP):     # the `<` and `=` alone, in order
            raise Refused("active", "docx.attributes")
        return data


def _utf_8_alone(data: bytes) -> None:
    """RE1 a · a Word part is UTF-8, as every real one is (the census: 691 parts, each declaring UTF-8, none with a
    byte order mark or a zero byte). Refused before anything reads it if it starts with a UTF-16 or UTF-32 byte order
    mark, holds a zero byte (expat reads UTF-16 with neither a mark nor a declaration), or declares an encoding but
    UTF-8 (in any case; a part with no declaration is UTF-8, and so is one with UTF-8's own mark)."""
    if data.startswith(_FOREIGN_MARKS):
        raise Refused("unreadable", "docx.encoding")
    if b"\x00" in data:
        raise Refused("unreadable", "docx.encoding")
    declared = _DECLARATION.match(data)
    encoding = declared and _ENCODING.search(declared.group(1))
    if encoding and encoding.group(2).lower() != b"utf-8":
        raise Refused("unreadable", "docx.encoding")


#: UTF-32 big-endian's mark, then UTF-16 little-endian's (UTF-32 little-endian's begins the same), UTF-16 big-endian's
_FOREIGN_MARKS = (b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff")
#: an XML declaration at the part's start (after UTF-8's own mark): none of its values holds a `?` or a `>`
_DECLARATION = re.compile(rb"(?:\xef\xbb\xbf)?<\?xml[\t\n\r ]([^?>]*+)\?>")
_ENCODING = re.compile(rb"encoding[\t\n\r ]*+=[\t\n\r ]*+([\"'])([^\"']*+)\1")


#: every byte but `<` and `=`, dropped to find the most `=` between two `<` as a plain search (RD1)
_NOT_MARKUP = bytes(c for c in range(256) if c not in b"<=")
_TOO_MANY_ATTRIBUTES = b"=" * (DOCX_MAX_ATTRIBUTES + 1)

#: a namespace declaration, `xmlns="..."` or `xmlns:p='...'`; its value as written (a character reference counts in
#: full). It starts at the letters `xmlns`, so the search jumps from one to the next (a look behind them for a space
#: made it try every byte: 24 ms on a real 1.5 MB document); an `xmlns` that is not a declaration can only be counted
#: too, never missed. A prefix holds no colon (expat refuses `xmlns:p:q`), so searches from each `xmlns` never scan
#: the same prefix twice: the work stays in step with the part's length
_NS_DECLARATION = re.compile(rb"xmlns(?::[^\t\n\r =<>/\"':]*+)?[\t\n\r ]*+=[\t\n\r ]*+"
                             rb"(?:\"([^\"<]*+)\"|'([^'<]*+)')")


class _Names(ElementTree.TreeBuilder):
    """RD1 · the tree builder of one part, counting the distinct names its parse makes (each element's and each
    attribute's, expanded): past DOCX_MAX_NAMES (the real files' most in one part: 156) the part is refused as it is
    parsed, so the parser's names stay few whatever namespace they are in."""

    def __init__(self) -> None:
        super().__init__()
        self.names: set = set()
        self._start = super().start                     # bound once: this runs for every element of every part

    def start(self, tag, attrs):
        names = self.names
        names.add(tag)
        if attrs:
            names.update(attrs)
        if len(names) > DOCX_MAX_NAMES:
            raise Refused("active", "docx.names")
        return self._start(tag, attrs)

    def start_ns(self, prefix, uri):
        """RE1 c · the second line: a namespace, as the parser decoded it, longer than DOCX_NAMESPACE_MAX is refused
        as it is declared (the check before the parse is the bound; this is its backstop: expat makes all of one
        element's attribute names before any handler can stop it)."""
        if len(uri) > DOCX_NAMESPACE_MAX:
            raise Refused("active", "docx.namespace")


def _parse(data: bytes):
    parser = ElementTree.XMLParser(target=_Names())
    try:
        parser.feed(data)
        return parser.close()
    except ElementTree.ParseError:
        raise Refused("unreadable", "docx.xml") from None


class _Types:
    def __init__(self, defaults: dict, overrides: dict) -> None:
        self.defaults, self.overrides = defaults, overrides

    def of(self, name: str) -> str:
        """A part's content type: its Override, else the Default for its extension (OPC, names case-insensitive)."""
        key = "/" + name.casefold()
        if key in self.overrides:
            return self.overrides[key]
        ext = name.rsplit(".", 1)[-1].casefold() if "." in name.rsplit("/", 1)[-1] else ""
        return self.defaults.get(ext, "")


def _is_xml(ctype: str) -> bool:
    return "/xml" in ctype or "+xml" in ctype


def _content_types(tree) -> _Types:
    """`[Content_Types].xml` names `/word/document.xml` with Word's document type (a `.docm` or a template renamed
    `.docx` names another), and names no macro, ActiveX or OLE part. Answers the types, for RB3."""
    main_ok = False
    defaults, overrides = {}, {}
    for el in tree:
        ctype = (el.get("ContentType") or "").casefold()
        if any(w in ctype for w in _BINARY_WORDS):
            raise Refused("active", "docx.binary")
        if el.tag == _TYPES + "Override":
            part = (el.get("PartName") or "").casefold()
            overrides[part] = ctype
            if part == "/word/document.xml":
                main_ok = ctype == WORD_MAIN.casefold()
        elif el.tag == _TYPES + "Default":
            defaults[(el.get("Extension") or "").casefold()] = ctype
    if not main_ok:
        raise Refused("active", "docx.main")
    return _Types(defaults, overrides)


def _check_relationships(tree, package: bool) -> None:
    """No embedded document (`altChunk`, its relationship type `aFChunk`), and every outside target a web or mail
    link: a template, a picture, an OLE object, a frame, a subdocument, `file:` or a share fetched from outside is
    refused. RB3 · the package's own relationships name Word's main document `/word/document.xml` and nothing else
    (in either namespace's officeDocument type), so the part a reader opens is the part judged as the document."""
    office = []
    for rel in tree.iter(_PKG_RELS + "Relationship"):
        rtype = (rel.get("Type") or "").casefold()
        if rtype.endswith("/afchunk"):
            raise Refused("active", "docx.altchunk")
        external = (rel.get("TargetMode") or "").casefold() == "external"
        if external:
            target = (rel.get("Target") or "").strip().casefold()
            if not (rtype.endswith("/hyperlink") and target.startswith(_LINK_SCHEMES)):
                raise Refused("active", "docx.external")
        if package and rtype.endswith("/officedocument"):
            office.append("" if external else (rel.get("Target") or ""))
    if package and (not office or any(_part(t) != "/word/document.xml" for t in office)):
        raise Refused("active", "docx.office_document")


def _part(target: str) -> str:
    """A package relationship's target as a part name: relative to the package's root, `./` steps dropped."""
    t = target.strip().replace("\\", "/")
    t = "/" + t.lstrip("/")
    while "/./" in t:
        t = t.replace("/./", "/")
    return t.casefold()


def _check_fields(tree) -> None:
    """No field that fetches or runs something. A field is judged by its type, the first word of its code: a complex
    field's `instrText` runs joined from its `begin` to its `separate` (or `end`), nested fields each on their own, and
    a simple field's `instr`; both namespaces (RB5). RB4, RC5 · Word puts a nested field's result into its parent's
    code, so a field nested before the parent's first word is finished (no space yet after its first letter) may
    build or finish the parent's type (a QUOTE of DDEAUTO's letters; `LIN` then a QUOTE of `K`): refused, a complex
    field and a `fldSimple` alike. RE2 · a field with a tracked change is refused: any of its parts (`fldChar`,
    `instrText`, `delInstrText`, `fldSimple`) inside an insertion, a deletion or a move, or a `delInstrText` anywhere,
    since a reviewer's choice can change what the field does (it covers rework 3's RD2, whose two readings went)."""
    stack: list = []                                           # one _Field per open complex field
    tracked: set = set()                                       # the ids of tracked changes already looked inside
    for el in tree.iter():
        tag = el.tag
        if tag in _DELETED_TEXT:
            raise Refused("active", "docx.field")
        if tag in _TRACKED and id(el) not in tracked:
            for inner in el.iter():                            # each element looked at once, however they nest
                if inner.tag in _FIELD_PARTS:
                    raise Refused("active", "docx.field")
                if inner.tag in _TRACKED:
                    tracked.add(id(inner))
        if tag in _FLD_CHAR:
            kind = el.get(_FLD_CHAR[tag] + "fldCharType")
            if kind == "begin":
                _nested_in(stack)
                stack.append(_Field())
            elif kind in ("separate", "end") and stack:
                if not stack[-1].judged:
                    stack[-1].judge()
                if kind == "end":
                    stack.pop()
        elif tag in _INSTR_TEXT:
            if stack:
                stack[-1].add(el.text or "")
            else:
                _judge_field(el.text or "")
        elif tag in _FLD_SIMPLE:
            _nested_in(stack)
            _judge_field(el.get(_FLD_SIMPLE[tag] + "instr") or "")
    for field in stack:                                        # a field never closed is judged as it stands
        if not field.judged:
            field.judge()


_WORD_END = re.compile(r"[ \t\r\n]")


class _Field:
    """One open complex field: its code's pieces; whether it was judged (at its `separate`, or its `end`); how far its
    first word has come (`word`: 0 none yet, 1 begun, 2 finished: a space, a tab or a line break after its first
    letter, found once, never by joining the pieces again); and whether a field opened inside its code (RC9)."""
    __slots__ = ("pieces", "judged", "word", "nested")

    def __init__(self) -> None:
        self.pieces, self.judged, self.word, self.nested = [], False, 0, False

    def add(self, text: str) -> None:
        self.pieces.append(text)
        self.word = _first_word(self.word, text)

    def judge(self) -> None:
        _judge_field("".join(self.pieces), self.nested)
        self.judged = True


def _first_word(state: int, text: str) -> int:
    if state == 0:
        text = text.lstrip()
        if text:
            state = 1
    if state == 1 and _WORD_END.search(text):
        state = 2
    return state


def _nested_in(stack: list) -> None:
    """A field opening inside an open field's code: refused before that code's first word is finished (RB4, RC5),
    else noted on it (RC9)."""
    if stack and not stack[-1].judged:
        if stack[-1].word < 2:
            raise Refused("active", "docx.field")
        stack[-1].nested = True


def _judge_field(code: str, nested: bool = False) -> None:
    """A field by its type. RD3 · the type is the first word as Word splits a code (`_FIELD_WORD`: a quoted run, or
    a run up to a space or a quote, so `INCLUDETEXT"x"` is INCLUDETEXT), and the first run of non-spaces too:
    refused if either fetches, or is a HYPERLINK whose target is not a web or mail link. RE2 · a code whose first word
    is quoted (after any spaces) is refused: Word never writes a quoted type, so no reading of its escapes is needed."""
    if code.lstrip().startswith('"'):
        raise Refused("active", "docx.field")
    words = code.split()
    first = _FIELD_WORD.search(code)
    kinds = {words[0].upper() if words else "",
             ((first.group(1) if first.group(1) is not None else first.group(2)) or "").upper() if first else ""}
    if kinds & _FETCHING_FIELDS:
        raise Refused("active", "docx.field")
    if "HYPERLINK" in kinds and (nested or not _hyperlink_target_ok(code)):
        raise Refused("active", "docx.field")


#: a field code's words as Word splits them: a quoted run (a backslash escaping the next letter inside it), or a run
#: of anything but spaces and quotes
_FIELD_WORD = re.compile(r'"((?:[^"\\]|\\.)*+)"?|([^\s"]++)', re.DOTALL)
_HYPERLINK_SWITCHES_WITH_WORD = frozenset("lot")             # `\l` bookmark, `\o` screen tip, `\t` target frame
_HYPERLINK_MOST_WORDS = 32                                    # Word's HYPERLINK has at most 9: target and switches


def _hyperlink_target_ok(code: str) -> bool:
    """RC9 · a HYPERLINK field's target, its first word that is not a switch or a switch's own word, starts with
    `http:`, `https:` or `mailto:`, as an outside relationship's must (`_check_relationships`): a `file:` link, a share
    or a path is refused. A field with no target (a `\\l` bookmark alone, as Word's table of contents writes) is kept.
    A field nested in the code builds part of it when Word evaluates it, so then nothing is read here: refused by the
    caller. At most _HYPERLINK_MOST_WORDS words are read; a code that runs on past them unread is refused."""
    words = _FIELD_WORD.finditer(code)
    next(words, None)                                         # the type, HYPERLINK
    skip = False
    for _, m in zip(range(_HYPERLINK_MOST_WORDS), words):
        quoted = m.group(1) is not None
        word = m.group(1) if quoted else m.group(2)
        if skip:
            skip = False
            continue
        if not quoted and len(word) == 2 and word[0] == "\\" and word[1].isalpha():
            skip = word[1].lower() in _HYPERLINK_SWITCHES_WITH_WORD
            continue
        target = word.strip()
        if target:
            return target.casefold().startswith(_LINK_SCHEMES)
    return next(words, None) is None


# ───────────────────────────────────────────── PDF ─────────────────────────────────────────────

_WS = b"\x00\t\n\x0c\r "
_NUM = rb"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)"
_REGULAR = rb"[^\x00\t\n\x0c\r ()<>\[\]{}/%]"
#: one token, the whitespace before it skipped; the group says which kind. A run of numbers is one token: a page of
#: coordinates or a long array of them costs one step, and `n g R` and `n g obj` read the run's last two
_TOKEN = re.compile(
    rb"[\x00\t\n\x0c\r ]*(?:"
    rb"(%[^\r\n]*)"                                            # 1 a comment
    rb"|(<<|\[)"                                               # 2 an opener
    rb"|(>>|\])"                                               # 3 a closer
    rb"|(\()"                                                  # 4 a literal string (scanned by `_string_end`)
    rb"|(<[0-9A-Fa-f\x00\t\n\x0c\r ]*>)"                       # 5 a hexadecimal string
    rb"|(/" + _REGULAR + rb"*)"                                # 6 a name
    rb"|(" + _NUM + rb"(?:[\x00\t\n\x0c\r ]++" + _NUM + rb")*+)"  # 7 a run of numbers; possessive, so `re` keeps
    #                                                            no state a number (4 MB of them: 1.2 GB without)
    rb"|(" + _REGULAR + rb"+)"                                 # 8 a keyword
    rb"|([()<>{}])"                                            # 9 a stray delimiter
    rb"|(\Z))")                                                # 10 the end
#: a page's content, read loosely: a run of numbers, operators and spaces is one token (it stops at an `I`, which may
#: start `ID`, an inline picture's bytes)
_LOOSE = re.compile(
    rb"[^()<>\[\]{}/%I]+"
    rb"|<<|>>|\[|\]"
    rb"|<[0-9A-Fa-f\x00\t\n\x0c\r ]*>"
    rb"|\("
    rb"|/[^\x00\t\n\x0c\r ()<>\[\]{}/%]*"
    rb"|%[^\r\n]*"
    rb"|I"
    rb"|[)<>{}]")
#: RB2 d · `n g obj` wherever it stands in the file's bytes, as a reader rebuilding a damaged file finds objects
_OBJ_HEADER = re.compile(rb"(?<![0-9])[0-9]++[\x00\t\n\x0c\r ]++[0-9]++[\x00\t\n\x0c\r ]*+obj(?!" + _REGULAR
                         + rb")")
#: (each starts where the last token ended: never inside a run of digits or of whitespace, so even a pass over
#: every position, as the regex guard makes, stays linear)
_XREF_SECTION = re.compile(rb"(?<![\x00\t\n\x0c\r ])[\x00\t\n\x0c\r ]*+(?<![0-9])([0-9]++)[\x00\t\n\x0c\r ]++([0-9]++)")
_XREF_ROW = re.compile(rb"(?<![\x00\t\n\x0c\r ])[\x00\t\n\x0c\r ]*+(?<![0-9])([0-9]++)[\x00\t\n\x0c\r ]++[0-9]++[\x00\t\n\x0c\r ]++([nf])")
_WS_ANY = re.compile(rb"[\x00\t\n\x0c\r ]")
_WS_BYTES = frozenset(bytes([c]) for c in _WS)
_NOT_SYNTAX_SUBTYPES = frozenset({"Image", "Type1C", "CIDFontType0C", "OpenType"})
_STRING_SPECIAL = re.compile(rb"[()\\]")
_NAME_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
_INT = re.compile(rb"[+-]?[0-9]+")
_INLINE_IMAGE_END = re.compile(rb"[\x00\t\n\x0c\r ]EI(?=[\x00\t\n\x0c\r /]|\Z)")
_ESCAPES = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}
_HEADER_INT = re.compile(rb"(?<![\x00\t\n\x0c\r ])[\x00\t\n\x0c\r ]*+(?<![0-9])([0-9]++)")


#: (RC7 · every value class has empty __slots__, so no value carries a dictionary of its own: a literal string's flag
#: set on it gave each one a dictionary, about 200 bytes, the most of MAIN's 382 MB)
class _Name(str):
    """A PDF name, its `#xx` escapes decoded."""
    __slots__ = ()


class _String(bytes):
    """A hexadecimal string's first PDF_STRING_KEEP bytes, decoded."""
    __slots__ = ()
    literal = False


class _Literal(_String):
    """A literal string's first PDF_STRING_KEEP bytes as written, its escapes still in it: decoded only where a check
    reads it (a URI)."""
    __slots__ = ()
    literal = True


class _Ref(tuple):
    """An indirect reference, `n g R`."""
    __slots__ = ()


class _Array(list):
    """An array's items (or an open dictionary's keys and values); `truncated` when it was longer than PDF_ARRAY_KEEP
    and kept only its last two; `held` what its items hold, each one and the values inside each (RC7)."""
    __slots__ = ("truncated", "held")

    def __init__(self) -> None:
        super().__init__()
        self.truncated, self.held = False, 0


class _Dict(dict):
    """A closed dictionary's kept entries (`_KEPT_KEYS`); `held` what its values hold, as an array's."""
    __slots__ = ("held",)


class _Keyword(bytes):
    """A keyword (`true`, `null`, an operator), or the first bytes of a long one."""
    __slots__ = ()


def _held(value) -> int:
    """What a value holds once it sits in an array or a dictionary: itself, and an array's or a dictionary's own."""
    return 1 + value.held if type(value) in (_Array, _Dict) else 1


def _int(digits: bytes) -> int:
    """A whole number's bytes as a number. RC4 · past PDF_MAX_DIGITS it is refused before int() reads it: Python's
    int() raises past 4,300 digits, which left `check()` as a 500, and nothing a reader reads is so long (the real
    files' longest is 10 digits)."""
    if len(digits) - (digits[:1] in (b"+", b"-")) > PDF_MAX_DIGITS:
        raise Refused("unreadable", "pdf.number")
    return int(digits)


class _Run:
    """A run of numbers, read in place: its bytes are never copied (one may be megabytes long)."""
    __slots__ = ("data", "start", "end")

    def __init__(self, data: bytes, start: int, end: int) -> None:
        self.data, self.start, self.end = data, start, end

    def many(self) -> bool:
        return _WS_ANY.search(self.data, self.start, self.end) is not None

    def last_two(self):
        """The run's last two numbers when both are whole, with where the first begins: `(n, g, at)`, else None."""
        lo = max(self.start, self.end - 64)
        parts = self.data[lo:self.end].replace(b"\x00", b" ").split()
        if lo > self.start:
            parts = parts[1:]                                  # the window's first piece may be cut
        if len(parts) < 2 or not (_INT.fullmatch(parts[-1]) and _INT.fullmatch(parts[-2])):
            return None
        j = self.end - len(parts[-1]) - 1
        while self.data[j:j + 1] in _WS_BYTES:
            j -= 1
        at = j + 1 - len(parts[-2])
        return _int(parts[-2]), _int(parts[-1]), at

    def before(self, at: int):
        """The run up to `at`, its trailing whitespace dropped; None when nothing is left."""
        j = at
        while j > self.start and self.data[j - 1:j] in _WS_BYTES:
            j -= 1
        return _Run(self.data, self.start, j) if j > self.start else None


class _Pdf:
    """One PDF, read as tokens: every name, every dictionary, every object stream and every stream compressed with
    Flate alone whose bytes are PDF syntax, decompressed and read the same way. The bytes are never rendered or run.

    RB1 · a dictionary is read as a reader reads it: a key is a name, and an odd count or anything but a name where a
    key stands is refused; an `/S` given by reference is resolved once the file is read, and refused when it names an
    action. RB2 · every object a reader can reach is one this read: each `n g obj` in the file's bytes, each offset in
    each cross-reference section (tables and streams, every incremental update), and each object an object stream
    lists must start where this reading found an object, and each object a cross-reference stream says an object
    stream holds must be in one this read (RC2).

    RC7 · what the reading holds is bounded whatever the file's shape: `held` (in `_read` and `_read_loose`) counts
    the values in the arrays and dictionaries still open, each with the values inside it, and `kept` the entries kept
    for the end (each object's place, each reference an object makes, each trailer and parked cross-reference stream's
    values); past PDF_HELD_MAX together, refused."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.inflated = 0
        self.work = 0
        self.kept = 0                                          # entries kept for the end, against PDF_HELD_MAX
        self.headers: set = set()                              # where the top level read `n g obj`
        self.xref_tables: dict = {}                            # where the top level read `xref` -> its rows' start
        self.trailers: dict = {}                               # an `xref` keyword's place -> its trailer
        self.xref_streams: dict = {}                           # an XRef stream object's place -> (raw, filters, dict)
        self.objstms: dict = {}                                # an object stream's number -> the most objects listed
        self.startxref = None                                  # the last `startxref`'s number
        self.s_refs: set = set()                               # the objects `/S n g R` names, resolved at the end
        self.actions: set = set()                              # objects whose value names a refused action
        self.pointing: dict = {}                               # object number -> the number, or numbers, it names
        self.xref_bytes = 0
        self.names: dict = {}                                  # name tokens already decoded, this file's

    def check(self) -> None:
        if b"%%EOF" not in self.data[-PDF_EOF_WINDOW:]:
            raise Refused("unreadable", "pdf.eof")
        self._read(self.data, level=0)
        self._every_object_was_read()
        self._resolve_actions()

    def _spend(self, units: int) -> None:
        self.work += units
        if self.work > PDF_WORK_BUDGET:
            raise Refused("active", "pdf.work")

    def _keep(self, units: int, held: int = 0) -> None:
        """Entries kept for the end, counted with what the open values hold (RC7)."""
        self.kept += units
        if self.kept + held > PDF_HELD_MAX:
            raise Refused("active", "pdf.held")

    # ── the reader ──
    def _read(self, data: bytes, level: int, in_objstm: bool = False):
        """Read `data` as PDF objects: `level` 0 is the file, 1 an object stream's content. Answers, for an object
        stream, where each top-level value starts (`starts`), its runs of numbers (`runs`, a value may start inside
        one) and its top-level names and references by where they start (`values`)."""
        stack: list = []                                       # [is_dict, items]
        held = 0                                               # what the open arrays and dictionaries hold (RC7)
        last = None                                            # the last whole value at the top
        pending = obj_at = None                                # the object `n g obj` opened at the top, and where
        wanted = table_at = None                               # `trailer` or `startxref` waits for its value
        starts, runs, values = set(), [], {}
        pos = 0
        match = _TOKEN.match
        while True:
            m = match(data, pos)
            g = m.lastindex
            if g == 10:
                break
            self.work += 1                                     # `_spend(1)`, written in place: once a token
            if self.work > PDF_WORK_BUDGET:
                raise Refused("active", "pdf.work")
            start, pos = m.start(g), m.end()
            vstart = start
            if g == 1:
                continue
            if in_objstm and not stack and g not in (3, 9):
                starts.add(start)
                if len(starts) > PDF_OBJSTM_MAX:
                    raise Refused("active", "pdf.objstm_size")
            if g == 2:
                if not stack:
                    last = None                                # nothing after an opener reads the value before it
                stack.append([data[start] == 0x3C, _Array()])
                if len(stack) > PDF_MAX_DEPTH:
                    raise Refused("unreadable", "pdf.depth")
                continue
            if g == 3:
                if not stack or stack[-1][0] != (data[start] == 0x3E):
                    continue                                   # a closer with nothing of its kind open
                is_dict, items = stack.pop()
                held -= items.held                             # held now by the value, counted again below
                value = self._dictionary(items) if is_dict else items
            elif g == 4:
                stop = self._string_end(data, pos)
                value = _Literal(data[pos:min(stop - 1 if data[stop - 1:stop] == b")" else stop,
                                              pos + PDF_STRING_KEEP)])
                pos = stop
            elif g == 5:
                value = _String(_unhex(data, start + 1, pos - 1))
            elif g == 6:
                value = _name(data, start, pos, self.names)
            elif g == 7:
                value = _Run(data, start, pos)
                if in_objstm and not stack:
                    runs.append((start, pos))
            elif g == 8:
                kw = data[start:min(pos, start + 32)]
                if kw == b"R":
                    if stack:
                        holder = stack[-1][1]
                        run = holder[-1] if holder else None
                    else:
                        holder, run = None, last
                    tail = run.last_two() if type(run) is _Run else None
                    if tail is None:
                        continue                               # an `R` with no `n g` before it
                    rest = run.before(tail[2])
                    value, vstart = _Ref((tail[0], tail[1])), tail[2]
                    if holder is not None:
                        holder.pop()                           # the run (it held 1), and what is left of it
                        if rest is not None:
                            holder.append(rest)
                        else:
                            holder.held -= 1
                            held -= 1
                elif not stack and level == 0:
                    if kw == b"obj":                           # RC3 · a new object closes the one open
                        tail = last.last_two() if type(last) is _Run else None
                        pending = obj_at = None
                        if tail is not None:
                            if tail[2] not in self.headers:
                                self._keep(1)
                            self.headers.add(tail[2])
                            pending, obj_at = tail[0], tail[2]
                        last = None
                        continue
                    if kw == b"endobj":
                        pending, obj_at, last = None, None, None
                        continue
                    if kw == b"stream" and isinstance(last, dict):
                        pos = self._stream(data, pos, last, level, obj_at, pending)
                        pending, obj_at, last = None, None, None
                        continue
                    if kw == b"xref":
                        self._keep(1)
                        self.xref_tables[start] = pos
                        table_at, pending, obj_at = start, None, None
                        continue
                    if kw in (b"trailer", b"startxref"):
                        wanted, pending, obj_at = kw, None, None
                        continue
                    value = _Keyword(kw)
                else:
                    value = _Keyword(kw)
            else:
                continue                                       # a stray delimiter
            if stack:
                is_dict, items = stack[-1]
                if is_dict:
                    if len(items) >= PDF_DICT_MAX_ITEMS:
                        raise Refused("active", "pdf.work")
                elif len(items) >= PDF_ARRAY_KEEP:
                    held -= _truncate(items)
                kind = type(value)                             # `_held(value)`, written in place
                weight = value.held + 1 if kind is _Array or kind is _Dict else 1
                items.append(value)
                items.held += weight
                held += weight
                if held + self.kept > PDF_HELD_MAX:
                    raise Refused("active", "pdf.held")
            else:
                last = value
                if pending is not None:                        # RC3 · each value an open object holds, as read
                    self._record(pending, value)
                if in_objstm and type(value) in (_Name, _Ref):
                    values[vstart] = value
                elif wanted is not None:
                    if wanted == b"trailer" and isinstance(value, dict) and table_at is not None:
                        self._keep(_held(value))
                        self.trailers[table_at] = value
                    elif wanted == b"startxref" and _whole(value) is not None:
                        self.startxref = _whole(value)
                    wanted = None
        if stack and level > 0:
            raise Refused("unreadable", "pdf.objstm")          # an object stream ends inside a value
        return starts, runs, values

    def _record(self, number, value) -> None:
        """A value an object holds, kept when an `/S` by reference could resolve through it: the object, when the
        value names a refused action; the object it names, when it is a reference (RC1: a single number, or a list
        when an object names more than one)."""
        if type(value) is _Name:
            if value in _PDF_REFUSED_ACTIONS and number not in self.actions:
                self._keep(1)
                self.actions.add(number)
        elif type(value) is _Ref:
            to, have = value[0], self.pointing.get(number)
            if have is None:
                self.pointing[number] = to
            elif type(have) is list:
                have.append(to)
            elif have != to:
                self.pointing[number] = [have, to]
            else:
                return
            self._keep(1)

    def _dictionary(self, items: list) -> dict:
        if len(items) % 2:
            raise Refused("active", "pdf.dict")
        d = _Dict()
        d.held = 0
        for i in range(0, len(items), 2):
            key, value = items[i], items[i + 1]
            if type(key) is not _Name or (type(value) is _Run and value.many()):
                raise Refused("active", "pdf.dict")            # a key a reader reads is not a name (RB1)
            if key == "S":
                if type(value) is _Name:
                    if value in _PDF_REFUSED_ACTIONS:
                        raise Refused("active", "pdf.action")
                elif type(value) is _Ref and value[0] not in self.s_refs:
                    self._keep(1)
                    self.s_refs.add(value[0])                  # RC1 · each object once, whatever leads to it
            elif key == "URI":
                uri = value.get("Base", _String(b"http:")) if isinstance(value, dict) else value
                if not (isinstance(uri, _String) and _link_ok(uri)):
                    raise Refused("active", "pdf.uri")
            if key in _KEPT_KEYS:
                d[str(key)] = value
                d.held += _held(value)
        return d

    def _string_end(self, data: bytes, pos: int) -> int:
        """Where the literal string opened just before `pos` ends: after its balancing `)`, escapes skipped. Each
        step is spent from the budget."""
        depth, steps = 1, 0
        search = _STRING_SPECIAL.search
        try:
            while True:
                m = search(data, pos)
                steps += 1
                if steps > 4096:
                    self._spend(steps)
                    steps = 0
                if m is None:
                    return len(data)
                if data[m.start()] == 0x5C:                    # a backslash
                    pos = m.end() + 1
                    continue
                depth += 1 if data[m.start()] == 0x28 else -1
                pos = m.end()
                if depth == 0:
                    return pos
        finally:
            self._spend(steps)

    def _stream(self, data: bytes, pos: int, info: dict, level: int, obj_at=None, number=None) -> int:
        """Read one stream's data after its `stream` keyword: an object stream (`/Type /ObjStm`, or any stream with
        `/N` and `/First`, RB2 b, read so before anything else is decided about it, RC2: one that also says
        `/Type /XRef` is kept for the chain too, as a reader's chain may read it so; no real file has one) decompressed
        and read as objects; a cross-reference stream kept to be read for its offsets if a reader's chain reaches it;
        any other stream compressed with Flate alone decompressed and read for names and dictionaries
        (`_read_loose`), unless its dictionary says its bytes are not PDF syntax (`_not_pdf_syntax`). Answers where
        reading goes on, after `endstream`."""
        if any(type(info.get(k)) is _Ref for k in _STREAM_KEYS):
            raise Refused("active", "pdf.stream_ref")
        if data[pos:pos + 2] == b"\r\n":
            pos += 2
        elif data[pos:pos + 1] in (b"\n", b"\r"):
            pos += 1
        length, stop = info.get("Length"), -1
        if type(length) is _Run and not length.many():
            n = data[length.start:length.end]
            length = _int(n) if _INT.fullmatch(n) else None
        if type(length) is int and 0 <= length <= len(data) - pos:
            after = data[pos + length:pos + length + 32].lstrip(_WS)
            if after.startswith(b"endstream"):
                stop = pos + length
        if stop < 0:
            stop = data.find(b"endstream", pos)
            if stop < 0:
                stop = len(data)
        raw = data[pos:stop]
        names = self._filters(info)
        objstm = info.get("Type") == "ObjStm" or ("N" in info and "First" in info)
        if objstm:
            if names == ["FlateDecode"]:
                content = self._inflate(raw)
            elif not names:
                content = raw
            else:
                raise Refused("unreadable", "pdf.objstm_filter")
            self._no_predictor(info)
            self._objstm(content, info, level, number)
            del content
        if info.get("Type") == "XRef":
            if obj_at is not None:                             # decoded only if a reader's chain reaches it
                self._keep(1 + _held(info))
                self.xref_streams[obj_at] = (raw, names, info)
        elif not objstm and names == ["FlateDecode"] and not _not_pdf_syntax(info):
            self._no_predictor(info)
            self._read_loose(self._inflate(raw))
        end = data.find(b"endstream", stop)
        return end + len(b"endstream") if end >= 0 else len(data)

    @staticmethod
    def _filters(info: dict) -> list:
        filters = info.get("Filter")
        if isinstance(filters, _Array) and filters.truncated:
            raise Refused("unreadable", "pdf.filter")
        filters = [filters] if isinstance(filters, _Name) else filters if isinstance(filters, list) else []
        return [str(f) for f in filters]

    @staticmethod
    def _parms(info: dict) -> dict:
        parms = info.get("DecodeParms")
        if isinstance(parms, list):
            if getattr(parms, "truncated", False):
                raise Refused("unreadable", "pdf.filter")
            parms = next((p for p in parms if isinstance(p, dict)), None)
        return parms if isinstance(parms, dict) else {}

    def _no_predictor(self, info: dict) -> None:
        """RB2 c · a stream read as PDF syntax with a predictor would be read wrong without it undone; no real file has
        one (the census: only cross-reference streams do), so it is refused; so is one given by reference, which a
        reader resolves."""
        predictor = self._parms(info).get("Predictor")
        if predictor is not None and _whole(predictor) != 1:
            raise Refused("unreadable", "pdf.predictor")

    def _objstm(self, content: bytes, info: dict, level: int, number=None) -> None:
        """An object stream: its header's `n offset` pairs, then each object read where the header says it starts
        (`/First` plus its offset). The content is read once, from its start; every listed object must start where
        that reading found a value at the top (or at a number inside a top-level run), else a reader would read an
        object this reading never saw (RB2 d). Its number and the objects it lists are kept for the cross-reference
        streams' compressed entries (RC2). RC7 · it lists, and holds at its top level, at most PDF_OBJSTM_MAX (the
        real files' most: 500 objects, 501 values), so what it keeps about its values stays small."""
        count, first = _whole(info.get("N")), _whole(info.get("First"))
        if count is None or first is None or count < 0 or not 0 <= first <= len(content):
            raise Refused("unreadable", "pdf.objstm")
        if count > PDF_OBJSTM_MAX:
            raise Refused("active", "pdf.objstm_size")
        self._spend(count)
        if number is not None:
            if number not in self.objstms:
                self._keep(1)
            self.objstms[number] = max(count, self.objstms.get(number, 0))
        header, p = [], 0
        for _ in range(2 * count):
            m = _HEADER_INT.match(content, p, first)
            if m is None:
                raise Refused("unreadable", "pdf.objstm")
            header.append(_int(m.group(1)))
            p = m.end()
        starts, runs, values = self._read(content, level + 1, in_objstm=True)
        runs.sort()
        for i in range(count):
            number, at = header[2 * i], first + header[2 * i + 1]
            while content[at:at + 1] in _WS_BYTES:
                at += 1
            if at not in starts and not _inside_run(content, runs, at):
                raise Refused("active", "pdf.hidden_object")
            self._record(number, values.get(at))

    def _xref_rows(self, raw: bytes, names: list, info: dict):
        """A cross-reference stream a reader's chain reaches: its entries decoded (Flate or none, a PNG predictor
        undone), each row given as it is decoded, `(type, second field, third field)` (RC2). RD4 · no list of rows is
        made, so its caller checks each as it comes and stops at the first bad one (MAIN's 2,199-byte file of 1.9
        million compressed rows held 124 MB in such a list)."""
        if names == ["FlateDecode"]:
            room = min(PDF_XREF_MAX - self.xref_bytes, PDF_INFLATE_BUDGET - self.inflated)
            try:
                table = zlib.decompressobj().decompress(raw, room + 1)
            except zlib.error:
                raise Refused("unreadable", "pdf.inflate") from None
            if len(table) > room:
                raise Refused("active", "pdf.bomb")
            self.inflated += len(table)
        elif not names:
            table = raw
        else:
            raise Refused("unreadable", "pdf.xref")
        self.xref_bytes += len(table)
        if self.xref_bytes > PDF_XREF_MAX:
            raise Refused("active", "pdf.bomb")
        parms = self._parms(info)
        predictor = _whole(parms.get("Predictor")) if parms.get("Predictor") is not None else 1
        w = _whole_numbers(info.get("W"), 3)
        if len(w) != 3 or any(not 0 <= x <= 8 for x in w) or sum(w) == 0:
            raise Refused("unreadable", "pdf.xref")
        if predictor is not None and predictor >= 10:
            columns = _whole(parms.get("Columns")) if parms.get("Columns") is not None else 1
            if columns is None or columns != sum(w):
                raise Refused("unreadable", "pdf.xref")
            table = self._unpredict(table, columns)
        elif predictor != 1:
            raise Refused("unreadable", "pdf.predictor")
        size = sum(w)
        index = info.get("Index")
        if index is None:
            total = len(table) // size
        else:
            pairs = _whole_numbers(index, 2 * PDF_ARRAY_KEEP)
            if len(pairs) % 2:
                raise Refused("unreadable", "pdf.xref")
            total = min(sum(pairs[1::2]), len(table) // size)
        self._spend(total)
        second, third = w[0] + w[1], size
        for i in range(0, total * size, size):
            kind = int.from_bytes(table[i:i + w[0]], "big") if w[0] else 1
            if kind == 1 or kind == 2:
                yield (kind, int.from_bytes(table[i + w[0]:i + second], "big"),
                       int.from_bytes(table[i + second:i + third], "big"))

    def _unpredict(self, table: bytes, columns: int) -> bytes:
        """PNG's row filters undone (ISO 32000-2, 7.4.4.4), one byte a pixel as a cross-reference stream has it."""
        out, prev = bytearray(), bytes(columns)
        step = columns + 1
        for i in range(0, len(table) - columns, step):
            kind, row = table[i], bytearray(table[i + 1:i + step])
            if kind == 0:
                self._spend(1)
            elif kind == 2:
                row = bytearray((a + b) & 0xFF for a, b in zip(row, prev))
                self._spend(1 + columns // 8)
            elif kind in (1, 3, 4):
                self._spend(columns)
                for j in range(columns):
                    left = row[j - 1] if j else 0
                    up = prev[j]
                    if kind == 1:
                        row[j] = (row[j] + left) & 0xFF
                    elif kind == 3:
                        row[j] = (row[j] + ((left + up) >> 1)) & 0xFF
                    else:
                        corner = prev[j - 1] if j else 0
                        p = left + up - corner
                        pa, pb, pc = abs(p - left), abs(p - up), abs(p - corner)
                        row[j] = (row[j] + (left if pa <= pb and pa <= pc else up if pb <= pc else corner)) & 0xFF
            else:
                raise Refused("unreadable", "pdf.predictor")
            out += row
            prev = row
        return bytes(out)

    def _every_object_was_read(self) -> None:
        """RB2 d · each `n g obj` in the file's bytes starts an object the top-level reading read: a reader that
        rebuilds a damaged file finds its objects so. And each offset of each cross-reference section a reader
        follows (the last `startxref`, then each `/Prev` and `/XRefStm`: every section of every incremental update)
        starts one too; a row's offset may sit on the whitespace before it, as a reader skips it. A section no chain
        reaches is never read by a reader (six real papers carry an old cross-reference stream whose offsets a later
        rewrite left stale), and a chain that breaks sends a reader to rebuild, which the first rule covers. RC2 · each
        compressed entry of a stream on the chain names an object stream this reading read, and an index under its
        /N (the real files' 23,677 do)."""
        for m in _OBJ_HEADER.finditer(self.data):
            self._spend(1)
            if m.start() not in self.headers:
                raise Refused("active", "pdf.hidden_object")
        todo, seen = [self.startxref], set()
        while todo and len(seen) < 256:
            at = todo.pop()
            if at is None or at in seen or not 0 <= at < len(self.data):
                continue
            seen.add(at)
            while self.data[at:at + 1] in _WS_BYTES:
                at += 1
            if at in self.xref_tables:
                for offset in self._table_offsets(self.xref_tables[at]):
                    self._at_object(offset)
                trailer = self.trailers.get(at, {})
            elif at in self.xref_streams:
                raw, names, info = self.xref_streams[at]
                for kind, field, index in self._xref_rows(raw, names, info):     # RD4: each row as it comes
                    if kind == 1:
                        self._at_object(field)
                    elif not index < self.objstms.get(field, 0):
                        raise Refused("active", "pdf.hidden_object")
                trailer = info
            else:
                continue                                       # a broken chain: a reader rebuilds (the first rule)
            todo += [_whole(trailer.get("Prev")), _whole(trailer.get("XRefStm"))]

    def _table_offsets(self, pos: int):
        """A cross-reference table's `n` rows' offsets, every subsection, from after its `xref` keyword, each given as
        it is read (RD4: no list)."""
        while True:
            section = _XREF_SECTION.match(self.data, pos)
            if section is None:
                return
            pos, count = section.end(), _int(section.group(2))
            for _ in range(count):
                row = _XREF_ROW.match(self.data, pos)
                if row is None:
                    return
                self._spend(1)
                pos = row.end()
                if row.group(2) == b"n":
                    yield _int(row.group(1))

    def _at_object(self, offset: int) -> None:
        while self.data[offset:offset + 1] in _WS_BYTES and offset < len(self.data):
            offset += 1
        if offset not in self.headers:
            raise Refused("active", "pdf.hidden_object")

    def _resolve_actions(self) -> None:
        """RB1 · each `/S` given by reference, followed through the objects it names (an object stream's too, and a
        reference to a reference), refused when any of them names a refused action. A reference that leads to no name
        (a Type 3 font's glyph `/S`, a stream) is no action. RC1 · one walk from every object an `/S` names, each
        object followed once whatever number of `/S` lead to it, each step spent from the work budget: MAIN's 80,000
        references to one object took 160 s walked again for each /S."""
        todo, seen = list(self.s_refs), set()
        while todo:
            number = todo.pop()
            self._spend(1)
            if number in seen:
                continue
            seen.add(number)
            if number in self.actions:
                raise Refused("active", "pdf.action")
            to = self.pointing.get(number)
            if type(to) is list:
                todo.extend(to)
            elif to is not None:
                todo.append(to)

    def _read_loose(self, data: bytes) -> None:
        """A page's (or a form's) content, decompressed: read for every name and every dictionary as in the open, with
        runs of numbers and operators taken whole (a page of drawing is mostly those, and reading them one by one
        took 28 s for one real 5 MB file). Strings, comments and an inline picture's bytes are stepped over; nothing
        in it is an object, so nesting past PDF_MAX_DEPTH is let go, never refused."""
        stack: list = []
        held = 0                                               # what the open arrays and dictionaries hold (RC7)
        pos, end = 0, len(data)
        match = _LOOSE.match
        while pos < end:
            m = match(data, pos)
            if m is None:
                pos += 1
                continue
            self.work += 1                                     # `_spend(1)`, written in place: once a token
            if self.work > PDF_WORK_BUDGET:
                raise Refused("active", "pdf.work")
            start, pos = m.start(), m.end()
            first = data[start:start + 1]
            if first == b"%":
                continue
            if first == b"<" and data[start + 1:start + 2] == b"<" or first == b"[":
                stack.append([first == b"<", _Array()])
                if len(stack) > PDF_MAX_DEPTH:
                    stack.clear()
                    held = 0
                continue
            if first == b">" and data[start + 1:start + 2] == b">" or first == b"]":
                if not stack or stack[-1][0] != (first == b">"):
                    continue
                is_dict, items = stack.pop()
                held -= items.held
                value = self._dictionary(items) if is_dict else items
            elif first == b"(":
                stop = self._string_end(data, pos)
                value = _Literal(data[pos:min(stop - 1 if data[stop - 1:stop] == b")" else stop,
                                              pos + PDF_STRING_KEEP)])
                pos = stop
            elif first == b"<":
                if not (pos - start > 1 and data[pos - 1:pos] == b">"):
                    continue
                value = _String(_unhex(data, start + 1, pos - 1))
            elif first == b"/":
                value = _name(data, start, pos, self.names)
            elif first == b"I" and pos - start == 1:           # `ID`: an inline picture's bytes, up to its `EI`
                if (data[pos:pos + 1] == b"D" and data[pos + 1:pos + 2] in _WS_BYTES
                        and (start == 0 or data[start - 1:start] in _WS_BYTES)):
                    after = _INLINE_IMAGE_END.search(data, pos + 1)
                    pos = after.end() if after else end
                continue
            elif first in b")>{}":
                continue
            else:
                if not stack:
                    continue                                   # operators and numbers outside any value
                value = _Keyword(data[start:pos].strip(_WS) if pos - start <= 32 else b"...")
                if not value:
                    continue
            if stack:
                is_dict, items = stack[-1]
                if is_dict:
                    if len(items) >= PDF_DICT_MAX_ITEMS:
                        raise Refused("active", "pdf.work")
                elif len(items) >= PDF_ARRAY_KEEP:
                    held -= _truncate(items)
                kind = type(value)
                weight = value.held + 1 if kind is _Array or kind is _Dict else 1
                items.append(value)
                items.held += weight
                held += weight
                if held + self.kept > PDF_HELD_MAX:
                    raise Refused("active", "pdf.held")

    def _inflate(self, raw: bytes) -> bytes:
        room = PDF_INFLATE_BUDGET - self.inflated
        try:
            out = zlib.decompressobj().decompress(raw, room + 1)
        except zlib.error:
            raise Refused("unreadable", "pdf.inflate") from None
        if len(out) > room:
            raise Refused("active", "pdf.bomb")
        self.inflated += len(out)
        return out


def _whole(value):
    """A direct whole number's value, else None."""
    if type(value) is _Run and not value.many():
        n = value.data[value.start:value.end]
        return _int(n) if _INT.fullmatch(n) else None
    return value if type(value) is int else None


def _truncate(items) -> int:
    """An array past PDF_ARRAY_KEEP keeps its last two items (for `n g R`); answers what the dropped ones held: all
    the array held but what the two kept hold."""
    kept = _held(items[-1]) + _held(items[-2])
    dropped = items.held - kept
    del items[:-2]
    items.truncated, items.held = True, kept
    return dropped


def _whole_numbers(array, most: int) -> list:
    """An array of whole numbers (`/W`, `/Index`), its runs read number by number: at most `most`, none negative;
    anything else in it, or a truncated array, is refused as unreadable."""
    if not (isinstance(array, _Array) and not array.truncated):
        raise Refused("unreadable", "pdf.xref")
    out = []
    for item in array:
        if type(item) is not _Run or item.end - item.start > 24 * most:
            raise Refused("unreadable", "pdf.xref")
        for piece in item.data[item.start:item.end].replace(b"\x00", b" ").split():
            if not piece.isdigit() or len(out) >= most:
                raise Refused("unreadable", "pdf.xref")
            out.append(_int(piece))
    return out


def _inside_run(data: bytes, runs: list, at: int) -> bool:
    """`at` begins a number inside one of the top-level runs: a value an object stream lists may be a number that the
    reading took with its neighbours as one run."""
    i = bisect.bisect_right(runs, (at, len(data) + 1)) - 1
    if i < 0:
        return False
    start, end = runs[i]
    return (start <= at < end and data[at - 1:at] in _WS_BYTES
            and data[at:at + 1] in (b"+", b"-", b".", b"0", b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"8", b"9"))


_NAME_CACHE_MAX = 65536


def _name(data: bytes, start: int, end: int, cache: dict) -> _Name:
    """A name token's letters, its `#xx` escapes decoded (`/J#61vaScript` is `/JavaScript`), refused if it is one of
    the names refused anywhere, or `/Encrypt`. A name over 96 bytes cannot decode to any name a check reads, so it is
    not decoded. A name already in this reading's cache passed the checks when it was first read (a refused one ends
    the reading, and only a checked one is cached), so it is answered at once."""
    if end - start > 97:
        return _Name("\x00long")
    tok = data[start + 1:end]
    name = cache.get(tok)
    if name is not None:
        return name
    name = _Name(_NAME_ESCAPE.sub(lambda e: bytes([int(e.group(1), 16)]), tok) if b"#" in tok else tok, "latin-1")
    if name in _PDF_REFUSED_NAMES:
        raise Refused("active", "pdf.name")
    if name == "Encrypt":
        raise Refused("password", "pdf.encrypt")
    if len(cache) < _NAME_CACHE_MAX:
        cache[tok] = name
    return name


def _not_pdf_syntax(info: dict) -> bool:
    """A stream whose bytes no reader reads as PDF objects or operators, so no dictionary can hide in them: a
    picture (`/Subtype /Image`), a font program (`/Length1` to `/Length3`, or `/Subtype /Type1C`, `/CIDFontType0C`,
    `/OpenType`) and XML metadata (`/Type /Metadata`); a cross-reference stream (`/Type /XRef`) is read for its offsets
    alone. Measured on the real PDFs in foxy-extras: read like a page, pictures alone took one Chrome-printed deck to
    527 MB decompressed (a zip bomb by the 50 MB budget, though it is none) and 199 s; seven real PDFs of 41 were
    refused that way."""
    return (info.get("Subtype") in _NOT_SYNTAX_SUBTYPES or info.get("Type") in ("XRef", "Metadata")
            or any(k in info for k in ("Length1", "Length2", "Length3")))


def _unhex(data: bytes, start: int, end: int) -> bytes:
    """A hexadecimal string's first PDF_STRING_KEEP bytes, decoded (whitespace dropped, an odd last digit read as
    followed by 0)."""
    digits = data[start:min(end, start + 4 * PDF_STRING_KEEP)].translate(None, _WS)[:2 * PDF_STRING_KEEP]
    if len(digits) % 2:
        digits += b"0"
    return bytes.fromhex(digits.decode("ascii"))


def _unescape(raw: bytes) -> bytes:
    """A literal string's bytes with its escapes read (`\\n`, `\\(`, `\\ddd`, a line continued)."""
    out, i, n = bytearray(), 0, len(raw)
    while i < n:
        c = raw[i:i + 1]
        if c != b"\\" or i + 1 >= n:
            out += c
            i += 1
            continue
        nxt = raw[i + 1:i + 2]
        if nxt in _ESCAPES:
            out += _ESCAPES[nxt]
            i += 2
        elif nxt in (b"0", b"1", b"2", b"3", b"4", b"5", b"6", b"7"):
            j = i + 1
            while j < n and j < i + 4 and raw[j:j + 1] in b"01234567":
                j += 1
            out.append(int(raw[i + 1:j], 8) & 0xFF)
            i = j
        elif nxt == b"\r":
            i += 3 if raw[i + 2:i + 3] == b"\n" else 2
        elif nxt == b"\n":
            i += 2
        else:
            out += nxt
            i += 2
    return bytes(out)


def _link_ok(uri: _String) -> bool:
    text = _unescape(bytes(uri)) if uri.literal else bytes(uri)
    return text.lstrip(_WS).decode("latin-1").casefold().startswith(_LINK_SCHEMES)
