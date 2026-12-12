"""P6c — the avatar endpoint, which is this backend's FIRST file upload.

Everything before this took JSON a schema shaped. This takes bytes a user chose,
which is a different threat model, so most of what is asserted here is refusal:

  · a file that is not an image, whatever it is called
  · an image over the cap
  · a PNG wearing a lying Content-Type, and a script wearing an image one — the
    filename and the declared type are both attacker-controlled and neither is
    consulted
  · one user reaching another user's photo

The last one is worth stating plainly: the endpoint takes no id at all, so the
test is not that a cross-user id is rejected — it is that there is no way to ask
the question. That is the strongest form the check can take, and it is why the
test asserts on what each session gets back rather than on a 403.

#596: past the byte cap a refusal has one message per cause, and there are
four: not one of the three formats, a photo holding more than one picture, too
large, and a file that opened but could not be read.
"""

from __future__ import annotations

import io
import struct
import types
import zlib

import pytest

PIL = pytest.importorskip("PIL", reason="Pillow is required for the avatar endpoint")
from PIL import Image, ImageFile, MpoImagePlugin, WebPImagePlugin  # noqa: E402

NOT_A_FORMAT = "that file is not a readable PNG, JPEG or WebP image"
MULTI_PICTURE = "that photo holds more than one picture; save it as a single JPEG or PNG"
#: #599 · the avatar cap, 2048 px a side (it was 4096): eight times the 256 px avatar, and a quarter of the canvas
#: libwebp sets aside at open. The dashboard sends 256 px; only a direct API upload meets the cap.
CAP = 2048
TOO_LARGE = f"image must be {CAP} x {CAP} pixels or smaller"
UNREADABLE = "that file is not a readable image"
NOT_PROCESSED = "that image could not be processed"


def _img_bytes(fmt: str = "PNG", size=(400, 260), colour=(200, 40, 40)) -> bytes:
    """A real, decodable image. Deliberately NOT square, so the server's
    centre-crop is exercised rather than assumed."""
    buf = io.BytesIO()
    Image.new("RGB", size, colour).save(buf, format=fmt)
    return buf.getvalue()


def _png_header(width: int, height: int) -> bytes:
    """A PNG that is only a header: the signature, an IHDR declaring width x height (1-bit greyscale), one tiny IDAT
    and IEND. Under 100 bytes, and no pixels of it are ever held by the test process."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    ihdr = struct.pack(">IIBBBBB", width, height, 1, 0, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"\x00"))
            + chunk(b"IEND", b""))


def _webp_header(width: int, height: int, kind: bytes = b"VP8L") -> bytes:
    """A WebP that is only a header, no pixel data, in each of the three first chunks a WebP can have: `VP8L`
    (lossless: a signature byte and width and height in 14 bits each, so at most 16384), `VP8 ` (lossy: a key-frame
    tag, the start code and width and height in 14 bits each, at most 16383) and `VP8X` (extended: flags and a
    24-bit canvas width and height, each less one)."""
    if kind == b"VP8L":
        assert 0 < width <= 16384 and 0 < height <= 16384
        data = b"\x2f" + struct.pack("<I", (width - 1) | ((height - 1) << 14))
    elif kind == b"VP8 ":
        assert 0 < width < 16384 and 0 < height < 16384
        data = b"\x10\x00\x00" + b"\x9d\x01\x2a" + struct.pack("<HH", width, height)
    else:
        assert kind == b"VP8X" and 0 < width <= 1 << 24 and 0 < height <= 1 << 24
        data = b"\x00\x00\x00\x00" + (width - 1).to_bytes(3, "little") + (height - 1).to_bytes(3, "little")
    body = b"WEBP" + kind + struct.pack("<I", len(data)) + data + b"\x00" * (len(data) % 2)   # chunks pad to even
    return b"RIFF" + struct.pack("<I", len(body)) + body


def _webp_animated(width: int, height: int) -> bytes:
    """An animated extended WebP that libwebp's demuxer accepts, as it does not a `VP8X` with no frame: a width x
    height canvas (`VP8X` with the animation flag), `ANIM`, and one 1 x 1 lossless frame (`ANMF`). 90 bytes."""
    one = io.BytesIO()
    Image.new("RGB", (1, 1)).save(one, format="WEBP", lossless=True)

    def chunk(kind: bytes, data: bytes) -> bytes:
        return kind + struct.pack("<I", len(data)) + data + b"\x00" * (len(data) % 2)
    body = (b"WEBP" + chunk(b"VP8X", b"\x02\x00\x00\x00" + (width - 1).to_bytes(3, "little")
                            + (height - 1).to_bytes(3, "little"))
            + chunk(b"ANIM", b"\x00" * 6)
            + chunk(b"ANMF", b"\x00" * 12 + (100).to_bytes(3, "little") + b"\x00" + one.getvalue()[12:]))
    return b"RIFF" + struct.pack("<I", len(body)) + body


def _webp_bytes(kind: bytes, size) -> bytes:
    """A real WebP whose first chunk is `kind`: Pillow writes `VP8 ` for lossy RGB, `VP8L` for lossless, and `VP8X`
    (then `ALPH` and `VP8 `) for lossy RGBA that is not opaque."""
    buf = io.BytesIO()
    mode, options = {b"VP8 ": ("RGB", {}), b"VP8L": ("RGB", {"lossless": True}), b"VP8X": ("RGBA", {})}[kind]
    Image.new(mode, size, (200, 40, 40) + (() if mode == "RGB" else (128,))).save(buf, format="WEBP", **options)
    data = buf.getvalue()
    assert data[12:16] == kind, data[12:16]
    return data


def _mpo_bytes() -> bytes:
    """A real two-picture MPO, the multi-picture JPEG many phones write. Pillow's JPEG opener adopts it as an MPO."""
    buf = io.BytesIO()
    Image.new("RGB", (64, 48), (200, 40, 40)).save(buf, format="MPO", save_all=True,
                                                   append_images=[Image.new("RGB", (64, 48), (40, 200, 40))])
    return buf.getvalue()


@pytest.fixture
def pillow_spy(monkeypatch):
    """What Pillow is asked to do with an upload, in this process (the app runs in it). `opened` names every plugin
    other than PNG, JPEG and WebP that is handed the bytes (its header parser, the door to its decoders), and "MPO"
    when the JPEG opener adopts the bytes as one (inside the JPEG opener, not through `Image.OPEN`); `decoded` lists
    the (format, size) of every load(), WebP's own load() included (it decodes with libwebp before it reaches
    `ImageFile.load`). A load is recorded, never run, so a bomb that got past the upload's check would still cost
    this process nothing."""
    Image.init()                                  # every plugin registered, so every opener is spied on
    spy = types.SimpleNamespace(opened=[], decoded=[])
    for name, (factory, accept) in list(Image.OPEN.items()):
        if name in ("PNG", "JPEG", "WEBP"):
            continue

        def opener(*args, _name=name, _factory=factory, **kwargs):
            spy.opened.append(_name)
            return _factory(*args, **kwargs)
        monkeypatch.setitem(Image.OPEN, name, (opener, accept))
    adopt = MpoImagePlugin.MpoImageFile.adopt

    def adopted(jpeg_instance, mpheader=None):
        spy.opened.append("MPO")
        return adopt(jpeg_instance, mpheader)
    monkeypatch.setattr(MpoImagePlugin.MpoImageFile, "adopt", staticmethod(adopted))
    for cls in (ImageFile.ImageFile, WebPImagePlugin.WebPImageFile):
        monkeypatch.setattr(cls, "load", lambda self: spy.decoded.append((self.format, self.size)))
    return spy


def test_the_spy_sees_an_adopted_mpo_and_a_webp_load(pillow_spy, monkeypatch):
    """#596 · the spy's two blind spots. An MPO is adopted inside the JPEG opener, so wrapping `Image.OPEN` never saw
    it. WebP has a load() of its own, which decodes the frame with libwebp and only then reaches `ImageFile.load`, so
    wrapping that recorded a WebP load after the decode had run. Both are recorded now, and the frame is never
    decoded (`_get_next` is where WebP's load() asks libwebp for it)."""
    decodes, get_next = [], WebPImagePlugin.WebPImageFile._get_next
    monkeypatch.setattr(WebPImagePlugin.WebPImageFile, "_get_next", lambda self: decodes.append(1) or get_next(self))
    with Image.open(io.BytesIO(_mpo_bytes()), formats=("JPEG",)) as im:
        assert im.format == "MPO"
    assert pillow_spy.opened == ["MPO"]
    with Image.open(io.BytesIO(_img_bytes("WEBP", size=(8, 6))), formats=("WEBP",)) as im:
        im.load()
    assert pillow_spy.decoded == [("WEBP", (8, 6))]
    assert decodes == [], "libwebp decoded the WebP frame under the spy"


@pytest.fixture
def open_calls(monkeypatch):
    """Every `Image.open` the upload makes, run as usual."""
    calls, real = [], Image.open

    def counted(*args, **kwargs):
        calls.append(kwargs.get("formats"))
        return real(*args, **kwargs)
    monkeypatch.setattr(Image, "open", counted)
    return calls


def _user_id(email: str) -> str:
    from app.db import SessionLocal
    from app.models import User
    db = SessionLocal()
    try:
        return str(db.query(User.id).filter(User.email == email).scalar())
    finally:
        db.close()


def _upload(client, data: bytes, filename="a.png", content_type="image/png"):
    return client.post("/v1/account/avatar",
                       files={"file": (filename, data, content_type)})


# ── auth ───────────────────────────────────────────────────────────────────

def test_every_avatar_route_requires_a_session(client):
    assert client.get("/v1/account/avatar").status_code in (401, 403)
    assert client.delete("/v1/account/avatar").status_code in (401, 403)
    assert _upload(client, _img_bytes()).status_code in (401, 403)


# ── the happy path ─────────────────────────────────────────────────────────

def test_upload_then_fetch_returns_a_square_png(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])

    assert c.get("/v1/auth/me").json()["has_avatar"] is False
    assert c.get("/v1/account/avatar").status_code == 404      # nothing set yet

    r = _upload(c, _img_bytes(size=(400, 260)))
    assert r.status_code == 200, r.text
    assert r.json()["has_avatar"] is True

    got = c.get("/v1/account/avatar")
    assert got.status_code == 200
    assert got.headers["content-type"].startswith("image/png")
    # private, not public: this is one person's face, not a static asset, and it
    # must not sit in a shared proxy.
    assert "private" in got.headers.get("cache-control", "")

    out = Image.open(io.BytesIO(got.content))
    assert out.format == "PNG"
    assert out.size == (256, 256), "a non-square upload should be centre-cropped"


def test_the_re_encode_strips_metadata(make_org, login):
    """The re-encode is the security control, not a resize step. Anything riding
    along in the container — EXIF here, but equally an ICC profile, a PNG text
    chunk or bytes appended after the image data — does not survive being
    redrawn onto a canvas the server created."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])

    buf = io.BytesIO()
    im = Image.new("RGB", (300, 300), (10, 120, 200))
    exif = im.getexif()
    exif[0x010E] = "SECRET-MARKER-DO-NOT-PERSIST"        # ImageDescription
    im.save(buf, format="JPEG", exif=exif)
    payload = buf.getvalue()
    assert b"SECRET-MARKER-DO-NOT-PERSIST" in payload   # it really is in there

    assert _upload(c, payload, "photo.jpg", "image/jpeg").status_code == 200
    stored = c.get("/v1/account/avatar").content
    assert b"SECRET-MARKER-DO-NOT-PERSIST" not in stored
    assert not Image.open(io.BytesIO(stored)).getexif()


@pytest.mark.parametrize("fmt,ctype", [("PNG", "image/png"),
                                       ("JPEG", "image/jpeg"),
                                       ("WEBP", "image/webp")])
def test_the_three_accepted_formats_all_land_as_png(make_org, login, fmt, ctype):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    assert _upload(c, _img_bytes(fmt), f"a.{fmt.lower()}", ctype).status_code == 200
    assert Image.open(io.BytesIO(c.get("/v1/account/avatar").content)).format == "PNG"


@pytest.mark.parametrize("fmt", ["PNG", "JPEG", "WEBP"])
def test_an_upload_is_opened_once(make_org, login, open_calls, fmt):
    """#596 · the redraw works from the image the checks probed, so the bytes are opened, and so decoded, once: a
    second `Image.open` for the redraw decoded an image just under the limit twice."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    assert _upload(c, _img_bytes(fmt), f"a.{fmt.lower()}").status_code == 200
    assert open_calls == [("PNG", "JPEG", "WEBP")], open_calls


def test_a_side_at_the_cap_is_accepted(make_org, login):
    """The avatar cap's edge: `CAP` pixels on a side is still an avatar."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    assert _upload(c, _img_bytes(size=(CAP, 1))).status_code == 200
    assert _upload(c, _img_bytes(size=(1, CAP))).status_code == 200


def test_the_cap_is_2048(make_org, login):
    """#599 · a lower cap: 2049 pixels on a side is refused, as 4097 was."""
    from app.routers.account import AVATAR_MAX_SIDE
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = _upload(c, _img_bytes(size=(CAP + 1, 1)))
    assert (r.status_code, r.json()["detail"]) == (400, TOO_LARGE), r.text
    assert AVATAR_MAX_SIDE == CAP


def test_a_jpeg_is_decoded_at_the_smallest_scale_that_still_fills_the_avatar(make_org, login, monkeypatch):
    """#599 · a JPEG can decode at 1/2, 1/4 or 1/8 of its size (`draft`), so a 2048 px photo decodes at 256 px, the
    avatar's size, not at 2048 (16 MB of pixels, and the redraw's copies of them)."""
    from PIL import JpegImagePlugin
    decoded, real = [], JpegImagePlugin.JpegImageFile.load

    def load(self):
        decoded.append(self.size)
        return real(self)
    monkeypatch.setattr(JpegImagePlugin.JpegImageFile, "load", load)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    assert _upload(c, _img_bytes("JPEG", size=(CAP, CAP)), "a.jpg", "image/jpeg").status_code == 200
    assert decoded and decoded[0] == (256, 256), decoded
    assert Image.open(io.BytesIO(c.get("/v1/account/avatar").content)).size == (256, 256)


def test_the_rgba_copy_is_of_the_square_not_the_whole_upload(make_org, login, monkeypatch):
    """#599 · the centre crop comes before `convert("RGBA")`, so the converted copy is the square; the whole upload
    was converted first, then cropped. A square upload is not cropped (no copy at all)."""
    converted, cropped = [], []
    real_convert, real_crop = Image.Image.convert, Image.Image.crop
    monkeypatch.setattr(Image.Image, "convert", lambda self, *a, **k: converted.append(self.size)
                        or real_convert(self, *a, **k))
    monkeypatch.setattr(Image.Image, "crop", lambda self, *a, **k: cropped.append(self.size)
                        or real_crop(self, *a, **k))
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    assert _upload(c, _img_bytes(size=(400, 260))).status_code == 200
    # Pillow's own resize converts RGBA to premultiplied and back, so later sizes appear too; the upload's is first.
    assert converted[0] == (260, 260) and (400, 260) not in converted, converted
    converted.clear(), cropped.clear()
    assert _upload(c, _img_bytes(size=(300, 300))).status_code == 200
    assert converted[0] == (300, 300) and cropped == [], (converted, cropped)


def test_the_decode_runs_off_the_event_loop(make_org, login, monkeypatch):
    """#599 · the upload was `async def` and decoded, redrew and saved on the event loop: a 4096 x 3072 photo held it
    about 0.57 s, and the worker answered nothing else meanwhile. Here a decode is held open, and another request on
    the same client (one event loop) must still be answered while it is."""
    import threading
    inside, release = threading.Event(), threading.Event()
    real = ImageFile.ImageFile.load

    def held(self):
        inside.set()
        release.wait(10)
        return real(self)
    monkeypatch.setattr(ImageFile.ImageFile, "load", held)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    uploaded, other = [], []
    with c:                                          # one portal, one event loop, for both threads
        up = threading.Thread(target=lambda: uploaded.append(_upload(c, _img_bytes()).status_code))
        up.start()
        try:
            assert inside.wait(10), "the upload never reached its decode"
            ask = threading.Thread(target=lambda: other.append(c.get("/").status_code))
            ask.start()
            ask.join(5)
            answered = not ask.is_alive()
        finally:
            release.set()
            up.join(15)
        ask.join(15)
    assert answered, "a request waited while an avatar decoded: the decode ran on the event loop"
    assert (uploaded, other) == ([200], [200]), (uploaded, other)


def test_a_fault_in_the_redraw_is_the_servers_not_the_users_file(make_org, login, monkeypatch, caplog):
    """#599 · the redraw shared the decode's `try`, so a `MemoryError` or an encoder fault answered 400 "that file is
    not a readable image" and logged nothing. The file was read; the server failed: 500 with the redraw's own words,
    logged with its traceback, and nothing stored."""
    def fails(self, *a, **k):
        raise MemoryError("out of memory in the redraw")
    monkeypatch.setattr(Image.Image, "resize", fails)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    with caplog.at_level("ERROR"):
        r = _upload(c, _img_bytes())
    assert (r.status_code, r.json()["detail"]) == (500, NOT_PROCESSED), r.text
    assert any(rec.exc_info and "redraw" in rec.getMessage() for rec in caplog.records), caplog.text
    assert c.get("/v1/auth/me").json()["has_avatar"] is False


# ── the refusals ───────────────────────────────────────────────────────────

def test_a_non_image_is_rejected(make_org, login, pillow_spy):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = _upload(c, b"#!/bin/sh\nrm -rf /\n", "payload.png", "image/png")
    assert r.status_code == 400, r.text
    assert r.json()["detail"] == NOT_A_FORMAT
    assert pillow_spy.opened == [], "no plugin but PNG, JPEG and WebP is offered the bytes"
    assert c.get("/v1/auth/me").json()["has_avatar"] is False   # nothing was stored


def test_a_lying_content_type_does_not_help(make_org, login):
    """Both directions. A real PNG announced as a PDF is still accepted, because
    the bytes are what matter; a script announced as a PNG is still refused, for
    the same reason. Neither the filename nor the declared type is consulted."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])

    ok = _upload(c, _img_bytes(), "not-an-image.pdf", "application/pdf")
    assert ok.status_code == 200, "the decoded bytes are what decide, not the label"

    bad = _upload(c, b"<?php system($_GET['c']); ?>", "shell.php", "image/png")
    assert bad.status_code == 400


def test_a_gif_is_refused_with_the_formats_it_may_be(make_org, login):
    """Pillow reads far more formats than this endpoint accepts, and the upload never offers it the others, so a
    GIF is not told it is unreadable: it is told what the file has to be."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = _upload(c, _img_bytes("GIF"), "a.gif", "image/gif")
    assert r.status_code == 400
    assert r.json()["detail"] == NOT_A_FORMAT


def test_a_damaged_header_gets_the_format_message_too(make_org, login):
    """#596 · Pillow cannot tell a PNG whose header is damaged from a file of another format: both fail to open. So the
    format message is one that is true of both, never "must be a PNG" to a file called a.png."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    png = bytearray(_png_header(100, 100))
    png[29] ^= 0xFF                                      # a byte of IHDR's CRC: the header no longer checks
    r = _upload(c, bytes(png))
    assert (r.status_code, r.json()["detail"]) == (400, NOT_A_FORMAT), r.text


@pytest.mark.parametrize("fmt", ["GIF", "TIFF", "BMP"])
def test_other_formats_are_refused_before_pillow_opens_them(make_org, login, pillow_spy, fmt):
    """#594 · Image.open is limited to PNG, JPEG and WebP, so a GIF, a TIFF or a BMP is refused without its plugin
    ever being handed the bytes: no header parse and no decode, so no defect in another format's decoder is reached
    from here. Nothing is stored."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = _upload(c, _img_bytes(fmt), f"a.{fmt.lower()}", "image/png")
    assert r.status_code == 400, r.text
    assert r.json()["detail"] == NOT_A_FORMAT
    assert (pillow_spy.opened, pillow_spy.decoded) == ([], []), f"Pillow opened and decoded the {fmt}"
    assert c.get("/v1/auth/me").json()["has_avatar"] is False


def test_an_mpo_is_refused_before_any_decode(make_org, login, pillow_spy):
    """#596 · the JPEG opener answers a multi-picture JPEG with an MPO. Its format is checked before load(), so it
    is refused undecoded, and told what it is: a photo holding more than one picture, not an unreadable JPEG. Only a
    direct API upload meets this: the dashboard redraws every pick as a 256 px PNG before sending it."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = _upload(c, _mpo_bytes(), "portrait.jpg", "image/jpeg")
    assert r.status_code == 400, r.text
    assert r.json()["detail"] == MULTI_PICTURE
    assert pillow_spy.opened == ["MPO"], "the spy did not see the JPEG opener adopt the MPO"
    assert pillow_spy.decoded == [], "the MPO was decoded before it was refused"
    assert c.get("/v1/auth/me").json()["has_avatar"] is False


@pytest.mark.parametrize("header,side,band", [(_png_header, 12000, (1, 2)), (_png_header, 20000, (2, 5)),
                                              (_webp_header, 9500, (1, 2)), (_webp_header, 16000, (2, 5))],
                         ids=["png-in-the-warning-band", "png-over-twice-the-limit",
                              "webp-in-the-warning-band", "webp-over-twice-the-limit"])
def test_a_decompression_bomb_is_refused_before_any_decode(make_org, login, pillow_spy, header, side, band):
    """#594 · Pillow raises DecompressionBombError at open only over twice MAX_IMAGE_PIXELS; between once and twice
    it only warns, and load() would decode it all (a 12000x12000 RGBA PNG is about 576 MB). A bomb in either band is
    refused undecoded, with the size message (#596), and nothing is stored. Under Pillow 13.0.0 the PNG opener sets
    aside nothing at open (measured: a 12000 x 12000 header, +1 to 2 MB), and the WebP ones are refused before
    `Image.open`, by the side read from the header (#598)."""
    low, high = band
    assert low * Image.MAX_IMAGE_PIXELS < side * side <= high * Image.MAX_IMAGE_PIXELS, "the fixture is in its band"
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = _upload(c, header(side, side), "bomb.png", "image/png")
    assert r.status_code == 400, r.text
    assert r.json()["detail"] == TOO_LARGE
    assert pillow_spy.decoded == [], "the bomb was decoded before it was refused"
    assert c.get("/v1/auth/me").json()["has_avatar"] is False


@pytest.mark.parametrize("header,width,height", [(_png_header, CAP + 1, 1), (_png_header, 1, CAP + 1),
                                                 (_webp_header, CAP + 1, 16), (_webp_header, 16, CAP + 1)],
                         ids=["png-wide", "png-tall", "webp-wide", "webp-tall"])
def test_a_side_over_the_cap_is_refused_before_any_decode(make_org, login, pillow_spy, header, width, height):
    """#596 · the avatar cap: a header wider or taller than `CAP` pixels is refused before load(), however few pixels
    it holds. An image just under Pillow's limit (about 9400 x 9400) was decoded and converted to RGBA, about 350 MB,
    for a 256 px avatar. The dashboard never sends more than 256 px, so no dashboard user meets it."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = _upload(c, header(width, height), "big.png", "image/png")
    assert r.status_code == 400, r.text
    assert r.json()["detail"] == TOO_LARGE
    assert pillow_spy.decoded == [], "the header over the cap was decoded before it was refused"
    assert c.get("/v1/auth/me").json()["has_avatar"] is False


@pytest.mark.parametrize("width,height", [(CAP + 1, 16), (16, CAP + 1), (12000, 12000)], ids=["wide", "tall", "square"])
@pytest.mark.parametrize("make", [lambda w, h: _webp_header(w, h, b"VP8 "), lambda w, h: _webp_header(w, h, b"VP8L"),
                                  lambda w, h: _webp_header(w, h, b"VP8X"), _webp_animated],
                         ids=["lossy", "lossless", "extended", "animated"])
def test_a_webp_over_the_cap_never_reaches_image_open(make_org, login, open_calls, make, width, height):
    """#598 · under Pillow 13.0.0 libwebp sets aside a WebP's canvas, two buffers of width x height x 4 bytes, inside
    `Image.open`, before any check after it can run. Measured, one process per case: a lossy, lossless or animated
    header of 26 to 90 bytes declaring 4097 x 4097 committed about 130 MB there, and 12000 x 12000 about 1100 MB (a
    `VP8X` with no frame is refused by libwebp's demuxer first). So the upload reads a WebP's width and height from
    its first chunk (`VP8 `, `VP8L` or `VP8X`) before it calls `Image.open`, and refuses a side over the cap there."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = _upload(c, make(width, height), "big.webp", "image/webp")
    assert (r.status_code, r.json()["detail"]) == (400, TOO_LARGE), r.text
    assert open_calls == [], "the WebP over the cap reached Image.open"
    assert c.get("/v1/auth/me").json()["has_avatar"] is False


@pytest.mark.parametrize("payload", [
    _webp_header(100, 100, b"VP8 ")[:28],                                   # cut off inside the size
    _webp_header(100, 100, b"VP8 ").replace(b"\x9d\x01\x2a", b"\x00\x00\x00"),  # no start code
    _webp_header(100, 100, b"VP8L").replace(b"\x2f", b"\x00", 1),            # no lossless signature
    _webp_header(100, 100, b"VP8X")[:28],                                   # cut off inside the canvas size
    _webp_header(100, 100, b"VP8L").replace(b"VP8L", b"ABCD"),              # a first chunk WebP does not have
], ids=["lossy-cut", "lossy-no-start-code", "lossless-no-signature", "extended-cut", "unknown-chunk"])
def test_a_webp_header_that_cannot_be_read_gets_the_format_message(make_org, login, open_calls, payload):
    """#598 · a WebP whose header the pre-read cannot read is not a WebP Pillow could read either: the format
    message, and `Image.open` is not called."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = _upload(c, payload, "a.webp", "image/webp")
    assert (r.status_code, r.json()["detail"]) == (400, NOT_A_FORMAT), r.text
    assert open_calls == [], "a WebP header the pre-read cannot read reached Image.open"


def test_the_pre_read_agrees_with_pillows_own_header_reader():
    """#598 · the pre-read is the upload's own copy of what Pillow 13.0.0 reads from a WebP header
    (`WebPImagePlugin._get_size`), written without Pillow so that it runs before Pillow sees the bytes. Held to
    Pillow's answer on every header these tests build, so a Pillow upgrade that reads them differently fails here."""
    from app.routers.account import _webp_size
    headers = [_webp_header(w, h, kind) for kind in (b"VP8 ", b"VP8L", b"VP8X")
               for w, h in ((1, 1), (4096, 1), (1, 4096), (4097, 16), (12000, 12000), (16383, 16383))]
    headers += [_webp_animated(12000, 12000)] + [_webp_bytes(kind, (4096, 1)) for kind in (b"VP8 ", b"VP8L", b"VP8X")]
    headers += [_webp_header(100, 100, b"VP8 ")[:28], _webp_header(100, 100, b"VP8X")[:28],
                _webp_header(100, 100, b"VP8 ").replace(b"\x9d\x01\x2a", b"\x00\x00\x00"),
                _webp_header(100, 100, b"VP8L").replace(b"\x2f", b"\x00", 1),
                _webp_header(100, 100, b"VP8L").replace(b"VP8L", b"ABCD")]
    assert [_webp_size(h) for h in headers] == [WebPImagePlugin._get_size(h[:30]) for h in headers]


@pytest.mark.parametrize("kind", [b"VP8 ", b"VP8L", b"VP8X"], ids=["lossy", "lossless", "extended"])
def test_a_webp_at_the_cap_still_uploads(make_org, login, kind):
    """#598 · the pre-read's edge: a real WebP of each kind, `CAP` px on a side, is still an avatar."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    for size in ((CAP, 1), (1, CAP)):
        r = _upload(c, _webp_bytes(kind, size), "a.webp", "image/webp")
        assert r.status_code == 200, (size, r.text)


def test_pillows_own_limit_still_refuses_under_the_cap(make_org, login, pillow_spy, monkeypatch):
    """#596 · Pillow's MAX_IMAGE_PIXELS stays as the second limit: lowered below the cap, an image over it is refused
    before load(), both where Pillow only warns (once to twice the limit) and where it raises at open, with the same
    size message."""
    warned, raised = _img_bytes(size=(40, 40)), _img_bytes(size=(100, 100))
    monkeypatch.setattr(Image, "MAX_IMAGE_PIXELS", 1000)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    for payload in (warned, raised):
        r = _upload(c, payload)
        assert (r.status_code, r.json()["detail"]) == (400, TOO_LARGE), r.text
    assert pillow_spy.decoded == []


def test_no_pillow_limit_is_not_an_error(make_org, login, monkeypatch):
    """#596 · `MAX_IMAGE_PIXELS = None` is Pillow's switch for no limit, never an exception: an avatar still lands,
    and the cap still refuses a header over it."""
    monkeypatch.setattr(Image, "MAX_IMAGE_PIXELS", None)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    assert _upload(c, _img_bytes()).status_code == 200
    r = _upload(c, _png_header(CAP + 1, 1))
    assert (r.status_code, r.json()["detail"]) == (400, TOO_LARGE), r.text


def test_a_file_that_opens_but_cannot_be_read_says_so(make_org, login):
    """#596 · the third cause: the header is a PNG's or a JPEG's and within every limit, and the pixel data cannot be
    read (none at all, or cut off)."""
    jpeg = _img_bytes("JPEG", size=(300, 300))
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    for payload in (_png_header(100, 100), jpeg[:len(jpeg) // 2]):
        r = _upload(c, payload)
        assert (r.status_code, r.json().get("detail")) == (400, UNREADABLE), r.text
    assert c.get("/v1/auth/me").json()["has_avatar"] is False


def test_a_file_that_cannot_be_read_says_so_after_weasyprint_has_loaded(make_org, login, monkeypatch):
    """L41 · #642 · importing weasyprint sets Pillow's process-wide `LOAD_TRUNCATED_IMAGES` (weasyprint/images.py),
    and the backend imports it at the first Passport render. From then on load() filled a cut-off file in and the
    route stored it: CI, where weasyprint loads at collection, answered 200 above. Refused whatever the flag says."""
    monkeypatch.setattr(ImageFile, "LOAD_TRUNCATED_IMAGES", True)
    jpeg = _img_bytes("JPEG", size=(300, 300))
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    for payload in (_png_header(100, 100), jpeg[:len(jpeg) // 2]):
        r = _upload(c, payload)
        assert (r.status_code, r.json().get("detail")) == (400, UNREADABLE), r.text
    assert c.get("/v1/auth/me").json()["has_avatar"] is False
    assert _upload(c, _img_bytes()).status_code == 200, "a whole image is still taken"


def test_an_oversized_file_is_rejected(make_org, login):
    """6 MB against a 5 MB cap. Incompressible noise, because a 6 MB flat colour
    PNG compresses to a few KB and would prove nothing about the cap."""
    import os
    org = make_org()
    c = login(org["admin_email"], org["admin_password"])
    payload = os.urandom(6 * 1024 * 1024)
    r = _upload(c, payload, "big.png", "image/png")
    assert r.status_code == 413, r.text
    assert c.get("/v1/auth/me").json()["has_avatar"] is False


def test_an_empty_upload_is_rejected(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    assert _upload(c, b"").status_code == 400


# ── isolation ──────────────────────────────────────────────────────────────

def test_a_user_cannot_reach_another_users_avatar(make_org, add_user, login):
    """There is no id parameter on GET — the path is derived from the session —
    so the assertion is that each session sees its OWN state and nothing else.
    A colleague with no photo gets 404 while the admin's file exists on disk."""
    org = make_org(access="demo")
    add_user(org["org_id"], "colleague@test.dev", "colleaguepass12345", role="member")

    admin = login(org["admin_email"], org["admin_password"])
    assert _upload(admin, _img_bytes(colour=(255, 0, 0))).status_code == 200
    admin_bytes = admin.get("/v1/account/avatar").content

    mate = login("colleague@test.dev", "colleaguepass12345")
    assert mate.get("/v1/auth/me").json()["has_avatar"] is False
    assert mate.get("/v1/account/avatar").status_code == 404

    # and once the colleague uploads their own, the two are different files
    assert _upload(mate, _img_bytes(colour=(0, 0, 255))).status_code == 200
    assert mate.get("/v1/account/avatar").content != admin_bytes
    assert admin.get("/v1/account/avatar").content == admin_bytes   # untouched


def test_delete_clears_the_flag_and_the_file(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    assert _upload(c, _img_bytes()).status_code == 200
    assert c.get("/v1/auth/me").json()["has_avatar"] is True

    assert c.delete("/v1/account/avatar").status_code == 200
    assert c.get("/v1/auth/me").json()["has_avatar"] is False
    assert c.get("/v1/account/avatar").status_code == 404
    # idempotent: removing a photo that is already gone is not an error
    assert c.delete("/v1/account/avatar").status_code == 200


def test_a_second_upload_replaces_the_first(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    _upload(c, _img_bytes(colour=(255, 0, 0)))
    first = c.get("/v1/account/avatar").content
    _upload(c, _img_bytes(colour=(0, 255, 0)))
    assert c.get("/v1/account/avatar").content != first


def test_two_uploads_at_once_each_move_their_own_file(make_org, login, monkeypatch):
    """L17 rework 1 · with the upload a plain `def` (#599), two uploads by one user can run at once on the thread
    pool, and both wrote `<user>.png.tmp`: the second write truncated the first's file, and whichever moved it second
    found nothing there (500 "could not save the image"), or a half-written PNG went into place. Here neither moves
    its file until both have written theirs, and then one moves after the other (two moves at the same instant can
    both succeed on Windows, each holding the file open): both must answer 200, the avatar must be one of the two,
    whole, and no temporary file may be left beside it."""
    import pathlib
    import threading
    both_written, first_moved = threading.Barrier(2, timeout=10), threading.Event()
    real_replace = pathlib.Path.replace

    def held(self, target):
        if not str(target).endswith(".png"):
            return real_replace(self, target)
        if both_written.wait():                      # 0 for one thread, 1 for the other: the 1 moves first
            try:
                return real_replace(self, target)
            finally:
                first_moved.set()
        first_moved.wait(10)
        return real_replace(self, target)
    monkeypatch.setattr(pathlib.Path, "replace", held)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    shades = [(255, 0, 0), (0, 0, 255)]
    answers = []

    def upload(shade):
        try:
            answers.append(_upload(c, _img_bytes(colour=shade)).status_code)
        except BaseException as exc:                 # a broken barrier says so, not as a short list
            answers.append(repr(exc))
    with c:                                          # one portal, one event loop, for both threads
        ups = [threading.Thread(target=upload, args=(s,)) for s in shades]
        for t in ups:
            t.start()
        for t in ups:
            t.join(20)
    assert answers == [200, 200], answers
    with Image.open(io.BytesIO(c.get("/v1/account/avatar").content)) as got:
        got.load()
        assert got.getpixel((128, 128))[:3] in shades, got.getpixel((128, 128))
    from app.config import get_settings
    uid = _user_id(org["admin_email"])
    left = sorted(p.name for p in pathlib.Path(get_settings().avatar_dir).glob(f"{uid}*"))
    assert left == [f"{uid}.png"], left


def test_a_write_that_fails_leaves_no_temporary_file(make_org, login, monkeypatch):
    """L17 rework 1 · each upload's temporary file has its own name, so one that is never moved into place would stay
    beside the avatar for good (the workspace purge removes `<user>.png` only). A failed move answers 500 and removes
    its own file."""
    import pathlib
    def fails(self, target):
        raise OSError("disk full")
    monkeypatch.setattr(pathlib.Path, "replace", fails)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = _upload(c, _img_bytes())
    assert (r.status_code, r.json()["detail"]) == (500, "could not save the image"), r.text
    from app.config import get_settings
    uid = _user_id(org["admin_email"])
    assert sorted(pathlib.Path(get_settings().avatar_dir).glob(f"{uid}*")) == []


def test_an_upload_whose_file_a_removal_swept_answers_409(make_org, login, monkeypatch):
    """#605 · removing the avatar sweeps the user's temporary files (`<user>.<uuid>.png.tmp`), an upload's own file
    in flight among them, and that upload's move then found nothing there: a 500 "could not save the image". It now
    answers 409 with what happened (MAIN approved the words, 2026-10-24), and leaves no avatar set."""
    import pathlib
    real_replace = pathlib.Path.replace

    def swept_first(self, target):
        if str(target).endswith(".png"):
            self.unlink()                            # `delete_avatar`'s sweep, between the write and the move
        return real_replace(self, target)
    monkeypatch.setattr(pathlib.Path, "replace", swept_first)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = _upload(c, _img_bytes())
    assert (r.status_code, r.json()["detail"]) ==         (409, "The photo was removed while it uploaded. Upload it again."), r.text
    assert c.get("/v1/account/avatar").status_code == 404
    from app.config import get_settings
    uid = _user_id(org["admin_email"])
    assert sorted(pathlib.Path(get_settings().avatar_dir).glob(f"{uid}*")) == []


def test_removing_the_avatar_removes_what_a_stopped_upload_left(make_org, login):
    """L17 rework 1, code review · each upload's temporary file has its own name, so a process stopped between the
    write and the move leaves one that no later upload overwrites, holding the user's photo. Removing the avatar
    removes it with the PNG (and the old shared name, `<user>.png.tmp`), and leaves another user's alone."""
    import pathlib
    import uuid
    from app.config import get_settings
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    assert _upload(c, _img_bytes()).status_code == 200
    folder, uid = pathlib.Path(get_settings().avatar_dir), _user_id(org["admin_email"])
    other = folder / f"{uuid.uuid4()}.{'b' * 32}.png.tmp"
    strays = (folder / f"{uid}.{'a' * 32}.png.tmp", folder / f"{uid}.png.tmp", other)
    for stray in strays:
        stray.write_bytes(b"a photo")
    try:
        assert c.delete("/v1/account/avatar").status_code == 200
        assert sorted(folder.glob(f"{uid}*")) == []
        assert other.exists(), "another user's file went too"
    finally:
        for stray in strays:
            stray.unlink(missing_ok=True)


def test_a_png_that_cannot_be_removed_does_not_keep_the_temporary_files(make_org, login, monkeypatch):
    """L17 rework 1, code review · the temporary files are removed even when the PNG's own unlink fails (a permission
    change, a file another request holds open): they shared its `try`, and its error skipped them."""
    import pathlib
    from app.config import get_settings
    real = pathlib.Path.unlink

    def unlink(self, missing_ok=False):
        if self.name.endswith(".png"):
            raise PermissionError("held open")
        return real(self, missing_ok=missing_ok)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    assert _upload(c, _img_bytes()).status_code == 200
    folder, uid = pathlib.Path(get_settings().avatar_dir), _user_id(org["admin_email"])
    stray = folder / f"{uid}.{'a' * 32}.png.tmp"
    stray.write_bytes(b"a photo")
    monkeypatch.setattr(pathlib.Path, "unlink", unlink)
    try:
        assert c.delete("/v1/account/avatar").status_code == 200
        assert not stray.exists(), "the PNG's failed unlink kept the temporary file"
    finally:
        monkeypatch.undo()
        stray.unlink(missing_ok=True)
        (folder / f"{uid}.png").unlink(missing_ok=True)


# ── the /me contract ───────────────────────────────────────────────────────

def test_me_reports_has_avatar_and_still_no_org_id(make_org, login):
    """has_avatar is a BOOLEAN — the bytes are not on this response, and neither
    is a path. And org_id stays absent: its removal was deliberate (it is behind
    an emailed step-up now), so a phase that touches this model has to leave it
    out. See test_p3_orgid_stepup.py."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])

    body = c.get("/v1/auth/me").json()
    assert body["has_avatar"] is False
    assert body["avatar_updated_at"] is None
    assert "org_id" not in body
    assert "avatar_path" not in body, "the server's filesystem layout is not the client's business"

    assert _upload(c, _img_bytes()).status_code == 200
    body = c.get("/v1/auth/me").json()
    assert body["has_avatar"] is True
    assert isinstance(body["avatar_updated_at"], str) and body["avatar_updated_at"]
    assert "org_id" not in body


@pytest.mark.parametrize("field", ["password_hash", "key_hash", "token_hash"])
def test_no_avatar_response_serialises_anything_sensitive(make_org, login, field):
    org = make_org()
    c = login(org["admin_email"], org["admin_password"])
    assert field not in _upload(c, _img_bytes()).text
    assert field not in c.get("/v1/auth/me").text
    assert field not in c.delete("/v1/account/avatar").text


# ── audit ──────────────────────────────────────────────────────────────────

def test_both_writes_are_audited(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    _upload(c, _img_bytes())
    c.delete("/v1/account/avatar")
    actions = {a["action"] for a in c.get("/v1/account/audit").json()}
    assert "account.avatar_set" in actions
    assert "account.avatar_clear" in actions
