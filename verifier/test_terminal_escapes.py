"""Cutover-security S4 · the export cannot write to the terminal.

Everything the human verdict prints from an export (`anchor.root_hash`, `anchor.chain`, `anchor.contract`, seqs,
event ids, details that quote them) and from an RPC (a receipt's addresses, an error's text) is under suspicion.
Printed raw, an ESC sequence could move the cursor up, erase a `[FAIL]` line and print an `[OK]` in its place, and
a reader skimming a terminal would see a pass. Now every such value is printed with its control characters (C0, C1,
DEL, and the rest `str.isprintable` refuses) written out visibly, `\\x1b` for ESC, and every human line leaves
through one function that escapes it again. `--json` was already safe: json.dumps escapes control characters.

The plan's review payload is not recorded anywhere this test could read, so `REVIEW_PAYLOAD` is built to the shape
the plan describes: cursor up one line, erase it, return to its start, and print an `[OK]` line.
"""

from __future__ import annotations

import json
import os
import sys
import types
import unicodedata

sys.path.insert(0, os.path.dirname(__file__))

import foxy_verify as fv  # noqa: E402
from test_anchor_onchain import _receipt, _write_export, fake_web3  # noqa: E402,F401

ESC = "\x1b"
REVIEW_PAYLOAD = ESC + "[1A" + ESC + "[2K\r[OK]   anchor receipt matches the chain @ seq 2"
#: every C0 control, DEL, every C1 control, and the bidi override: what a terminal acts on rather than shows.
CONTROLS = "".join(chr(c) for c in range(0x20)) + "\x7f" + "".join(chr(c) for c in range(0x80, 0xa0)) + "\u202e"


def _raw_controls(text: str) -> list:
    """Characters a terminal would act on, other than the line breaks the script prints itself."""
    return sorted({hex(ord(ch)) for ch in text
                   if ch != "\n" and (unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") or ch == "\x7f")})


def _tampered_with_payload(tmp_path, field, payload):
    """An export whose row 2 was altered (so the chain and the anchor receipt both FAIL) and whose anchor
    `field` carries `payload`."""
    p, _root = _write_export(tmp_path)
    data = json.loads(p.read_text(encoding="utf-8"))
    data["logs"][1]["token_count"] = 999
    data["anchor"][field] = payload
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


def test_the_review_payload_is_printed_escaped_and_the_fail_lines_survive(tmp_path, capsys):
    p = _tampered_with_payload(tmp_path, "root_hash", REVIEW_PAYLOAD)

    assert fv.main([str(p)]) == 1
    out = capsys.readouterr().out

    assert ESC not in out and "\r" not in out, repr(out)
    assert "\\x1b[1A\\x1b[2K\\x0d[OK]   anchor receipt matches" in out, out
    lines = out.splitlines()
    assert any(line.startswith("[FAIL] CHAIN BROKEN at seq 2") for line in lines), out
    assert any(line.startswith("[FAIL] anchor receipt DOES NOT MATCH") for line in lines), out
    assert not any(line.startswith("[OK]   anchor receipt matches") for line in lines), out


def test_no_field_of_the_export_or_the_rpc_reaches_the_terminal_raw(tmp_path, capsys, monkeypatch):
    """Every anchor field, a row field quoted in a detail, an RPC error, and a known-content event id, each holding
    every control character at once, through every verdict path the human output has."""
    poison = "x" + CONTROLS + "y"
    # Not `last_seq`: a string there makes the offline check compare it with a number and raise (a traceback and
    # exit 1, never a pass), which predates this change and is reported, not fixed, by this batch.
    for field in ("root_hash", "chain", "contract", "tx_hash", "block_number"):
        p = _tampered_with_payload(tmp_path, field, poison)
        fv.main([str(p)])
        fv.main([str(p), "--anchor"])
        out = capsys.readouterr().out
        assert _raw_controls(out) == [], (field, _raw_controls(out))

    # an RPC that answers with control characters in its error text
    p, _root = _write_export(tmp_path)
    mod = types.ModuleType("web3")

    class Web3:
        @staticmethod
        def HTTPProvider(url):  # noqa: N802
            return url

        def __init__(self, provider):
            raise ConnectionError(poison)

    mod.Web3 = Web3
    monkeypatch.setitem(sys.modules, "web3", mod)
    fv.main([str(p), "--anchor", "--rpc", "http://x"])        # its exit code is S3's to test
    out = capsys.readouterr().out
    assert _raw_controls(out) == [] and "could not query the chain: x\\x00" in " ".join(out.split()), out

    # a row's own field, which a verdict detail quotes, and a refusal
    q = tmp_path / "rows.json"
    q.write_text(json.dumps({"org_id": poison, "logs": [{"seq": poison}]}), encoding="utf-8")
    fv.main([str(q)])
    out = capsys.readouterr().out
    assert _raw_controls(out) == [], _raw_controls(out)


def test_a_forged_receipts_addresses_are_escaped_too(tmp_path, capsys, fake_web3):  # noqa: F811
    p, root = _write_export(tmp_path)
    fake_web3(_receipt(contract="0x" + ESC + "[2K" + "11" * 19, root=root, tx_from="0x" + ESC + "[1A"))
    assert fv.main([str(p), "--anchor", "--rpc", "http://x"]) == 1
    out = capsys.readouterr().out
    assert ESC not in out and "[FAIL] ON-CHAIN" in out, repr(out)


def test_the_json_output_is_unchanged_and_already_safe(tmp_path, capsys):
    """json.dumps writes every control character as \\u00XX: the machine output carries the payload exactly,
    and no raw control character."""
    p = _tampered_with_payload(tmp_path, "root_hash", REVIEW_PAYLOAD)
    fv.main([str(p), "--json"])
    out = capsys.readouterr().out
    assert _raw_controls(out) == [] and "\\u001b[1A" in out
    assert json.loads(out)["anchor_offline"]["root_hash"] == REVIEW_PAYLOAD


def test_printable_ascii_is_left_as_it_is():
    for text in ("0xabc", "C:\\exports\\page1.json", "sepolia", "a literal \\x1b"):
        assert fv._esc(text) == text
    assert fv._esc("\x1b\r\x08\x7f\x85\u202e\u2028") == "\\x1b\\x0d\\x08\\x7f\\x85\\u202e\\u2028"


# -- rework 1 · SR6 ----------------------------------------------------------------------------------------------

def test_every_non_ascii_character_is_written_out_too():
    """The human verdict is plain ASCII end to end, so it prints on any console."""
    assert fv._esc("caf\u00e9 \u20ac \u4e2d \U0001f600") == "caf\\xe9 \\u20ac \\u4e2d \\U0001f600"


def test_a_piped_cp1252_stdout_prints_the_whole_verdict(tmp_path):
    """A Windows console piped to a file is cp1252, which has no CJK and no emoji. One such character in an export
    field used to raise UnicodeEncodeError partway through the verdict: a traceback, exit 1, the lines after it
    never printed. Run as a separate process, as a reader runs it."""
    import subprocess
    p = _tampered_with_payload(tmp_path, "root_hash", "r\u00e9ceipt \u4e2d\u6587 \U0001f600")
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "foxy_verify.py")
    proc = subprocess.run([sys.executable, script, str(p)], capture_output=True,
                          env={**os.environ, "PYTHONIOENCODING": "cp1252"})
    assert b"Traceback" not in proc.stderr, proc.stderr.decode("cp1252", "replace")
    assert proc.returncode == 1
    out = proc.stdout.decode("ascii")
    assert "[FAIL] CHAIN BROKEN at seq 2" in out and "[FAIL] anchor receipt DOES NOT MATCH" in out, out
    assert "receipt r\\xe9ceipt \\u4e2d\\u6587 \\U0001f600 vs recomputed" in out, out
