"""Cutover-security rework 1 · SR6: a file the verifier cannot use is refused, exit 2, never a traceback.

Exit 2 means "nothing was verified". A file that is not UTF-8, is not JSON, is JSON nested too deep to parse, or
carries an anchor block or a row number of the wrong type used to escape as a Python traceback. Python exits 1 then,
and 1 is this tool's word for "something was found wrong": a broken download read as tampering. Each is now a
refusal: exit 2, and with `--json` the refusal object with `exit_code` 2.

Run as a separate process, as a reader runs it.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from test_verify import _make_export  # noqa: E402

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "foxy_verify.py")
_GOOD = _make_export([{"prompt_hash": "a" * 64, "response_hash": "b" * 64, "token_count": 3,
                       "policy_tag": "chat"}], anchor_at=1)


def _anchored(**fields):
    return json.dumps({**_GOOD, "anchor": {**_GOOD["anchor"], **fields}}).encode()


BAD = {
    "not UTF-8": b"\xff\xfe{ not utf-8",
    "not JSON": b"{ this is not json",
    "nested too deep": b"[" * 100000 + b"]" * 100000,
    "a string anchor last_seq": _anchored(last_seq="1"),
    "a boolean anchor last_seq": _anchored(last_seq=True),
    "a fractional anchor last_seq": _anchored(last_seq=1.5),
    "an anchor block that is a list": json.dumps({**_GOOD, "anchor": [1]}).encode(),
    "a row seq that is a string": json.dumps({**_GOOD, "logs": [{**_GOOD["logs"][0], "seq": "1"}]}).encode(),
}


def _run(path, *flags):
    return subprocess.run([sys.executable, SCRIPT, str(path), *flags], capture_output=True,
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"})


@pytest.mark.parametrize("name", sorted(BAD))
def test_a_file_that_cannot_be_used_is_refused_with_2(tmp_path, name):
    p = tmp_path / "export.json"
    p.write_bytes(BAD[name])

    human, machine = _run(p), _run(p, "--json")

    assert b"Traceback" not in human.stderr + machine.stderr, (human.stderr + machine.stderr).decode("utf-8", "replace")
    assert (human.returncode, machine.returncode) == (2, 2)
    doc = json.loads(machine.stdout.decode("utf-8"))
    assert doc["exit_code"] == 2 and doc["chain"]["refused"] is True and doc["chain"]["ok"] is False, doc
    assert doc["chain"]["detail"].startswith("nothing was verified"), doc["chain"]["detail"]
    assert b"[OK]" not in human.stdout


def test_the_string_last_seq_names_what_is_wrong(tmp_path):
    p = tmp_path / "export.json"
    p.write_bytes(BAD["a string anchor last_seq"])
    out = _run(p).stdout.decode("utf-8")
    assert "[REFUSED]" in out and "last_seq is a str, not a whole number" in " ".join(out.split()), out


def test_a_whole_number_last_seq_still_verifies(tmp_path):
    """The refusal is for the wrong type only: the export the backend writes passes as before."""
    p = tmp_path / "export.json"
    p.write_bytes(json.dumps(_GOOD).encode())
    proc = _run(p)
    assert proc.returncode == 0, proc.stdout.decode("utf-8")


# -- rework 2 · SR9: every field the anchor check reads, missing and mistyped ---------------------------------------

import foxy_verify as fv  # noqa: E402

#: A wrong type for each field: a number where text belongs, text where a whole number belongs.
_WRONG = {"root_hash": 5, "last_seq": "1", "chain": 7, "tx_hash": ["0xabc"], "block_number": "1", "contract": 3.5}


_NULLABLE = [field for field, kind in fv.ANCHOR_FIELDS.items() if kind.endswith(" or null")]


def _cases():
    """SR13 · only a field that may not be null must be there; a present field of the wrong type is refused."""
    for field in fv.ANCHOR_FIELDS:
        if field not in _NULLABLE:
            yield field, "missing", {k: v for k, v in _GOOD["anchor"].items() if k != field}
            yield field, "null", {**_GOOD["anchor"], field: None}
        yield field, "mistyped", {**_GOOD["anchor"], field: _WRONG[field]}


@pytest.mark.parametrize("field,how,anchor", list(_cases()), ids=lambda v: v if isinstance(v, str) else "")
def test_a_missing_or_mistyped_anchor_field_is_refused_and_named(tmp_path, field, how, anchor):
    p = tmp_path / "export.json"
    p.write_bytes(json.dumps({**_GOOD, "anchor": anchor}).encode())

    human, machine = _run(p), _run(p, "--json")

    assert b"Traceback" not in human.stderr + machine.stderr, (human.stderr + machine.stderr).decode("utf-8", "replace")
    assert (human.returncode, machine.returncode) == (2, 2), human.stdout.decode("utf-8")
    out = " ".join(human.stdout.decode("utf-8").split())
    assert "[REFUSED]" in out and field in out, out
    if how == "missing":
        assert f"has no {field}" in out, out        # refused for being absent, not read as a null
    doc = json.loads(machine.stdout.decode("utf-8"))
    assert doc["exit_code"] == 2 and doc["chain"]["refused"] is True and field in doc["chain"]["detail"], doc


# -- SR13: a field that may be null may be left out, and absent reads as null --------------------------------------


def _verdicts(tmp_path, anchor):
    p = tmp_path / "export.json"
    p.write_bytes(json.dumps({**_GOOD, "anchor": anchor}).encode())
    return _run(p), _run(p, "--json")


@pytest.mark.parametrize("field", _NULLABLE)
def test_an_anchor_that_leaves_out_a_field_that_may_be_null_verifies(tmp_path, field):
    """An anchor without block_number (or chain, tx_hash, contract) verifies: absent is read as null."""
    human, machine = _verdicts(tmp_path, {k: v for k, v in _GOOD["anchor"].items() if k != field})
    assert (human.returncode, machine.returncode) == (0, 0), human.stdout.decode("utf-8")
    assert json.loads(machine.stdout.decode("utf-8"))["exit_code"] == 0


def test_an_anchor_with_only_root_hash_and_last_seq_verifies(tmp_path):
    """The shape Foxy's own offline demo writes: no transaction, no block, no contract."""
    human, machine = _verdicts(tmp_path, {"chain": "offline-demo", "status": "confirmed",
                                          "root_hash": _GOOD["anchor"]["root_hash"],
                                          "last_seq": _GOOD["anchor"]["last_seq"]})
    assert (human.returncode, machine.returncode) == (0, 0), human.stdout.decode("utf-8")
    assert "[OK]" in human.stdout.decode("utf-8")


def test_a_present_but_mistyped_block_number_is_refused_with_2(tmp_path):
    """Absent means null; a present block_number of the wrong type still did not come from Foxy's export."""
    human, machine = _verdicts(tmp_path, {**_GOOD["anchor"], "block_number": "11856743"})
    assert (human.returncode, machine.returncode) == (2, 2), human.stdout.decode("utf-8")
    out = " ".join(human.stdout.decode("utf-8").split())
    assert "[REFUSED]" in out and "block_number is a str" in out, out
    assert json.loads(machine.stdout.decode("utf-8"))["exit_code"] == 2


def test_the_fields_checked_are_the_fields_the_anchor_check_reads():
    """Held to the code: every key `check_anchor_offline` reads from the block is in `ANCHOR_FIELDS`."""
    import inspect
    import re
    src = inspect.getsource(fv.check_anchor_offline)
    read = set(re.findall(r'\ba(?:\.get\(|\[)"([a-z_]+)"', src))         # `a` is the anchor block there
    assert read and read <= set(fv.ANCHOR_FIELDS), read - set(fv.ANCHOR_FIELDS)


def test_nulls_where_the_export_writes_them_still_verify(tmp_path):
    """A stub anchor: no transaction, no block, no contract, as the export writes them."""
    p = tmp_path / "export.json"
    p.write_bytes(json.dumps({**_GOOD, "anchor": {**_GOOD["anchor"], "tx_hash": None, "block_number": None,
                                                  "contract": None, "chain": None}}).encode())
    assert _run(p).returncode == 0


# -- rework 2 · SR12: the verifier claims the independence it has -------------------------------------------------


def test_the_readme_header_and_help_do_not_promise_trust_the_program_cannot_earn_alone():
    """SR3 says checking the pins does not prove the program; so no line may promise a verdict "without trusting
    Foxy" from a copy nobody has read. What is independent is the stdlib-only source, which the reader can read."""
    root = os.path.dirname(os.path.abspath(__file__))
    readme = open(os.path.join(root, "README.md"), encoding="utf-8").read()
    header = fv.__doc__
    with pytest.raises(SystemExit):
        fv.main(["--help"])
    for name, text in (("README.md", readme), ("the script's header", header)):
        flat = " ".join(text.lower().replace("**", "").split())
        for claim in ("without trusting foxy", "no foxy trust required", "independent of both foxy"):
            assert claim not in flat, f"{name} still says {claim!r}"
    assert "you can read it" in " ".join(readme.lower().replace("**", "").split())
    assert "standard library" in readme.lower() and "sha256" in readme.lower()


def test_the_help_text_names_the_standard_library_route(capsys):
    with pytest.raises(SystemExit):
        fv.main(["--help"])
    out = " ".join(capsys.readouterr().out.lower().split())
    assert "no foxy trust required" not in out and "standard library" in out, out


# -- SR13: what must be read, said where it is false today -------------------------------------------------------


def test_offline_is_all_there_is_to_read_and_anchor_also_rests_on_web3_and_the_rpc(capsys):
    """"This script is all there is to read" holds offline only: with --anchor the verdict also rests on the
    installed web3 package and on the RPC's answers. The README's opening, the header and --help say so."""
    root = os.path.dirname(os.path.abspath(__file__))
    readme = open(os.path.join(root, "README.md"), encoding="utf-8").read()
    opening = readme[:readme.index("What checking the pins proves")]
    with pytest.raises(SystemExit):
        fv.main(["--help"])
    help_text = capsys.readouterr().out
    for name, text in (("the README's opening", opening), ("the script's header", fv.__doc__), ("--help", help_text)):
        flat = " ".join(text.lower().replace("`", "").split())
        assert "offline" in flat and "--anchor" in flat and "web3" in flat and "rpc" in flat, f"{name}: {flat[:400]}"


def test_verify_txt_does_not_open_by_promising_trust_without_the_program():
    """VERIFY.txt's opening matches what SR3 says: the program is trusted by reading it or by a sha256 from Foxy."""
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "backend", "app", "export_bundle.py"),
               encoding="utf-8").read()
    body = src[src.index('VERIFY_TXT = """'):]
    opening = " ".join(body[:body.index("foxy-audit-logs.json")].lower().split())
    assert "does not require trusting" not in opening, opening
    assert "reading it" in opening and "sha256" in opening, opening
