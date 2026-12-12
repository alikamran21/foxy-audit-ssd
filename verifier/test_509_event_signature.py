"""#509 · the verifier's copy of the `Anchored` event is the contract's, held by a test.

The event signature `Anchored(address,bytes32,uint256)` was written by hand in three places: the contract
(`contracts/AnchorRegistry.sol`), the keccak string in `check_anchor_onchain` (in this file's verifier and its byte
copy in the backend's bundle) and the fake in `test_anchor_onchain.py`. `backend/tests/integration/test_evm_encoding.py`
checks only the function. Change the event in the contract and every test stayed green while every new anchor failed
verification. Here the event is parsed from the `.sol`, and its canonical signature (the parameter types, no names, no
`indexed`) is compared with each copy, read by `ast`. The order of the indexed parameters is held too:
`check_anchor_onchain` reads the submitter from topic 1 and the root from topic 2.

Standard library only; it reads files and runs nothing.
"""
from __future__ import annotations

import ast
import hashlib
import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
SOL = ROOT / "contracts" / "AnchorRegistry.sol"
VERIFIERS = (HERE / "foxy_verify.py", ROOT / "backend" / "app" / "bundled" / "foxy_verify.py")


def _event() -> tuple[str, list[tuple[str, bool, str]]]:
    """The contract's one `Anchored` declaration: its canonical signature and its (type, indexed, name) parameters."""
    found = re.findall(r"^\s*event\s+Anchored\s*\(([^)]*)\)\s*;", SOL.read_text(encoding="utf-8"), re.M)
    assert len(found) == 1, f"AnchorRegistry.sol declares Anchored {len(found)} times"
    params = []
    for part in found[0].split(","):
        words = part.split()
        params.append((words[0], "indexed" in words[1:], words[-1]))
    return f"Anchored({','.join(t for t, _, _ in params)})", params


def _keccak_texts(path: pathlib.Path) -> list[str]:
    """Every `text=` string passed to a `keccak(...)` call in that file."""
    return [kw.value.value for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
            if isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", None)) == "keccak"
            for kw in node.keywords if kw.arg == "text" and isinstance(kw.value, ast.Constant)]


def test_the_contract_declares_the_event_the_verifier_reads():
    signature, params = _event()
    indexed = [(t, name) for t, is_indexed, name in params if is_indexed]
    assert indexed == [("address", "submitter"), ("bytes32", "root")], (
        f"the contract's indexed parameters are {indexed}; check_anchor_onchain reads the submitter as topic 1 and "
        f"the root as topic 2")
    assert signature == "Anchored(address,bytes32,uint256)", signature


def test_both_verifier_copies_hash_the_contracts_signature():
    signature, _ = _event()
    for path in VERIFIERS:
        texts = _keccak_texts(path)
        assert texts == [signature], (
            f"{path.relative_to(ROOT).as_posix()} hashes {texts} as the event's topic 0; the contract declares "
            f"{signature}")


def _rol(lane: int, n: int) -> int:
    n %= 64
    return ((lane << n) | (lane >> (64 - n))) & ((1 << 64) - 1)


def _keccak_f(state: bytearray) -> bytearray:
    """Keccak-f[1600], after the Keccak team's CompactFIPS202 reference."""
    lanes = [[int.from_bytes(state[8 * (x + 5 * y):8 * (x + 5 * y) + 8], "little") for y in range(5)] for x in range(5)]
    r = 1
    for _ in range(24):
        c = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
        d = [c[(x + 4) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        lanes = [[lanes[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        x, y, current = 1, 0, lanes[1][0]
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            current, lanes[x][y] = lanes[x][y], _rol(current, (t + 1) * (t + 2) // 2)
        for y in range(5):
            row = [lanes[x][y] for x in range(5)]
            for x in range(5):
                lanes[x][y] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5])
        for j in range(7):
            r = ((r << 1) ^ ((r >> 7) * 0x71)) % 256
            if r & 2:
                lanes[0][0] ^= 1 << ((1 << j) - 1)
    return bytearray(b"".join(lanes[x][y].to_bytes(8, "little") for y in range(5) for x in range(5)))


def _sponge256(data: bytes, suffix: int) -> bytes:
    """A 256-bit output at rate 136: suffix 0x01 is Keccak-256 (Ethereum's), 0x06 is SHA3-256."""
    state, rate = bytearray(200), 136
    for i in range(0, len(data) - len(data) % rate, rate):
        state = _keccak_f(bytearray(s ^ b for s, b in zip(state, data[i:i + rate] + bytes(200 - rate))))
    tail = data[len(data) - len(data) % rate:]
    for i, b in enumerate(tail):
        state[i] ^= b
    state[len(tail)] ^= suffix
    state[rate - 1] ^= 0x80
    return bytes(_keccak_f(state)[:32])


def test_the_hard_coded_topic_is_keccak_of_the_contracts_signature():
    """Code review · test_anchor_onchain.py's fake returns ANCHORED_TOPIC0, a hash typed in on 2026-09-19; held here
    to keccak-256 of the signature the contract declares. The permutation is proved first: with SHA3's suffix it
    gives hashlib.sha3_256, and with Keccak's it gives the known empty-input value."""
    for sample in (b"", b"abc", b"Anchored(address,bytes32,uint256)", bytes(range(256)) * 2):
        assert _sponge256(sample, 0x06) == hashlib.sha3_256(sample).digest(), sample[:20]
    assert _sponge256(b"", 0x01).hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    tree = ast.parse((HERE / "test_anchor_onchain.py").read_text(encoding="utf-8"))
    (typed,) = [node.value.args[0].value for node in ast.walk(tree)
                if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["ANCHORED_TOPIC0"]]
    signature, _ = _event()
    assert _sponge256(signature.encode(), 0x01).hex() == typed, (
        f"ANCHORED_TOPIC0 is {typed}, not keccak-256 of {signature}")


def test_the_test_fake_expects_the_contracts_signature():
    signature, _ = _event()
    fake = [node.comparators[0].value
            for node in ast.walk(ast.parse((HERE / "test_anchor_onchain.py").read_text(encoding="utf-8")))
            if isinstance(node, ast.Compare) and getattr(node.left, "id", None) == "text"
            and isinstance(node.comparators[0], ast.Constant)]
    assert fake == [signature], f"test_anchor_onchain.py's fake web3 expects {fake}; the contract declares {signature}"
