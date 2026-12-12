"""#508 · no em or en dash in `backend/scripts/` or `backend/benchmarks/`.

The owner's rule (2026-10-05, #476): text a person reads has no em or en dash. `test_email_bitumen.py` holds the email
copy in `backend/app` to it; these two folders were outside its reach, and the owner reads their output on the VM
(`backup_check.py`'s lines) and their Markdown (the judge benchmark's README and RESULTS). Every line of every text file
is held, comments and docstrings too: a script's docstring is its `--help`, and a line moves between the two. No
database, and nothing imported.
"""

from __future__ import annotations

from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
FOLDERS = ("scripts", "benchmarks")
DASHES = (chr(0x2014), chr(0x2013))


def _text_files() -> list[Path]:
    files = []
    for folder in FOLDERS:
        for path in sorted((BACKEND / folder).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                try:
                    path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    continue                    # a binary file holds no sentence
                files.append(path)
    return files


def test_the_scan_reaches_both_folders():
    """The control: the scan reads the files the rule is about, so an empty scan cannot pass the test below."""
    seen = {p.relative_to(BACKEND).as_posix() for p in _text_files()}
    for rel in ("scripts/backup_check.py", "scripts/seed_judges.py", "scripts/verify_anchor.py",
                "benchmarks/judge/run_benchmark.py", "benchmarks/judge/README.md", "benchmarks/judge/RESULTS.md"):
        assert rel in seen, f"the scan no longer reaches {rel}"


def test_no_script_or_benchmark_line_carries_an_em_or_en_dash():
    hits = []
    for path in _text_files():
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if any(d in line for d in DASHES):
                hits.append(f"{path.relative_to(BACKEND).as_posix()}:{n}: {line.strip()[:80]!r}")
    assert not hits, f"{len(hits)} lines with an em or en dash:\n" + "\n".join(hits)
