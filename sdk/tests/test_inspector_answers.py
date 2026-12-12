"""L75 · `foxy inspect` follows each AI call's answer through the code to the places where a steered answer can act.

foxy-extras plans/features-2027/f7-answer-safety.md, section 4 with Amendments 1 and 2:
  * every call name of 4.3's table, with the answer in the argument it names, raises its OUT- finding with the place
    keys `file`, `line`, `function`, `call_file`, `call_line` (no `function` at module level, Amendment 2 item 7);
  * every finding has a twin where a recognised check stands before the place: not raised, counted as checked;
  * each check of 4.2 A, each fixed-list guard, the fixed address of a request or redirect, and a database command
    that takes the answer only as a parameter (no place at all);
  * D2: one step into a project function, one step back to the callers of a function returning the answer; a second
    step, a value stored on an object or in a global, and a hand-off outside the scanned folder are not followed and
    are counted by reason;
  * `# foxy: checked` at the end of a place's line raises nothing and is counted; OUT-012 from its import alone;
  * the report's `answer_paths` block, the page's section and sentences, and the terminal line exactly, singulars
    included; `--last` builds the line from the block's integers only;
  * the follower reads trees only: a canary in the project's strings and comments never reaches the report, the page
    or the terminal, and a project module that writes a marker when imported is never imported.

Most tests read the follower's result off the scan (`scan(root).answers`), which is fast; the report, the page and the
terminal go through `foxy inspect` itself, with `--no-security` so Bandit never starts.

THE FALSIFICATION RECORD (2026-11-23, at 8ae16ba0, and the fix's at a1a3e0a8; the harness and its logs in
foxy-extras evidence/l75). 101 mutants, one at a time in the worktree, this file run whole for each (the six X mutants
run the docs file, S01 adds test_inspector_scan.py, S03 runs test_regex_bound.py), each required to turn its expected
tests red, the file restored by bytes after. All 101 killed. Six (C12, C14, C18, C21, C23, T01) were red on exactly
their own tests at once but under ids the harness did not expect; `NOT_CHECKED` was given its ids and T01 its three
terminal cases (22dea80c), and the six were killed again by name. C22 and C23 were run again on a1a3e0a8's bounded
address pattern, and killed.
  * S01 a lambda's body left with no scope, S02 a deep expression ending the scan, S03 the scheme's bound taken off:
    each red on its own test (a1a3e0a8's fix, found by the suites at 8ae16ba0).
  * M01 to M17, each row of 4.3's table dropped (its places never weighed): every case of its row in section 1 red,
    and its twin; M12 (OUT-012) its import tests. Reds: 123, 13, 12, 23, 19, 11, 10, 29, 43, 11, 11, 20, 19, 12, 7,
    5, 18.
  * C01 to C09, each check taken out (html.escape, markupsafe.escape, bleach.clean, shlex.quote, re.escape, int,
    float, bool, decimal.Decimal): its own case of section 3 and the twins it clears.
  * C10 basename, C11 a path's .name, C12 both counted at every place, C13 quote and quote_plus, C14 quote counted at
    every place, C15 `name in X`, C16 `name == literal`, C17 the early leave, C18 a body that does not leave counted
    as one, C19 a match of literals, C20 a wildcard taken for a literal, C21 any name taken for a fixed list, C22 the
    fixed scheme and host, C23 no slash after the host, C24 one slash, C25 two slashes taken for one, C26 a database
    parameter taken for the statement, C27 yaml's safe loaders, C28 a pymongo filter built at the call, C29 the hand
    mark, C30 the mark read off the line rather than a comment, C31 another content type, C32 a method matched in any
    file, C33 a receiver's kind: each red on its own cases.
  * D01 one step into, D02 a from-import, D03 `import x` then `x.name`, D04 `self.name`, D05 one step back, D06 a
    yield given back, D07 a value handed back from one step in, D08 a second step not counted, D09 a return past the
    steps not counted, D10 a store not counted, D11 a hand-off outside not counted, D12 a second step followed.
  * O01 json.loads, O02 a for target, O03 a with target, O04 a comprehension, O05 augmented assignment, O06 a list
    that holds it, O07 .get (the last two the departures named at the gate).
  * W01 OUT-011's OWASP sentence, W02 the four rows' order.
  * P01 to P11, the page: the sentence above the facts, no AI call, calls and no place, the last sentence, the AI
    call of each place, no function at module level, the evidence list's sentence, the evidence list leaving out OUT-,
    twenty places then the count, after the libraries' section, each reason and its count.
  * T01 to T08, the terminal: "followed the answers of", the singular, "no place takes", "no AI call found", the
    not-shown words, the integers only, no call with a place, the line after `libraries:`.
  * K01 a line of the project in the report (the canary, and 246 more); N01 the project imported (the marker).

REWORK 1 (F7 Amendment 3, MAIN's first gate: R1 to R11; section 11 and the rows marked R in sections 3 and 5). Tests
first: 92 red at 83893420, each for its own reason (89 here, 3 in tests/sale_page/test_l75_answer_paths_docs.py); the
rows that hold a rule's other side are green there by design. THE FALSIFICATION RECORD (2026-11-23, at f950faf1; the
harness foxy-extras evidence/l75/falsify/falsify_r1.py): 67 mutants, one at a time in the worktree, this file run whole
for each (R5e, R11e and D1 run the docs file), each required to turn its expected tests red, the file restored by
bytes after. All 67 killed.
  * R1a the module rule taken out, R1b shlex.split and R1c os.path.join out of the made-from list, R1d a dotted
    import's parts not read as modules.
  * R2a the character after the slash not read, R2b a backslash taken as a fixed character, R2c the fixed parts an
    address starts with read one by one; R3a quote taken as a check after any part, R3b quote never a check.
  * R4a to R4f each escape's places widened, then emptied (the HTML escapes, shlex.quote, re.escape); R4g int no check;
    R4h a raw value taken as checked (402 red).
  * R5a basename a check at every file place, R5b open and io.open, R5c os.open not opens, R5d OUT-008's old fix, R5e
    the manual's old OUT-008 row.
  * R6a a block keeping a guard after its name is assigned, R6b a for loop and R6c a while loop keeping the guards
    they came in with, R6d a comprehension's and R6e a nested function's names taken as the block's.
  * R7a match no binding, R7b a star and R7c a mapping's rest not captures, R7d only the top pattern's capture.
  * R8 each of the fifteen builtins taken out on its own (15 mutants).
  * R9a a path's methods no place, R9b a new name not weighed, R9c the receiver not weighed, R9d / not a path, R9e
    pathlib.Path not made from its arguments, R9f a sheet's cell no place, R9g a sheet by its name not a sheet, R9h
    flask's Response with no type not HTML, R9i werkzeug's taken as HTML, R9j another type taken as HTML.
  * R10a a lambda's body not read, R10b its defaults not read, R10c its parameters not its own, R10d a default's value
    not given to its parameter, R10e keyword-only defaults not read.
  * R11a the depth stop not counted, R11b counted per file, R11c no fourth key, R11d the page leaving it out, R11e the
    manual's sentence cut; D1 an escape listed in the manual with no places.

REWORK 2 (F7 Amendment 4, MAIN's second gate, the last round: R12 to R20; section 12 and the rows marked R18 in section
5). Tests first: 74 red at 8f4eff79, each for its own reason (72 here, 2 in the docs file); the rows that hold a rule's
other side are green there by design. R14 reads a string built with + one frame a part, so an 800-part answer is now
followed and R11's depth tests use 2,000 parts. THE FALSIFICATION RECORD (2026-11-23, at d885dd6a; the harness
foxy-extras evidence/l75/falsify/falsify_r2.py): 53 mutants, one at a time in the worktree, this file run whole for
each (D1 to D4 run the docs file), each required to turn its expected tests red, the file restored by bytes after. All
53 killed. R18expandtabs was first run with the harness taking `copy` out in its place (its text ends a line); the
harness was fixed and it, and R18copy, killed by name.
  * R12a to R12e: an if test's :=, a match subject's :=, a case's captures, a with header, an except name, each
    keeping the guard.
  * R13a the scope's own binding not read, R13b any module-level binding taken as fixed, R13c the wrappers not read,
    R13d a function's global binding not read, R13e an import not a fixed binding.
  * R14a shlex.quote a check wherever it stands, R14b program text never read, R14c spaces taken as program text, R14d
    % not read, R14e %% read as a directive; R15a the HTML escapes clearing Markdown.
  * R16a the / chain read with recursion, R16b a binding too deep to read stopping the table.
  * R17a the fifth reason never counted, R17b the receiver not weighed, R17c a reading method and R17d a builtin
    counted, R17e the page leaving the fifth out.
  * R18a a default not carried, R18b getattr with a fixed name not carried, R18c a fill no binding, R18d a fill on an
    object not counted, and each of the fourteen new carriers and five fills taken out on its own.
  * R19a a static method's first parameter skipped; R20a a module-level answer never counted, R20b a function's own
    name read as the module's; D1 to D4 R14's, R15's, R17's and R13's manual lines.

L76 (F7 section 5 with Amendment 6, G1 to G8; section 13, and test_regex_bound.py's tie). Tests first: 125 red at
d9870fe5, each for its own reason (122 here, 2 in tests/sale_page/test_l75_answer_paths_docs.py, 1 in
test_regex_bound.py by d9870fe5's own `max` moved into a helper); the rows that say "holds" are green there by
design. G2 inverts R14: the OUT-001 twin is now a fixed-list guard, section 3's
shlex.quote row and section 12's QUOTED_KEPT moved to section 13 as G2 rows that raise, and the page, terminal and
EVERYTHING fixtures that counted a quoted command as checked now check with `int`. After the build, 18 more rows so
each rule's code has a test to turn red (12 red at d9870fe5, 6 holding a rule's other side). THE FALSIFICATION RECORD
(2026-11-23, at 2ee2c9a9; the harness foxy-extras evidence/l76/falsify/falsify_l76.py, run in a detached worktree):
123 mutants, one at a time, this file run whole for each (D1 to D4 run the docs file, G8a the tie test), each required
to turn its expected tests red, the file restored by bytes after. All 123 killed. G5b was first read as survived: its
expected set named `{"a": 1}.get(r)`, which a dict written out with fixed keys also exempts as a fixed list; the set
was corrected and G5b killed by name.
  * G1a to G1x: an attribute, an index or slice, a conversion or format spec, another operator, a made-from call, a
    method called on it, a carrier's arguments and default, getattr's default, a for or a comprehension over it, each
    keeping the escape; a whole part of + or an f-string, exactly %s, a path's /, os.path.join, fixed text's .join, a
    plain str.format field, a followed function's or a lambda's result and joinpath each undoing it; % formats read
    wrong both ways; _undone doing nothing.
  * G2a shlex.quote a check again, G2b shlex.quote dropping the answer.
  * G3a to G3j: a try's body, a handler's and the else's bindings, a simple statement, an if test, a for's iterable, a
    with item, a case's guard, each keeping the guard; a function around (its binding, its parameter) not read.
  * G4a to G4q: the use rule off, imports not held to it, list() and set() not lists, a set or dict not a list, a tuple
    and tuple()/frozenset() held to it, each read (in, for, an f-string part, %s, str.format, .join, the reading
    functions together and each of the sixteen on its own) taken as a change, a function the file binds or two
    arguments taken as a read, += taken as a read.
  * G5a to G5y: a carrier or reader never counted, something written out counted, a name never or always written out,
    str.<method>(x) not read, a type the file binds or a call with no argument read as one, a project function found
    after the names; self filled, by a fill or an item, no first parameter; a parameter, a global or a nonlocal the
    function sets, or the module's own names taken wrong; a display at the call a store; a fill, an item set, a
    nonlocal assignment, a class body or setattr not counted; setdefault no fill; getattr's default dropped; a
    database command's parameters counted.
  * G6a to G6i: a view's return no place, each of the six route names, Flask and Blueprint no app, a tuple's first item
    not read, a returned dict or list taken as HTML, a view's place also handed back, make_response no place or
    weighing a dict built at the call.
  * G7a to G7k: a capture of fixed values no guard, one also captured another way guarded, any capture guarded, a
    case's guard not ending it; joinpath no path, dropping the answer, counted; a lambda not bound, its call not read
    or counted, its defaults not read.
  * G8a the unit compared on a tie; D1 the shlex.quote line back, D2 the fixed-list line's "no function around" cut,
    D3 the escape paragraph's path joins cut, D4 the stored sentence cut.

L76 REWORK 1 (F7 Amendment 7, MAIN's first gate: R1 to R11; section 14). Tests first: 30 red at 569ecb2e, each for its
own reason; the rows that say "holds" are green there by design. After the build, three rows for the battery (a lambda
that calls itself read as a value, red at 569ecb2e; `=` on a parameter and a nested function's own `self`, holding).
THE FALSIFICATION RECORD (2026-11-24, at ce7959b8; the harness foxy-extras evidence/l76/falsify/falsify_rework1.py, in
a detached worktree, every mutant dry-checked first: its text found once, then gone): 29 mutants, one at a time, this
file run whole for each, each required to turn its expected tests red, the file restored by bytes after. All 29
killed.
  * R1a only the top-level bindings read, R1b no binding read as a list; R2a the database rule before a project
    function; R3a a lambda's arguments not read, R3b its body not walked at the call, R3c a spread call not counted,
    R3d ** and R3e * not a spread, R3f its defaults not read, R3g and R3h a lambda that calls itself read or walked
    again; R4a a comprehension walked keeping the escape; R5a a case guard binding the subject ignored.
  * R6a the type form filling nothing, R6b a first parameter filled; R7a += on a parameter not counted, R7b = counted
    too; R8a no nonlocal or global binding counted, R8b every name counted, R8c :=, R8d a for target, R8e a with target
    and R8f a case capture not read; R9a imported names the module's own; R10a a tuple's first item not read, R10b
    make_response not weighed by it; R11a a method's self not read in a nested function, R11b a nested function's own
    self never filled, R11c the functions around not read.

L76 REWORK 2 (F7 Amendment 8, MAIN's second gate, the last round: R12 to R18; section 15). Tests first: 23 red at
8b3bb55a, each for its own reason; the rows and tests that say "holds" are green there by design. After the build,
eight rows for the battery (6 red at 8b3bb55a; `+=` on a module-level import, MAIN's probe C09, and a lambda bound
after the one that calls it, holding), and R17's row for `import x as NAME` inside a function changed to
`from x import y as NAME` (the plain form hits the file-wide import table, older than L76: reported, not built).
THE FALSIFICATION RECORD (2026-11-24, at 7820296f; the harness foxy-extras evidence/l76/falsify/falsify_rework2.py, in
a detached worktree, every mutant dry-checked first): 29 mutants, one at a time, this file run whole for each, each
required to turn its expected tests red, the file restored by bytes after. All 29 killed. Not run: `put`'s
"nothing new" test made always true, which only moves the generation more often (no result changes, and the chain
stays linear within one reading).
  * R12a a lambda's value and R12b its body read again, R12c a change to the scope's names and R12d a new lambda
    keeping the readings; R13a every lambda name followed, R13b a parameter, R13c a for, a with or an unpacking, R13e a
    value binding, R13f a def and R13g an import (with a class, an except name and a capture) not another binding,
    R13d a nonlocal name followed, R13h the value and R13i the walk of a name that is not only a lambda; R14a a project
    function before the lambda.
  * R15a a tuple or list target not read element by element, R15b no pairing, R15c a starred element, R15d a for and
    R15e a with target, R15f an assignment's other targets and R15g an item of what the function was handed not
    stored; R16a a := in a lambda counted, R16b and R16c a lambda's body walked where it is bound or at its call not in
    the lambda; R17a a function's own import read as the module's, R17b every import in the file read as the module's,
    R17c += read as another binding, R17d another binding not read; R18a set not a type form.

L77 (F7 section 6 with Amendment 11: H1 to H9, H11; section 16). Tests first (005f5e98): 74 red at 002c50e9, each for
its own reason: 46 here, 2 of H9's in test_l64_health.py, 24 of H11 (a)'s in test_inspector_security.py, 1 of H11
(b)'s in test_inspector_libraries.py, 1 of 6.4's in tests/sale_page/test_l75_answer_paths_docs.py; and H11 (c)'s
`_purelib` test, red only under WSL's Debian scheme. The rows and tests that say "holds" are green there by design.
H2 moved two L76 R13
value rows (the call now holds what the lambda holds, every check undone). After the build, 32 rows for the battery
(21 red at 002c50e9, 11 holding a rule's other side), and two pieces of code no test could turn red dropped (the R20
loop's filter on a class body's key, `if_guards` reading the test's own bindings). THE FALSIFICATION RECORD
(2026-11-24, at 870eaa0f and 817bc9c8; the harness foxy-extras evidence/l77/falsify/falsify_l77.py, in a detached
worktree, every mutant dry-checked first): 97 mutants, one at a time, each scope's tests run with every outcome
listed, each required to turn its expected tests red, the file restored by bytes after. Run 1 killed 92 of 95. H3a1
and H11a1 were red on their own tests at once but read as survived: each expected set named a test another rule also
holds (X4b's value form raises under H2 whether or not the name is only a lambda; the users' folders stay untouched
once os.mkdir is refused, before any open); the sets were corrected. H8a4 had no test to turn red (the two not-in rows
take no guard either way): a row with `in` and its place in the else was added (817bc9c8). All three killed by name in
run 2, and D1, D2. All 97 killed. Not run, as equivalent: H1 (a)'s order in a walk (a walk's default that calls the
lambda reads it as a value, which marks it before its own default can call it again).
  * H1a a lambda's parameters worked out before it is marked; H1b1 a skip resting on nothing, H1b2 every remembered
    reading holding, H1b3 a reading not handing on what it rests on, H1b4 a remembered value and H1b5 a remembered walk
    handing on nothing, H1b6 a value and H1b7 a walk kept resting on nothing, H1b8 a value and H1b9 a walk that rests
    on a reading never kept (the ring of 16).
  * H2a the lambdas' value as it is, H2b nothing (as at 002c50e9), H2c escapes undone but int's check kept.
  * H3a1 to H3a8 a bare annotation read as a binding by lambda_only, names_of, rebinds, the module's bound names,
    every name bound anywhere, imported_only, read_free and the written-out names; H3b1 a nested function's nonlocal,
    H3b2 another function's global not read.
  * H4a no element, for or with target an item place, H4b os.environ's, H4c an email's, H4d a sheet's item no place,
    H4e the key not weighed, H4f an item weighed only when the value holds the answer.
  * H5a a function's own bindings not looked up, H5b a name both imported and set read as the import, H5c a def the
    scope binds not followed, H5d a name the scope binds read as the project function, H5e no lambda parameter or
    comprehension target shadowing, H5f and H5g a comprehension's targets only when they hold something (walked, as
    a value), H5h a builtin whatever the function binds, H5i str's type form and H5j list's fill form likewise.
  * H6a every import in the file in its table, H6b a module and H6c outside only through the module's imports, H6d a
    function's import not looked up, H6e a function's import binding nothing anywhere.
  * H7a1 a class body's names kept as the scope's, H7a2 its imports not looked up, H7a3 its names counted for the
    scope's lambdas, H7a4 its lambdas not read, H7a5 for imported_only, H7a6 its global the function's, H7a7 its names
    written out, H7a8 a lambda's body and H7a10 a method's body seeing its names, H7a9 a comprehension's first iterable
    seeing none, H7a11 every name it reads kept as its own; H7b1 to H7b3 a function's decorators, defaults and
    keyword-only defaults, H7b4 to H7b6 a class's decorators, bases and keywords not weighed.
  * H8a1 a one-line if walked and H8a2 read as a value with no guard, H8a3 the guard kept though the first part
    rebinds the name, H8a4 the else guarded too, H8a5 a guard never holding a lambda's parameter, H8a6 a lambda's
    parameters, H8a7 a walked comprehension's and H8a8 a comprehension value's targets keeping an outer guard; H8b1 a
    name-only place before a project function, H8b2 the Response name rule and H8b3 a method's name rule not name-only.
  * H9a one pair, H9b the greatest reading, H9c no fail-fast, H9d the small sizes all first (test_l64_health.py).
  * H11a1 no open refused, H11a2 no change refused, H11a3a to e each of O_WRONLY, O_RDWR, O_CREAT, O_TRUNC and
    O_TEMPORARY not refused, H11a4a to i each of os.mkdir, os.rename, os.remove, os.rmdir, os.link, os.symlink,
    os.truncate, tempfile.mkstemp and tempfile.mkdtemp not refused (the last two run the child to its 600 s timeout);
    H11b1 sent and H11b2 not sent in the folders' order, H11b3 sent in version order.
  * D1 the fixed-list line without the one-line if, D2 the real-name paragraph cut (6.4).
L77 REWORK 1 (F7 Amendment 12, MAIN's first gate: R1 to R7; section 17). Tests first (91f8cbf3): 20 red at cf2cee67,
each for its own reason, 17 here and 3 of R5's in test_inspector_security.py (four more of R5's rows, an owner, flags
and extended attributes, skip on Windows); R4's two tests, now with a marker file the parent can write, are green there
by design; the rows that say "holds" are green there. After the build, two rows for the battery (26a3a947): a deeper
nonlocal through a middle function's own nonlocal (holding), a := in a nested class's base ending a guard (red at
cf2cee67). R6 changes no result: probe_l77.py --all-match and MAIN's probe_review_l77.py give the same rows with and
without it. THE FALSIFICATION RECORD (2026-11-24, at 26a3a947; the harness foxy-extras
evidence/l77/falsify/falsify_rework1.py, in a detached worktree, every mutant dry-checked first): 24 mutants of R1 to
R5 and R7, one at a time, each scope's tests run with every outcome listed, each required to turn its expected tests
red, the file restored by bytes after. Run 1 killed 20; R1a's first form left an `if` holding only comments (every
test errored, no proof), so it was run again with `pass` in the line's place and killed on its own three rows. R5c,
R5e and R5f, whose rows skip on Windows, were run under WSL's Linux (all three killed there). R5d (os.chflags) cannot run on this
laptop: neither Windows nor Linux has os.chflags.
  * R1a only the class's own binding read.
  * R2a both, R2b a global, R2c a nonlocal kept as the class's own; R2d a class body's global and R2e its nonlocal
    rebinding not read; R2f a class body's declarations read as the function's around it; R2g a class body's own
    scope not found.
  * R3a every nested nonlocal the scope's; R3b a middle function's own nonlocal ending the chain.
  * R4a the parent imports bandit (the four out-of-range tests red).
  * R5a to R5g each of os.utime, os.chmod, os.chown, os.chflags, os.setxattr, os.removexattr and sqlite3.connect not
    refused.
  * R7a _own, R7b names_of, R7c rebinds, R7d fixed and R7e read_free reading no definition header; R7f a class's
    header nothing.
"""
from __future__ import annotations

import json
import os
import pathlib
import re

import pytest

from foxy_audit import cli
from foxy_audit.inspector import catalogue
from foxy_audit.inspector import scan as scanner

OUT_IDS = tuple(f"OUT-{n:03d}" for n in range(1, 18))
STOPPED = ("beyond one step", "outside the scanned folder", "stored on an object or in a global",
           "an expression too long to follow", "handed to code it could not find")
#: The module-level names the check tables read: a fixed list, an address held in a name, a host held in a name.
NAMES = 'ALLOWED = {"ls", "pwd"}\nBASE = "https://api.example.com/search?q="\nHOST = "https://api.example.com"'
#: Built at run time, so the words never sit in this file as one literal the report could be matched against.
CANARY = "c4n4ry" + "-l75-" + "answer"


@pytest.fixture(autouse=True)
def _machine(tmp_path, monkeypatch):
    """No FOXY_* setting from the developer's shell but the conftest's spool; the report in the test's own folder."""
    for name in list(os.environ):
        if name.startswith("FOXY_") and name != "FOXY_SPOOL_PATH":
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("FOXY_INSPECT_REPORT", str(tmp_path / "report"))


def _project(tmp_path, files: dict, name: str = "project") -> pathlib.Path:
    root = tmp_path / name
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text.lstrip("\n"), encoding="utf-8", newline="\n")
    return root


def _answers(root):
    """The follower's result for a project: what `scan` hands to the report."""
    return scanner.scan(str(root)).answers


def _app(imports: str, body: str, module: str = "") -> str:
    """One file: the imports, an OpenAI client, `module` at module level, and `handle`, whose AI call (marked CALL)
    gives `answer`; `body` follows it, one place marked PLACE."""
    lines = [*filter(None, imports.split("\n")), "from openai import OpenAI", "", "client = OpenAI()",
             *module.split("\n"), "", "",
             "def handle():",
             '    reply = client.chat.completions.create(model="m", messages=[])  # CALL',
             "    answer = reply.choices[0].message.content",
             *("    " + line for line in body.split("\n"))]
    return "\n".join(lines) + "\n"


def _line(text: str, mark: str) -> int:
    [n] = [i for i, line in enumerate(text.splitlines(), 1) if line.rstrip().endswith(mark)]
    return n


def _where(text: str, rel: str = "app.py", function: str | None = "handle") -> dict:
    where = {"file": rel, "line": _line(text, "# PLACE")}
    if function:
        where["function"] = function
    return {**where, "call_file": rel, "call_line": _line(text, "# CALL")}


def _ids(answers) -> list:
    return [fid for fid, _ in answers.places]


# ── 1 · every call name of 4.3's table: the answer in the argument it names raises its finding ─────────────────
PLACES = [
    # OUT-001 a command
    ("OUT-001", "subprocess.run", "import subprocess", "subprocess.run(answer, shell=True)  # PLACE"),
    ("OUT-001", "subprocess.run args=", "import subprocess", "subprocess.run(args=answer, shell=True)  # PLACE"),
    ("OUT-001", "subprocess.call", "import subprocess", "subprocess.call(answer, shell=True)  # PLACE"),
    ("OUT-001", "subprocess.check_call", "import subprocess", "subprocess.check_call(answer, shell=True)  # PLACE"),
    ("OUT-001", "subprocess.check_output", "import subprocess", "subprocess.check_output(answer, shell=True)  # PLACE"),
    ("OUT-001", "subprocess.Popen", "import subprocess", "subprocess.Popen(answer, shell=True)  # PLACE"),
    ("OUT-001", "subprocess.getoutput", "import subprocess", "subprocess.getoutput(answer)  # PLACE"),
    ("OUT-001", "subprocess.getstatusoutput", "import subprocess", "subprocess.getstatusoutput(answer)  # PLACE"),
    ("OUT-001", "from subprocess import run", "from subprocess import run", "run(answer, shell=True)  # PLACE"),
    ("OUT-001", "import subprocess as sp", "import subprocess as sp", "sp.run(answer, shell=True)  # PLACE"),
    ("OUT-001", "os.system", "import os", "os.system(answer)  # PLACE"),
    ("OUT-001", "os.popen", "import os", "os.popen(answer)  # PLACE"),
    ("OUT-001", "os.execv", "import os", 'os.execv("/bin/sh", ["sh", "-c", answer])  # PLACE'),
    ("OUT-001", "os.execlp", "import os", 'os.execlp("sh", "sh", "-c", answer)  # PLACE'),
    ("OUT-001", "os.spawnv", "import os", 'os.spawnv(os.P_WAIT, "/bin/sh", ["sh", "-c", answer])  # PLACE'),
    ("OUT-001", "os.spawnlp", "import os", 'os.spawnlp(os.P_WAIT, "sh", "sh", "-c", answer)  # PLACE'),
    ("OUT-001", "asyncio.create_subprocess_shell", "import asyncio", "asyncio.create_subprocess_shell(answer)  # PLACE"),
    ("OUT-001", "asyncio.create_subprocess_exec", "import asyncio",
     'asyncio.create_subprocess_exec("sh", "-c", answer)  # PLACE'),
    ("OUT-001", "pty.spawn", "import pty", "pty.spawn(answer)  # PLACE"),
    # OUT-002 run as code
    ("OUT-002", "eval", "", "eval(answer)  # PLACE"),
    ("OUT-002", "exec", "", "exec(answer)  # PLACE"),
    ("OUT-002", "compile", "", 'compile(answer, "x", "exec")  # PLACE'),
    ("OUT-002", "pandas.eval", "import pandas as pd", "pd.eval(answer)  # PLACE"),
    ("OUT-002", ".query in a pandas file", "import pandas as pd", "frame = pd.DataFrame()\nframe.query(answer)  # PLACE"),
    ("OUT-002", ".eval in a pandas file", "import pandas as pd", "frame = pd.DataFrame()\nframe.eval(answer)  # PLACE"),
    ("OUT-002", "numexpr.evaluate", "import numexpr", "numexpr.evaluate(answer)  # PLACE"),
    ("OUT-002", "jinja2.Template", "import jinja2", "jinja2.Template(answer)  # PLACE"),
    ("OUT-002", ".from_string in a jinja2 file", "import jinja2", "jinja2.Environment().from_string(answer)  # PLACE"),
    ("OUT-002", "flask.render_template_string", "from flask import render_template_string",
     "render_template_string(answer)  # PLACE"),
    ("OUT-002", "mako.template.Template", "from mako.template import Template", "Template(answer)  # PLACE"),
    ("OUT-002", "django.template.Template", "from django.template import Template", "Template(answer)  # PLACE"),
    # OUT-003 loaded in a way that can run hidden code
    ("OUT-003", "pickle.loads", "import pickle", "pickle.loads(answer)  # PLACE"),
    ("OUT-003", "pickle.load", "import pickle", "pickle.load(answer)  # PLACE"),
    ("OUT-003", "dill.loads", "import dill", "dill.loads(answer)  # PLACE"),
    ("OUT-003", "dill.load", "import dill", "dill.load(answer)  # PLACE"),
    ("OUT-003", "cloudpickle.loads", "import cloudpickle", "cloudpickle.loads(answer)  # PLACE"),
    ("OUT-003", "cloudpickle.load", "import cloudpickle", "cloudpickle.load(answer)  # PLACE"),
    ("OUT-003", "marshal.loads", "import marshal", "marshal.loads(answer)  # PLACE"),
    ("OUT-003", "jsonpickle.decode", "import jsonpickle", "jsonpickle.decode(answer)  # PLACE"),
    ("OUT-003", "yaml.load", "import yaml", "yaml.load(answer)  # PLACE"),
    ("OUT-003", "yaml.load with yaml.Loader", "import yaml", "yaml.load(answer, Loader=yaml.Loader)  # PLACE"),
    ("OUT-003", "yaml.unsafe_load", "import yaml", "yaml.unsafe_load(answer)  # PLACE"),
    # OUT-004 a database command
    ("OUT-004", ".execute", "import sqlite3", 'cur = sqlite3.connect("x").cursor()\ncur.execute(answer)  # PLACE'),
    ("OUT-004", ".executemany", "import sqlite3",
     'cur = sqlite3.connect("x").cursor()\ncur.executemany(answer, [])  # PLACE'),
    ("OUT-004", ".executescript", "import sqlite3",
     'cur = sqlite3.connect("x").cursor()\ncur.executescript(answer)  # PLACE'),
    ("OUT-004", ".exec_driver_sql", "import sqlalchemy",
     'conn = sqlalchemy.create_engine("sqlite://").connect()\nconn.exec_driver_sql(answer)  # PLACE'),
    ("OUT-004", "sqlalchemy.text", "import sqlalchemy", "sqlalchemy.text(answer)  # PLACE"),
    ("OUT-004", "from sqlalchemy import text", "from sqlalchemy import text", "text(answer)  # PLACE"),
    ("OUT-004", "pandas.read_sql", "import pandas as pd", "pd.read_sql(answer, None)  # PLACE"),
    ("OUT-004", "pandas.read_sql_query", "import pandas as pd", "pd.read_sql_query(answer, None)  # PLACE"),
    ("OUT-004", ".raw in a django file", "import django\nfrom shop.models import Item",
     "Item.objects.raw(answer)  # PLACE"),
    *[("OUT-004", f"pymongo .{m}", "import json\nimport pymongo",
       f'coll = pymongo.MongoClient()["db"]["c"]\ncoll.{m}(json.loads(answer){extra})  # PLACE')
      for m, extra in (("find", ""), ("find_one", ""), ("find_one_and_update", ", {}"),
                       ("find_one_and_delete", ""), ("find_one_and_replace", ", {}"), ("update_one", ", {}"),
                       ("update_many", ", {}"), ("delete_one", ""), ("delete_many", ""), ("aggregate", ""),
                       ("count_documents", ""))],
    ("OUT-004", "motor .find", "import json\nimport motor.motor_asyncio",
     'coll = motor.motor_asyncio.AsyncIOMotorClient()["db"]["c"]\ncoll.find(json.loads(answer))  # PLACE'),
    ("OUT-004", "pymongo filter= keyword", "import json\nimport pymongo",
     'coll = pymongo.MongoClient()["db"]["c"]\ncoll.delete_many(filter=json.loads(answer))  # PLACE'),
    # OUT-005 a web page, as HTML
    ("OUT-005", "markupsafe.Markup", "from markupsafe import Markup", "Markup(answer)  # PLACE"),
    ("OUT-005", "flask.Markup", "from flask import Markup", "Markup(answer)  # PLACE"),
    ("OUT-005", "mark_safe", "from django.utils.safestring import mark_safe", "mark_safe(answer)  # PLACE"),
    ("OUT-005", "SafeString", "from django.utils.safestring import SafeString", "SafeString(answer)  # PLACE"),
    ("OUT-005", "starlette HTMLResponse", "from starlette.responses import HTMLResponse", "HTMLResponse(answer)  # PLACE"),
    ("OUT-005", "fastapi HTMLResponse", "from fastapi.responses import HTMLResponse",
     "HTMLResponse(content=answer)  # PLACE"),
    ("OUT-005", "django HttpResponse", "from django.http import HttpResponse", "HttpResponse(answer)  # PLACE"),
    ("OUT-005", "a response with mimetype text/html", "from flask import Response",
     'Response(answer, mimetype="text/html")  # PLACE'),
    ("OUT-005", "a response with media_type text/html", "from starlette.responses import Response",
     'Response(content=answer, media_type="text/html")  # PLACE'),
    ("OUT-005", "a response with content_type text/html", "from django.http import HttpResponse",
     'HttpResponse(answer, content_type="text/html; charset=utf-8")  # PLACE'),
    ("OUT-005", "st.markdown unsafe_allow_html", "import streamlit as st",
     "st.markdown(answer, unsafe_allow_html=True)  # PLACE"),
    ("OUT-005", "st.write unsafe_allow_html", "import streamlit as st", "st.write(answer, unsafe_allow_html=True)  # PLACE"),
    ("OUT-005", "st.caption unsafe_allow_html", "import streamlit as st",
     "st.caption(answer, unsafe_allow_html=True)  # PLACE"),
    ("OUT-005", "st.html", "import streamlit as st", "st.html(answer)  # PLACE"),
    ("OUT-005", "streamlit.components.v1.html", "import streamlit.components.v1 as components",
     "components.html(answer)  # PLACE"),
    ("OUT-005", "gradio.HTML", "import gradio as gr", "gr.HTML(answer)  # PLACE"),
    ("OUT-005", "IPython.display.HTML", "from IPython.display import HTML", "HTML(answer)  # PLACE"),
    ("OUT-005", "mistune.html", "import mistune", "mistune.html(answer)  # PLACE"),
    # OUT-006 Markdown shown as a page
    ("OUT-006", "markdown.markdown", "import markdown", "markdown.markdown(answer)  # PLACE"),
    ("OUT-006", "markdown.Markdown().convert", "import markdown", "markdown.Markdown().convert(answer)  # PLACE"),
    ("OUT-006", "a Markdown kept in a name", "import markdown", "md = markdown.Markdown()\nmd.convert(answer)  # PLACE"),
    ("OUT-006", "mistune.markdown", "import mistune", "mistune.markdown(answer)  # PLACE"),
    ("OUT-006", "MarkdownIt().render", "from markdown_it import MarkdownIt", "MarkdownIt().render(answer)  # PLACE"),
    ("OUT-006", "commonmark.commonmark", "import commonmark", "commonmark.commonmark(answer)  # PLACE"),
    ("OUT-006", "markdown2.markdown", "import markdown2", "markdown2.markdown(answer)  # PLACE"),
    ("OUT-006", "st.markdown", "import streamlit as st", "st.markdown(answer)  # PLACE"),
    ("OUT-006", "st.write", "import streamlit as st", "st.write(answer)  # PLACE"),
    ("OUT-006", "gradio.Markdown", "import gradio as gr", "gr.Markdown(answer)  # PLACE"),
    # OUT-007 where a visitor is sent
    ("OUT-007", "flask.redirect", "from flask import redirect", "redirect(answer)  # PLACE"),
    ("OUT-007", "django.shortcuts.redirect", "from django.shortcuts import redirect", "redirect(answer)  # PLACE"),
    ("OUT-007", "HttpResponseRedirect", "from django.http import HttpResponseRedirect",
     "HttpResponseRedirect(answer)  # PLACE"),
    ("OUT-007", "HttpResponsePermanentRedirect", "from django.http import HttpResponsePermanentRedirect",
     "HttpResponsePermanentRedirect(answer)  # PLACE"),
    ("OUT-007", "starlette RedirectResponse", "from starlette.responses import RedirectResponse",
     "RedirectResponse(answer)  # PLACE"),
    ("OUT-007", "fastapi RedirectResponse", "from fastapi.responses import RedirectResponse",
     "RedirectResponse(url=answer)  # PLACE"),
    ("OUT-007", "two slashes are not one", "from flask import redirect", 'redirect("//" + answer)  # PLACE'),
    # OUT-008 a file or folder
    ("OUT-008", "open", "", "open(answer)  # PLACE"),
    ("OUT-008", "io.open", "import io", "io.open(answer)  # PLACE"),
    ("OUT-008", "os.open", "import os", "os.open(answer, os.O_RDONLY)  # PLACE"),
    *[("OUT-008", f"os.{f}", "import os", f"os.{f}(answer{extra})  # PLACE")
      for f, extra in (("remove", ""), ("unlink", ""), ("rmdir", ""), ("removedirs", ""), ("replace", ', "x"'),
                       ("mkdir", ""), ("makedirs", ""), ("chmod", ", 0o600"), ("chown", ", 0, 0"))],
    ("OUT-008", "os.rename, the source", "import os", 'os.rename(answer, "x")  # PLACE'),
    ("OUT-008", "os.rename, the target", "import os", 'os.rename("x", answer)  # PLACE'),
    ("OUT-008", "shutil.rmtree", "import shutil", "shutil.rmtree(answer)  # PLACE"),
    *[("OUT-008", f"shutil.{f}", "import shutil", f'shutil.{f}("x", answer)  # PLACE')
      for f in ("move", "copy", "copy2", "copyfile", "copytree")],
    ("OUT-008", "pathlib.Path", "import pathlib", "pathlib.Path(answer)  # PLACE"),
    ("OUT-008", "from pathlib import Path", "from pathlib import Path", "Path(answer)  # PLACE"),
    ("OUT-008", "zipfile extractall", "import zipfile",
     'archive = zipfile.ZipFile("x.zip")\narchive.extractall(answer)  # PLACE'),
    ("OUT-008", "zipfile extract", "import zipfile", 'archive = zipfile.ZipFile("x.zip")\narchive.extract("m", answer)  # PLACE'),
    ("OUT-008", "tarfile extractall", "import tarfile",
     'archive = tarfile.open("x.tar")\narchive.extractall(path=answer)  # PLACE'),
    # OUT-009 which address the app connects to
    *[("OUT-009", f"requests.{m}", "import requests", f"requests.{m}(answer)  # PLACE")
      for m in ("get", "post", "put", "patch", "delete", "head", "options")],
    ("OUT-009", "requests.request", "import requests", 'requests.request("GET", answer)  # PLACE'),
    ("OUT-009", "requests url=", "import requests", "requests.get(url=answer)  # PLACE"),
    ("OUT-009", "a requests.Session", "import requests", "session = requests.Session()\nsession.get(answer)  # PLACE"),
    ("OUT-009", "a requests.Session's request", "import requests",
     'session = requests.Session()\nsession.request("POST", answer)  # PLACE'),
    ("OUT-009", "a requests.Session in a with", "import requests",
     "with requests.Session() as session:\n    session.post(answer)  # PLACE"),
    *[("OUT-009", f"httpx.{m}", "import httpx", f"httpx.{m}(answer)  # PLACE")
      for m in ("get", "post", "put", "patch", "delete", "head", "options")],
    ("OUT-009", "httpx.request", "import httpx", 'httpx.request("GET", answer)  # PLACE'),
    ("OUT-009", "httpx.stream", "import httpx", 'httpx.stream("GET", answer)  # PLACE'),
    ("OUT-009", "an httpx.Client in a with", "import httpx", "with httpx.Client() as http:\n    http.get(answer)  # PLACE"),
    ("OUT-009", "an httpx.Client's stream", "import httpx", 'http = httpx.Client()\nhttp.stream("GET", answer)  # PLACE'),
    ("OUT-009", "an httpx.AsyncClient", "import httpx", "http = httpx.AsyncClient()\nhttp.get(answer)  # PLACE"),
    ("OUT-009", "an aiohttp.ClientSession", "import aiohttp", "session = aiohttp.ClientSession()\nsession.get(answer)  # PLACE"),
    ("OUT-009", "an aiohttp.ClientSession's request", "import aiohttp",
     'session = aiohttp.ClientSession()\nsession.request("GET", answer)  # PLACE'),
    ("OUT-009", "urllib.request.urlopen", "import urllib.request", "urllib.request.urlopen(answer)  # PLACE"),
    ("OUT-009", "from urllib.request import urlopen", "from urllib.request import urlopen", "urlopen(answer)  # PLACE"),
    ("OUT-009", "urllib.request.Request", "import urllib.request", "urllib.request.Request(answer)  # PLACE"),
    ("OUT-009", "http.client.HTTPConnection", "import http.client", "http.client.HTTPConnection(answer)  # PLACE"),
    ("OUT-009", "http.client.HTTPSConnection", "import http.client", "http.client.HTTPSConnection(answer)  # PLACE"),
    ("OUT-009", "socket.create_connection", "import socket", "socket.create_connection((answer, 443))  # PLACE"),
    ("OUT-009", "webbrowser.open", "import webbrowser", "webbrowser.open(answer)  # PLACE"),
    # OUT-010 who an email goes to, or its headers
    ("OUT-010", "sendmail's sender", "import smtplib",
     'server = smtplib.SMTP("localhost")\nserver.sendmail(answer, ["a@example.com"], "hi")  # PLACE'),
    ("OUT-010", "sendmail's receivers", "import smtplib",
     'server = smtplib.SMTP("localhost")\nserver.sendmail("a@example.com", answer, "hi")  # PLACE'),
    ("OUT-010", "sendmail to_addrs=", "import smtplib",
     'server = smtplib.SMTP("localhost")\nserver.sendmail("a@example.com", to_addrs=answer, msg="hi")  # PLACE'),
    ("OUT-010", "send_message's sender", "import smtplib",
     'server = smtplib.SMTP("localhost")\nserver.send_message(None, answer)  # PLACE'),
    ("OUT-010", "send_message's receivers", "import smtplib",
     'server = smtplib.SMTP("localhost")\nserver.send_message(None, None, answer)  # PLACE'),
    ("OUT-010", "send_message to_addrs=", "import smtplib",
     'server = smtplib.SMTP("localhost")\nserver.send_message(None, to_addrs=answer)  # PLACE'),
    ("OUT-010", "an EmailMessage header", "from email.message import EmailMessage",
     'msg = EmailMessage()\nmsg["To"] = answer  # PLACE'),
    ("OUT-010", "a Message header", "from email.message import Message", 'msg = Message()\nmsg["Cc"] = answer  # PLACE'),
    ("OUT-010", "a MIMEText header", "from email.mime.text import MIMEText",
     'msg = MIMEText("hello")\nmsg["Subject"] = answer  # PLACE'),
    ("OUT-010", "a MIMEMultipart header", "from email.mime.multipart import MIMEMultipart",
     'msg = MIMEMultipart()\nmsg["Reply-To"] = answer  # PLACE'),
    # OUT-011 which part of the program runs
    ("OUT-011", "getattr", "import string", "getattr(string, answer)  # PLACE"),
    ("OUT-011", "setattr", "import types", "box = types.SimpleNamespace()\nsetattr(box, answer, 1)  # PLACE"),
    ("OUT-011", "delattr", "import types", "box = types.SimpleNamespace()\ndelattr(box, answer)  # PLACE"),
    ("OUT-011", "globals()[...]", "", "globals()[answer]  # PLACE"),
    ("OUT-011", "locals()[...]", "", "locals()[answer]  # PLACE"),
    ("OUT-011", "vars(...)[...]", "import string", "vars(string)[answer]  # PLACE"),
    ("OUT-011", "importlib.import_module", "import importlib", "importlib.import_module(answer)  # PLACE"),
    ("OUT-011", "__import__", "", "__import__(answer)  # PLACE"),
    ("OUT-011", "operator.attrgetter", "import operator", "operator.attrgetter(answer)  # PLACE"),
    ("OUT-011", "operator.methodcaller", "import operator", "operator.methodcaller(answer)  # PLACE"),
    # OUT-013 a search pattern
    *[("OUT-013", f"{lib}.{f}", f"import {lib}", f'{lib}.{f}(answer, "text"{extra})  # PLACE')
      for lib in ("re", "regex")
      for f, extra in (("compile", ""), ("search", ""), ("match", ""), ("fullmatch", ""), ("sub", ', "x"'),
                       ("subn", ', "x"'), ("split", ""), ("findall", ""), ("finditer", ""))],
    # OUT-014 a spreadsheet
    ("OUT-014", "csv.writer writerow", "import csv\nimport io",
     "writer = csv.writer(io.StringIO())\nwriter.writerow([answer])  # PLACE"),
    ("OUT-014", "csv.writer writerows", "import csv\nimport io",
     "writer = csv.writer(io.StringIO())\nwriter.writerows([[answer]])  # PLACE"),
    ("OUT-014", "csv.DictWriter writerow", "import csv\nimport io",
     'writer = csv.DictWriter(io.StringIO(), ["a"])\nwriter.writerow({"a": answer})  # PLACE'),
    ("OUT-014", "an openpyxl sheet's append", "import openpyxl",
     "book = openpyxl.Workbook()\nsheet = book.active\nsheet.append([answer])  # PLACE"),
    ("OUT-014", "an openpyxl sheet's cell", "import openpyxl",
     "book = openpyxl.Workbook()\nsheet = book.active\nsheet.cell(row=1, column=1, value=answer)  # PLACE"),
    ("OUT-014", "an openpyxl create_sheet", "import openpyxl",
     'book = openpyxl.Workbook()\nsheet = book.create_sheet("x")\nsheet.append([answer])  # PLACE'),
    *[("OUT-014", f"an xlsxwriter sheet's {m}", "import xlsxwriter",
       f'book = xlsxwriter.Workbook("x.xlsx")\nsheet = book.add_worksheet()\nsheet.{m}(0, 0, {arg})  # PLACE')
      for m, arg in (("write", "answer"), ("write_string", "answer"), ("write_row", "[answer]"))],
    ("OUT-014", "to_csv on a DataFrame of the answer", "import pandas as pd", 'pd.DataFrame([answer]).to_csv("x.csv")  # PLACE'),
    ("OUT-014", "to_excel on a DataFrame of the answer", "import pandas as pd",
     'frame = pd.DataFrame({"a": [answer]})\nframe.to_excel("x.xlsx")  # PLACE'),
    # OUT-015 the app's settings
    ("OUT-015", "os.environ[...] = the value", "import os", 'os.environ["X"] = answer  # PLACE'),
    ("OUT-015", "os.environ[the name] = ...", "import os", 'os.environ[answer] = "1"  # PLACE'),
    ("OUT-015", "os.environ.update", "import os", 'os.environ.update({"X": answer})  # PLACE'),
    ("OUT-015", "os.environ.setdefault", "import os", 'os.environ.setdefault("X", answer)  # PLACE'),
    ("OUT-015", "os.putenv", "import os", 'os.putenv("X", answer)  # PLACE'),
    ("OUT-015", "from os import environ", "from os import environ", 'environ["X"] = answer  # PLACE'),
    # OUT-016 XML with a trusting reader
    ("OUT-016", "etree.fromstring", "from lxml import etree", "etree.fromstring(answer)  # PLACE"),
    ("OUT-016", "etree.XML", "from lxml import etree", "etree.XML(answer)  # PLACE"),
    ("OUT-016", "etree.parse", "from lxml import etree", "etree.parse(answer)  # PLACE"),
    ("OUT-016", "lxml.etree.fromstring", "import lxml.etree", "lxml.etree.fromstring(answer)  # PLACE"),
    # OUT-017 the app's logs
    *[("OUT-017", f"logging.{m}", "import logging", f"logging.{m}(answer)  # PLACE")
      for m in ("debug", "info", "warning", "warn", "error", "exception", "critical")],
    ("OUT-017", "logging.log", "import logging", "logging.log(logging.INFO, answer)  # PLACE"),
    ("OUT-017", "a logger kept at module level", "import logging\nlogger = logging.getLogger(__name__)",
     'logger.info("got %s", answer)  # PLACE'),
    ("OUT-017", "a logger's method straight off getLogger", "import logging", 'logging.getLogger("x").error(answer)  # PLACE'),
    *[("OUT-017", f"a logger's {m}", "import logging", f"log = logging.getLogger()\nlog.{m}(answer)  # PLACE")
      for m in ("debug", "warning", "warn", "exception", "critical")],
    ("OUT-017", "a logger's log", "import logging", "log = logging.getLogger()\nlog.log(10, answer)  # PLACE"),
]


@pytest.mark.parametrize("finding, name, imports, body", PLACES, ids=[f"{p[0]} {p[1]}" for p in PLACES])
def test_each_place_raises_its_finding(tmp_path, finding, name, imports, body):
    """A line of `imports` with an `=` is module-level code, after the client (a logger kept at module level)."""
    text = _app("\n".join(line for line in imports.split("\n") if "=" not in line), body,
                module="\n".join(line for line in imports.split("\n") if "=" in line))
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [(finding, _where(text))], name
    assert answers.block["reached"] == 1 and answers.block["checked"] == 0


# ── 2 · each finding's twin: a recognised check before the place, not raised, counted as checked ───────────────
TWINS = {
    "OUT-001": ("import os", 'if answer in ("a", "b"):\n    os.system(answer)  # PLACE'),   # L76, G2: no shlex.quote
    "OUT-002": ("", "eval(str(int(answer)))  # PLACE"),
    "OUT-003": ("import pickle", 'if answer in ("a", "b"):\n    pickle.loads(answer)  # PLACE'),
    "OUT-004": ("import sqlite3", 'cur = sqlite3.connect("x").cursor()\ncur.execute("SELECT " + str(int(answer)))  # PLACE'),
    "OUT-005": ("import html\nfrom markupsafe import Markup", "Markup(html.escape(answer))  # PLACE"),
    "OUT-006": ("import markdown", 'if answer in ("a", "b"):\n    markdown.markdown(answer)  # PLACE'),  # R15
    "OUT-007": ("from flask import redirect", 'redirect(f"/items/{answer}")  # PLACE'),
    "OUT-008": ("import os", "open(os.path.basename(answer))  # PLACE"),
    "OUT-009": ("import requests", 'requests.get(f"https://api.example.com/items/{answer}")  # PLACE'),
    "OUT-010": ("from email.message import EmailMessage",
                'msg = EmailMessage()\nif answer == "team@example.com":\n    msg["To"] = answer  # PLACE'),
    "OUT-011": ("import string", 'if answer in TOOLS:\n    getattr(string, answer)  # PLACE'),
    "OUT-013": ("import re", 're.search(re.escape(answer), "text")  # PLACE'),
    "OUT-014": ("import csv\nimport io", "writer = csv.writer(io.StringIO())\nwriter.writerow([float(answer)])  # PLACE"),
    "OUT-015": ("import os", 'os.environ["X"] = str(bool(answer))  # PLACE'),
    "OUT-016": ("import decimal\nfrom lxml import etree", "etree.fromstring(str(decimal.Decimal(answer)))  # PLACE"),
    "OUT-017": ("import logging", 'logging.info("%d", int(answer))  # PLACE'),
}


@pytest.mark.parametrize("finding", sorted(TWINS))
def test_each_finding_has_a_twin_a_check_clears(tmp_path, finding):
    imports, body = TWINS[finding]
    text = _app(imports, body, module='TOOLS = {"lookup", "upper"}')
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [], finding
    assert (answers.block["reached"], answers.block["checked"]) == (0, 1), answers.block
    raised = _answers(_project(tmp_path, {"app.py": _app(imports, _unchecked(body), module='TOOLS = {"lookup"}')},
                               name="unchecked"))
    assert _ids(raised) == [finding], "the twin without its check raises the finding"


def _unchecked(body: str) -> str:
    """The twin with its check taken away, so the twin proves the check is what clears it."""
    for old, new in (("str(int(answer))", "answer"), ('if answer in ("a", "b"):\n    ', ""),
                     ("str(int(answer))", "answer"), ("html.escape(answer)", "answer"), ("bleach.clean(answer)", "answer"),
                     ('f"/items/{answer}"', "answer"), ("os.path.basename(answer)", "answer"),
                     ('f"https://api.example.com/items/{answer}"', "answer"),
                     ('if answer == "team@example.com":\n    ', ""), ("if answer in TOOLS:\n    ", ""),
                     ("re.escape(answer)", "answer"), ("float(answer)", "answer"), ("str(bool(answer))", "answer"),
                     ("str(decimal.Decimal(answer))", "answer"), ("int(answer)", "answer")):
        body = body.replace(old, new)
    return body


def test_every_finding_but_the_tool_has_a_twin():
    """Green at 49dd9eeb by design: it holds this file's own table, so no finding loses its twin."""
    assert set(TWINS) == set(OUT_IDS) - {"OUT-012"}


# ── 3 · each recognised check, guard and fixed address (4.2 A) ────────────────────────────────────────────────
CHECKED = [
    # Amendment 3, R4: each escape at its own places (each row green at 83893420 too; its other places are in 11)
    ("html.escape", "import html\nfrom markupsafe import Markup", "Markup(html.escape(answer))  # PLACE"),
    ("markupsafe.escape", "import markupsafe\nfrom markupsafe import Markup", "Markup(markupsafe.escape(answer))  # PLACE"),
    ("from markupsafe import escape", "from markupsafe import escape\nfrom starlette.responses import HTMLResponse",
     "HTMLResponse(escape(answer))  # PLACE"),
    ("bleach.clean", "import bleach\nfrom markupsafe import Markup", "Markup(bleach.clean(answer))  # PLACE"),
    ("re.escape", "import re", 're.compile(re.escape(answer))  # PLACE'),
    ("int", "import os", "os.system(int(answer))  # PLACE"),
    ("float", "import os", "os.system(float(answer))  # PLACE"),
    ("bool", "import os", "os.system(bool(answer))  # PLACE"),
    ("decimal.Decimal", "import decimal\nimport os", "os.system(decimal.Decimal(answer))  # PLACE"),
    ("from decimal import Decimal", "import os\nfrom decimal import Decimal", "os.system(Decimal(answer))  # PLACE"),
    ("a checked value kept in a name", "import os", 'safe = "ls " + str(int(answer))\nos.system(safe)  # PLACE'),
    ("os.path.basename at a file place", "import os", "open(os.path.basename(answer))  # PLACE"),
    ("a path's .name at a file place", "import pathlib", 'open("/data/" + pathlib.Path(answer).name)  # PLACE'),
    ("a path kept in a name, its .name", "from pathlib import Path",
     'name = Path(answer).name\nopen("/data/" + name)  # PLACE'),
    # Amendment 3, R3: the fixed text right before the quoted part closes the host (each green at 83893420 too)
    ("quote after a fixed address", "import requests\nimport urllib.parse",
     'requests.get(HOST + "/search?q=" + urllib.parse.quote(answer))  # PLACE'),
    ("quote_plus after a fixed address", "import requests\nfrom urllib.parse import quote_plus",
     'requests.get(f"{HOST}/search?q={quote_plus(answer)}")  # PLACE'),
    ("quote after a fixed address, at a redirect", "from flask import redirect\nfrom urllib.parse import quote",
     'redirect(HOST + "/done?item=" + quote(answer))  # PLACE'),
    # the fixed-list guards
    ("in a literal tuple", "import os", 'if answer in ("ls", "pwd"):\n    os.system(answer)  # PLACE'),
    ("in a literal set", "import os", 'if answer in {"ls", "pwd"}:\n    os.system(answer)  # PLACE'),
    ("in a module-level name in capitals", "import os", "if answer in ALLOWED:\n    os.system(answer)  # PLACE"),
    ("== a literal", "import os", 'if answer == "ls":\n    os.system(answer)  # PLACE'),
    ("in an elif", "import os",
     'if answer == "pwd":\n    pass\nelif answer in ALLOWED:\n    os.system(answer)  # PLACE'),
    ("not in, then return", "import os", "if answer not in ALLOWED:\n    return\nos.system(answer)  # PLACE"),
    ("not in, then raise", "import os",
     'if answer not in ALLOWED:\n    raise ValueError("no")\nos.system(answer)  # PLACE'),
    ("not in, then continue", "import os",
     "for part in answer.split():\n    if part not in ALLOWED:\n        continue\n    os.system(part)  # PLACE"),
    ("not in, then break", "import os",
     "for part in answer.split():\n    if part not in ALLOWED:\n        break\n    os.system(part)  # PLACE"),
    ("a guard on the name the place reads", "import os", 'cmd = answer.strip()\nif cmd in ALLOWED:\n    os.system(f"run {cmd}")  # PLACE'),
    # a request or redirect address that starts fixed
    ("a fixed scheme and host in an f-string", "import requests", 'requests.get(f"https://api.example.com/v1/{answer}")  # PLACE'),
    ("a fixed scheme and host with +", "import requests", 'requests.get("https://api.example.com/" + answer)  # PLACE'),
    ("a fixed scheme and host with format", "import requests",
     'requests.get("https://api.example.com/{}".format(answer))  # PLACE'),
    ("a fixed scheme and host with %", "import requests", 'requests.get("https://api.example.com/%s" % answer)  # PLACE'),
    ("one slash at a redirect", "from flask import redirect", 'redirect("/done?item=" + answer)  # PLACE'),
]


@pytest.mark.parametrize("name, imports, body", CHECKED, ids=[c[0] for c in CHECKED])
def test_each_recognised_check_clears_the_place(tmp_path, name, imports, body):
    text = _app(imports, body, module=NAMES)
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [], name
    assert answers.block["checked"] == 1, (name, answers.block)


NOT_CHECKED = [
    ("os.path.basename is a check at file places only", "import os", "os.system(os.path.basename(answer))  # PLACE"),
    ("a path's .name is a check at file places only", "import os\nimport pathlib",
     "os.system(pathlib.Path(answer).name)  # PLACE"),
    ("quote alone is no fixed address", "import requests\nimport urllib.parse",
     "requests.get(urllib.parse.quote(answer))  # PLACE"),
    ("quote is a check at request and redirect places only", "import os\nimport urllib.parse",
     "os.system(BASE + urllib.parse.quote(answer))  # PLACE"),
    ("in a local list is no fixed list", "import os",
     'allowed = ["ls"]\nif answer in allowed:\n    os.system(answer)  # PLACE'),
    ("a bare if is no guard", "import os", "if answer:\n    os.system(answer)  # PLACE"),
    ("a not-in whose body does not leave", "import os",
     'if answer not in ALLOWED:\n    print("odd")\nos.system(answer)  # PLACE'),
    ("a guard on another name", "import os", 'other = "ls"\nif other in ALLOWED:\n    os.system(answer)  # PLACE'),
    ("the place after the guarded block", "import os", 'if answer in ALLOWED:\n    pass\nos.system(answer)  # PLACE'),
    ("an else is not the guarded branch", "import os",
     "if answer in ALLOWED:\n    pass\nelse:\n    os.system(answer)  # PLACE"),
    ("the host from the answer", "import requests", 'requests.get(f"https://{answer}/v1")  # PLACE'),
    ("a host with no slash after it", "import requests", 'requests.get(f"https://api.example.com{answer}")  # PLACE'),
    ("a check of one part, not the other", "import os\nimport shlex",
     'os.system(shlex.quote(answer) + " " + answer)  # PLACE'),
]


@pytest.mark.parametrize("name, imports, body", NOT_CHECKED, ids=[n[0] for n in NOT_CHECKED])
def test_what_is_not_a_check(tmp_path, name, imports, body):
    text = _app(imports, body, module=NAMES)
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert len(answers.places) == 1 and answers.block["checked"] == 0, (name, answers.places, answers.block)


@pytest.mark.skipif(not hasattr(__import__("ast"), "Match"), reason="match is Python 3.10's")
def test_a_match_with_literal_cases_is_a_check_and_a_wildcard_is_not(tmp_path):
    body = ('match answer:\n    case "ls" | "pwd":\n        os.system(answer)  # PLACE\n'
            '    case _:\n        os.popen(answer)  # OTHER')
    text = _app("import os", body)
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", {**_where(text), "line": _line(text, "# OTHER")})]
    assert answers.block["checked"] == 1


# ── 4 · what is no place at all ────────────────────────────────────────────────────────────────────────────────
NOT_PLACES = [
    ("the answer only as a database parameter", "import sqlite3",
     'cur = sqlite3.connect("x").cursor()\ncur.execute("SELECT name FROM items WHERE id = ?", (answer,))'),
    ("executemany's parameters", "import sqlite3",
     'cur = sqlite3.connect("x").cursor()\ncur.executemany("INSERT INTO t VALUES (?)", [(answer,)])'),
    ("yaml.load with SafeLoader", "import yaml", "yaml.load(answer, Loader=yaml.SafeLoader)"),
    ("yaml.load with CSafeLoader", "import yaml", "yaml.load(answer, Loader=yaml.CSafeLoader)"),
    ("a response of another content_type", "from django.http import HttpResponse",
     'HttpResponse(answer, content_type="text/plain")'),
    ("a pymongo filter that holds the answer as a value", "import pymongo",
     'coll = pymongo.MongoClient()["db"]["c"]\ncoll.find({"name": answer})'),
    ("a get on a receiver of no known kind", "import requests", "thing = object()\nthing.get(answer)"),
    ("requests has no stream", "import requests", "requests.stream(answer)"),
    ("the body of a mail", "import smtplib",
     'server = smtplib.SMTP("localhost")\nserver.sendmail("a@example.com", ["b@example.com"], answer)'),
    (".query in a file importing no pandas", "", "frame = object()\nframe.query(answer)"),
    (".raw in a file importing no django", "", "Item = object()\nItem.objects.raw(answer)"),
    (".find in a file importing no pymongo or motor", "import json", "coll = object()\ncoll.find(json.loads(answer))"),
    (".from_string in a file importing no jinja2", "", "env = object()\nenv.from_string(answer)"),
    ("extractall in a file importing no zipfile or tarfile", "", "archive = object()\narchive.extractall(answer)"),
    ("sendmail in a file importing no smtplib", "", 'server = object()\nserver.sendmail(answer, ["a@example.com"], "hi")'),
    ("a header on a dict", "", 'msg = {}\nmsg["To"] = answer'),
    ("writerow on a receiver of no known kind", "", "writer = object()\nwriter.writerow([answer])"),
    ("to_csv on a DataFrame not made from the answer", "import pandas as pd", 'pd.DataFrame([1]).to_csv(answer)'),
    ("a mapping lookup by the answer", "import os", 'COMMANDS = {"list": "ls"}\nos.system(COMMANDS[answer])'),
    ("the length of the answer", "import os", 'os.system("echo " + str(len(answer)))'),
]


@pytest.mark.parametrize("name, imports, body", NOT_PLACES, ids=[n[0] for n in NOT_PLACES])
def test_what_is_no_place(tmp_path, name, imports, body):
    text = _app(imports, body)
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [] and answers.block["checked"] == 0, (name, answers.places, answers.block)


def test_a_place_with_no_answer_raises_nothing(tmp_path):
    text = ('import os\n\n\ndef handle(user_input):\n    os.system(user_input)\n')
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [] and answers.block["calls"] == 0


# ── 5 · the values made from the answer (4.2 A) ────────────────────────────────────────────────────────────────
MADE = [
    ("an attribute read", "cmd = reply.choices[0].message.content"),
    ("a slice", "cmd = answer[2:]"),
    ("an f-string", 'cmd = f"echo {answer}"'),
    ("+", 'cmd = "echo " + answer'),
    ("%", 'cmd = "echo %s" % answer'),
    ("str.format on a literal", 'cmd = "echo {}".format(answer)'),
    ("str.join", 'cmd = " ".join([answer])'),
    *[(f"str.{m}", f"cmd = answer.{m}({arg})") for m, arg in (
        ("strip", ""), ("lstrip", ""), ("rstrip", ""), ("lower", ""), ("upper", ""), ("title", ""), ("casefold", ""),
        ("replace", '"a", "b"'), ("removeprefix", '"x"'), ("removesuffix", '"x"'), ("encode", ""), ("format", ""))],
    *[(f"str.{m} and an index", f"cmd = answer.{m}()[0]") for m in ("split", "rsplit", "splitlines", "partition",
                                                                       "rpartition")],
    ("bytes.decode", "cmd = answer.encode().decode()"),
    ("str()", "cmd = str(answer)"),
    ("bytes()", 'cmd = bytes(answer, "utf-8")'),
    ("json.loads and an index", 'cmd = json.loads(answer)["cmd"]'),
    ("ast.literal_eval", "cmd = ast.literal_eval(answer)"),
    ("dict() and an index", 'cmd = dict(answer)["cmd"]'),
    ("list()", "cmd = list(answer)"),
    ("tuple()", "cmd = tuple(answer)"),
    ("tuple unpacking", 'cmd, rest = answer, "x"'),
    ("unpacking a value", "cmd, rest = answer.split(maxsplit=1)"),
    ("a chain of names", "first = answer\ncmd = first"),
    ("augmented assignment", 'cmd = "echo "\ncmd += answer'),
    ("an annotated assignment", "cmd: str = answer"),
    (":=", "if (cmd := answer):\n    pass"),
    ("a for target", "for cmd in answer.split():\n    pass"),
    ("a list comprehension", "cmd = [part.strip() for part in answer.split()]"),
    ("a generator joined", 'cmd = " ".join(part for part in answer.split())'),
    ("a dict comprehension", "cmd = {k: v for k, v in json.loads(answer)}"),
    ("a tool call's arguments", "cmd = json.loads(reply.choices[0].message.tool_calls[0].function.arguments)"),
    ("a list holding it", 'cmd = ["sh", "-c", answer]'),
    ("dict.get on a parsed answer", 'cmd = json.loads(answer).get("cmd")'),
    ("a conditional value", 'cmd = answer if answer else "ls"'),
    ("or", 'cmd = answer or "ls"'),
    # Amendment 3, R8: the common builtins carry the answer (each dropped it at 83893420)
    ("R8 enumerate", "for n, cmd in enumerate(answer.splitlines()):\n    pass"),
    ("R8 sorted", "cmd = sorted(answer.split())[0]"),
    ("R8 reversed", 'cmd = " ".join(reversed(answer.split()))'),
    ("R8 zip", "for cmd, n in zip(answer.split(), range(3)):\n    pass"),
    ("R8 set", "cmd = set(answer.split())"),
    ("R8 frozenset", "cmd = frozenset(answer.split())"),
    ("R8 repr", 'cmd = "echo " + repr(answer)'),
    ("R8 ascii", 'cmd = "echo " + ascii(answer)'),
    ("R8 format", 'cmd = "echo " + format(answer)'),
    ("R8 map", 'cmd = " ".join(map(str.strip, answer.split()))'),
    ("R8 filter", 'cmd = " ".join(filter(None, answer.split()))'),
    ("R8 min", "cmd = min(answer.split())"),
    ("R8 max", "cmd = max(answer.split())"),
    ("R8 next", "cmd = next(iter(answer.splitlines()))"),
    ("R8 iter", 'cmd = " ".join(iter(answer.split()))'),
    # Amendment 4, R18: the common carriers (each dropped it at 8f4eff79)
    ("R18 .get's default", 'cmd = {}.get("x", answer)'),
    ("R18 pop", 'cmd = json.loads(answer).pop("cmd")'),
    ("R18 pop's default", 'cmd = {}.pop("cmd", answer)'),
    ("R18 items", "for k, cmd in json.loads(answer).items():\n    pass"),
    ("R18 values", "cmd = list(json.loads(answer).values())[0]"),
    ("R18 keys", "cmd = list(json.loads(answer).keys())[0]"),
    ("R18 copy", 'cmd = json.loads(answer).copy()["cmd"]'),
    ("R18 setdefault", 'cmd = json.loads(answer).setdefault("cmd", "ls")'),
    ("R18 setdefault's default", 'cmd = {}.setdefault("cmd", answer)'),
    *[(f"R18 {m}", f"cmd = answer.{m}({arg})") for m, arg in (
        ("capitalize", ""), ("swapcase", ""), ("center", "80"), ("ljust", "80"), ("rjust", "80"), ("zfill", "5"),
        ("expandtabs", ""), ("translate", "{}"))],
    ("R18 getattr with a fixed name", 'cmd = getattr(reply, "output_text")'),
    ("R18 append", "cmds = []\ncmds.append(answer)\ncmd = cmds[0]"),
    ("R18 extend", "cmds = []\ncmds.extend([answer])\ncmd = cmds[0]"),
    ("R18 insert", "cmds = []\ncmds.insert(0, answer)\ncmd = cmds[0]"),
    ("R18 add", "cmds = set()\ncmds.add(answer)\ncmd = next(iter(cmds))"),
    ("R18 update", 'cmds = {}\ncmds.update(x=answer)\ncmd = cmds["x"]'),
]


@pytest.mark.parametrize("name, made", MADE, ids=[m[0] for m in MADE])
def test_each_value_made_from_the_answer_is_followed(tmp_path, name, made):
    text = _app("import ast\nimport json\nimport os", f"{made}\nos.system(cmd)  # PLACE")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert _ids(answers) == ["OUT-001"], name


@pytest.mark.parametrize("name, source", [
    ("awaited", "    reply = await client.chat.completions.create(model='m', messages=[])  # CALL\n"
                "    os.system(reply.choices[0].message.content)  # PLACE\n"),
    ("a with over a stream", "    with client.chat.completions.stream(model='m', messages=[]) as stream:  # CALL\n"
                             "        for event in stream:\n            os.system(event.delta)  # PLACE\n"),
])
def test_an_awaited_call_and_a_with_over_a_stream_are_answers(tmp_path, name, source):
    text = f"import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\nasync def handle():\n{source}"
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text))], name


def test_a_langchain_answer_is_followed(tmp_path):
    text = ("import os\nfrom langchain_openai import ChatOpenAI\n\nllm = ChatOpenAI()\n\n\ndef handle():\n"
            '    result = llm.invoke("which command?")  # CALL\n    os.system(result.content)  # PLACE\n')
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text))]


def test_a_call_at_module_level_has_no_function_key(tmp_path):
    text = ('import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n'
            'reply = client.chat.completions.create(model="m", messages=[])  # CALL\n'
            "os.system(reply.choices[0].message.content)  # PLACE\n")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text, function=None))]
    assert list(answers.places[0][1]) == ["file", "line", "call_file", "call_line"]


def test_each_ai_call_is_followed_on_its_own(tmp_path):
    text = ('import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\ndef handle():\n'
            '    one = client.chat.completions.create(model="m", messages=[])  # FIRST\n'
            '    two = client.chat.completions.create(model="m", messages=[])  # SECOND\n'
            "    os.system(one.choices[0].message.content)  # PLACE\n")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", {"file": "app.py", "line": _line(text, "# PLACE"), "function": "handle",
                                           "call_file": "app.py", "call_line": _line(text, "# FIRST")})]
    assert answers.block["calls"] == 2


def test_an_ai_call_no_function_body_holds_is_counted_and_never_stops_the_scan(tmp_path):
    """The tip's own suite at 8ae16ba0 (`test_inspector_scan.py`'s seeded project): an AI call in a lambda had no
    scope and the scan raised KeyError. A lambda's body, a decorator and a default belong to the code around them; the
    call is counted, and a lambda is not followed (its answer is what the lambda returns)."""
    text = ('import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n'
            'ask = lambda q: client.chat.completions.create(model="m", messages=q)\n\n\n'
            "def register(x):\n    return lambda f: f\n\n\n"
            '@register(client.chat.completions.create(model="m", messages=[]))\n'
            'def handle(reply=client.chat.completions.create(model="m", messages=[])):\n'
            "    os.system(reply.choices[0].message.content)\n")
    result = scanner.scan(str(_project(tmp_path, {"app.py": text})))
    assert len(result.calls) == 3 and result.answers.block["calls"] == 3
    assert result.answers.places == []


def test_a_very_long_expression_never_stops_the_scan(tmp_path):
    """Python stops a function that calls itself about a thousand deep. Measured at 57e4cbaa: the parse takes an
    answer added to 2,500 parts, and the follower raised RecursionError from 700, which ended the whole scan. Now the
    scan finishes; that call is followed no further, and (Amendment 3, R11) the report counts it. Amendment 4's R14
    reads a string built with + in one frame a part where it took two, so 800 parts are now followed (the test below);
    2,000 still reach Python's limit, and the parse takes them."""
    chain = " + ".join(['"x"'] * 2000)
    text = _app("import os", f"cmd = answer + {chain}\nos.system(cmd)  # PLACE")
    result = scanner.scan(str(_project(tmp_path, {"app.py": text})))
    assert result.not_parsed == [] and result.answers.block["calls"] == 1
    assert result.answers.block["stopped"] == {**{reason: 0 for reason in STOPPED},
                                               "an expression too long to follow": 1}


def test_the_depth_stop_counts_each_ai_call_once(tmp_path):
    """Amendment 3, R11: the 700-part answer counted 1 (at 8f4eff79; 2,000 parts since Amendment 4's R14, above); a
    second call in the same function, stopped the same way, counts its own."""
    chain = " + ".join(['"x"'] * 2000)
    body = (f"cmd = answer + {chain}\nos.system(cmd)\n"
            'again = client.chat.completions.create(model="m", messages=[])\n'
            f"other = again.choices[0].message.content + {chain}\nos.system(other)")
    block = _answers(_project(tmp_path, {"app.py": _app("import os", body)})).block
    assert block["calls"] == 2 and block["stopped"]["an expression too long to follow"] == 2, block


def test_an_answer_added_to_800_parts_is_followed_to_its_place(tmp_path):
    """Red at 8f4eff79 (Python's limit stopped it); followed since Amendment 4's R14 reads + one frame a part."""
    chain = " + ".join(['"x"'] * 800)
    text = _app("import os", f"cmd = answer + {chain}\nos.system(cmd)  # PLACE")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text))], answers.block


# ── 6 · how far it follows (D2, Amendment 1) ───────────────────────────────────────────────────────────────────
HEAD = 'import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\n'
ASK = ('def handle():\n    reply = client.chat.completions.create(model="m", messages=[])  # CALL\n'
       "    answer = reply.choices[0].message.content\n")


def test_one_step_into_a_function_in_the_same_file(tmp_path):
    text = HEAD + "def run_it(cmd):\n    os.system(cmd)  # PLACE\n\n\n" + ASK + "    run_it(answer)\n"
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text, function="run_it"))]


def test_one_step_into_a_keyword_parameter(tmp_path):
    text = (HEAD + "def run_it(flag, cmd=None):\n    os.system(cmd)  # PLACE\n    os.popen(flag)\n\n\n" + ASK
            + "    run_it(True, cmd=answer)\n")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text, function="run_it"))]


def test_one_step_into_a_function_from_an_import(tmp_path):
    tools = "import os\n\n\ndef run_it(cmd):\n    os.system(cmd)  # PLACE\n"
    for i, (head, use) in enumerate((("from tools import run_it\n", "run_it(answer)"),
                                     ("import tools\n", "tools.run_it(answer)"),
                                     ("from pkg.tools import run_it\n", "run_it(answer)"),
                                     ("from .tools import run_it\n", "run_it(answer)"))):
        package = "pkg/" if "pkg" in head or head.startswith("from .") else ""
        app = head + HEAD + ASK + f"    {use}\n"
        files = {f"{package}tools.py": tools, f"{package}app.py": app}
        if package:
            files["pkg/__init__.py"] = ""
        answers = _answers(_project(tmp_path, files, name=f"p{i}"))
        assert answers.places == [("OUT-001", {"file": f"{package}tools.py", "line": 5, "function": "run_it",
                                               "call_file": f"{package}app.py", "call_line": _line(app, "# CALL")})], head


def test_one_step_into_a_method_of_the_same_class(tmp_path):
    text = (HEAD + "class Agent:\n    def run_it(self, cmd):\n        os.system(cmd)  # PLACE\n\n"
            '    def handle(self):\n        reply = client.chat.completions.create(model="m", messages=[])  # CALL\n'
            "        self.run_it(reply.choices[0].message.content)\n")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text, function="run_it"))]


def test_one_step_back_to_the_callers_of_a_function_returning_the_answer(tmp_path):
    ask = (HEAD + "def ask(question):\n"
           '    reply = client.chat.completions.create(model="m", messages=[])  # CALL\n'
           "    return reply.choices[0].message.content\n\n\n"
           'def handle():\n    os.system(ask("which?"))  # PLACE\n')
    other = 'import os\nfrom app import ask\n\n\ndef elsewhere():\n    os.popen(ask("x"))  # OTHER\n'
    answers = _answers(_project(tmp_path, {"app.py": ask, "other.py": other}))
    assert answers.places == [
        ("OUT-001", _where(ask)),
        ("OUT-001", {"file": "other.py", "line": _line(other, "# OTHER"), "function": "elsewhere",
                     "call_file": "app.py", "call_line": _line(ask, "# CALL")})]


def test_one_step_back_from_a_generator_and_a_method(tmp_path):
    text = (HEAD + "class Bot:\n    def stream(self):\n"
            '        for chunk in client.chat.completions.create(model="m", messages=[], stream=True):  # CALL\n'
            "            yield chunk.choices[0].delta.content\n\n"
            "    def handle(self):\n        for part in self.stream():\n            os.system(part)  # PLACE\n")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text))]


def test_a_value_handed_back_from_one_step_in(tmp_path):
    """Amendment 2, departure named at the gate: the step-into function returns what it was handed, and the caller,
    the function holding the AI call, keeps following it there."""
    text = (HEAD + 'def build(cmd):\n    return "sh -c " + cmd\n\n\n' + ASK
            + "    os.system(build(answer))  # PLACE\n")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text))]


def test_a_second_step_is_not_followed_and_is_counted(tmp_path):
    text = (HEAD + "def deeper(c):\n    os.system(c)  # DEEP\n\n\ndef run_it(cmd):\n    deeper(cmd)\n\n\n" + ASK
            + "    run_it(answer)\n")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == []
    assert answers.block["stopped"] == {"beyond one step": 1, "outside the scanned folder": 0,
                                        "stored on an object or in a global": 0, "an expression too long to follow": 0,
                                        "handed to code it could not find": 0}


def test_a_caller_one_step_back_hands_on_nothing_further(tmp_path):
    text = (HEAD + "def ask():\n"
            '    reply = client.chat.completions.create(model="m", messages=[])  # CALL\n'
            "    return reply.choices[0].message.content\n\n\n"
            "def run_it(cmd):\n    os.system(cmd)  # DEEP\n\n\n"
            "def handle():\n    run_it(ask())\n    return ask()\n")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == []
    assert answers.block["stopped"]["beyond one step"] == 2, answers.block


def test_a_value_stored_on_an_object_or_in_a_global_is_not_followed_and_is_counted(tmp_path):
    text = (HEAD + "LAST = None\n\n\nclass Box:\n    pass\n\n\n" + ASK
            + "    box = Box()\n    box.cmd = answer\n    global LAST\n    LAST = answer\n    box.items[0] = answer\n")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.block["stopped"] == {"beyond one step": 0, "outside the scanned folder": 0,
                                        "stored on an object or in a global": 3, "an expression too long to follow": 0,
                                        "handed to code it could not find": 0}


def test_a_value_handed_outside_the_scanned_folder_is_counted(tmp_path):
    text = HEAD.replace("import os\n", "import os\nimport requests\nimport somelib\n") + ASK + (
        "    somelib.process(answer)\n    requests.post(BASE, json={'text': answer})\n")
    answers = _answers(_project(tmp_path, {"app.py": text.replace("client = OpenAI()",
                                                                  'client = OpenAI()\nBASE = "https://x.example/"')}))
    assert answers.places == []
    assert answers.block["stopped"]["outside the scanned folder"] == 2, answers.block


def test_a_function_found_by_no_rule_is_not_followed(tmp_path):
    """A method on another object is none of D2's ways to find a project function."""
    text = (HEAD + "class Runner:\n    def run_it(self, cmd):\n        os.system(cmd)\n\n\n" + ASK
            + "    Runner().run_it(answer)\n")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == []


# ── 7 · the hand mark and OUT-012 ──────────────────────────────────────────────────────────────────────────────

def test_a_line_marked_checked_raises_nothing_and_is_counted(tmp_path):
    text = _app("import os", "os.system(answer)  # foxy: checked\nos.popen(answer)  # noqa  # foxy: checked")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [] and answers.block["marked"] == 2 and answers.block["checked"] == 0


def test_the_mark_inside_a_string_is_no_mark(tmp_path):
    text = _app("import os", 'os.system(answer + """# foxy: checked\n""")  # PLACE')
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert _ids(answers) == ["OUT-001"] and answers.block["marked"] == 0


TOOLS = [
    ("langchain_experimental.tools", "PythonREPLTool"), ("langchain_experimental.tools", "PythonAstREPLTool"),
    ("langchain_experimental.utilities", "PythonREPL"), ("langchain_community.tools", "ShellTool"),
    ("langchain_experimental.agents.agent_toolkits", "create_python_agent"),
    ("langchain_experimental.agents", "create_pandas_dataframe_agent"),
    ("langchain_experimental.agents", "create_csv_agent"),
    ("langchain_experimental.agents", "create_spark_dataframe_agent"),
    ("langchain_community.agent_toolkits", "create_sql_agent"),
    ("langchain_community.agent_toolkits", "SQLDatabaseToolkit"), ("langchain_experimental.sql", "SQLDatabaseChain"),
    ("langchain_community.tools", "QuerySQLDataBaseTool"), ("langchain_community.tools", "QuerySQLDatabaseTool"),
    ("langchain.agents", "create_sql_agent"), ("langchain_classic.agents", "create_sql_agent"),
    ("llama_index.experimental.query_engine", "PandasQueryEngine"),
    ("autogen.coding", "LocalCommandLineCodeExecutor"),
    ("autogen_ext.code_executors.local", "LocalCommandLineCodeExecutor"),
]


@pytest.mark.parametrize("module, name", TOOLS, ids=[f"{m}.{n}" for m, n in TOOLS])
def test_out_012_from_its_import_alone(tmp_path, module, name):
    text = f"from {module} import {name}\n\ntool = {name}()  # PLACE\n"
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-012", {"file": "app.py", "line": 3})]
    assert answers.block["calls"] == 0 and answers.block["reached"] == 0


def test_out_012_in_a_function_and_through_a_module(tmp_path):
    text = ("import langchain_community.tools as lc\n\n\ndef build():\n    return lc.ShellTool()  # PLACE\n")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-012", {"file": "app.py", "line": 5, "function": "build"})]


def test_out_012_not_from_another_module(tmp_path):
    text = "from mytools import ShellTool\n\ntool = ShellTool()\n"
    assert _answers(_project(tmp_path, {"app.py": text})).places == []


# ── 8 · the report, the page and the terminal (4.2 C, D, E) ────────────────────────────────────────────────────

def _inspect(capsys, *args) -> tuple[int, str, str]:
    code = cli.main(["inspect", *map(str, args)])
    out, err = capsys.readouterr()
    return code, out, err


def _report_folder() -> pathlib.Path:
    return pathlib.Path(os.environ["FOXY_INSPECT_REPORT"])


def _report() -> dict:
    return json.loads((_report_folder() / "report.json").read_text(encoding="utf-8"))


def _html() -> str:
    return (_report_folder() / "report.html").read_text(encoding="utf-8")


EVERYTHING = HEAD.replace("import os\n", "import os\nimport somelib\n") + (
    "def deeper(c):\n    os.system(c)\n\n\ndef run_it(cmd):\n    deeper(cmd)\n\n\n" + ASK
    + "    os.system(answer)  # PLACE\n    os.popen('ls ' + str(int(answer)))\n    os.execv(answer, [])  # foxy: checked\n"
    + "    run_it(answer)\n    somelib.send(answer)\n    handle.last = answer\n"
    + '    second = client.chat.completions.create(model="m", messages=[])\n')


def test_the_report_block(tmp_path, capsys):
    code, out, err = _inspect(capsys, _project(tmp_path, {"app.py": EVERYTHING}), "--no-security")
    assert code == 0, err
    report = _report()
    assert report["answer_paths"] == {
        "calls": 2, "reached": 1, "checked": 1, "marked": 1,
        "stopped": {"beyond one step": 1, "outside the scanned folder": 1, "stored on an object or in a global": 1,
                    "an expression too long to follow": 0, "handed to code it could not find": 0}}
    assert list(report["answer_paths"]["stopped"]) == list(STOPPED)
    [out1] = [f for f in report["findings"] if f["id"] == "OUT-001"]
    assert out1["where"] == [_where(EVERYTHING)] and out1["source"] == "the code"
    assert [r["id"] for r in out1["rows"]] == ["SOC2-004", "HIPAA-011", "GDPR-005", "EUAI-006"]


def test_the_block_is_integers_only(tmp_path, capsys):
    _inspect(capsys, _project(tmp_path, {"app.py": EVERYTHING}), "--no-security")
    block = _report()["answer_paths"]
    assert set(block) == {"calls", "reached", "checked", "marked", "stopped"} and set(block["stopped"]) == set(STOPPED)
    assert all(type(v) is int for v in [*(block[k] for k in ("calls", "reached", "checked", "marked")),
                                        *block["stopped"].values()])


ABOVE = ("Foxy followed each AI call's answer through the code it read, to the places where a steered answer can act: "
         "commands, code, database commands, pages, files, other systems and more. It followed it inside the function "
         "that made the call, one step into a function of yours it was handed to, and one step back to the code that "
         "called a function returning it.")
LAST = "A clean result means Foxy found no such path in the code it read. It is not proof that none exists."


def _section(html: str) -> str:
    start = html.index('<section aria-labelledby="h-answers">')
    return html[start:html.index("</section>", start) + len("</section>")]


def test_the_page_section_and_its_sentences(tmp_path, capsys):
    _inspect(capsys, _project(tmp_path, {"app.py": EVERYTHING}), "--no-security")
    html = _html()
    section = _section(html)
    assert '<h2 id="h-answers">Where the AI\'s answers go</h2>' in section
    assert section.index(ABOVE) < section.index("<dl") < section.index('id="out-001"') < section.index(LAST)
    assert section.endswith(f"<p>{LAST}</p></section>")
    assert ("<dt>AI calls followed</dt><dd>2</dd>"
            "<dt>Places that take an answer with no check</dt><dd>1</dd>"
            "<dt>Places that take it after a check</dt><dd>1</dd>"
            "<dt>Lines marked <code># foxy: checked</code></dt><dd>1</dd>"
            "<dt>Not followed further</dt><dd>beyond one step (1), outside the scanned folder (1), stored on an "
            "object or in a global (1), an expression too long to follow (0), handed to code it could not find "
            "(0)</dd>") in section
    n, c = _line(EVERYTHING, "# PLACE"), _line(EVERYTHING, "# CALL")
    assert (f"<li><code>app.py:{n}</code> in <code>handle</code>, the answer of the AI call at "
            f"<code>app.py:{c}</code></li>") in section
    # it follows the libraries' section, and the evidence list leaves OUT- findings out
    assert html.index('id="h-libraries"') < html.index('id="h-answers"') < html.index('id="h-ran"')
    findings = html[html.index('id="h-findings"'):html.index("</section>", html.index('id="h-findings"'))]
    assert 'id="out-001"' not in findings


def test_the_page_with_no_ai_call(tmp_path, capsys):
    _inspect(capsys, _project(tmp_path, {"app.py": "import os\n\n\ndef f(x):\n    os.system(x)\n"}), "--no-security")
    section = _section(_html())
    assert '<p class="empty">No AI call was found, so no answer was followed.</p>' in section
    assert "No place takes an AI answer" not in section
    assert section.index("No AI call was found") > section.index("</dl>") and section.endswith(f"<p>{LAST}</p></section>")


def test_the_page_with_calls_and_no_place(tmp_path, capsys):
    text = _app("import os", 'os.system("ls " + str(int(answer)))')
    _inspect(capsys, _project(tmp_path, {"app.py": text}), "--no-security")
    section = _section(_html())
    assert '<p class="empty">No place takes an AI answer with no check on the way.</p>' in section
    assert "No AI call was found" not in section and section.endswith(f"<p>{LAST}</p></section>")


def test_the_evidence_lists_sentence_when_only_out_findings_exist(tmp_path, capsys):
    text = ('import os\nimport foxy_audit as foxy\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\n'
            '@foxy.audit(policy="default", system_id="desk")\ndef handle():\n'
            '    reply = client.chat.completions.create(model="m", messages=[])\n'
            "    os.system(reply.choices[0].message.content)\n")
    _inspect(capsys, _project(tmp_path, {"app.py": text}), "--no-security")
    report = _report()
    assert {f["id"] for f in report["findings"]} == {"OUT-001"}, [f["id"] for f in report["findings"]]
    html = _html()
    findings = html[html.index('id="h-findings"'):html.index("</section>", html.index('id="h-findings"'))]
    assert ('<p class="empty">No finding about your evidence was raised. Where the AI\'s answers go is in its section '
            "below.</p>") in findings


def test_a_place_at_module_level_and_out_012_on_the_page(tmp_path, capsys):
    text = ("import os\nfrom langchain_community.tools import ShellTool\nfrom openai import OpenAI\n\n"
            "client = OpenAI()\ntool = ShellTool()  # TOOL\n"
            'reply = client.chat.completions.create(model="m", messages=[])  # CALL\n'
            "os.system(reply.choices[0].message.content)  # PLACE\n")
    _inspect(capsys, _project(tmp_path, {"app.py": text}), "--no-security")
    section = _section(_html())
    n, c, t = _line(text, "# PLACE"), _line(text, "# CALL"), _line(text, "# TOOL")
    assert f"<li><code>app.py:{n}</code>, the answer of the AI call at <code>app.py:{c}</code></li>" in section
    assert f"<li><code>app.py:{t}</code></li>" in section
    assert 'id="out-012"' in section


def test_the_page_lists_twenty_places_then_says_how_many_more(tmp_path, capsys):
    body = "\n".join(f"os.system(answer)  # P{i}" for i in range(23))
    _inspect(capsys, _project(tmp_path, {"app.py": _app("import os", body)}), "--no-security")
    section = _section(_html())
    assert section.count("the answer of the AI call at") == 20
    assert '<li class="more">and 3 more places, listed in report.json</li>' in section
    assert len(_report()["findings"][[f["id"] for f in _report()["findings"]].index("OUT-001")]["where"]) == 23


def _answers_line(out: str) -> list:
    return [line for line in out.splitlines() if line.startswith("  answers: ")]


@pytest.mark.parametrize("files, line", [
    ({"app.py": EVERYTHING}, "  answers: followed the answers of 2 AI calls: 1 place takes an answer with no check on "
                             "the way"),
    ({"app.py": _app("import os", "os.system(answer)\nos.popen(answer)")},
     "  answers: followed the answers of 1 AI call: 2 places take an answer with no check on the way"),
    ({"app.py": _app("import os", 'os.system("ls " + str(int(answer)))')},
     "  answers: followed the answers of 1 AI call: no place takes an answer with no check on the way"),
    ({"app.py": "import os\n"}, "  answers: no AI call found, so no answer was followed"),
])
def test_the_terminal_line(tmp_path, capsys, files, line):
    code, out, err = _inspect(capsys, _project(tmp_path, files), "--no-security")
    assert code == 0, err
    assert _answers_line(out) == [line], out
    lines = out.splitlines()
    assert lines.index(line) == [i for i, x in enumerate(lines) if x.startswith("  libraries: ")][0] + 1
    code, out, err = _inspect(capsys, "--last")
    assert code == 0 and _answers_line(out) == [line], out


NOT_SHOWN = "  answers: not shown: this report's answer_paths block is not one this version reads"


def _planted(block) -> None:
    folder = _report_folder()
    folder.mkdir(parents=True, exist_ok=True)
    report = {"schema": "foxy-inspect-v1", "root": "proj", "summary": {"findings": 0, "high": 0, "medium": 0, "low": 0},
              "findings": [], "audited_functions": [], "while_it_ran": [],
              "coverage": {"files_scanned": 1, "not_parsed": [], "skipped": [], "ai_calls": 0, "unaudited": 0,
                           "limit": ""}}
    if block is not None:
        report["answer_paths"] = block
    (folder / "report.json").write_text(json.dumps(report), encoding="utf-8")


GOOD = {"calls": 3, "reached": 2, "checked": 0, "marked": 0,
        "stopped": {"beyond one step": 0, "outside the scanned folder": 0, "stored on an object or in a global": 0,
                    "an expression too long to follow": 0, "handed to code it could not find": 0}}


def test_last_builds_the_line_from_the_integers_only(tmp_path, capsys):
    _planted({**GOOD, "note": CANARY, "stopped": {**GOOD["stopped"], "why": CANARY}})
    code, out, err = _inspect(capsys, "--last")
    assert code == 0 and CANARY not in out + err
    assert _answers_line(out) == ["  answers: followed the answers of 3 AI calls: 2 places take an answer with no "
                                  "check on the way"]


@pytest.mark.parametrize("block", [
    {**GOOD, "reached": CANARY}, {**GOOD, "calls": -1}, {**GOOD, "calls": True}, {"calls": 1},
    {**GOOD, "stopped": {"beyond one step": CANARY}}, {**GOOD, "stopped": None}, [1, 2], CANARY,
    {**GOOD, "calls": 0, "reached": 2},
])
def test_last_never_prints_a_block_it_does_not_read(tmp_path, capsys, block):
    _planted(block)
    code, out, err = _inspect(capsys, "--last")
    assert code == 0 and "Traceback" not in out + err and CANARY not in out + err
    assert _answers_line(out) == [NOT_SHOWN], out


def test_last_on_a_report_written_before_the_block_prints_no_line(tmp_path, capsys):
    """Green at 49dd9eeb by design: an older report's missing block reads as "not looked at", so no line, from here
    on as before L75."""
    _planted(None)
    code, out, _ = _inspect(capsys, "--last")
    assert code == 0 and _answers_line(out) == []


def test_fail_on_counts_out_findings(tmp_path, capsys):
    text = ('import os\nimport foxy_audit as foxy\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\n'
            '@foxy.audit(policy="default", system_id="desk")\ndef handle():\n'
            '    reply = client.chat.completions.create(model="m", messages=[])\n'
            "    logging.info(reply.choices[0].message.content)\n").replace("import os", "import logging")
    root = _project(tmp_path, {"app.py": text})
    assert _inspect(capsys, root, "--no-security", "--fail-on", "low")[0] == 1
    assert _inspect(capsys, root, "--no-security", "--fail-on", "medium")[0] == 0


# ── 9 · the catalogue (4.2 B, 4.3) ─────────────────────────────────────────────────────────────────────────────
WORDS = {
    "OUT-001": ("high", "An AI answer reaches a command"),
    "OUT-002": ("high", "An AI answer is run as code"),
    "OUT-003": ("high", "An AI answer is loaded in a way that can run hidden code"),
    "OUT-004": ("high", "An AI answer becomes part of a database command"),
    "OUT-005": ("high", "An AI answer is put on a web page as HTML"),
    "OUT-006": ("medium", "An AI answer's Markdown is shown as a page"),
    "OUT-007": ("medium", "An AI answer chooses where a visitor is sent"),
    "OUT-008": ("high", "An AI answer chooses a file or folder"),
    "OUT-009": ("high", "An AI answer chooses which address the app connects to"),
    "OUT-010": ("medium", "An AI answer chooses who an email goes to, or its headers"),
    "OUT-011": ("high", "An AI answer chooses which part of the program runs"),
    "OUT-012": ("high", "The AI is given a tool that runs what it writes"),
    "OUT-013": ("medium", "An AI answer becomes a search pattern"),
    "OUT-014": ("low", "An AI answer is written into a spreadsheet"),
    "OUT-015": ("medium", "An AI answer changes the app's settings"),
    "OUT-016": ("medium", "An AI answer is read as XML with a trusting reader"),
    "OUT-017": ("low", "An AI answer is written into the app's logs"),
}


def test_the_seventeen_findings_their_words_rows_and_modes():
    out = {f.id: f for f in catalogue.CATALOGUE if f.id.startswith("OUT-")}
    assert list(out) == list(OUT_IDS)
    for fid, (severity, title) in WORDS.items():
        f = out[fid]
        assert (f.severity, f.title) == (severity, title), fid
        assert [r.id for r in f.rows] == ["SOC2-004", "HIPAA-011", "GDPR-005", "EUAI-006"], fid
        assert f.modes == ("light", "deep") and f.rows_by_tag == (), fid
        owasp = "LLM06, excessive agency" if fid in ("OUT-011", "OUT-012") else "LLM05, improper output handling"
        # L81 (F7 Amendment 33.2): every OWASP number a customer reads names its list's year
        assert f.explanation.endswith(f"OWASP's 2025 list names this {owasp}."), fid
    assert catalogue.EUAI_006 == catalogue.Row("EUAI-006", "EU_AI_ACT", "Art. 15(5)")


# ── 10 · content-blind, and the project is never run (4.2 H) ──────────────────────────────────────────────────

def test_no_project_text_reaches_the_report_the_page_or_the_terminal(tmp_path, capsys):
    text = _app("import os", f'os.system(f"{CANARY} {{answer}}")  # {CANARY}\nos.popen(answer + "{CANARY}")'
                             f"  # foxy: checked {CANARY}")
    code, out, err = _inspect(capsys, _project(tmp_path, {"app.py": text}), "--no-security")
    assert code == 0, err
    assert CANARY not in out + err
    assert CANARY not in (_report_folder() / "report.json").read_text(encoding="utf-8")
    assert CANARY not in _html()
    assert "OUT-001" in {f["id"] for f in _report()["findings"]}


def test_a_project_module_is_never_imported(tmp_path, capsys):
    marker = tmp_path / "imported.txt"
    tools = (f"import os\nopen({str(marker)!r}, 'w').write('ran')\n\n\ndef run_it(cmd):\n    os.system(cmd)\n")
    app = "from tools import run_it\n" + HEAD + ASK + "    run_it(answer)\n"
    root = _project(tmp_path, {"tools.py": tools, "app.py": app})
    assert [fid for fid, _ in _answers(root).places] == ["OUT-001"]
    code, _, err = _inspect(capsys, root, "--no-security")
    assert code == 0, err
    assert not marker.exists(), "the follower imported or ran the project"


# ── 11 · rework 1 (F7 Amendment 3, R1 to R11): a place reported as checked, or not reported, at 83893420 ─────────
REWORK = [
    # R1 a module is not a string: shlex.split keeps the answer, and a module's function named like a string method
    # is looked up as a function (D2), not read as one
    ("R1 shlex.split", "OUT-001", "import shlex\nimport subprocess", "subprocess.run(shlex.split(answer))  # PLACE"),
    ("R1 from shlex import split", "OUT-001", "import subprocess\nfrom shlex import split",
     "subprocess.run(split(answer))  # PLACE"),
    ("R1 shlex.split kept in a name", "OUT-001", "import shlex\nimport subprocess",
     "args = shlex.split(answer)\nsubprocess.run(args)  # PLACE"),
    # R2 one slash and then a fixed character
    ("R2 one slash and the answer", "OUT-007", "from flask import redirect", 'redirect("/" + answer)  # PLACE'),
    ("R2 a slash and a backslash", "OUT-007", "from flask import redirect", 'redirect("/\\\\" + answer)  # PLACE'),
    ("R2 one slash in an f-string", "OUT-009", "import requests", 'requests.get(f"/{answer}")  # PLACE'),
    # R3 quoting counts only after a fixed address
    ("R3 quote in the host", "OUT-009", "import requests\nfrom urllib.parse import quote",
     'requests.get(f"https://{quote(answer)}/api")  # PLACE'),
    ("R3 quote after a name", "OUT-009", "import requests\nimport urllib.parse",
     "requests.get(BASE + urllib.parse.quote(answer))  # PLACE"),
    ("R3 quote_plus after a name", "OUT-009", "import requests\nfrom urllib.parse import quote_plus",
     'requests.get(f"{BASE}{quote_plus(answer)}")  # PLACE'),
    ("R3 quote after a name, at a redirect", "OUT-007", "from flask import redirect\nfrom urllib.parse import quote",
     "redirect(BASE + quote(answer))  # PLACE"),
    ("R3 quote after one slash", "OUT-009", "import requests\nfrom urllib.parse import quote",
     'requests.get(HOST + "/" + quote(answer))  # PLACE'),
    # R4 each escape at its own places
    ("R4 html.escape before eval", "OUT-002", "import html", "eval(html.escape(answer))  # PLACE"),
    ("R4 shlex.quote before open", "OUT-008", "import shlex", 'open("/data/" + shlex.quote(answer))  # PLACE'),
    ("R4 html.escape before a command", "OUT-001", "import html\nimport os", "os.system(html.escape(answer))  # PLACE"),
    ("R4 markupsafe.escape before a command", "OUT-001", "import os\nimport markupsafe",
     "os.system(markupsafe.escape(answer))  # PLACE"),
    ("R4 bleach.clean before a command", "OUT-001", "import bleach\nimport os", "os.system(bleach.clean(answer))  # PLACE"),
    ("R4 re.escape before a command", "OUT-001", "import os\nimport re", "os.system(re.escape(answer))  # PLACE"),
    ("R4 shlex.quote before a page", "OUT-005", "import shlex\nfrom markupsafe import Markup",
     "Markup(shlex.quote(answer))  # PLACE"),
    ("R4 re.escape before a database command", "OUT-004", "import re\nimport sqlite3",
     'cur = sqlite3.connect("x").cursor()\ncur.execute("SELECT " + re.escape(answer))  # PLACE'),
    # R5 a file's own name is not enough to delete or move it
    ("R5 basename before rmtree", "OUT-008", "import os\nimport shutil",
     'shutil.rmtree(os.path.join("/data/uploads", os.path.basename(answer)))  # PLACE'),
    ("R5 a path's .name before os.remove", "OUT-008", "import os\nfrom pathlib import Path",
     'os.remove("/data/" + Path(answer).name)  # PLACE'),
    ("R5 basename before shutil.move", "OUT-008", "import os\nimport shutil",
     'shutil.move("/tmp/x", "/data/" + os.path.basename(answer))  # PLACE'),
    ("R5 basename before a path's read_text", "OUT-008", "import os\nfrom pathlib import Path",
     '(Path("/data") / os.path.basename(answer)).read_text()  # PLACE'),
    # R6 a guard holds the value, not the name
    ("R6 assigned again after an early leave", "OUT-001", "import os",
     'cmd = "ls"\nif cmd not in ALLOWED:\n    return\ncmd = answer\nos.system(cmd)  # PLACE'),
    ("R6 assigned again in the if body", "OUT-001", "import os",
     "cmd = answer.strip()\nif cmd in ALLOWED:\n    cmd = answer\n    os.system(cmd)  # PLACE"),
    ("R6 assigned again in a nested block", "OUT-001", "import os",
     'cmd = "ls"\nif cmd not in ALLOWED:\n    return\nif answer:\n    cmd = answer\nos.system(cmd)  # PLACE'),
    ("R6 assigned again later in a loop", "OUT-001", "import os",
     'cmd = "ls"\nif cmd not in ALLOWED:\n    return\nfor n in range(2):\n    os.system(cmd)  # PLACE\n    cmd = answer'),
    ("R6 assigned again later in a while loop", "OUT-001", "import os",
     'cmd = "ls"\nif cmd not in ALLOWED:\n    return\nwhile cmd:\n    os.system(cmd)  # PLACE\n    cmd = answer'),
    ("R6 a loop's own name", "OUT-001", "import os",
     'cmd = "ls"\nif cmd not in ALLOWED:\n    return\nfor cmd in answer.split():\n    os.system(cmd)  # PLACE'),
    # R8 the common builtins carry the answer (each of the fifteen is in section 5)
    ("R8 enumerate's line", "OUT-001", "import os",
     "for i, line in enumerate(answer.splitlines()):\n    os.system(line)  # PLACE"),
    ("R8 repr", "OUT-001", "import os", 'os.system("echo " + repr(answer))  # PLACE'),
    # R9 three places' common forms
    ("R9 a path made with /", "OUT-008", "from pathlib import Path", '(Path("/data/uploads") / answer).unlink()  # PLACE'),
    ("R9 a path made with / and kept in a name", "OUT-008", "from pathlib import Path",
     'target = Path("/data/uploads") / answer\ntarget.unlink()  # PLACE'),
    ("R9 a path's new name from the answer", "OUT-008", "from pathlib import Path",
     'Path("/data/report.txt").rename(answer)  # PLACE'),
    ("R9 an openpyxl cell", "OUT-014", "import openpyxl",
     'book = openpyxl.Workbook()\nsheet = book.active\nsheet["A1"] = answer  # PLACE'),
    ("R9 an openpyxl sheet by its name", "OUT-014", "import openpyxl",
     'book = openpyxl.load_workbook("x.xlsx")\nsheet = book["Data"]\nsheet["B2"] = answer  # PLACE'),
    ("R9 flask's Response with no type", "OUT-005", "from flask import Response", "Response(answer)  # PLACE"),
    ("R9 flask.Response", "OUT-005", "import flask", "flask.Response(answer)  # PLACE"),
    ("R9 flask's Response by keyword", "OUT-005", "from flask import Response",
     "Response(response=answer, status=200)  # PLACE"),
    # R10 a lambda's body is read in its scope
    ("R10 a followed name in a lambda", "OUT-001", "import os", "run = lambda: os.system(answer)  # PLACE"),
    ("R10 a lambda's default", "OUT-001", "import os", "run = lambda done=os.system(answer): done  # PLACE"),
    ("R10 a lambda's parameter that defaults to the answer", "OUT-001", "import os",
     "run = lambda cmd=answer: os.system(cmd)  # PLACE"),
    ("R10 a keyword-only parameter that defaults to the answer", "OUT-001", "import os",
     "run = lambda *, cmd=answer: os.system(cmd)  # PLACE"),
]


@pytest.mark.parametrize("name, finding, imports, body", REWORK, ids=[r[0] for r in REWORK])
def test_rework_1_reports_the_place(tmp_path, name, finding, imports, body):
    text = _app(imports, body, module=NAMES)
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [(finding, _where(text))], (name, answers.places, answers.block)
    assert answers.block["checked"] == 0, (name, answers.block)


#: What stays checked or no place under the rework's rules. Each is green at 83893420 too, by design: it holds the
#: rule's other side, so a rule built too wide turns it red.
REWORK_KEPT = [
    ("R2 a slash and a fixed character", "from flask import redirect", 'redirect("/app/" + answer)  # PLACE'),
    ("R2 fixed parts added together", "from flask import redirect", 'redirect("/" + "app/" + answer)  # PLACE'),
    ("R5 basename before io.open", "import io\nimport os", "io.open(os.path.basename(answer))  # PLACE"),
    ("R5 basename before os.open", "import os", "os.open(os.path.basename(answer), os.O_RDONLY)  # PLACE"),
    ("R6 the guard holds until the name is assigned again", "import os",
     "cmd = answer.strip()\nif cmd in ALLOWED:\n    os.system(cmd)  # PLACE\n    cmd = answer"),
    ("R6 a guard set again in the loop", "import os",
     "for part in answer.split():\n    if part not in ALLOWED:\n        continue\n    os.system(part)  # PLACE\n"
     "    part = answer"),
    ("R6 a comprehension's own name", "import os",
     'cmd = answer\nif cmd not in ALLOWED:\n    return\nnames = [cmd for cmd in ("a", "b")]\nos.system(cmd)  # PLACE'),
    ("R6 a nested function's own name", "import os",
     'cmd = answer\nif cmd not in ALLOWED:\n    return\ndef helper():\n    cmd = "x"\n    return cmd\n'
     "os.system(cmd)  # PLACE"),
]


@pytest.mark.parametrize("name, imports, body", REWORK_KEPT, ids=[r[0] for r in REWORK_KEPT])
def test_rework_1_keeps_the_check(tmp_path, name, imports, body):
    text = _app(imports, body, module=NAMES)
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [] and answers.block["checked"] == 1, (name, answers.places, answers.block)


REWORK_NO_PLACE = [
    ("R9 werkzeug's Response with no type is plain text", "from werkzeug.wrappers import Response", "Response(answer)"),
    ("R9 werkzeug.Response with no type", "import werkzeug", "werkzeug.Response(answer)"),
    ("R9 flask's Response of another type", "from flask import Response",
     'Response(answer, mimetype="application/json")'),
    ("R9 starlette's Response with no type", "from starlette.responses import Response", "Response(answer)"),
    ("R9 a cell of a sheet of no known kind", "", 'sheet = {}\nsheet["A1"] = answer'),
    ("R10 a lambda's own parameter", "import os", "run = lambda answer: os.system(answer)"),
]


@pytest.mark.parametrize("name, imports, body", REWORK_NO_PLACE, ids=[r[0] for r in REWORK_NO_PLACE])
def test_rework_1_no_place(tmp_path, name, imports, body):
    text = _app(imports, body, module=NAMES)
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [] and answers.block["checked"] == 0, (name, answers.places, answers.block)


def test_r1_os_path_join_keeps_the_answer_under_import_os_path(tmp_path):
    """R1 makes `os.path` (imported as itself) a module, so `.join` on it is no string method; `os.path.join` keeps
    the answer by name instead. Green at 83893420 too, by design."""
    text = _app("import os.path", 'open(os.path.join("/data", answer))  # PLACE')
    assert _answers(_project(tmp_path, {"app.py": text})).places == [("OUT-008", _where(text))]


def test_r1_a_project_modules_function_named_like_a_string_method_is_stepped_into(tmp_path):
    """At 83893420 `tools.split(answer)` was read as `str.split` on the module, and the answer dropped there."""
    tools = "import os\n\n\ndef split(cmd):\n    os.system(cmd)  # PLACE\n"
    app = "import tools\n" + HEAD + ASK + "    tools.split(answer)\n"
    answers = _answers(_project(tmp_path, {"tools.py": tools, "app.py": app}))
    assert answers.places == [("OUT-001", {"file": "tools.py", "line": 5, "function": "split", "call_file": "app.py",
                                           "call_line": _line(app, "# CALL")})]


@pytest.mark.parametrize("imports, body", [
    ("import codecs", 'codecs.encode(answer, "rot13")'),
    ("import os.path", "os.path.split(answer)"),            # a module imported by its dotted name
], ids=["a module", "a dotted module"])
def test_r1_a_library_modules_function_named_like_a_string_method_is_counted_outside(tmp_path, imports, body):
    block = _answers(_project(tmp_path, {"app.py": _app(imports, body)})).block
    assert block["stopped"]["outside the scanned folder"] == 1, block


MATCHED = [
    ("a mapping's capture", 'match json.loads(answer):\n    case {"cmd": c}:\n        subprocess.run(c, shell=True)  # PLACE'),
    ("a capture with as", "match answer:\n    case str() as c:\n        subprocess.run(c, shell=True)  # PLACE"),
    ("a bare capture", "match answer:\n    case c:\n        subprocess.run(c, shell=True)  # PLACE"),
    ("a sequence's capture", "match answer.split():\n    case [c, *_]:\n        subprocess.run(c, shell=True)  # PLACE"),
    ("a sequence's star", 'match answer.split():\n    case ["run", *c]:\n        subprocess.run(c)  # PLACE'),
    ("a mapping's rest", 'match json.loads(answer):\n    case {"x": 1, **c}:\n        subprocess.run(c, shell=True)  # PLACE'),
    ("a class's capture", "match json.loads(answer):\n    case dict(cmd=c):\n        subprocess.run(c, shell=True)  # PLACE"),
    ("a capture beside a literal", 'match answer.split():\n    case ["run", c]:\n        subprocess.run(c, shell=True)  # PLACE'),
]


@pytest.mark.skipif(not hasattr(__import__("ast"), "Match"), reason="match is Python 3.10's")
@pytest.mark.parametrize("name, body", MATCHED, ids=[m[0] for m in MATCHED])
def test_r7_a_match_capture_takes_the_subjects_state(tmp_path, name, body):
    text = _app("import json\nimport subprocess", body)
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text))], name


PATH_METHODS = [("unlink", ""), ("rmdir", ""), ("write_text", '"x"'), ("write_bytes", 'b"x"'), ("open", ""),
                ("read_text", ""), ("read_bytes", ""), ("rename", '"x"'), ("replace", '"x"'), ("touch", ""),
                ("mkdir", ""), ("chmod", "0o600"), ("symlink_to", '"x"'), ("hardlink_to", '"x"')]


@pytest.mark.parametrize("method, args", PATH_METHODS, ids=[m for m, _ in PATH_METHODS])
def test_r9_each_method_of_a_path_made_from_the_answer(tmp_path, method, args):
    text = _app("from pathlib import Path", f'target = Path("/data/uploads") / answer\ntarget.{method}({args})  # PLACE')
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-008", _where(text))], method


def test_r9_a_path_built_from_the_answer_is_a_place_where_it_is_built_and_where_it_acts(tmp_path):
    """4.3's `pathlib.Path` row stays: the line that builds a path from the answer is a place, and (R9) so is each
    line where that path is unlinked, written or renamed."""
    text = _app("import pathlib", 'target = pathlib.Path("/data/uploads", answer)  # BUILT\ntarget.write_text("x")  # PLACE')
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-008", {**_where(text), "line": _line(text, "# BUILT")}), ("OUT-008", _where(text))]


def test_r9_a_method_of_a_fixed_path_is_no_place(tmp_path):
    text = _app("from pathlib import Path", 'Path("/data/report.txt").unlink()\nPath("/data").mkdir()\nlen(answer)')
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [] and answers.block["checked"] == 0


def test_r10_an_ai_call_in_a_lambdas_body_reaches_its_place(tmp_path):
    """MAIN's probe at 83893420: `run = lambda: os.system(<AI call>)` was followed and found nothing."""
    call = 'client.chat.completions.create(model="m", messages=[]).choices[0].message.content'
    module = f"import os\nfrom openai import OpenAI\n\nclient = OpenAI()\nrun = lambda: os.system({call})\n"
    inside = f"import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\ndef handle():\n    run = lambda: os.system({call})\n"
    for text, line, function in ((module, 5, None), (inside, 8, "handle")):
        where = {"file": "app.py", "line": line, **({"function": function} if function else {}),
                 "call_file": "app.py", "call_line": line}
        answers = _answers(_project(tmp_path, {"app.py": text}, name=f"p{line}"))
        assert answers.places == [("OUT-001", where)], (function, answers.places)


def test_r5_out_008s_fix_refuses_the_names_dot_and_dot_dot():
    [f] = [f for f in catalogue.CATALOGUE if f.id == "OUT-008"]
    assert f.fix == ("Keep the folder fixed, take only the file's own name from the answer (os.path.basename), refuse "
                     "the names . and .., and check the name against the files you expect.")


# ── 12 · rework 2 (F7 Amendment 4, R12 to R20): each red at 8f4eff79 unless it says it holds a rule's other side ────
CALL = 'client.chat.completions.create(model="m", messages=[])'


def _guarded(body: str) -> str:
    """`handle(answer)`: its parameter `answer`, no AI answer, is guarded by a fixed list; `body` holds the one AI call
    (marked CALL) and the place (marked PLACE)."""
    return ('import os\nfrom openai import OpenAI\n\nclient = OpenAI()\nALLOWED = {"ls", "pwd"}\n\n\n'
            "def handle(answer):\n    if answer not in ALLOWED:\n        return\n"
            + "".join(f"    {line}\n" for line in body.split("\n")))


HEADERS = [
    ("R12 := in an if test", f"if (answer := {CALL}.choices[0].message.content):  # CALL\n    os.system(answer)  # PLACE"),
    ("R12 := in an elif test",
     f'if answer == "x":\n    pass\nelif (answer := {CALL}.choices[0].message.content):  # CALL\n'
     "    os.system(answer)  # PLACE"),
    ("R12 with ... as", 'with client.chat.completions.stream(model="m", messages=[]) as answer:  # CALL\n'
                        "    os.system(answer)  # PLACE"),
    ("R12 := in a with item", f"with open((answer := {CALL}.choices[0].message.content)):  # CALL\n"
                              "    os.system(answer)  # PLACE"),
    ("R12 except ... as", "try:\n    pass\nexcept OSError as answer:\n    os.system(answer)  # PLACE\n"
                          f"answer = {CALL}.choices[0].message.content  # CALL"),
    ("R12 := in a while test, green at 8f4eff79 too",
     f"while (answer := {CALL}.choices[0].message.content):  # CALL\n    os.system(answer)  # PLACE"),
]


@pytest.mark.parametrize("name, body", HEADERS, ids=[h[0] for h in HEADERS])
def test_r12_a_name_bound_in_a_header_holds_no_guard_in_its_body(tmp_path, name, body):
    text = _guarded(body)
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert [fid for fid, w in answers.places if w["line"] == _line(text, "# PLACE")] == ["OUT-001"], (name, answers.places)
    assert answers.block["checked"] == 0, (name, answers.block)


MATCH_HEADERS = [
    ("R12 := in a match subject", f"match (answer := {CALL}.choices[0].message.content):  # CALL\n    case _:\n"
                                  "        os.system(answer)  # PLACE"),
    ("R12 a case's capture", f"match {CALL}.choices[0].message.content:  # CALL\n    case answer:\n"
                             "        os.system(answer)  # PLACE"),
    ("R12 a case's capture, in its guard", f"match {CALL}.choices[0].message.content:  # CALL\n"
                                           "    case answer if os.system(answer):  # PLACE\n        pass"),
]


@pytest.mark.skipif(not hasattr(__import__("ast"), "Match"), reason="match is Python 3.10's")
@pytest.mark.parametrize("name, body", MATCH_HEADERS, ids=[h[0] for h in MATCH_HEADERS])
def test_r12_a_match_header_holds_no_guard_in_its_cases(tmp_path, name, body):
    text = _guarded(body)
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text))], (name, answers.places, answers.block)


@pytest.mark.skipif(not hasattr(__import__("ast"), "Match"), reason="match is Python 3.10's")
def test_r12_a_capture_of_a_guarded_name_holds_no_guard(tmp_path):
    text = _app("import json\nimport os", 'cmd = "ls"\nif cmd not in ALLOWED:\n    return\nmatch json.loads(answer):\n'
                                          '    case {"cmd": cmd}:\n        os.system(cmd)  # PLACE', module=NAMES)
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text))] and answers.block["checked"] == 0, answers.block


#: R13: (name, module-level code, raised?). A name in capitals is a fixed list only when every module-level binding
#: is an import or values written out, alone or inside frozenset, set, tuple or list. The rows that keep the guard
#: are green at 8f4eff79 too, by design.
FIXED_LISTS = [
    ("a set written out", 'ALLOWED = {"ls", "pwd"}', False),
    ("frozenset of a set written out", 'ALLOWED = frozenset({"ls", "pwd"})', False),
    ("set of a list written out", 'ALLOWED = set(["ls", "pwd"])', False),
    ("tuple of a list written out", 'ALLOWED = tuple(["ls", "pwd"])', False),
    ("list of a tuple written out", 'ALLOWED = list(("ls", "pwd"))', False),
    ("a dict's keys written out", 'ALLOWED = {"ls": 1, "pwd": 2}', False),
    ("an annotated binding written out", 'ALLOWED: frozenset = frozenset({"ls"})', False),
    ("a module-level binding from a call", 'ALLOWED = sorted(["ls", "pwd"])', True),
    ("a second module-level binding from a call", 'ALLOWED = {"ls"}\nALLOWED = load()', True),
    ("a module-level binding from a name", 'BASE_LIST = ["ls"]\nALLOWED = BASE_LIST', True),
    ("an augmented module-level binding", 'ALLOWED = ["ls"]\nALLOWED += extra()', True),
    ("a module-level for target, green at 8f4eff79 too", 'for ALLOWED in (["ls"],):\n    pass', True),
    ("a function's global binding", 'ALLOWED = {"ls"}\n\n\ndef reset(x):\n    global ALLOWED\n    ALLOWED = x', True),
]


@pytest.mark.parametrize("name, module, raised", FIXED_LISTS, ids=[f[0] for f in FIXED_LISTS])
def test_r13_a_name_in_capitals_is_a_fixed_list_only_when_fixed(tmp_path, name, module, raised):
    text = _app("import os", "if answer in ALLOWED:\n    os.system(answer)  # PLACE", module=module)
    answers = _answers(_project(tmp_path, {"app.py": text}))
    if raised:
        assert answers.places == [("OUT-001", _where(text))] and answers.block["checked"] == 0, (name, answers.block)
    else:
        assert answers.places == [] and answers.block["checked"] == 1, (name, answers.places)


def test_r13_a_name_the_function_binds_is_no_fixed_list(tmp_path):
    text = _app("import os", "ALLOWED = answer.split()\ncmd = answer\nif cmd in ALLOWED:\n    os.system(cmd)  # PLACE",
                module=NAMES)
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text))], answers.places


def test_r13_a_module_level_list_from_an_ai_answer_is_no_fixed_list(tmp_path):
    text = _app("import json\nimport os", "if answer in STEPS:\n    os.system(answer)  # PLACE",
                module=f"STEPS = json.loads({CALL}.choices[0].message.content)")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert [w["line"] for fid, w in answers.places if fid == "OUT-001"] == [_line(text, "# PLACE")], answers.places


def test_r13_an_imported_name_in_capitals_stays_a_fixed_list(tmp_path):
    """Green at 8f4eff79 too, by design: an import is a binding R13 keeps."""
    app = "from .config import ALLOWED\n" + _app("import os", "if answer in ALLOWED:\n    os.system(answer)  # PLACE")
    files = {"pkg/__init__.py": "", "pkg/config.py": 'ALLOWED = frozenset({"ls"})\n', "pkg/app.py": app}
    answers = _answers(_project(tmp_path, files))
    assert answers.places == [] and answers.block["checked"] == 1, answers.places


REWORK_2 = [
    # R14: shlex.quote clears a command only after fixed program text in the same string
    ("R14 the whole command", "OUT-001", "import os\nimport shlex", "os.system(shlex.quote(answer))  # PLACE"),
    ("R14 a list item", "OUT-001", "import shlex\nimport subprocess",
     'subprocess.run(["git", shlex.quote(answer)])  # PLACE'),
    ("R14 after only spaces", "OUT-001", "import os\nimport shlex", 'os.system(" " + shlex.quote(answer))  # PLACE'),
    ("R14 after only spaces, in an f-string", "OUT-001", "import os\nimport shlex",
     'os.system(f"  {shlex.quote(answer)}")  # PLACE'),
    ("R14 after a value", "OUT-001", "import os\nimport shlex", "os.system(PROGRAM + shlex.quote(answer))  # PLACE"),
    ("R14 % after only a space", "OUT-001", "import os\nimport shlex",
     'os.system("%s %s" % ("ls", shlex.quote(answer)))  # PLACE'),
    ("R14 % with a named field", "OUT-001", "import os\nimport shlex",
     'os.system("ls %(a)s" % {"a": shlex.quote(answer)})  # PLACE'),
    ("R14 kept in a name, whole", "OUT-001", "import os\nimport shlex", "safe = shlex.quote(answer)\nos.system(safe)  # PLACE"),
    ("R14 a page, green at 8f4eff79 too", "OUT-005", "import markupsafe\nimport shlex",
     'markupsafe.Markup("<b>" + shlex.quote(answer))  # PLACE'),
    # R15: the HTML escapes clear a web page only
    ("R15 html.escape before Markdown", "OUT-006", "import html\nimport markdown",
     "markdown.markdown(html.escape(answer))  # PLACE"),
    ("R15 markupsafe.escape before Markdown", "OUT-006", "import markdown\nimport markupsafe",
     "markdown.markdown(markupsafe.escape(answer))  # PLACE"),
    ("R15 bleach.clean before Markdown", "OUT-006", "import bleach\nimport markdown",
     "markdown.markdown(bleach.clean(answer))  # PLACE"),
    # R18: the common carriers (each of them in section 5)
    ("R18 pop", "OUT-001", "import json\nimport os", 'args = json.loads(answer)\nos.system(args.pop("cmd"))  # PLACE'),
    ("R18 items", "OUT-001", "import json\nimport os",
     "args = json.loads(answer)\nfor k, v in args.items():\n    os.system(v)  # PLACE"),
    ("R18 getattr with a fixed name", "OUT-001", "import os", 'os.system(getattr(reply, "output_text"))  # PLACE'),
    ("R18 capitalize", "OUT-001", "import os", "os.system(answer.capitalize())  # PLACE"),
    ("R18 .get's default", "OUT-001", "import os", "os.system(COMMANDS.get(answer, answer))  # PLACE"),
    ("R18 append, then a for", "OUT-001", "import os",
     "cmds = []\ncmds.append(answer)\nfor c in cmds:\n    os.system(c)  # PLACE"),
]


@pytest.mark.parametrize("name, finding, imports, body", REWORK_2, ids=[r[0] for r in REWORK_2])
def test_rework_2_reports_the_place(tmp_path, name, finding, imports, body):
    text = _app(imports, body, module=NAMES + '\nPROGRAM = "ls "\nCOMMANDS = {"list": "ls"}')
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [(finding, _where(text))], (name, answers.places, answers.block)
    assert answers.block["checked"] == 0, (name, answers.block)


#: R14's other side (QUOTED_KEPT, each checked at 8f4eff79 and d9870fe5) is gone with L76's G2: its six rows raise
#: OUT-001 now, in section 13 ("G2 after program text" and the five "G2 R14 inverted" rows).


def test_r14_a_shell_quoted_string_is_no_check_elsewhere(tmp_path):
    """Green at 8f4eff79 too, by design: a string built for a shell clears only the command."""
    text = _app("import shlex", 'eval("ls " + shlex.quote(answer))  # PLACE')
    assert _ids(_answers(_project(tmp_path, {"app.py": text}))) == ["OUT-002"]


def test_r18_get_with_no_default_is_no_place(tmp_path):
    """Green at 8f4eff79 too, by design: a lookup by the answer gives a fixed value."""
    text = _app("import os", "os.system(COMMANDS.get(answer))", module='COMMANDS = {"list": "ls"}')
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [] and answers.block["checked"] == 0


def test_r16_a_deep_path_chain_stops_no_other_ai_calls_places(tmp_path):
    chain = " / ".join(["p"] * 1500)
    text = ('import requests\nfrom pathlib import Path\nfrom openai import OpenAI\n\nclient = OpenAI()\n'
            f'p = Path("/data")\nx = {chain}\ns = requests.Session()\n\n\n'
            f"def one():\n    r = {CALL}.choices[0].message.content\n    s.get(r)  # ONE\n\n\n"
            f"def two():\n    r = {CALL}.choices[0].message.content\n    s.get(r)  # TWO\n")
    result = scanner.scan(str(_project(tmp_path, {"app.py": text})))
    assert result.not_parsed == []
    assert [(fid, w["line"]) for fid, w in result.answers.places] == [
        ("OUT-009", _line(text, "# ONE")), ("OUT-009", _line(text, "# TWO"))], result.answers.places
    assert result.answers.block["stopped"]["an expression too long to follow"] == 0


def test_r16_a_path_built_from_a_deep_chain_is_still_a_path(tmp_path):
    """Written after 140b6e75, for the battery: the / chain is read without recursion, so `x` is a path."""
    chain = " / ".join(["p"] * 1500)
    text = ('from pathlib import Path\nfrom openai import OpenAI\n\nclient = OpenAI()\n'
            f'p = Path("/data")\nx = {chain}\n\n\n'
            f"def one():\n    r = {CALL}.choices[0].message.content  # CALL\n    (x / r).unlink()  # PLACE\n")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-008", _where(text, function="one"))], answers.block


def test_r16_a_binding_too_deep_to_read_holds_nothing_and_the_rest_are_read(tmp_path):
    """Written after 140b6e75, for the battery: a subscript chain is read with recursion, so it is the binding the
    table skips, not the table that stops."""
    chain = "d" + "[0]" * 1500
    text = ('import requests\nfrom openai import OpenAI\n\nclient = OpenAI()\n'
            f"d = []\ny = {chain}\ns = requests.Session()\n\n\n"
            f"def one():\n    r = {CALL}.choices[0].message.content  # CALL\n    s.get(r)  # PLACE\n")
    result = scanner.scan(str(_project(tmp_path, {"app.py": text})))
    assert result.not_parsed == []
    assert result.answers.places == [("OUT-009", _where(text, function="one"))], result.answers.block


COULD_NOT_FIND = "handed to code it could not find"
NOT_FOUND = [
    ("a method of an object", "class Runner:\n    def go(self, cmd):\n        os.system(cmd)\n\n\n", "Runner().go(answer)"),
    ("a method the class inherits",
     "class Base:\n    def run(self, cmd):\n        os.system(cmd)\n\n\nclass Bot(Base):\n    def handle(self):\n"
     f"        reply = {CALL}\n        self.run(reply.choices[0].message.content)\n\n\n", "pass"),
    ("a name two functions define",
     "def a():\n    def helper(x):\n        os.system(x)\n\n\ndef b():\n    def helper(x):\n        os.popen(x)\n\n\n",
     "helper(answer)"),
    ("a method on the AI call's value", "", "reply.model_dump()"),
]


@pytest.mark.parametrize("name, head, body", NOT_FOUND, ids=[n[0] for n in NOT_FOUND])
def test_r17_a_call_it_could_not_find_is_counted(tmp_path, name, head, body):
    text = HEAD + head + ASK + f"    {body}\n"
    block = _answers(_project(tmp_path, {"app.py": text})).block
    assert block["stopped"][COULD_NOT_FIND] == 1, (name, block)


def test_r17_a_builtin_or_a_reading_method_counts_nothing(tmp_path):
    """Green at 8f4eff79 too, by design (with the fifth key read as 0 there)."""
    text = _app("import os", 'print(answer)\nlen(answer)\nanswer.startswith("x")\nanswer.isdigit()\nanswer.count("a")')
    block = _answers(_project(tmp_path, {"app.py": text})).block
    assert {reason: block["stopped"].get(reason, 0) for reason in STOPPED} == {reason: 0 for reason in STOPPED}, block


def test_r17_the_report_and_the_page_carry_the_fifth_reason(tmp_path, capsys):
    text = HEAD + "class Runner:\n    def go(self, cmd):\n        os.system(cmd)\n\n\n" + ASK + "    Runner().go(answer)\n"
    _inspect(capsys, _project(tmp_path, {"app.py": text}), "--no-security")
    assert list(_report()["answer_paths"]["stopped"]) == list(STOPPED)
    assert _report()["answer_paths"]["stopped"][COULD_NOT_FIND] == 1
    assert "an expression too long to follow (0), handed to code it could not find (1)</dd>" in _section(_html())


def test_r18_a_store_on_an_attribute_or_item_is_counted(tmp_path):
    text = (HEAD + "class Bot:\n    def __init__(self):\n        self.history = []\n\n"
            f"    def handle(self):\n        r = {CALL}.choices[0].message.content\n        self.history.append(r)\n"
            "        self.seen[0].add(r)\n")
    block = _answers(_project(tmp_path, {"app.py": text})).block
    assert block["stopped"]["stored on an object or in a global"] == 2, block
    assert block["stopped"].get(COULD_NOT_FIND, 0) == 0, block


def test_r19_a_static_method_takes_its_first_argument(tmp_path):
    text = (HEAD + "class H:\n    @staticmethod\n    def run(cmd):\n        os.system(cmd)  # PLACE\n\n"
            f"    def handle(self):\n        r = {CALL}.choices[0].message.content  # CALL\n        self.run(r)\n")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-001", _where(text, function="run"))], answers.places


def test_r20_a_module_level_answer_a_function_reads_is_counted(tmp_path):
    text = (HEAD + f"plan = {CALL}.choices[0].message.content\nsteps = plan.split()\n\n\n"
            "def go():\n    os.system(plan)\n    os.popen(steps[0])\n\n\ndef keep():\n    plan = 1\n    return plan\n")
    block = _answers(_project(tmp_path, {"app.py": text})).block
    assert block["stopped"]["stored on an object or in a global"] == 2, block


def test_r20_a_script_that_uses_its_answer_at_module_level_only_counts_nothing(tmp_path):
    """Green at 8f4eff79 too, by design: R20's other side."""
    text = HEAD + f"plan = {CALL}.choices[0].message.content\nos.system(plan)  # PLACE\n\n\ndef go():\n    return 1\n"
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.block["stopped"]["stored on an object or in a global"] == 0, answers.block
    assert _ids(answers) == ["OUT-001"]


def test_r20_a_function_that_binds_the_name_itself_reads_its_own(tmp_path):
    """Written after 140b6e75, for the battery; green at 8f4eff79 too, by design: R20's other side."""
    text = HEAD + f"plan = {CALL}.choices[0].message.content\n\n\ndef keep():\n    plan = 1\n    return plan\n"
    assert _answers(_project(tmp_path, {"app.py": text})).block["stopped"]["stored on an object or in a global"] == 0


# ── 13 · L76 (F7 section 5 with Amendment 6, G1 to G7): each red at d9870fe5 unless it says it holds a rule's other side
AI = f"{CALL}.choices[0].message.content"


def _r(imports: str, body: str, params: str = "", module: str = "") -> str:
    """5.3's shape: `ALLOWED = ["ls", "pwd"]` and `DIR` written out at module level, and `handle`, whose first line puts
    the AI call's answer in `r` (marked CALL); `body` follows it, one place marked PLACE."""
    lines = [*filter(None, imports.split("\n")), "from openai import OpenAI", "", "client = OpenAI()",
             'ALLOWED = ["ls", "pwd"]', 'DIR = "/data/uploads"', *module.split("\n"), "", "",
             f"def handle({params}):", f"    r = {AI}  # CALL", *("    " + line for line in body.split("\n"))]
    return "\n".join(lines) + "\n"


def _file(text: str) -> str:
    """A whole file written out, `{AI}` standing for the AI call's answer."""
    return text.lstrip("\n").replace("{AI}", AI)


def _at(text: str, mark: str) -> int:
    [n] = [i for i, line in enumerate(text.splitlines(), 1) if mark in line]
    return n


def _where76(text: str, function: str | None = "handle") -> dict:
    """The place marked PLACE and the AI call marked CALL, which may sit on the same line."""
    where = {"file": "app.py", "line": _at(text, "# PLACE")}
    if function:
        where["function"] = function
    return {**where, "call_file": "app.py", "call_line": _at(text, "# CALL")}


def _guard(body: str, inside: bool = False) -> str:
    """`handle(cmd)`: its parameter `cmd`, no AI answer, is guarded by the fixed list, after `if cmd not in ALLOWED:
    return` or (``inside``) inside `if cmd in ALLOWED:`; `body` holds the AI call (CALL) and the place (PLACE)."""
    head = 'import os\nfrom openai import OpenAI\n\nclient = OpenAI()\nALLOWED = ["ls", "pwd"]\n\n\ndef handle(cmd):\n'
    if inside:
        return _file(head + "    if cmd in ALLOWED:\n" + "".join(f"        {line}\n" for line in body.split("\n")))
    return _file(head + "    if cmd not in ALLOWED:\n        return\n" + "".join(f"    {line}\n" for line in body.split("\n")))


def _listed(module: str, imports: str = "import os", head: str = 'ALLOWED = ["ls", "pwd"]') -> str:
    """G4: `handle` guards its own answer with `if cmd in ALLOWED:`; `module` is the rest of the file's code."""
    return _file(f"{imports}\nfrom openai import OpenAI\n\nclient = OpenAI()\n{head}\n{module}\n\n\n"
                 "def handle():\n    cmd = {AI}  # CALL\n    if cmd in ALLOWED:\n        os.system(cmd)  # PLACE\n")


TRY_ELSE = "try:\n    cmd = {AI}  # CALL\nexcept ValueError:\n    pass\nelse:\n    os.system(cmd)  # PLACE"
FLASK = "from flask import Blueprint, Flask, jsonify, make_response\nfrom openai import OpenAI\n\nclient = OpenAI()\n"
ENCLOSED = '''
import os
from openai import OpenAI

client = OpenAI()
ALLOWED = ["ls", "pwd"]


def outer({param}):
    {bind}

    def handle():
        r = {AI}  # CALL
        if r in ALLOWED:
            os.system(r)  # PLACE
    return handle
'''

#: (name, finding, text, function): the place is raised, nothing counted as checked.
L76_REPORTED = [
    # G1: an escape lasts only to the place, with nothing done to it
    ("G1 .replace on html.escape", "OUT-005",
     _r("import html\nimport markupsafe", 'markupsafe.Markup(html.escape(r).replace("&lt;", "<"))  # PLACE'), "handle"),
    ("G1 .replace on re.escape", "OUT-013", _r("import re", 're.compile(re.escape(r).replace("x", "."))  # PLACE'), "handle"),
    ("G1 .replace on basename", "OUT-008", _r("import os", 'open(os.path.basename(r).replace("_", "/"))  # PLACE'), "handle"),
    ("G1 !r in an f-string", "OUT-005",
     _r("import html\nimport markupsafe", 'markupsafe.Markup(f"<b>{html.escape(r)!r}</b>")  # PLACE'), "handle"),
    ("G1 !s in an f-string", "OUT-005",
     _r("import html\nimport markupsafe", 'markupsafe.Markup(f"<b>{html.escape(r)!s}</b>")  # PLACE'), "handle"),
    ("G1 !a in an f-string", "OUT-005",
     _r("import html\nimport markupsafe", 'markupsafe.Markup(f"<b>{html.escape(r)!a}</b>")  # PLACE'), "handle"),
    ("G1 a format spec in an f-string", "OUT-005",
     _r("import html\nimport markupsafe", 'markupsafe.Markup(f"<b>{html.escape(r):>40}</b>")  # PLACE'), "handle"),
    ("G1 a slice", "OUT-005", _r("import html\nimport markupsafe", "markupsafe.Markup(html.escape(r)[1:])  # PLACE"),
     "handle"),
    ("G1 an attribute of it", "OUT-005",
     _r("import html\nimport markupsafe", "markupsafe.Markup(html.escape(r).upper())  # PLACE"), "handle"),
    ("G1 %r", "OUT-005", _r("import html\nimport markupsafe", 'markupsafe.Markup("<b>%r</b>" % html.escape(r))  # PLACE'),
     "handle"),
    ("G1 % with a named field", "OUT-005",
     _r("import html\nimport markupsafe", 'markupsafe.Markup("<b>%(a)s</b>" % {"a": html.escape(r)})  # PLACE'), "handle"),
    ("G1 % on text from a name", "OUT-005",
     _r("import html\nimport markupsafe", "markupsafe.Markup(FORMAT % html.escape(r))  # PLACE", module='FORMAT = "%s"'),
     "handle"),
    ("G1 {!r} in str.format", "OUT-005",
     _r("import html\nimport markupsafe", 'markupsafe.Markup("<b>{!r}</b>".format(html.escape(r)))  # PLACE'), "handle"),
    ("G1 a spec in str.format", "OUT-005",
     _r("import html\nimport markupsafe", 'markupsafe.Markup("<b>{:>40}</b>".format(html.escape(r)))  # PLACE'), "handle"),
    ("G1 an index in str.format", "OUT-005",
     _r("import html\nimport markupsafe", 'markupsafe.Markup("<b>{0[0]}</b>".format(html.escape(r)))  # PLACE'), "handle"),
    ("G1 str.format on a value", "OUT-005",
     _r("import html\nimport markupsafe", "markupsafe.Markup(FORMAT.format(html.escape(r)))  # PLACE",
        module='FORMAT = "{}"'), "handle"),
    ("G1 a call that is not a check", "OUT-005",
     _r("import html\nimport markupsafe", "markupsafe.Markup(str(html.escape(r)))  # PLACE"), "handle"),
    ("G1 item by item", "OUT-005",
     _r("import html\nimport markupsafe", 'markupsafe.Markup("".join(c for c in html.escape(r)))  # PLACE'), "handle"),
    ("G1 item by item in a for", "OUT-005",
     _r("import html\nimport markupsafe", "for c in html.escape(r):\n    markupsafe.Markup(c)  # PLACE"), "handle"),
    ("G1 a join on a value", "OUT-005",
     _r("import html\nimport markupsafe", "markupsafe.Markup(sep.join([html.escape(r)]))  # PLACE", params="sep"), "handle"),
    ("G1 an attribute of it, read", "OUT-005",
     _r("import html\nimport markupsafe", "markupsafe.Markup(html.escape(r).upper)  # PLACE"), "handle"),
    ("G1 a dict's default", "OUT-005",
     _r("import html\nimport markupsafe", 'd = {}\nmarkupsafe.Markup(d.get("k", html.escape(r)))  # PLACE'), "handle"),
    ("G1 getattr's default", "OUT-005",
     _r("import html\nimport markupsafe", 'markupsafe.Markup(getattr(obj, "x", html.escape(r)))  # PLACE',
        params="obj"), "handle"),
    ("G1 * on it", "OUT-005", _r("import html\nimport markupsafe", "markupsafe.Markup(html.escape(r) * 2)  # PLACE"),
     "handle"),
    ("G1 .replace inside os.path.join", "OUT-008",
     _r("import os", 'open(os.path.join(DIR, os.path.basename(r).replace("_", "/")))  # PLACE'), "handle"),
    ("G1 a path's .name, then .lower", "OUT-008",
     _r("from pathlib import Path", 'open("/data/" + Path(r).name.lower())  # PLACE'), "handle"),
    ("G1 .strip on a quoted part of an address", "OUT-009",
     _r("import requests\nimport urllib.parse",
        'requests.get(HOST + "/search?q=" + urllib.parse.quote(r).strip())  # PLACE',
        module='HOST = "https://api.example.com"'), "handle"),
    ("G1 a .replace in a function one step in", "OUT-005",
     _file('import html\nimport markupsafe\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\n'
           'def wrap(text):\n    return text.replace("&lt;", "<")\n\n\n'
           "def handle():\n    r = {AI}  # CALL\n    markupsafe.Markup(wrap(html.escape(r)))  # PLACE\n"), "handle"),
    # G2: shlex.quote is no check (the first five are 5.3's; then the rows R14 kept checked at d9870fe5, inverted)
    *[(f"G2 {name}", "OUT-001", _r("import os\nimport shlex", f"{body}  # PLACE"), "handle") for name, body in (
        ("after program text", 'os.system("ls " + shlex.quote(r))'),
        ("after sh -c", 'os.system("sh -c " + shlex.quote(r))'),
        ("between double quotes", 'os.system("echo \\"" + shlex.quote(r) + "\\"")'),
        ("with !r", 'os.system(f"ls {shlex.quote(r)!r}")'),
        ("with .strip", "os.system(\"ls \" + shlex.quote(r).strip(\"'\"))"),
        ("R14 inverted: the string built before the place", 'cmd = "ls -l " + shlex.quote(r)\nos.system(cmd)'),
        ("R14 inverted: in an f-string", 'os.system(f"ls {shlex.quote(r)}")'),
        ("R14 inverted: with %", 'os.system("ls %s" % shlex.quote(r))'),
        ("R14 inverted: with % and a tuple", 'os.system("ls -l %s" % (shlex.quote(r),))'),
        ("R14 inverted: with % after a percent sign", 'os.system("nice -n 5%% ls %s" % shlex.quote(r))'),
    )],
    # G3: a guard ends wherever the name may have changed
    ("G3a the else of a try whose body binds", "OUT-001", _guard(TRY_ELSE), "handle"),
    ("G3a the else of a try whose body binds, inside if in", "OUT-001", _guard(TRY_ELSE, inside=True), "handle"),
    ("G3a the handler of a try whose body binds", "OUT-001",
     _guard("try:\n    cmd = {AI}  # CALL\nexcept ValueError:\n    os.system(cmd)  # PLACE"), "handle"),
    ("G3a the finally of a try whose body binds", "OUT-001",
     _guard("try:\n    cmd = {AI}  # CALL\nfinally:\n    os.system(cmd)  # PLACE"), "handle"),
    ("G3a the finally after a handler binds", "OUT-001",
     _guard("try:\n    pass\nexcept ValueError:\n    cmd = {AI}  # CALL\nfinally:\n    os.system(cmd)  # PLACE"), "handle"),
    ("G3a the finally after the else binds", "OUT-001",
     _guard("try:\n    pass\nexcept ValueError:\n    pass\nelse:\n    cmd = {AI}  # CALL\nfinally:\n"
            "    os.system(cmd)  # PLACE"), "handle"),
    ("G3b := later in the same line", "OUT-001", _guard("os.system(cmd) if (cmd := {AI}) else None  # CALL # PLACE"),
     "handle"),
    ("G3b := in an earlier argument", "OUT-001", _guard("print((cmd := {AI}), os.system(cmd))  # CALL # PLACE"), "handle"),
    ("G3b a comprehension's :=", "OUT-001",
     _guard('print([(cmd := {AI}) for _ in "x"], os.system(cmd))  # CALL # PLACE'), "handle"),
    ("G3b := in an if test", "OUT-001", _guard("if os.system(cmd) or (cmd := {AI}):  # CALL # PLACE\n    pass"), "handle"),
    ("G3b := in what a for goes over", "OUT-001",
     _guard("for x in [os.system(cmd), (cmd := {AI})]:  # CALL # PLACE\n    pass"), "handle"),
    ("G3b := in a case's guard", "OUT-001",
     _guard("match 1:\n    case _ if (cmd := {AI}):  # CALL\n        os.system(cmd)  # PLACE"), "handle"),
    ("G3b := in a with item", "OUT-001",
     _guard("with os.popen(cmd) as g, open(os.devnull, (cmd := {AI})) as h:  # CALL # PLACE\n    pass"),
     "handle"),
    ("G3c an enclosing function binds the name", "OUT-001",
     _file(ENCLOSED.replace("{param}", "").replace("{bind}", "ALLOWED = load()")), "handle"),
    ("G3c an enclosing function's parameter", "OUT-001",
     _file(ENCLOSED.replace("{param}", "ALLOWED").replace("{bind}", "pass")), "handle"),
    # G4: a fixed list stays fixed (and Amendment 6's Q3 (ii): an imported name is held to the same use rule)
    ("G4 a module-level extend from an answer", "OUT-001",
     _listed("ALLOWED.extend(json.loads(" + AI + "))", imports="import json\nimport os"), "handle"),
    ("G4 a function's append", "OUT-001", _listed("\n\ndef learn():\n    r = " + AI + "\n    ALLOWED.append(r)"), "handle"),
    ("G4 a function's item set", "OUT-001", _listed("\n\ndef learn():\n    r = " + AI + "\n    ALLOWED[0] = r"), "handle"),
    ("G4 handed to another function", "OUT-001", _listed("register(ALLOWED)", imports="import os\nfrom plugins import register"),
     "handle"),
    ("G4 += at module level", "OUT-001", _listed('ALLOWED += ["rm"]'), "handle"),
    ("G4 an item deleted", "OUT-001", _listed("del ALLOWED[0]"), "handle"),
    ("G4 the name deleted, green at d9870fe5 too (R13)", "OUT-001", _listed("del ALLOWED"), "handle"),
    ("G4 an alias", "OUT-001", _listed('\n\ndef f():\n    x = ALLOWED\n    x.append("rm")'), "handle"),
    ("G4 a slice set", "OUT-001", _listed("\n\ndef f(x):\n    ALLOWED[:] = x"), "handle"),
    ("G4 a set written out, changed", "OUT-001", _listed('ALLOWED.add("rm")', head='ALLOWED = {"ls", "pwd"}'), "handle"),
    ("G4 a dict written out, changed", "OUT-001", _listed("ALLOWED.update(x)", head='ALLOWED = {"ls": 1}'), "handle"),
    ("G4 set() of a list, changed", "OUT-001", _listed('ALLOWED.add("rm")', head='ALLOWED = set(["ls"])'), "handle"),
    ("G4 list() of a tuple, changed", "OUT-001", _listed('ALLOWED.append("rm")', head='ALLOWED = list(("ls",))'), "handle"),
    ("G4 an imported name changed in the file", "OUT-001",
     _listed("\n\ndef learn(x):\n    ALLOWED.append(x)", imports="import os\nfrom config import ALLOWED", head=""), "handle"),
    ("G4 an imported name read by a method", "OUT-001",
     _listed('N = ALLOWED.index("ls")', imports="import os\nfrom config import ALLOWED", head=""), "handle"),
    ("G4 a reading function the file binds", "OUT-001",
     _listed("\n\ndef sorted(x):\n    return x\n\n\nprint(sorted(ALLOWED))"), "handle"),
    ("G4 a reading function given two arguments", "OUT-001", _listed('print("allowed:", ALLOWED)'), "handle"),
    # G5: every hand-off and every store outside the function is counted
    ("G5a str.strip(r)", "OUT-001", _r("import os", "cmd = str.strip(r)\nos.system(cmd)  # PLACE"), "handle"),
    ("G5a bytes.decode(...)", "OUT-001", _r("import os", "os.system(bytes.decode(r.encode()))  # PLACE"), "handle"),
    ("G5a dict.get(...) on the answer", "OUT-001",
     _r("import json\nimport os", 'os.system(dict.get(json.loads(r), "cmd"))  # PLACE'), "handle"),
    *[(f"G5b self.{m} where the class defines it", "OUT-001",
       _file(f"import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\nclass A:\n    def {m}(self, c):\n"
             f"        os.system(c)  # PLACE\n\n    def handle(self):\n        r = {{AI}}  # CALL\n        self.{m}(r)\n"), m)
      for m in ("get", "format", "update", "append", "startswith")],
    ("G5e getattr's default", "OUT-001", _r("import os", 'c = getattr(cfg, "cmd", r)\nos.system(c)  # PLACE', params="cfg"),
     "handle"),
    ("G5e getattr's default, the name not fixed", "OUT-001",
     _r("import os", "c = getattr(cfg, key, r)\nos.system(c)  # PLACE", params="cfg, key"), "handle"),
    ("G5e setdefault on a local name", "OUT-001",
     _r("import os", 'd = {}\nd.setdefault("c", r)\nos.system(d["c"])  # PLACE'), "handle"),
    # G6: a flask view (#760)
    ("G6 a view returns the answer", "OUT-005",
     _file(FLASK + '\napp = Flask(__name__)\n\n\n@app.route("/")\ndef view():\n    return {AI}  # CALL # PLACE\n'), "view"),
    ("G6 a view returns it first in a tuple", "OUT-005",
     _file(FLASK + '\napp = Flask(__name__)\n\n\n@app.route("/")\ndef view():\n    r = {AI}  # CALL\n'
           "    return r, 200  # PLACE\n"), "view"),
    ("G6 a view returns text built from it", "OUT-005",
     _file(FLASK + '\napp = Flask(__name__)\n\n\n@app.route("/")\ndef view():\n    r = {AI}  # CALL\n'
           '    return f"<p>{r}</p>"  # PLACE\n'), "view"),
    ("G6 make_response", "OUT-005",
     _file(FLASK + '\napp = Flask(__name__)\n\n\n@app.route("/")\ndef view():\n    r = {AI}  # CALL\n'
           "    return make_response(r)  # PLACE\n"), "view"),
    ("G6 flask.make_response outside a view", "OUT-005",
     _r("import flask", "flask.make_response(r, 200)  # PLACE"), "handle"),
    ("G6 flask.Flask", "OUT-005",
     _file("import flask\nfrom openai import OpenAI\n\nclient = OpenAI()\napp = flask.Flask(__name__)\n\n\n"
           '@app.get("/")\ndef view():\n    return {AI}  # CALL # PLACE\n'), "view"),
    *[(f"G6 a Blueprint's .{m}", "OUT-005",
       _file(FLASK + f'\nbp = Blueprint("main", __name__)\n\n\n@bp.{m}("/")\ndef view():\n    return {{AI}}  # CALL # PLACE\n'),
       "view") for m in ("route", "get", "post", "put", "patch", "delete")],
    ("G6 a view under another decorator", "OUT-005",
     _file(FLASK + '\napp = Flask(__name__)\n\n\ndef login_required(f):\n    return f\n\n\n@app.post("/ask")\n'
           "@login_required\ndef view():\n    return {AI}  # CALL # PLACE\n"), "view"),
    # G7: three forms (#759)
    ("G7a holds: an or-pattern capture mixed with a class pattern", "OUT-001",
     _r("import os", 'match r:\n    case ("ls" as c) | (str() as c):\n        os.system(c)  # PLACE'), "handle"),
    ("G7b joinpath, then unlink", "OUT-008", _r("from pathlib import Path", 'Path("/data").joinpath(r).unlink()  # PLACE'),
     "handle"),
    ("G7b joinpath kept in a name", "OUT-008",
     _r("from pathlib import Path", 'target = Path("/data").joinpath("in", r)\ntarget.unlink()  # PLACE'), "handle"),
    ("G7c a lambda that makes the AI call", "OUT-001",
     _file("import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\ndef handle():\n    g = lambda: {AI}  # CALL\n"
           "    os.system(g())  # PLACE\n"), "handle"),
    ("G7c a lambda that returns the answer", "OUT-001", _r("import os", "g = lambda: r\nos.system(g())  # PLACE"), "handle"),
    ("G7c a lambda's default", "OUT-001", _r("import os", "g = lambda c=r: c\nos.system(g())  # PLACE"), "handle"),
    ("G7a holds: a capture of a fixed value given a new value in its guard", "OUT-001",
     _r("import os", 'match r:\n    case "ls" as c if (c := r.upper()):\n        os.system(c)  # PLACE'), "handle"),
]


@pytest.mark.parametrize("name, finding, text, function", L76_REPORTED, ids=[r[0] for r in L76_REPORTED])
def test_l76_reports_the_place(tmp_path, name, finding, text, function):
    if "match " in text and not hasattr(__import__("ast"), "Match"):
        pytest.skip("match is Python 3.10's")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [(finding, _where76(text, function))], (name, answers.places, answers.block)
    assert answers.block["checked"] == 0, (name, answers.block)


#: (name, text): the place is counted as checked, nothing raised. The rows marked "holds" are green at d9870fe5 too, by
#: design (each holds a rule's other side); the others are red there.
L76_KEPT = [
    ("G1 holds: + around html.escape", _r("import html\nimport markupsafe",
                                          'markupsafe.Markup("<b>" + html.escape(r) + "</b>")  # PLACE')),
    ("G1 holds: + around re.escape", _r("import re", 're.compile("^" + re.escape(r) + "$")  # PLACE')),
    ("G1 holds: basename alone", _r("import os", "open(os.path.basename(r))  # PLACE")),
    ("G1 holds: os.path.join", _r("import os", "open(os.path.join(DIR, os.path.basename(r)))  # PLACE")),
    ("G1 holds: a path's /", _r("import os\nfrom pathlib import Path", "open(Path(DIR) / os.path.basename(r))  # PLACE")),
    ("G1 joinpath (G7b)",_r("import os\nfrom pathlib import Path",
                              "open(Path(DIR).joinpath(os.path.basename(r)))  # PLACE")),
    ("G1 holds: fixed text's .join", _r("import html\nimport markupsafe",
                                        'markupsafe.Markup("<br>".join(html.escape(l) for l in r.splitlines()))  # PLACE')),
    ("G1 holds: %s", _r("import html\nimport markupsafe", 'markupsafe.Markup("<b>%s</b>" % html.escape(r))  # PLACE')),
    ("G1 holds: %s in a tuple", _r("import html\nimport markupsafe",
                                   'markupsafe.Markup("<b>%s %s</b>" % ("x", html.escape(r)))  # PLACE')),
    ("G1 holds: an f-string part", _r("import html\nimport markupsafe",
                                      'markupsafe.Markup(f"<b>{html.escape(r)}</b>")  # PLACE')),
    *[(f"G1 holds: str.format with {field}", _r("import html\nimport markupsafe",
                                                f'markupsafe.Markup("<b>{field}</b>".format({arg}html.escape(r)))  # PLACE'))
      for field, arg in (("{}", ""), ("{0}", ""), ("{x}", "x="))],
    ("G1 holds: kept in a name", _r("import html\nimport markupsafe", 'safe = html.escape(r)\nmarkupsafe.Markup("<b>" + safe)  # PLACE')),
    ("G1 holds: a function one step in that adds text", _file(
        'import html\nimport markupsafe\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\n'
        'def wrap(text):\n    return "<b>" + text + "</b>"\n\n\n'
        "def handle():\n    r = {AI}  # CALL\n    markupsafe.Markup(wrap(html.escape(r)))  # PLACE\n")),
    ("G1 holds: int, then a method", _r("import os", 'os.system(str(int(r)).replace("1", "2"))  # PLACE')),
    ("G1 a lambda's escape (G7c)", _r("import html\nimport markupsafe",
                                      "g = lambda: html.escape(r)\nmarkupsafe.Markup(g())  # PLACE")),
    ("G1 holds: quote after a fixed address", _r("import requests\nimport urllib.parse",
                                                  'requests.get(HOST + "/search?q=" + urllib.parse.quote(r))  # PLACE',
                                                  module='HOST = "https://api.example.com"')),
    ("G3 holds: a try whose body binds another name", _r(
        "import os", "cmd = r\nif cmd not in ALLOWED:\n    return\ntry:\n    x = 1 / n\nexcept ZeroDivisionError:\n"
        "    pass\nelse:\n    os.system(cmd)  # PLACE", params="n")),
    ("G4 holds: a frozenset with a method", _listed('MORE = SAFE.union({"pwd"})', head='SAFE = frozenset({"ls"})').replace(
        "if cmd in ALLOWED:", "if cmd in SAFE:")),
    ("G4 holds: a tuple with a method", _listed('N = ALLOWED.index("ls")', head='ALLOWED = ("ls", "pwd")')),
    ("G4 holds: tuple() of a list with a method", _listed('N = ALLOWED.count("ls")', head='ALLOWED = tuple(["ls"])')),
    ("G4 holds: for and len", _listed("for c in ALLOWED:\n    print(c)\nN = len(ALLOWED)")),
    ("G4 holds: a comprehension over it", _listed("UPPER = [c.upper() for c in ALLOWED]")),
    ("G4 holds: the list named in the exit guard's error", _file(
        'import os\nfrom openai import OpenAI\n\nclient = OpenAI()\nALLOWED = ["ls", "pwd"]\n\n\ndef handle():\n'
        "    cmd = {AI}  # CALL\n    if cmd not in ALLOWED:\n"
        '        raise ValueError(f"use one of {sorted(ALLOWED)}")\n    os.system(cmd)  # PLACE\n')),
    ("G4 holds: an f-string part", _listed('MSG = f"use {ALLOWED}"')),
    ("G4 holds: %s", _listed('MSG = "use %s" % ALLOWED')),
    ("G4 holds: {}", _listed('MSG = "use {}".format(ALLOWED)')),
    ("G4 holds: fixed text's .join", _listed('MSG = ", ".join(ALLOWED)')),
    *[(f"G4 holds: {fn}()", _listed(f"X = {fn}(ALLOWED)"))
      for fn in ("sorted", "list", "tuple", "set", "frozenset", "str", "repr", "print", "min", "max", "any", "all",
                 "enumerate", "iter", "reversed")],
    ("G4 holds: an imported name read only with in", _listed("", imports="import os\nfrom config import ALLOWED", head="")),
    ("G7a a case of a fixed value, captured", _r("import os", 'match r:\n    case "ls" as c:\n        os.system(c)  # PLACE')),
    ("G7a an or-pattern of fixed values, captured", _r("import os", 'match r:\n    case "ls" | "pwd" as c:\n'
                                                                    "        os.system(c)  # PLACE")),
    ("G7a a fixed value captured in a sequence", _r("import os", 'match r.split():\n    case ["ls" as c]:\n'
                                                                 "        os.system(c)  # PLACE")),
]


@pytest.mark.parametrize("name, text", L76_KEPT, ids=[k[0] for k in L76_KEPT])
def test_l76_keeps_the_check(tmp_path, name, text):
    if "match " in text and not hasattr(__import__("ast"), "Match"):
        pytest.skip("match is Python 3.10's")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [] and answers.block["checked"] == 1, (name, answers.places, answers.block)


STORED_76, NOT_FOUND_76, OUTSIDE_76 = STOPPED[2], STOPPED[4], STOPPED[1]

#: (name, text, the findings raised, the reasons counted and how often; every other reason 0).
L76_COUNTED = [
    # G5 (a): a method named like a carrier, a reader or a fill, with the answer only in its arguments
    ("G5a .get on a parameter", _r("", "session.get(r)", params="session"), [], {NOT_FOUND_76: 1}),
    ("G5a .get on another parameter", _r("", "cache.get(r)", params="cache"), [], {NOT_FOUND_76: 1}),
    ("G5a .get on a local bound to a call", _r("", "thing = make()\nthing.get(r)"), [], {NOT_FOUND_76: 1}),
    ("G5a str.strip on a str the file binds", _r("import os", "cmd = str.strip(r)\nos.system(cmd)", module="str = object"),
     [], {NOT_FOUND_76: 1}),
    ("G5a holds: a type's method with no argument", _r("", "x = list.copy()\nlen(r)"), [], {}),
    ("G5a .pop on a parameter", _r("", "cache.pop(r)", params="cache"), [], {NOT_FOUND_76: 1}),
    ("G5a a reader on a parameter", _r("", "line.startswith(r)", params="line"), [], {NOT_FOUND_76: 1}),
    ("G5a dict.get on a parameter", _r("", "dict.get(cfg, r)", params="cfg"), [], {NOT_FOUND_76: 1}),
    ("G5a a join on a parameter", _r("import os", "parts = [r]\nos.system(sep.join(parts))", params="sep"),
     ["OUT-001"], {NOT_FOUND_76: 1}),
    ("G5a holds: .get on a dict in capitals written out",
     _r("import os", "os.system(COMMANDS.get(r))", module='COMMANDS = {"list": "ls"}'), [], {}),
    ("G5a holds: .get on a dict written out", _r("", '{"a": 1}.get(r)'), [], {}),
    ("G5a holds: a join on fixed text", _r("import os", 'parts = [r]\nos.system(" ".join(parts))'), ["OUT-001"], {}),
    ("G5a holds: format on fixed text", _r("import os", 'os.system("ls {}".format(r))'), ["OUT-001"], {}),
    ("G5a holds: replace on fixed text", _r("import os", 'os.system("x".replace("x", r))'), ["OUT-001"], {}),
    ("G5a holds: a reader on a local bound only to a list", _r("", 'known = ["a"]\nknown.index(r)'), [], {}),
    ("G5a holds: a reader on a tuple in capitals", _r("", "NAMES.count(r)", module='NAMES = ("a", "b")'), [], {}),
    # G5 (c): a method's first parameter is never filled
    ("G5c self.add", _file("import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\nclass B:\n"
                           "    def handle(self):\n        r = {AI}\n        self.add(r)\n        os.system(self.fixed)\n"),
     [], {STORED_76: 1}),
    ("G5c self[...] =", _file("import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\nclass B:\n"
                              "    def handle(self):\n        r = {AI}\n        self[0] = r\n        os.system(self.fixed)\n"),
     [], {STORED_76: 1}),
    ("G5c cls.add", _file("import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\nclass B:\n    @classmethod\n"
                          "    def handle(cls):\n        r = {AI}\n        cls.add(r)\n        os.system(cls.fixed)\n"),
     [], {STORED_76: 1}),
    # G5 (d): a store outside the function
    ("G5d a fill on a parameter", _r("", "results.append(r)", params="results"), [], {STORED_76: 1}),
    ("G5d an item set on a parameter", _r("", 'cfg["cmd"] = r', params="cfg"), [], {STORED_76: 1}),
    ("G5d a slice set on a parameter", _r("", "cfg[:] = [r]", params="cfg"), [], {STORED_76: 1}),
    ("G5d setdefault on a parameter", _r("", 'cfg.setdefault("c", r)', params="cfg"), [], {STORED_76: 1}),
    ("G5d a fill on a parameter, then read", _r("import os", 'cfg["cmd"] = r\nos.system(cfg["cmd"])', params="cfg"),
     ["OUT-001"], {STORED_76: 1}),
    ("G5d nonlocal", _file("from openai import OpenAI\n\nclient = OpenAI()\n\n\ndef outer():\n    acc = None\n\n"
                           "    def handle():\n        nonlocal acc\n        r = {AI}\n        acc = r\n    return handle\n"),
     [], {STORED_76: 1}),
    ("G5d nonlocal +=", _file("from openai import OpenAI\n\nclient = OpenAI()\n\n\ndef outer():\n    acc = \"\"\n\n"
                              "    def handle():\n        nonlocal acc\n        acc += {AI}\n    return handle\n"),
     [], {STORED_76: 1}),
    ("G5d a fill on an enclosing function's name",
     _file("from openai import OpenAI\n\nclient = OpenAI()\n\n\ndef outer():\n    items = []\n\n"
           "    def handle():\n        r = {AI}\n        items.append(r)\n    return handle\n"), [], {STORED_76: 1}),
    ("G5d a fill on a module-level list", _r("", "HISTORY.append(r)", module="HISTORY = []"), [], {STORED_76: 1}),
    ("G5d holds: a fill on a declared global",_r("", "global HISTORY\nHISTORY.append(r)", module="HISTORY = []"), [], {STORED_76: 1}),
    ("G5d setattr", _r("", 'setattr(obj, "cmd", r)', params="obj"), [], {STORED_76: 1}),
    ("G5d a class body", _file("from openai import OpenAI\n\nclient = OpenAI()\n\n\nclass S:\n    CMD = {AI}\n"),
     [], {STORED_76: 1}),
    ("G5d a class body, annotated", _file("from openai import OpenAI\n\nclient = OpenAI()\n\n\nclass S:\n"
                                          "    CMD: str = {AI}\n"), [], {STORED_76: 1}),
    ("G5d holds: a fill on a local list", _r("import os", "cmds = []\ncmds.append(r)\nfor c in cmds:\n    os.system(c)"),
     ["OUT-001"], {}),
    ("G5d holds: a fill on a global the function sets", _r("", "global LOG\nLOG = []\nLOG.append(r)", module="LOG = []"),
     [], {STORED_76: 1}),
    ("G5d a fill on a nonlocal name the function sets",
     _file("from openai import OpenAI\n\nclient = OpenAI()\n\n\ndef outer():\n    acc = None\n\n"
           "    def handle():\n        nonlocal acc\n        acc = []\n        acc.append({AI})\n    return handle\n"),
     [], {STORED_76: 1}),
    ("G5d holds: a fill at module level on the module's own list",
     _file("from openai import OpenAI\n\nclient = OpenAI()\nHISTORY = []\nr = {AI}\nHISTORY.append(r)\n"), [], {}),
    ("G5d holds: a fill on a dict written at the call", _r("import os", 'os.system({}.setdefault("c", r))'),
     ["OUT-001"], {}),
    # G5 (f): a database command that takes the answer only as its parameters counts nothing
    ("G5f a parameter", _r("import sqlite3", 'cur = sqlite3.connect("x").cursor()\n'
                                             'cur.execute("SELECT * FROM t WHERE x = ?", (r,))'), [], {}),
    ("G5f a pymongo filter built at the call", _r("import pymongo", 'coll = pymongo.MongoClient()["db"]["c"]\n'
                                                                    'coll.delete_one({"name": r})'), [], {}),
    ("G5f holds: a pymongo find, a reader's name at d9870fe5",
     _r("import pymongo", 'coll = pymongo.MongoClient()["db"]["c"]\ncoll.find({"name": r})'), [], {}),
    # G6's other side: each green at d9870fe5 too, by design
    ("G6 holds: jsonify", _file(FLASK + '\napp = Flask(__name__)\n\n\n@app.route("/")\ndef view():\n    r = {AI}\n'
                                "    return jsonify(r)\n"), [], {OUTSIDE_76: 1}),
    ("G6 holds: FastAPI", _file("from fastapi import FastAPI\nfrom openai import OpenAI\n\nclient = OpenAI()\n"
                                '\napp = FastAPI()\n\n\n@app.get("/")\ndef view():\n    return {AI}\n'), [], {}),
    ("G6 holds: a returned dict", _file(FLASK + '\napp = Flask(__name__)\n\n\n@app.route("/")\ndef view():\n'
                                        '    return {"answer": {AI}}\n'), [], {}),
    ("G6 holds: a returned list", _file(FLASK + '\napp = Flask(__name__)\n\n\n@app.route("/")\ndef view():\n'
                                        "    return [{AI}], 200\n"), [], {}),
    ("G6 holds: a function no route names", _file(FLASK + '\napp = Flask(__name__)\n\n\ndef view():\n    return {AI}\n'),
     [], {}),
    ("G6 holds: a route of another app", _file(FLASK + '\napp = Other()\n\n\n@app.route("/")\ndef view():\n'
                                               "    return {AI}\n"), [], {}),
    ("G6 holds: make_response of a dict", _r("import flask", 'flask.make_response({"answer": r})'), [], {OUTSIDE_76: 1}),
    # G7 (b) and (c): a path and a lambda the follower reads count nothing
    ("G7b joinpath counts nothing", _r("from pathlib import Path", 'Path("/data").joinpath(r)'), [], {}),
    ("G7c a lambda called with the answer", _r("import os", "g = lambda x: r + x\nos.system(g(r))"), ["OUT-001"], {}),
    # G7 (c)'s other side: a lambda bound in another scope stays as at d9870fe5 (green there too, by design)
    ("G7c holds: a lambda bound at module level, called in a function",
     _file("import os\nfrom openai import OpenAI\n\nclient = OpenAI()\ng = lambda: {AI}\n\n\n"
           "def handle():\n    os.system(g())\n"), [], {}),
]


@pytest.mark.parametrize("name, text, ids, counted", L76_COUNTED, ids=[c[0] for c in L76_COUNTED])
def test_l76_counts_what_is_not_followed(tmp_path, name, text, ids, counted):
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert _ids(answers) == ids, (name, answers.places)
    assert {k: v for k, v in answers.block["stopped"].items() if v} == counted, (name, answers.block)


def test_l76_g6_a_view_one_step_back_is_a_place_not_a_step_further(tmp_path):
    """Amendment 6, reading 8: a view that returns what a function of the project returns, the AI's answer, raises
    OUT-005 at its `return` and counts nothing "beyond one step" (at d9870fe5: no place, 1 there)."""
    text = _file(FLASK + "\napp = Flask(__name__)\n\n\ndef ask():\n    return {AI}  # CALL\n\n\n"
                 '@app.route("/")\ndef view():\n    return ask()  # PLACE\n')
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [("OUT-005", _where76(text, "view"))], answers.places
    assert answers.block["stopped"]["beyond one step"] == 0, answers.block


def test_l76_g2_shlex_quote_is_no_mark():
    """G2: the `_QUOTED` and `_SHELL` marks are gone and shlex.quote is a value made from its argument."""
    from foxy_audit.inspector import answers as follower
    assert "shlex.quote" not in follower._ESCAPES and "shlex.quote" in follower._MADE_BY
    assert not hasattr(follower, "_QUOTED") and not hasattr(follower, "_SHELL")


# ── 14 · L76 rework 1 (F7 Amendment 7, R1 to R11): each red at 569ecb2e unless it says it holds a rule's other side ──
LEARN = "\n\ndef learn(r):\n    ALLOWED.append(r)"
VIEW = FLASK + '\napp = Flask(__name__)\n\n\n@app.route("/")\ndef view():\n    r = {AI}  # CALL\n'
OUTER = "from openai import OpenAI\n\nclient = OpenAI()\n\n\ndef outer():\n    acc = None\n\n    def handle():\n        nonlocal acc\n"

#: (name, finding, text, function): the place is raised, nothing counted as checked.
R76_REPORTED = [
    # R1: a list in capitals bound anywhere at module level is a list for G4
    ("R1 a list bound in an if and its else", "OUT-001", _listed(
        'if os.environ.get("X"):\n    ALLOWED = ["ls", "pwd", "cat"]\nelse:\n    ALLOWED = ["ls", "pwd"]' + LEARN, head=""),
     "handle"),
    ("R1 a list bound under try", "OUT-001", _listed(
        'try:\n    ALLOWED = ["ls", "pwd"]\nexcept Exception:\n    pass' + LEARN, head=""), "handle"),
    ("R1 a list bound under with", "OUT-001", _listed(
        'with open("x") as fh:\n    ALLOWED = ["ls", "pwd"]' + LEARN, head=""), "handle"),
    ("R1 a list bound under if __name__", "OUT-001", _listed(
        'if __name__ == "__main__":\n    ALLOWED = ["ls"]' + LEARN, head=""), "handle"),
    ("R1 a list bound under for", "OUT-001", _listed(
        'for _ in range(1):\n    ALLOWED = ["ls"]' + LEARN, head=""), "handle"),
    ("R1 a list bound under if True, an item set", "OUT-001", _listed(
        'if True:\n    ALLOWED = ["ls"]\n\n\ndef learn(r):\n    ALLOWED[0] = r', head=""), "handle"),
    ("R1 a list bound under if True, a module-level extend and the exit guard", "OUT-001", _file(
        'import json\nimport os\nfrom openai import OpenAI\n\nclient = OpenAI()\nif True:\n    ALLOWED = ["ls"]\n'
        "ALLOWED.extend(json.loads({AI}))\n\n\ndef handle():\n    cmd = {AI}  # CALL\n    if cmd not in ALLOWED:\n"
        "        return\n    os.system(cmd)  # PLACE\n"), "handle"),
    # R2: a project function is followed before G5 (f)'s database rule
    ("R2 a project method named execute", "OUT-001", _file(
        "import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\nclass T:\n    def execute(self, name, arg):\n"
        '        os.system(arg)  # PLACE\n\n    def handle(self):\n        r = {AI}  # CALL\n        self.execute("run", r)\n'),
     "execute"),
    # R3: a lambda called with the answer is followed into its body, as one step in
    ("R3 a lambda that adds to an escape", "OUT-005", _r(
        "import html\nimport markupsafe",
        "safe = html.escape(r)\nwrap = lambda tail: safe + tail\nmarkupsafe.Markup(wrap(r))  # PLACE"), "handle"),
    ("R3 a place in a lambda's body", "OUT-001", _r("import os", "g = lambda x: os.system(x)  # PLACE\ng(r)"), "handle"),
    ("R3 a keyword argument", "OUT-001", _r(
        "import os", 'g = lambda x, cmd="ls": os.system(cmd)  # PLACE\ng("a", cmd=r)'), "handle"),
    # R4: a comprehension walked for its places undoes an escape item by item
    ("R4 a comprehension over re.escape", "OUT-013", _r("import re", "esc = re.escape(r)\n[re.compile(c) for c in esc]  # PLACE"),
     "handle"),
    ("R4 a comprehension over html.escape", "OUT-005", _r(
        "import html\nimport markupsafe", "[markupsafe.Markup(c) for c in html.escape(r)]  # PLACE"), "handle"),
    # R5: a case guard that binds the subject ends the literal case's guard
    ("R5 a case guard that binds the subject", "OUT-001", _file(
        "import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\ndef handle(cmd):\n    match cmd:\n"
        '        case "ls" if (cmd := {AI}):  # CALL\n            os.system(cmd)  # PLACE\n'), "handle"),
    # R6: the type form of a fill fills its first argument
    ("R6 list.append(x, v)", "OUT-001", _r(
        "import os", "results = []\nlist.append(results, r)\nfor c in results:\n    os.system(c)  # PLACE"), "handle"),
    ("R6 dict.update(d, ...)", "OUT-001", _r("import os", 'd = {}\ndict.update(d, {"c": r})\nos.system(d["c"])  # PLACE'),
     "handle"),
    ("R6 dict.setdefault(d, k, v)", "OUT-001", _r(
        "import os", 'd = {}\ndict.setdefault(d, "c", r)\nos.system(d["c"])  # PLACE'), "handle"),
    # R10: make_response of a tuple weighs its first item
    ("R10 make_response of a tuple", "OUT-005", _file(VIEW + "    return make_response((r, 200))  # PLACE\n"), "view"),
]


@pytest.mark.parametrize("name, finding, text, function", R76_REPORTED, ids=[r[0] for r in R76_REPORTED])
def test_l76_rework_1_reports_the_place(tmp_path, name, finding, text, function):
    if "match " in text and not hasattr(__import__("ast"), "Match"):
        pytest.skip("match is Python 3.10's")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [(finding, _where76(text, function))], (name, answers.places, answers.block)
    assert answers.block["checked"] == 0, (name, answers.block)


#: (name, text): the place is counted as checked, nothing raised.
R76_KEPT = [
    ("R1 holds: a tuple bound under if, read by a method", _listed(
        'if True:\n    ALLOWED = ("ls",)\n\n\ndef h(x):\n    return ALLOWED.count(x)', head="")),
    ("R3 a lambda that escapes", _r("import html\nimport markupsafe",
                                    "esc = lambda s: html.escape(s)\nmarkupsafe.Markup(esc(r))  # PLACE")),
    ("R4 holds: an escape of each item", _r(
        "import html\nimport markupsafe", "[markupsafe.Markup(html.escape(c)) for c in r.splitlines()]  # PLACE")),
    ("R5 holds: a case guard that only reads the subject", _r(
        "import os", 'cmd = r\nmatch cmd:\n    case "ls" if len(cmd) > 1:\n        os.system(cmd)  # PLACE')),
]


@pytest.mark.parametrize("name, text", R76_KEPT, ids=[k[0] for k in R76_KEPT])
def test_l76_rework_1_keeps_the_check(tmp_path, name, text):
    if "match " in text and not hasattr(__import__("ast"), "Match"):
        pytest.skip("match is Python 3.10's")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [] and answers.block["checked"] == 1, (name, answers.places, answers.block)


#: (name, text, the findings raised, the reasons counted and how often; every other reason 0).
R76_COUNTED = [
    ("R2 holds: a database command's parameters", _r(
        "import sqlite3", 'cur = sqlite3.connect("x").cursor()\ncur.execute("SELECT * FROM t WHERE x = ?", (r,))'), [], {}),
    ("R3 a lambda that escapes counts nothing", _r(
        "import html\nimport markupsafe", "esc = lambda s: html.escape(s)\nmarkupsafe.Markup(esc(r))"), [], {}),
    ("R3 holds: a lambda called with a star argument", _r("import os", "g = lambda x: os.system(x)\ng(*[r])"),
     [], {NOT_FOUND_76: 1}),
    ("R3 holds: a lambda called with two stars", _r("import os", 'g = lambda x: os.system(x)\ng(**{"x": r})'),
     [], {NOT_FOUND_76: 1}),
    ("R3 a lambda's default when no argument is given", _r(
        "import os", 'g = lambda x, cmd="ls": os.system(cmd)\ng(r)'), [], {}),
    ("R3 a lambda that calls itself", _r("import os", "g = lambda x: g(x)\nos.system(g(r))"), [], {}),
    ("R6 holds: list.append on a parameter", _r("", "list.append(results, r)", params="results"), [], {STORED_76: 1}),
    ("R7 += on a parameter", _r("", "history += [r]", params="history"), [], {STORED_76: 1}),
    ("R7 holds: += on a local", _r("import os", "items = []\nitems += [r]\nfor c in items:\n    os.system(c)"),
     ["OUT-001"], {}),
    ("R7 holds: = on a parameter rebinds it", _r("import os", "cmd = r\nos.system(cmd)", params="cmd"), ["OUT-001"], {}),
    ("R8 a nonlocal bound by :=", _file(OUTER + "        if (acc := {AI}):\n            pass\n    return handle\n"),
     [], {STORED_76: 1}),
    ("R8 a nonlocal bound by a for", _file(OUTER + "        for acc in [{AI}]:\n            pass\n    return handle\n"),
     [], {STORED_76: 1}),
    ("R8 a nonlocal bound by a with", _file(
        OUTER + '        with client.chat.completions.stream(model="m", messages=[]) as acc:\n            pass\n'
        "    return handle\n"), [], {STORED_76: 1}),
    ("R8 a nonlocal bound by a case", _file(
        OUTER + "        match {AI}:\n            case acc:\n                pass\n    return handle\n"), [], {STORED_76: 1}),
    ("R8 a global bound by :=", _r("", "global G\nif (G := r):\n    pass", module='G = ""'), [], {STORED_76: 1}),
    ("R10 holds: make_response of a tuple whose first item is a dict", _file(
        VIEW + '    return make_response(({"answer": r}, 200))\n'), [], {OUTSIDE_76: 1}),
    ("R11 self in a function nested in a method", _file(
        "import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\nclass A:\n    fixed = \"ls\"\n\n    def m(self):\n"
        "        def inner():\n            r = {AI}\n            self.add(r)\n            os.system(self.fixed)\n"
        "        inner()\n"), [], {STORED_76: 1}),
    ("R11 holds: a nested function's own self parameter", _file(
        "import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\nclass A:\n    def m(self):\n"
        "        def inner(self):\n            r = {AI}\n            self.add(r)\n            os.system(self.fixed)\n"
        "        inner(1)\n"), ["OUT-001"], {STORED_76: 1}),
]


@pytest.mark.parametrize("name, text, ids, counted", R76_COUNTED, ids=[c[0] for c in R76_COUNTED])
def test_l76_rework_1_counts_what_is_not_followed(tmp_path, name, text, ids, counted):
    if "match " in text and not hasattr(__import__("ast"), "Match"):
        pytest.skip("match is Python 3.10's")
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert _ids(answers) == ids, (name, answers.places)
    assert {k: v for k, v in answers.block["stopped"].items() if v} == counted, (name, answers.block)


def test_l76_r9_a_module_level_fill_on_an_imported_name_is_stored(tmp_path):
    """R9: at module level, a fill or an item assignment on a name the module imports changes another module's object
    (at 569ecb2e: nothing counted); the module's own list stays a binding (G5's row above)."""
    for i, line in enumerate(("HISTORY.append(r)", "HISTORY[0] = r", "HISTORY[:] = [r]")):
        app = _file(f"from shared import HISTORY\nfrom openai import OpenAI\n\nclient = OpenAI()\nr = {{AI}}\n{line}\n")
        files = {"app.py": app, "shared.py": "HISTORY = []\n"}
        block = _answers(_project(tmp_path, files, name=f"p{i}")).block
        assert {k: v for k, v in block["stopped"].items() if v} == {STORED_76: 1}, (line, block)


def test_l76_r10_make_response_of_jsonify_is_no_place(tmp_path):
    """R10's control, green at 569ecb2e too: a JSON response holds no HTML."""
    text = _file(VIEW + "    return make_response(jsonify(r))\n")
    assert _answers(_project(tmp_path, {"app.py": text})).places == []


# ── 15 · L76 rework 2 (F7 Amendment 8, R12 to R18): each red at 8b3bb55a unless it says it holds a rule's other side ──
METHOD = "import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\nclass A:\n    def m(self):\n"

#: (name, finding, text, function): the place is raised, nothing counted as checked.
R76B_REPORTED = [
    # R13's other side: a name bound only to lambdas, here two (green at 8b3bb55a too)
    ("R13 holds: a name bound to two lambdas", "OUT-001", _r(
        "import os", "if len(r):\n    g = lambda x: os.system(x)  # PLACE\nelse:\n    g = lambda x: x\ng(r)"), "handle"),
    # R14: at a call, the scope's lambda comes before a project function of the same name
    ("R14 a lambda before a module-level function", "OUT-001", _r(
        "import os", "g = lambda x: os.system(x)  # PLACE\ng(r)", module="\n\ndef g(x):\n    pass"), "handle"),
    ("R14 a lambda before a method of the same name", "OUT-005", _r(
        "import markupsafe", "fmt = lambda s: markupsafe.Markup(s)  # PLACE\nfmt(r)",
        module="\n\nclass K:\n    def fmt(self, s):\n        return s"), "handle"),
    ("R14 holds: a project function with no lambda of its name", "OUT-001", _r(
        "import os", "g(r)", module="\n\ndef g(x):\n    os.system(x)  # PLACE"), "g"),
    # R15's other side: locals paired item by item (green at 8b3bb55a too)
    ("R15 holds: locals in a tuple target", "OUT-001", _r("import os", "a, n = r, 1\nos.system(a)  # PLACE"), "handle"),
    ("R15 holds: a fixed attribute paired in a tuple target", "OUT-001", _file(
        METHOD + "        self.n, x = 1, {AI}  # CALL\n        os.system(x)  # PLACE\n"), "m"),
    # R18: set in type form fills its first argument
    ("R18 set.add(x, v)", "OUT-001", _r(
        "import os", "items = set()\nset.add(items, r)\nfor c in items:\n    os.system(c)  # PLACE"), "handle"),
    ("R18 set.update(x, v)", "OUT-001", _r(
        "import os", "items = set()\nset.update(items, [r])\nfor c in items:\n    os.system(c)  # PLACE"), "handle"),
    ("R18 holds: items.add(r)", "OUT-001", _r(
        "import os", "items = set()\nitems.add(r)\nfor c in items:\n    os.system(c)  # PLACE"), "handle"),
    # R12's other side (green at 8b3bb55a too): a lambda bound after the one that calls it is read once it is known
    ("R12 holds: a lambda bound after the one that calls it", "OUT-001", _r(
        "import os", "f = lambda x: g(x)\nout = f(r)\ng = lambda x: x\nos.system(out)  # PLACE"), "handle"),
]


@pytest.mark.parametrize("name, finding, text, function", R76B_REPORTED, ids=[r[0] for r in R76B_REPORTED])
def test_l76_rework_2_reports_the_place(tmp_path, name, finding, text, function):
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [(finding, _where76(text, function))], (name, answers.places, answers.block)
    assert answers.block["checked"] == 0, (name, answers.block)


NONLOCAL = ("from openai import OpenAI\n\nclient = OpenAI()\n\n\ndef outer():\n    acc = None\n\n"
            "    def inner():\n        nonlocal acc\n")

#: (name, text, the findings raised, the reasons counted and how often; every other reason 0).
R76B_COUNTED = [
    # R13: a call is followed into a lambda only when the name is never anything else
    ("R13 a parameter also bound to a lambda", _r(
        "", "if callback is None:\n    callback = lambda t: print(t)\ncallback(r)", params="callback=None"),
     [], {NOT_FOUND_76: 1}),
    # (L77, H2 moved the two value rows: the call holds what the lambda holds, every check undone, so the place is
    # raised; it still counts once under the fifth reason)
    ("R13 a value from a name also bound otherwise", _r(
        "import html\nimport markupsafe", "if fmt is None:\n    fmt = lambda t: html.escape(t)\n"
        "markupsafe.Markup(fmt(r))", params="fmt=None"), ["OUT-005"], {NOT_FOUND_76: 1}),
    ("R13 a name also bound by a for", _r(
        "import os", "g = lambda x: os.system(x)\nfor g in [print]:\n    pass\ng(r)"), [], {NOT_FOUND_76: 1}),
    ("R13 a nonlocal name bound to a lambda", _file(
        "import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\ndef outer():\n    g = print\n\n"
        "    def inner():\n        nonlocal g\n        r = {AI}\n        g = lambda x: os.system(x)\n        g(r)\n"
        "    return inner\n"), [], {NOT_FOUND_76: 1}),
    ("R13 a name also bound to a value", _r("import os", "g = lambda x: os.system(x)\ng = print\ng(r)"),
     [], {NOT_FOUND_76: 1}),
    ("R13 a name also bound by a def", _r(
        "import os", "g = lambda x: os.system(x)\n\ndef g(x):\n    pass\ng(r)"), [], {NOT_FOUND_76: 1}),
    ("R13 a name also imported", _r(
        "import os", "g = lambda x: os.system(x)\nfrom helpers import g\ng(r)"), [], {NOT_FOUND_76: 1}),
    ("R13 a value from a parameter also bound to a lambda", _r(
        "import os", "if fmt is None:\n    fmt = lambda t: t\nos.system(fmt(r))", params="fmt=None"),
     ["OUT-001"], {NOT_FOUND_76: 1}),
    ("R13 holds: a name bound only to a lambda", _r("", "callback = lambda t: print(t)\ncallback(r)"), [], {}),
    # R15: every element of a tuple, list or starred target counts as = to it alone would
    ("R15 a nonlocal in a tuple target", _file(NONLOCAL + "        acc, n = {AI}, 1\n    return inner\n"),
     [], {STORED_76: 1}),
    ("R15 a global in a tuple target", _r("", "global G\nG, n = r, 1", module="G = None"), [], {STORED_76: 1}),
    ("R15 an attribute in a tuple target", _file(METHOD + "        self.cmd, self.n = {AI}, 1\n"), [], {STORED_76: 1}),
    ("R15 a class body's tuple target", _file(
        "from openai import OpenAI\n\nclient = OpenAI()\n\n\nclass S:\n    A, B = {AI}, 1\n"), [], {STORED_76: 1}),
    ("R15 an item of a parameter in a tuple target", _r("", 'd["c"], n = r, 1', params="d"), [], {STORED_76: 1}),
    ("R15 a starred attribute in a list target", _file(METHOD + "        [self.cmd, *self.rest] = [{AI}, 1, 2]\n"),
     [], {STORED_76: 2}),
    ("R15 a for over an attribute", _file(METHOD + "        r = {AI}\n        for self.cmd in [r]:\n            pass\n"),
     [], {STORED_76: 1}),
    ("R15 a for over a tuple with an attribute", _file(
        METHOD + "        r = {AI}\n        for self.cmd, n in [(r, 1)]:\n            pass\n"), [], {STORED_76: 1}),
    ("R15 a with as an attribute", _file(
        "from openai import OpenAI\n\nclient = OpenAI()\n\n\ndef ctx(x):\n    return x\n\n\nclass A:\n    def m(self):\n"
        "        r = {AI}\n        with ctx(r) as self.fh:\n            pass\n"), [], {STORED_76: 1}),
    ("R15 holds: a fixed value paired to an attribute", _file(METHOD + "        self.n, x = 1, {AI}\n"), [], {}),
    # R16: a := in a lambda's body binds the lambda's own name
    ("R16 a := in a lambda's body", _file(NONLOCAL + "        r = {AI}\n        f = lambda: (acc := r)\n        f()\n"
                                          "    return inner\n"), [], {}),
    ("R16 a := in a lambda called with the answer", _file(
        NONLOCAL + "        r = {AI}\n        f = lambda x: (acc := x)\n        f(r)\n    return inner\n"), [], {}),
    ("R16 holds: a := in the function itself", _file(NONLOCAL + "        if (acc := {AI}):\n            pass\n"
                                                     "    return inner\n"), [], {STORED_76: 1}),
    # R18's other side
    ("R18 holds: set.add on a parameter", _r("", "set.add(items, r)", params="items"), [], {STORED_76: 1}),
]


@pytest.mark.parametrize("name, text, ids, counted", R76B_COUNTED, ids=[c[0] for c in R76B_COUNTED])
def test_l76_rework_2_counts_what_is_not_followed(tmp_path, name, text, ids, counted):
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert _ids(answers) == ids, (name, answers.places)
    assert {k: v for k, v in answers.block["stopped"].items() if v} == counted, (name, answers.block)


@pytest.mark.parametrize("code", [
    "cache = {}\nr = {AI}\ncache[\"k\"] = r\n\n\ndef f():\n    from functools import cache\n    return cache\n",
    "HISTORY = []\nr = {AI}\nHISTORY.append(r)\n\n\ndef f():\n    from shared import HISTORY\n    return HISTORY\n",
    "HISTORY = []\nr = {AI}\nHISTORY.append(r)\n\n\ndef f():\n    from shared import History as HISTORY\n    return HISTORY\n",
    "from shared import HISTORY\nHISTORY = []\nr = {AI}\nHISTORY.append(r)\n",
], ids=["an item set, a function imports cache", "a fill, a function imports HISTORY", "a fill, a function imports as",
        "the module imports the name and binds it too"])
def test_l76_r17_an_import_inside_a_function_is_that_functions_own(tmp_path, code):
    """R17: at module level, the module's own `cache` or `HISTORY` is no import because a function imports that name
    for itself, and that function's own name is no read of the module's (at 8b3bb55a: 2 stored, R9's and R20's)."""
    files = {"app.py": _file("from openai import OpenAI\n\nclient = OpenAI()\n" + code), "shared.py": "HISTORY = []\n"}
    block = _answers(_project(tmp_path, files)).block
    assert {k: v for k, v in block["stopped"].items() if v} == {}, block


def test_l76_r17_holds_a_module_level_import_and_a_function_that_reads_the_modules_name(tmp_path):
    """R17's other side, green at 8b3bb55a too: R9's module-level import counts 1 (a fill, and `+=`, which changes the
    imported object in place, as R7 reads it: MAIN's second-gate probe C09), R20's read counts 1."""
    imported = _file("from shared import HISTORY\nfrom openai import OpenAI\n\nclient = OpenAI()\nr = {AI}\nHISTORY.append(r)\n")
    changed = _file("from shared import HISTORY\nfrom openai import OpenAI\n\nclient = OpenAI()\nr = {AI}\nHISTORY += [r]\n")
    read = _file("from openai import OpenAI\n\nclient = OpenAI()\ncache = {}\nr = {AI}\ncache[\"k\"] = r\n\n\n"
                 "def f():\n    return cache\n")
    for i, text in enumerate((imported, changed, read)):
        block = _answers(_project(tmp_path, {"app.py": text, "shared.py": "HISTORY = []\n"}, name=f"p{i}")).block
        assert {k: v for k, v in block["stopped"].items() if v} == {STORED_76: 1}, (i, block)


def _chain(n: int, statement: bool) -> str:
    """R12: a chain of `n` lambdas, each calling the one before twice."""
    body = "l0 = lambda x: x\n" + "".join(f"l{k} = lambda x: l{k - 1}(x) + l{k - 1}(x)\n" for k in range(1, n + 1))
    return _r("import os", body + (f"l{n}(r)" if statement else f"os.system(l{n}(r))  # PLACE"))


@pytest.mark.parametrize("statement", [False, True], ids=["value", "statement"])
def test_l76_r12_a_chain_of_lambdas_is_read_once_for_what_its_parameters_hold(tmp_path, monkeypatch, statement):
    """R12: a lambda's body is read, for its value and for its places, once for each set of what its parameters hold,
    so a chain of lambdas each calling the one before twice grows with its length, not twice per link (at 8b3bb55a:
    12 links read about 60 times what 6 do). The value form at 12 links still raises OUT-001."""
    from foxy_audit.inspector import answers as follower
    reads = [0]
    state = follower._Run.state

    def counting(self, *args, **kwargs):
        reads[0] += 1
        return state(self, *args, **kwargs)

    monkeypatch.setattr(follower._Run, "state", counting)
    counts = {}
    for n in (6, 12):
        reads[0] = 0
        answers = _answers(_project(tmp_path, {"app.py": _chain(n, statement)}, name=f"p{n}"))
        counts[n] = reads[0]
        assert _ids(answers) == ([] if statement else ["OUT-001"]), (n, answers.places)
    assert counts[12] < 4 * counts[6], counts


def test_l76_r12_a_reading_does_not_outlive_a_change_to_the_scopes_names(tmp_path):
    """R12's other side, green at 8b3bb55a too (nothing remembered there): a lambda read before a later binding gives
    the answer to a name it reads is read again after it: `g`'s body reads `cmd`, which the AI call reaches only after
    `g(...)` is first read on the binding pass."""
    text = _r("import os", "g = lambda x: cmd + x\nout = g(\"a\")\ncmd = r\nos.system(out)  # PLACE")
    assert _answers(_project(tmp_path, {"app.py": text})).places == [("OUT-001", _where76(text))]


# ── 16 · L77 (F7 section 6 with Amendment 11, H1 to H8): each red at 002c50e9 unless it says it holds a rule's other side
HEAD77 = "import os\nfrom openai import OpenAI\n\nclient = OpenAI()\n"
DECO = "\n\ndef deco(v):\n    return lambda fn: fn"

#: (name, finding, text, function): the place is raised, nothing counted as checked.
L77_REPORTED = [
    # H1 (b): a reading made while another lambda was skipped lasts only until that lambda's own reading ends
    ("H1b M1 a value read in a cycle, then read again", "OUT-001", _r(
        "import os", "a = lambda x: b(x)\nb = lambda x: a(x) or x\nprint(b(r))\nos.system(a(r))  # PLACE"), "handle"),
    ("H1b M2 a value bound from a cycle, then read again", "OUT-001", _r(
        "import os", "a = lambda x: b(x)\nb = lambda x: a(x) or x\ny = b(r)\nos.system(a(r))  # PLACE"), "handle"),
    ("H1b W1 a walk in a cycle, then walked again", "OUT-001", _r(
        "import os", "a = lambda x: b(1, x)\nb = lambda p, q: (os.system(q), a(p))  # PLACE\nb(r, 1)\na(r)"), "handle"),
    ("H1b holds: M3 a value with no reading before", "OUT-001", _r(
        "import os", "a = lambda x: b(x)\nb = lambda x: a(x) or x\nos.system(a(r))  # PLACE"), "handle"),
    ("H1b holds: W2 a walk with no walk before", "OUT-001", _r(
        "import os", "a = lambda x: b(1, x)\nb = lambda p, q: (os.system(q), a(p))  # PLACE\na(r)"), "handle"),
    ("H1b holds: W3 the two walks the other way round", "OUT-001", _r(
        "import os", "a = lambda x: b(1, x)\nb = lambda p, q: (os.system(q), a(p))  # PLACE\na(r)\nb(r, 1)"), "handle"),
    # H2: a name that is not only a lambda gives its call what the lambdas hold
    ("H2 X2 a parameter or a lambda making the AI call", "OUT-001", _file(
        HEAD77 + "\n\ndef handle(g=None):\n    if g is None:\n        g = lambda: {AI}  # CALL\n"
        "    os.system(g())  # PLACE\n"), "handle"),
    ("H2 X2b a parameter or a lambda giving the answer", "OUT-001", _r(
        "import os", "if g is None:\n    g = lambda: r\nos.system(g())  # PLACE", params="g=None"), "handle"),
    ("H2 holds: a lambda only, making the AI call", "OUT-001", _file(
        HEAD77 + "\n\ndef handle():\n    g = lambda: {AI}  # CALL\n    os.system(g())  # PLACE\n"), "handle"),
    # H3 (a): a bare annotation binds nothing
    ("H3a X4b a bare annotation, then a lambda making the AI call", "OUT-001", _file(
        HEAD77 + "from typing import Callable\n\n\ndef handle():\n    get: Callable[[], str]\n"
        "    get = lambda: {AI}  # CALL\n    os.system(get())  # PLACE\n"), "handle"),
    # H4: an item place wherever an item is bound
    ("H4 a sheet's item in a tuple target", "OUT-014", _r(
        "import openpyxl", 'ws = openpyxl.load_workbook("a.xlsx").active\nws["A1"], n = r, 1  # PLACE'), "handle"),
    ("H4 an email's item in a tuple target", "OUT-010", _r(
        "import email.message", 'msg = email.message.EmailMessage()\nmsg["Subject"], n = r, 1  # PLACE'), "handle"),
    ("H4 a sheet's item starred", "OUT-014", _r(
        "import openpyxl", 'ws = openpyxl.load_workbook("a.xlsx").active\nn, *ws["A1"] = 1, r  # PLACE'), "handle"),
    ("H4 holds: a sheet's item alone", "OUT-014", _r(
        "import openpyxl", 'ws = openpyxl.load_workbook("a.xlsx").active\nws["A1"] = r  # PLACE'), "handle"),
    # H5: a name the function binds is read as what it holds, never as a check of that name
    ("H5 X6 a local lambda named escape", "OUT-005", _r(
        "import markupsafe", "escape = lambda s: s\nreturn markupsafe.Markup(escape(r))  # PLACE",
        module="from html import escape"), "handle"),
    ("H5 X6b a local lambda named int", "OUT-001", _r(
        "import os", "int = lambda s: s\nos.system(int(r))  # PLACE"), "handle"),
    ("H5 holds: a module-level lambda named int", "OUT-001", _file(
        HEAD77 + "int = lambda s: s\nr = {AI}  # CALL\nos.system(int(r))  # PLACE\n"), None),
    # H6: an import inside a function is that function's own, and still works there
    ("H6 holds: a function's own import requests", "OUT-009", _r("", "import requests\nrequests.get(r)  # PLACE"),
     "handle"),
    ("H6 holds: a function's own import of openpyxl, a sheet's item", "OUT-014", _r(
        "", 'import openpyxl as ox\nws = ox.load_workbook("a.xlsx").active\nws["A1"] = r  # PLACE'), "handle"),
    ("H6 holds: an outer function's import read in a nested one", "OUT-001", _file(
        "from openai import OpenAI\n\nclient = OpenAI()\n\n\ndef outer():\n    import subprocess as sp\n\n"
        "    def inner():\n        r = {AI}  # CALL\n        sp.run(r)  # PLACE\n    return inner\n"), "inner"),
    # H7 (a): a class body's names are seen by the class body's own code only
    ("H7a holds: a class body reads its own name", "OUT-001", _file(
        HEAD77 + "\n\nclass S:\n    CMD = {AI}  # CALL\n    os.system(CMD)  # PLACE\n"), None),
    ("H7a holds: a class body reads its own import", "OUT-001", _file(
        HEAD77 + "\n\nclass S:\n    import subprocess as sp\n    sp.run({AI})  # CALL  # PLACE\n"), None),
    ("H7a holds: a module-level name", "OUT-001", _file(HEAD77 + "CMD = {AI}  # CALL\nos.system(CMD)  # PLACE\n"), None),
    # H7 (b): a definition's defaults and decorators, a class's bases and keywords, weighed where it is defined
    ("H7b a module-level function's default", "OUT-001", _file(
        HEAD77 + "r = {AI}  # CALL\n\n\ndef f(x=os.system(r)):  # PLACE\n    return x\n"), None),
    ("H7b a default of a function defined in handle", "OUT-001", _r(
        "import os", "def f(x=os.system(r)):  # PLACE\n    return x"), "handle"),
    ("H7b a keyword-only default of a function defined in handle", "OUT-001", _r(
        "import os", "def f(*, x=os.system(r)):  # PLACE\n    return x"), "handle"),
    ("H7b a decorator at module level", "OUT-001", _file(
        HEAD77 + DECO + "\n\n\nr = {AI}  # CALL\n\n\n@deco(os.system(r))  # PLACE\ndef g():\n    pass\n"), None),
    ("H7b a decorator in handle", "OUT-001", _r(
        "import os", "@deco(os.system(r))  # PLACE\ndef g():\n    pass", module=DECO), "handle"),
    ("H7b a class's decorator", "OUT-001", _file(
        HEAD77 + DECO + "\n\n\nr = {AI}  # CALL\n\n\n@deco(os.system(r))  # PLACE\nclass C:\n    pass\n"), None),
    ("H7b a class's base", "OUT-001", _file(
        HEAD77 + "\n\ndef pick(v):\n    return object\n\n\nr = {AI}  # CALL\n\n\nclass C(pick(os.system(r))):  # PLACE\n"
        "    pass\n"), None),
    ("H7b a class's metaclass", "OUT-001", _file(
        HEAD77 + "\n\ndef pick(v):\n    return type\n\n\nr = {AI}  # CALL\n\n\n"
        "class C(metaclass=pick(os.system(r))):  # PLACE\n    pass\n"), None),
    # H8 (a): the one-line if's other side (Amendment 11, Q1: its else takes no guard, as an if statement's)
    ("H8a holds: a one-line if on the answer itself", "OUT-001", _r(
        "import os", "os.system(r) if r else None  # PLACE"), "handle"),
    ("H8a holds: a one-line if on not in", "OUT-001", _r(
        "import os", 'os.system(r) if r not in ("ls", "pwd") else None  # PLACE'), "handle"),
    ("H8a holds: the else of a one-line if on not in", "OUT-001", _r(
        "import os", 'None if r not in ("ls", "pwd") else os.system(r)  # PLACE'), "handle"),
    # H8 (b): a project function is followed before a place matched by its name alone
    ("H8b a project method named execute", "OUT-001", _file(
        HEAD77 + "\n\nclass T:\n    def execute(self, cmd, x):\n        os.system(cmd)  # PLACE\n\n    def run(self):\n"
        "        r = {AI}  # CALL\n        self.execute(r, None)\n"), "execute"),
    ("H8b a project function named like a response", "OUT-001", _file(
        HEAD77 + "\n\ndef MyResponse(body, content_type=None):\n    os.system(body)  # PLACE\n\n\ndef handle():\n"
        '    r = {AI}  # CALL\n    MyResponse(r, content_type="text/html")\n'), "MyResponse"),
    ("H8b holds: a cursor's execute", "OUT-004", _r(
        "import sqlite3", 'cur = sqlite3.connect("a.db").cursor()\ncur.execute(r)  # PLACE'), "handle"),
]


@pytest.mark.parametrize("name, finding, text, function", L77_REPORTED, ids=[r[0] for r in L77_REPORTED])
def test_l77_reports_the_place(tmp_path, name, finding, text, function):
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [(finding, _where76(text, function))], (name, answers.places, answers.block)
    assert answers.block["checked"] == 0, (name, answers.block)


#: (name, text): the place is counted as checked, nothing raised.
L77_KEPT = [
    ("H2 holds: a lambda only, escaping", _r(
        "import html\nimport markupsafe", "g = lambda x: html.escape(x)\nmarkupsafe.Markup(g(r))  # PLACE")),
    ("H5 holds: escape imported at module level", _r(
        "import markupsafe", "return markupsafe.Markup(escape(r))  # PLACE", module="from html import escape")),
    ("H6 E2 a function's own import named like a module-level tuple", _file(
        HEAD77 + 'ALLOWED = ("ls", "pwd")\nEXTRA = ALLOWED + ("x",)\n\n\ndef g():\n    from config import ALLOWED\n'
        "    return ALLOWED\n\n\ndef handle():\n    r = {AI}  # CALL\n    if r in ALLOWED:\n        os.system(r)  # PLACE\n")),
    ("H6 holds: E2 with no function importing the name", _file(
        HEAD77 + 'ALLOWED = ("ls", "pwd")\nEXTRA = ALLOWED + ("x",)\n\n\ndef handle():\n    r = {AI}  # CALL\n'
        "    if r in ALLOWED:\n        os.system(r)  # PLACE\n")),
    ("H6 holds: import html as h in the function", _r(
        "import markupsafe", "import html as h\nmarkupsafe.Markup(h.escape(r))  # PLACE")),
    ("H8a a one-line if on a fixed list", _r("import os", 'os.system(r) if r in ("ls", "pwd") else None  # PLACE')),
    ("H8a a one-line if in a lambda", _r(
        "import os", 'g = lambda x: os.system(x) if x in ("ls", "pwd") else None  # PLACE\ng(r)')),
    ("H8a a one-line if as a value", _r("import os", 'os.system(r if r in ("ls", "pwd") else "ls")  # PLACE')),
]


@pytest.mark.parametrize("name, text", L77_KEPT, ids=[k[0] for k in L77_KEPT])
def test_l77_keeps_the_check(tmp_path, name, text):
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [] and answers.block["checked"] == 1, (name, answers.places, answers.block)


#: (name, text, the findings raised, the reasons counted and how often (every other reason 0), checked).
L77_COUNTED = [
    # H1 (a): a lambda is marked as being read before its parameters are worked out
    ("H1a X1 a lambda default that calls its own name", _r(
        "import os", "f = lambda: 'ls'\nf = lambda x=f(): x\nos.system(r)\nos.system(f(r))"),
     ["OUT-001", "OUT-001"], {}, 0),
    ("H1a X1b two lambda defaults that call each other", _r(
        "import os", "g = lambda x=h(): x\nh = lambda y=g(): y\nos.system(r)"), ["OUT-001"], {}, 0),
    # H2: every check of what the lambdas hold undone (Amendment 11, Q5: int's too)
    ("H2 a parameter or an escaping lambda", _r(
        "import html\nimport markupsafe", "if g is None:\n    g = lambda x: html.escape(x)\n"
        "return markupsafe.Markup(g(r))", params="g=None"), ["OUT-005"], {NOT_FOUND_76: 1}, 0),
    ("H2 a parameter or a lambda that checks with int", _r(
        "import os", "if g is None:\n    g = lambda x: int(x)\nos.system(g(r))", params="g=None"),
     ["OUT-001"], {NOT_FOUND_76: 1}, 0),
    # H3 (a) and (b)
    ("H3a X4 a bare annotation, then a lambda", _r(
        "import os\nfrom typing import Callable", "run: Callable[[str], int]\nrun = lambda x: os.system(x)\nrun(r)"),
     ["OUT-001"], {}, 0),
    ("H3b X3 a nested function's nonlocal", _r(
        "import os", "run = lambda x: print(x)\n\ndef swap():\n    nonlocal run\n    run = os.system\nswap()\n"
        "print(run(r))"), [], {NOT_FOUND_76: 1}, 0),
    ("H3b X3b another function's global", _file(
        HEAD77 + "f = lambda x: x\n\n\ndef setup():\n    global f\n    f = os.system\n\n\nr = {AI}\nf(r)\n"),
     [], {NOT_FOUND_76: 1}, 0),
    # H4: os.environ's item is a place, not a store
    ("H4 os.environ's item in a tuple target", _r("import os", 'os.environ["K"], n = r, 1'), ["OUT-015"], {}, 0),
    ("H4 os.environ's item in a list target", _r("import os", '[os.environ["K"], n] = r, 1'), ["OUT-015"], {}, 0),
    ("H4 os.environ's item as a for target", _r(
        "import os", 'for os.environ["K"] in r.splitlines():\n    pass'), ["OUT-015"], {}, 0),
    ("H4 os.environ's item as a with target", _r(
        "import os", 'with r as os.environ["K"]:\n    pass'), ["OUT-015"], {}, 0),
    ("H4 holds: two locals in a tuple target", _r("", "n, m = r, 1"), [], {}, 0),
    # H5: a name the function binds is never a check, a place or a project function of that name
    ("H5 X6c int = str", _r("import os", "int = str\nos.system(int(r))"), [], {NOT_FOUND_76: 1}, 0),
    ("H5 a parameter named escape", _r(
        "import markupsafe", "return markupsafe.Markup(escape(r))", params="escape", module="from html import escape"),
     [], {NOT_FOUND_76: 1}, 0),
    ("H5 system = print", _r("", "system = print\nsystem(r)", module="from os import system"),
     [], {NOT_FOUND_76: 1}, 0),
    ("H5 helper = print, a project function of that name", _r(
        "import html\nimport markupsafe", "helper = print\nreturn markupsafe.Markup(helper(r))",
        module="\n\ndef helper(x):\n    return html.escape(x)"), [], {NOT_FOUND_76: 1}, 0),
    ("H5 a lambda parameter named escape", _r(
        "import markupsafe", "g = lambda escape: markupsafe.Markup(escape(r))\ng(print)",
        module="from html import escape"), [], {NOT_FOUND_76: 1}, 0),
    ("H5 a comprehension target named escape", _r(
        "import markupsafe", "[markupsafe.Markup(escape(r)) for escape in (print,)]",
        module="from html import escape"), [], {NOT_FOUND_76: 1}, 0),
    # H6: an import inside a function is no import elsewhere
    ("H6 escape imported in another function only", _r(
        "import markupsafe", "return markupsafe.Markup(escape(r))",
        module="\n\ndef a():\n    from html import escape\n    return escape"), [], {NOT_FOUND_76: 1}, 0),
    # H7 (a): a class body's names are its own
    ("H7a a class body's name read at module level", _file(
        HEAD77 + "\n\nclass S:\n    CMD = {AI}\n\n\nos.system(CMD)\n"), [], {STORED_76: 1}, 0),
    ("H7a a class body's import read at module level", _file(
        HEAD77 + "\n\nclass S:\n    import subprocess as sp\n\n\nr = {AI}\nsp.run(r)\n"), [], {NOT_FOUND_76: 1}, 0),
    # H7 (b)'s other side
    ("H7b holds: a fixed default", _r("import os", 'def f(x=os.system("ls")):\n    return x'), [], {}, 0),
]


@pytest.mark.parametrize("name, text, ids, counted, checked", L77_COUNTED, ids=[c[0] for c in L77_COUNTED])
def test_l77_counts_what_is_not_followed(tmp_path, name, text, ids, counted, checked):
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert _ids(answers) == ids, (name, answers.places)
    assert {k: v for k, v in answers.block["stopped"].items() if v} == counted, (name, answers.block)
    assert answers.block["checked"] == checked, (name, answers.block)


def test_l77_h6_a_functions_own_import_as_is_no_module_level_import(tmp_path):
    """H6, E1: `import shared as HISTORY` inside a function leaves the module's own `HISTORY` a list it fills, so the
    module-level fill counts nothing (at 002c50e9: 1 under "handed to code it could not find")."""
    text = _file("from openai import OpenAI\n\nclient = OpenAI()\nHISTORY = []\nr = {AI}\nHISTORY.append(r)\n\n\n"
                 "def f():\n    import shared as HISTORY\n    return HISTORY\n")
    answers = _answers(_project(tmp_path, {"app.py": text, "shared.py": "HISTORY = []\n"}))
    assert answers.places == [] and not any(answers.block["stopped"].values()), answers.block


def test_l77_h6_holds_a_functions_own_from_import_of_a_project_function(tmp_path):
    """H6's other side, green at 002c50e9 too: `from helpers import clean` inside the function is followed one step
    into the project's `clean`."""
    app = _r("", "from helpers import clean\nclean(r)")
    helpers = "import os\n\n\ndef clean(x):\n    os.system(x)  # PLACE\n"
    answers = _answers(_project(tmp_path, {"app.py": app, "helpers.py": helpers}))
    where = {"file": "helpers.py", "line": _at(helpers, "# PLACE"), "function": "clean", "call_file": "app.py",
             "call_line": _at(app, "# CALL")}
    assert answers.places == [("OUT-001", where)], answers.places


def _ring(n: int, statement: bool) -> str:
    """H1 (b): a ring of `n` lambdas, each calling the next twice and the last calling the first, each adding its own
    argument, so the value form raises OUT-001."""
    body = "".join(f"l{k} = lambda x: l{(k + 1) % n}(x) + l{(k + 1) % n}(x) + x\n" for k in range(n))
    return _r("import os", body + ("l0(r)" if statement else "os.system(l0(r))  # PLACE"))


def _reads(monkeypatch) -> list:
    """Counts `_Run.state` calls from now on."""
    from foxy_audit.inspector import answers as follower
    reads = [0]
    state = follower._Run.state

    def counting(self, *args, **kwargs):
        reads[0] += 1
        return state(self, *args, **kwargs)

    monkeypatch.setattr(follower._Run, "state", counting)
    return reads


@pytest.mark.parametrize("statement", [False, True], ids=["value", "statement"])
def test_l77_h1_a_ring_of_lambdas_is_read_once_within_one_outermost_reading(tmp_path, monkeypatch, statement):
    """H1 (b)'s other side, green at 002c50e9 too: a reading that skipped a lambda under way is still remembered
    while that lambda's reading lasts, so a ring of lambdas each calling the next twice grows with its length (each
    lambda read once for each set of what its parameters hold within one outermost reading), not twice per link."""
    reads = _reads(monkeypatch)
    counts = {}
    for n in (8, 16):
        reads[0] = 0
        answers = _answers(_project(tmp_path, {"app.py": _ring(n, statement)}, name=f"p{n}"))
        counts[n] = reads[0]
        assert _ids(answers) == ([] if statement else ["OUT-001"]), (n, answers.places)
    assert counts[16] < 4 * counts[8], counts


@pytest.mark.parametrize("statement", [False, True], ids=["value", "statement"])
def test_l77_h1_a_ring_and_a_chain_of_16_are_followed_in_time(tmp_path, statement):
    """H1 (b)'s controls, green at 002c50e9 too: R12's chain of 16 lambdas in under 0.5 s and a ring of 16 in under
    2 s, on this thread's CPU (a loaded machine does not count against it)."""
    import time
    for name, text, limit in (("chain", _chain(16, statement), 0.5), ("ring", _ring(16, statement), 2.0)):
        root = _project(tmp_path, {"app.py": text}, name=name)
        started = time.thread_time()
        answers = _answers(root)
        took = time.thread_time() - started
        assert took < limit, (name, took)
        assert _ids(answers) == ([] if statement else ["OUT-001"]), (name, answers.places)


# ── 16 (cont.) · rows for the battery: each rule's code has a test to turn red (each red at 002c50e9 unless "holds") ──
#: (name, finding, text, function): the place is raised, nothing counted as checked.
L77B_REPORTED = [
    ("H1b a reading that took a remembered reading made in a cycle", "OUT-001", _r(
        "import os", "a = lambda x: c(x)\nd = lambda x: a(x)\nb = lambda x: a(x)\nc = lambda x: d(x) or b(x) or x\n"
        "print(c(r))\nos.system(b(r))  # PLACE"), "handle"),
    ("H1b a reading that used a reading made in a cycle of three", "OUT-001", _r(
        "import os", "a = lambda x: b(x)\nb = lambda x: c(x)\nc = lambda x: a(x) or x\nprint(c(r))\n"
        "os.system(a(r))  # PLACE"), "handle"),
    ("H1b a walk that took a remembered walk made in a cycle", "OUT-001", _r(
        "import os", "a = lambda x: b(1, x)\ne = lambda y: a(y)\nb = lambda p, q: (os.system(q), a(p), e(p))  # PLACE\n"
        "b(r, 1)\ne(r)"), "handle"),
    ("H5 a nested def of a name another function also defines", "OUT-001", _file(
        HEAD77 + "\n\ndef a():\n    def helper(c):\n        os.system(c)  # PLACE\n    r = {AI}  # CALL\n    helper(r)\n\n\n"
        "def b():\n    def helper(c):\n        print(c)\n"), "helper"),
    ("H6 holds: a function's own import of a reading function's name", "OUT-001", _file(
        HEAD77 + 'ALLOWED = ["ls", "pwd"]\nX = sorted(ALLOWED)\n\n\ndef g():\n    from mylib import sorted\n'
        "    return sorted\n\n\ndef handle():\n    r = {AI}  # CALL\n    if r in ALLOWED:\n        os.system(r)  # PLACE\n"),
     "handle"),
    ("H7a a module-level lambda named like a class body's name", "OUT-001", _file(
        HEAD77 + "run = lambda x: os.system(x)  # PLACE\n\n\nclass S:\n    run = None\n\n\nr = {AI}  # CALL\nrun(r)\n"), None),
    ("H7a holds: a class body calls its own lambda", "OUT-001", _file(
        HEAD77 + "\n\nclass S:\n    f = lambda x: os.system(x)  # PLACE\n    f({AI})  # CALL\n"), None),
    ("H7a holds: a comprehension's first iterable in a class body", "OUT-001", _file(
        HEAD77 + "\n\nclass S:\n    CMD = [{AI}]  # CALL\n    [os.system(c) for c in CMD]  # PLACE\n"), None),
    ("H7a holds: a class body reads a module-level name", "OUT-001", _file(
        HEAD77 + "CMD = {AI}  # CALL\n\n\nclass S:\n    os.system(CMD)  # PLACE\n"), None),
    ("H8a holds: a one-line if whose first part gives the name a new value", "OUT-001", _r(
        "import os", 'os.system(r := r.upper()) if r in ("ls", "pwd") else None  # PLACE'), "handle"),
    ("H8a holds: the else of a one-line if on a fixed list", "OUT-001", _r(
        "import os", 'None if r in ("ls", "pwd") else os.system(r)  # PLACE'), "handle"),
    ("H8a holds: a lambda's parameter is not the guarded name", "OUT-001", _r(
        "import os", 'x = r + "!"\nif r in ("ls", "pwd"):\n    g = lambda r=x: os.system(r)  # PLACE'), "handle"),
    ("H8a holds: a comprehension's target is not the guarded name", "OUT-001", _r(
        "import os", 'x = [r + "!"]\nif r in ("ls", "pwd"):\n    [os.system(r) for r in x]  # PLACE'), "handle"),
    ("H8a holds: a comprehension's target is not the guarded name, as a value", "OUT-001", _r(
        "import os", 'x = [r + "!"]\nif r in ("ls", "pwd"):\n    os.system([r for r in x][0])  # PLACE'), "handle"),
]


@pytest.mark.parametrize("name, finding, text, function", L77B_REPORTED, ids=[r[0] for r in L77B_REPORTED])
def test_l77_battery_reports_the_place(tmp_path, name, finding, text, function):
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [(finding, _where76(text, function))], (name, answers.places, answers.block)
    assert answers.block["checked"] == 0, (name, answers.block)


#: (name, text): the place is counted as checked, nothing raised.
L77B_KEPT = [
    ("H3a holds: a bare annotation of an imported check's name", _r(
        "import markupsafe\nfrom typing import Callable", "escape: Callable\nreturn markupsafe.Markup(escape(r))  # PLACE",
        module="from html import escape")),
    ("H3a a bare annotation inside a guard", _r(
        "import os", 'if r in ("ls", "pwd"):\n    r: str\n    os.system(r)  # PLACE')),
    ("H3a a bare module-level annotation named int", _r("import os", "os.system(int(r))  # PLACE", module="int: type")),
    ("H3a a bare annotation named like a reading function", _file(
        HEAD77 + 'ALLOWED = ["ls", "pwd"]\nX = sorted(ALLOWED)\n\n\ndef g():\n    sorted: object\n\n\ndef handle():\n'
        "    r = {AI}  # CALL\n    if r in ALLOWED:\n        os.system(r)  # PLACE\n")),
]


@pytest.mark.parametrize("name, text", L77B_KEPT, ids=[k[0] for k in L77B_KEPT])
def test_l77_battery_keeps_the_check(tmp_path, name, text):
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert answers.places == [] and answers.block["checked"] == 1, (name, answers.places, answers.block)


#: (name, text, the findings raised, the reasons counted and how often (every other reason 0), checked).
L77B_COUNTED = [
    ("H3a a bare annotation of an imported name filled at module level", _file(
        "from shared import HISTORY\nfrom openai import OpenAI\n\nclient = OpenAI()\nHISTORY: list\nr = {AI}\n"
        "HISTORY.append(r)\n"), [], {STORED_76: 1}, 0),
    ("H3a a bare annotation in a function that reads a module-level answer", _file(
        "from openai import OpenAI\n\nclient = OpenAI()\nr = {AI}\nCMD = r\n\n\ndef f():\n    CMD: str\n    return CMD\n"),
     [], {STORED_76: 1}, 0),
    ("H3a a bare annotation of a table written out", _r(
        "", 'table: dict\ntable = {"a": "ls"}\ntable.get(r)'), [], {}, 0),
    ("H4 os.environ's key in a tuple target", _r("import os", 'os.environ[r], n = "x", 1'), ["OUT-015"], {}, 0),
    ("H5 a name the function imports and sets", _r(
        "import markupsafe", "from html import escape\nescape = lambda s: s\nreturn markupsafe.Markup(escape(r))"),
     ["OUT-005"], {NOT_FOUND_76: 1}, 0),
    ("H5 a comprehension target named escape, as a value", _r(
        "import markupsafe", 'return markupsafe.Markup("".join([escape(r) for escape in (print,)]))',
        module="from html import escape"), [], {NOT_FOUND_76: 1}, 0),
    ("H5 a local named str", _r("import os", "str = object\ncmd = str.strip(r)\nos.system(cmd)"), [], {NOT_FOUND_76: 1}, 0),
    ("H5 a local named list", _r(
        "import os", "list = object\nresults = []\nlist.append(results, r)\nfor c in results:\n    os.system(c)"),
     [], {}, 0),
    ("H6 holds: a function's own import of a library, a method named like a carrier", _r(
        "", "import mylib\nmylib.get(r)"), [], {OUTSIDE_76: 1}, 0),
    ("H7a a class body's name like a module import", _file(
        "from shared import HISTORY\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\nclass S:\n    HISTORY = []\n\n\n"
        "r = {AI}\nHISTORY.append(r)\n"), [], {STORED_76: 1}, 0),
    ("H7a a class body's global is not the function's", _r(
        "import os", "class S:\n    global CMD\n    CMD = 1\nCMD = r\nos.system(CMD)"), ["OUT-001"], {}, 0),
    ("H7a a class body's name like a table written out", _r(
        "", 'table = {"a": "ls"}\n\nclass K:\n    table = make()\ntable.get(r)'), [], {}, 0),
    ("H7a a lambda in a class body does not see the class's names", _file(
        HEAD77 + "\n\nclass S:\n    CMD = {AI}\n    f = lambda: CMD\n    os.system(f())\n"), [], {STORED_76: 1}, 0),
    ("H7a a method does not see its class body's import", _file(
        HEAD77 + "\n\nclass S:\n    import subprocess as sp\n\n    def m(self):\n        r = {AI}\n        sp.run(r)\n"),
     [], {NOT_FOUND_76: 1}, 0),
]


@pytest.mark.parametrize("name, text, ids, counted, checked", L77B_COUNTED, ids=[c[0] for c in L77B_COUNTED])
def test_l77_battery_counts_what_is_not_followed(tmp_path, name, text, ids, counted, checked):
    files = {"app.py": text, "shared.py": "HISTORY = []\n"}
    answers = _answers(_project(tmp_path, files))
    assert _ids(answers) == ids, (name, answers.places)
    assert {k: v for k, v in answers.block["stopped"].items() if v} == counted, (name, answers.block)
    assert answers.block["checked"] == checked, (name, answers.block)


# ── 17 · L77 rework 1 (F7 Amendment 12, R1 to R3 and R7): each red at cf2cee67 unless it says it holds ───────────────
DECO17 = "\n\ndef deco(v):\n    return lambda fn: fn"

#: (name, text, the findings raised, the reasons counted and how often (every other reason 0), checked).
L77R_COUNTED = [
    # R1: a class body's read of a name it also sets holds the class's own binding and what the name holds around it
    ("R1 V1 a class body's r = r, module level", _file(
        HEAD77 + "r = {AI}\n\n\nclass Holder:\n    r = r\n    os.system(r)\n"), ["OUT-001"], {STORED_76: 1}, 0),
    ("R1 V1b a class body's r = r, in a function", _r(
        "import os", "class Holder:\n    r = r\n    os.system(r)"), ["OUT-001"], {STORED_76: 1}, 0),
    ("R1 holds: a class body's s = r, module level", _file(
        HEAD77 + "r = {AI}\n\n\nclass Holder:\n    s = r\n    os.system(s)\n"), ["OUT-001"], {STORED_76: 1}, 0),
    ("R1 holds: a class body's s = r, in a function", _r(
        "import os", "class Holder:\n    s = r\n    os.system(s)"), ["OUT-001"], {STORED_76: 1}, 0),
    ("R1 V1c a class body's r = r, read after: OUT-001 as at cf2cee67, 1 stored as at 002c50e9", _file(
        HEAD77 + "r = {AI}\n\n\nclass Holder:\n    r = r\n\n\nos.system(r)\n"), ["OUT-001"], {STORED_76: 1}, 0),
    # R2: a class body's global and nonlocal names are not the class's own
    ("R2 V2 a class body's global", _file(
        HEAD77 + "r = {AI}\n\n\nclass Holder:\n    global cmd\n    cmd = r\n\n\nos.system(cmd)\n"),
     ["OUT-001"], {STORED_76: 1}, 0),
    ("R2 V2b a class body's nonlocal", _r(
        "import os", "cmd = 'ls'\nclass C:\n    nonlocal cmd\n    cmd = r\nos.system(cmd)"), ["OUT-001"], {STORED_76: 1}, 0),
    ("R2 holds: a module-level name", _file(HEAD77 + "r = {AI}\ncmd = r\nos.system(cmd)\n"), ["OUT-001"], {}, 0),
    ("R2 a class body's global rebinding a module-level lambda", _file(
        HEAD77 + "run = lambda x: os.system(x)\n\n\nclass S:\n    global run\n    run = print\n\n\nr = {AI}\nrun(r)\n"),
     [], {NOT_FOUND_76: 1}, 0),
    ("R2 a class body's nonlocal rebinding a function's lambda", _r(
        "import os", "run = lambda x: os.system(x)\nclass S:\n    nonlocal run\n    run = print\nrun(r)"),
     [], {NOT_FOUND_76: 1}, 0),
    # R3: a nested nonlocal rebinds the scope's name only when no function between them binds it otherwise
    ("R3 V4 a deeper function's nonlocal of a middle function's name", _r(
        "import os", "run = lambda x: os.system(x)\n\ndef inner():\n    run = None\n\n    def deeper():\n"
        "        nonlocal run\n        run = print\nrun(r)"), ["OUT-001"], {}, 0),
    ("R3 holds: the middle function's own nonlocal reaches the scope", _r(
        "import os", "run = lambda x: os.system(x)\n\ndef inner():\n    nonlocal run\n    run = None\n\n"
        "    def deeper():\n        nonlocal run\n        run = print\nrun(r)"), [], {NOT_FOUND_76: 1}, 0),
    ("R3 a class body's nonlocal of a middle function's name", _r(
        "import os", "run = lambda x: os.system(x)\n\ndef inner():\n    run = None\n\n    class S:\n"
        "        nonlocal run\n        run = print\nrun(r)"), ["OUT-001"], {}, 0),
    ("R3 holds: a deeper nonlocal through a middle function's own nonlocal", _r(
        "import os", "run = lambda x: os.system(x)\n\ndef inner():\n    nonlocal run\n    print(run)\n\n"
        "    def deeper():\n        nonlocal run\n        run = print\nrun(r)"), [], {NOT_FOUND_76: 1}, 0),
    # R7: a := in a definition's header binds where the definition stands
    ("R7 V7 a := in a function's decorator", _r(
        "import os", "@deco(c := r)\ndef g():\n    pass\nos.system(c)", module=DECO17), ["OUT-001"], {}, 0),
    ("R7 holds: a := in a call", _r("import os", "print(c := r)\nos.system(c)"), ["OUT-001"], {}, 0),
    ("R7 a := in a function's default", _r(
        "import os", "def g(x=(c := r)):\n    pass\nos.system(c)"), ["OUT-001"], {}, 0),
    ("R7 a := in a function's keyword-only default", _r(
        "import os", "def g(*, x=(c := r)):\n    pass\nos.system(c)"), ["OUT-001"], {}, 0),
    ("R7 a := in a module-level function's default", _file(
        HEAD77 + "r = {AI}\n\n\ndef g(x=(c := r)):\n    pass\n\n\nos.system(c)\n"), ["OUT-001"], {}, 0),
    ("R7 holds: a := in a class's base", _r(
        "import os", "class K(dict if (c := r) else dict):\n    pass\nos.system(c)"), ["OUT-001"], {}, 0),
    ("R7 a := in a nested def's default ends a guard", _r(
        "import os", 'if r in ("ls", "pwd"):\n    def g(x=(r := r.upper())):\n        pass\n    os.system(r)'),
     ["OUT-001"], {}, 0),
    ("R7 a := in a nested class's base ends a guard", _r(
        "import os", 'if r in ("ls", "pwd"):\n    class K(dict if (r := r.upper()) else dict):\n        pass\n'
        "    os.system(r)"), ["OUT-001"], {}, 0),
    ("R7 a := in a nested def's default binds a name like an import", _r(
        "import markupsafe", "def g(x=(escape := lambda s: s)):\n    pass\nreturn markupsafe.Markup(escape(r))",
        module="from html import escape"), ["OUT-005"], {}, 0),
    ("R7 a := in a module-level def's default unfixes a list", _file(
        HEAD77 + 'ALLOWED = ("ls", "pwd")\n\n\ndef f(x=(ALLOWED := make())):\n    pass\n\n\ndef handle():\n'
        "    r = {AI}\n    if r in ALLOWED:\n        os.system(r)\n"), ["OUT-001"], {}, 0),
    ("R7 a := in a nested def's default binds the function's name", _file(
        "from openai import OpenAI\n\nclient = OpenAI()\nr = {AI}\nCMD = r\n\n\ndef f():\n"
        "    def g(x=(CMD := 1)):\n        pass\n    return CMD\n"), [], {}, 0),
]


@pytest.mark.parametrize("name, text, ids, counted, checked", L77R_COUNTED, ids=[c[0] for c in L77R_COUNTED])
def test_l77_rework_1_counts_what_is_not_followed(tmp_path, name, text, ids, counted, checked):
    answers = _answers(_project(tmp_path, {"app.py": text}))
    assert _ids(answers) == ids, (name, answers.places)
    assert {k: v for k, v in answers.block["stopped"].items() if v} == counted, (name, answers.block)
    assert answers.block["checked"] == checked, (name, answers.block)
