"""L81 · `foxy inspect` follows text from outside the app, and secrets from its settings, to the prompts of its AI calls.

foxy-extras plans/features-2027/f7-answer-safety.md, section 10 with Amendment 33 (the Step 0 report's answers):
  * N1, the sources: each name of the eleven kinds (web, email, file, search, another AI, tool result, database, chat,
    cloud or queue, speech or picture, file named at run time), reaching a prompt, raises INP-001 with the place keys
    `file`, `line`, `function`, `source_file`, `source_line`, `source` (a kind word, never a name or text); what is not
    a source (the user's own request, a bot's incoming message (Q5), a file named in the code, the dropped names (Q8));
  * N2, the secrets: a setting by its name (the word rule, Q9, and MAIN's cut), a secrets store, a credential file,
    text shaped like a key: each INP-003;
  * N3, the places: each shape's prompt arguments, its instructions (INP-002) and a call that can run tools (INP-002);
    a system or developer message's mark, the chain a LangChain call is made on, `GenerativeModel(system_instruction=)`
    and the `history` arguments; `config` read only when written out at the call; tool schemas, `previous_response_id`
    and `conversation` are no prompt text;
  * Q1, a method on a source holds it, but the reading methods of `_READS`; a number made from it clears it, an escape
    does not; Q2, a source after the prompt in its own function, no loop around both, does not reach it; an AI call's
    own answer at its own prompt is no place; Q3, another AI's answer counts only written into text or a user, system,
    developer or tool message; Q4, a tool's result in a call that can run tools is INP-002;
  * D2's steps as the answer follower takes them, the stops counted by reason; `# foxy: checked`;
  * the report's `inputs` block, the page's section "What goes into the AI", the terminal line and `--last`, exactly;
    Q10, `answer_paths` unchanged; the three findings' words, rows and modes, and OWASP's year in every number a
    customer reads (33.2);
  * content-blind: no project text, no setting's name, reaches the report, the page or the terminal; the project is
    never imported.

Most tests read the follower's result off the scan (`scan(root).inputs`, None before L81); the report, the page and the
terminal go through `foxy inspect` itself, with `--no-security` so Bandit never starts. Every key, token and password
here is made up, and built at run time, so no literal in this file has a secret's shape.

Tests first at 17bae2e2: 470 of 559 cases red at 816f5116 (with test_inspector_answers.py's OWASP test and
test_stated_figures.py), each for its own reason (no place, no block, no section, no line, no _LLM01, the old OWASP
words, the sweep at 131 against the pin 132); the rest hold a rule's other side and are green there by design.
dcf50850 added each rule's failure set the mutants needed (Q3's ways of writing an answer, a local name bound to text,
a key file named through os.path.join, tools=None, atext_completion's model, the order test with the source after the
prompt).

THE FALSIFICATION RECORD (2026-11-28, at dcf50850; the harness, the mutants and the log in foxy-extras
evidence/l81/falsify, run in the detached LF worktree wt-l81-fz). 108 mutants, each alone, its scope's files run whole
(this file; with test_inspector_answers.py for H1 to H4, W05 and W06; tests/sale_page/test_l81_inputs_docs.py for D1 to
D6), each required to turn its designed tests red, the file restored by bytes after; every baseline green (556, 1588,
1588, 11 cases). All 108 killed: 81 by exactly their designed tests, the other 27 (the broader ones, such as a whole
table dropped, no inputs block, a builtin's name never looked up) by those and more, each listed in
results-dcf50850.json.
  * Q1a a method on a source holds nothing, Q1b _READS give text, Q1c another AI's answer carried through methods,
    Q1d a method on a source counted as handed on; C1 a number raised, C2 an escape taken as a check.
  * O1 a source after the prompt reaches it, O2 one loop around both not read, O3 a source inside a long call read
    as after it, O4 order read one step back; A1 an AI call's own answer a place at its own prompt.
  * Q3a the assistant's turn counted, Q3b a list and Q3c a fill not marked, Q3d +, Q3e format and join, Q3f an
    f-string, Q3g %, Q3h a user, tool or human message, Q3i a function_call_output item, each not written.
  * T1 a call that can run tools, T2 a system or developer message's mark, T3 the instructions arguments, each not
    read; F1 a secret raising INP-001; N3a to N3i the LangChain chain, bind_tools, Google's places, a config written
    at the call, a message's contents, chat's prediction, litellm's positional, atext_completion's model, tools=None.
  * S01 to S37 each source rule dropped or widened (requests and httpx, the loaders, the methods by import,
    LangChain's search, a client's HTTP methods, Gmail, exchangelib, chromadb's get, SQLAlchemy, Django, redis,
    S3's Object, a blob's open, speech_recognition, AWS's store and SSM's decryption, vault's read, a tool message,
    its written-out content and its class, FastAPI's UploadFile, a secret's shape, a file opened for writing, a
    credential file, a name bound to text, pandas' readers, flask's files, django's FILES, selenium, a pydantic
    field, django's settings, os.environ's items, the settings calls, a name passed by, OpenAI's transcriptions and
    vector store search).
  * W1 to W6 the word rule: the last part's, the first part's and PUBLIC's cuts, Q9's endings, DATABASE_URL, the
    case split.
  * K1 to K8 the block (pairs for lines, no check, no mark), the terminal (another AI as a source, the line before
    answers, the singular), --last (a place with no call, a block without the kinds); P1 to P7 the page (a kind's
    words, the section's place, the evidence list's sentence and INP in it, no AI call, twenty places, a function at
    module level); R1 no INP raised, R2 no block; W01, W02, W05, W06 the OWASP words without the year, W07 INP-003's
    rows.
  * H1 and H2 a step making the answer follower's run, H3 a builtin's bare name never looked up, H4 one step back
    indexing one file only (answers.py's hooks, with its own file).

REWORK 1 (F7 Amendment 34, R1 to R8; section 13 here). The tests first at d1439848: 24 of 33 cases red at f6f954d6,
each for its own reason (no place; INP-001 where INP-002 is due; a place in the assistant's turn; a file named at run
time where a credential file is; a module table kept), with Step 8's sentence in
tests/sale_page/test_l81_inputs_docs.py; the other 9 controls, green there by design. Designing the mutants added
five (6aab5bc3, 9fd86067, 4c038b0d): three red at f6f954d6 (a credential file beside the code read with read_text;
the same field on another class's object; a text item beside a model turn) and two controls green there (a
ModelContent whose part is no list; a checked text item).
A first run at 9fd86067 found R1's ModelContent control reading nothing (one parenthesis too many: its file did not
parse; _two now compiles what it builds, and every other fixture in this file compiles) and R1h's mark with no test.

THE REWORK 1 FALSIFICATION RECORD (2026-11-28, at 4c038b0d; foxy-extras evidence/l81/rework1/falsify, the detached LF
worktree wt-l81-fz3). 36 mutants, each alone, the file restored by bytes, the baselines green (594 and 11 cases): 35
killed, each by exactly its designed tests; R6c (tools=None in GenerativeModel) equivalent, as reported: that place's
only prompt argument is its instructions, INP-002 either way, so no result can show it.
  * R1a to R1i: UserContent, ModelContent, Content's and ChatMessage's role, the assistant's own mark, the tuple-only
    exception, the user's turn for generate_content and for send_message, a text item not put into it, a checked one
    put into it.
  * R2a, R2b: the instructions read with the messages for Q3's skip; an answer in them skipped. R3a: a text block
    marked written in, whatever its message.
  * R4a to R4k: f6f954d6's order; the home and working folders; HOME and USERPROFILE; Path.home() and Path.cwd() as
    folders and as paths; / and .parent on a path; token.json and .env; credentials.json; client_secret*.json; another
    file from the home folder read as written out.
  * R5a to R5c: a ** argument not read, read as the instructions, taken as running tools. R6a, R6b: tools=None in a
    GenerateContentConfig, in a config dict. R7a: the module tables kept after scan().
  * R8a to R8e: a field on any object; an object made at the read or bound here; one imported; any class's object;
    an imported name whatever its module binds it to. R8f (in the sale page file): Step 8's sentence without the new
    words.

REWORK 2 (F7 Amendment 35, N1 to N9; section 14 here). The tests first at 893ce7a5 and e27be58e: 39 cases red at
fe221d83, each for its own reason (35 new in section 14; R1's LangChain list, whose text N1 makes the user's turn;
AGENTSCOUT_WEBHOOK_URL and MODEL_MAX_TOKENS, which N6 makes no secret and a secret; Step 8's sentence), 17 controls
green there. With the build (a975317e), decouple.config's row reads WEBHOOK_SECRET (N6 drops a name ending URL) and
three source rows build their receiver in the file (playwright's content, sqlalchemy's fetchall, discord's history:
N4); each green at fe221d83 too. 7107c8c5 added two for the falsification: an async playwright page's content (green
at fe221d83 by design; it found comes_from spending its depth on each await, call and attribute, fixed there) and the
settings object another module binds from its own factory (red at fe221d83).

THE REWORK 2 FALSIFICATION RECORD (2026-11-28, at 7107c8c5; foxy-extras evidence/l81/rework2/falsify, the detached LF
worktree wt-l81-fz4). 45 mutants, each alone, the file restored by bytes, the baselines green (648 and 11 cases): all
killed, 40 by exactly their designed tests, 5 by those and more (N3d any chats.create making tools; N4c, N4e, N4f a
receiver's call, name or object not followed; N5e another module's object read in this one), each listed in
results-7107c8c5.json.
  * N1a to N1i: text read from an answer not marked; a Gemini candidate's content read as text; content not read as
    text; a written assistant role leaving the text within the user's; fe221d83's rule; the put text read as the
    assistant's at Gemini and LangChain, or as the user's everywhere; a LangChain call's not the user's; a fill's text
    the assistant's.
  * N2a to N2e: += on a list no fill; += on any name a fill; a list display, list() or a fill's target no list.
  * N3a to N3f: GenerativeModel(tools=...) or chats.create(config=...) making no tools; tools=None or any chats.create
    making tools; a call made on such a model not read; the names bound to one not kept.
  * N4a to N4g: fe221d83's rule; search not shared; a call's function, an awaited value, a name's bindings or an
    attribute's object not followed; any imported name read as the library's.
  * N5a to N5e: no factory read; a factory read by any of its returns; a factory in the module or an imported one not
    read; another module's object read in this one.
  * N6a to N6e: PWD a secret; the six new last parts kept; URL kept; DATABASE_URL cut too; no plurals.
  * N7a: a credential file only when its whole name is written out. N8a to N8e: the other ways of binding not read;
    an import, a for target, a with target or a := target not read. N9a, N9b (in the sale page file): login back in
    Step 8's sentence; the plural's words cut.

L82 (F7 Amendment 37, F1 to F7, #788 to #794; section 15 here), built on the PC and finished on the laptop (Amendment
38). The tests first at 0891eba7: 45 cases red at dafd2ef3, each for its own reason, 17 controls green there;
d5b846ef three of L81's word-rule rows; the build (834a328d) added ten for its failure sets (five red at dafd2ef3,
five controls) and 126d0786 one control. Amendment 38 narrowed F1 (a name holding WEBHOOK is a secret when its last
part is URL; the other last-part cuts still apply): its tests first at 1ffbf761, 4 red at 126d0786 (WEBHOOK_PORT in
both tables, TELEGRAM_WEBHOOK_PATH, GITHUB_WEBHOOK_ID: each a secret there), the two URLs green there; L81's
WEBHOOK_PORT row is back as it was, and TELEGRAM_WEBHOOK_PATH moved from F1_NAMES to that test, as no secret.
7015b61f added two cases the mutants needed (MAX_WEBHOOK_URL no secret, green at dafd2ef3 and 126d0786 by design; a
keyword-only default written out, red at dafd2ef3) and 0eafdecc a third (MAX_WEBHOOK_TOKEN_URL no secret, green there
by design). This file at 7015b61f against dafd2ef3's code: 54 red, each an L82 case for its rule; against 126d0786's:
the narrowing's 4 (foxy-extras evidence/l82/reds).

THE L82 FALSIFICATION RECORD (2026-11-30, on the laptop; foxy-extras evidence/l82/falsify, the detached LF worktree
wt-l82-fz). 67 mutants, designed again from the build's diff (the PC's 54, two of them run and killed, stayed in its
scratchpad), each alone, its scope's files run whole (this file; with test_inspector_answers.py for F2y), the file
restored by bytes. The first run at 7015b61f (baselines green, 727 and 1759 cases): 65 killed. F1j survived: a WEBHOOK
right after a count lifting the URL cut changes nothing while the last check still cuts that WEBHOOK, so
MAX_WEBHOOK_URL could not show it; 0eafdecc added MAX_WEBHOOK_TOKEN_URL. F2y's designed set named
test_f2_mains_probe_a_file_the_caller_writes_out_raises_nothing, wrongly: the step back reads the same index, so with
it empty no place reaches that prompt either way (21 others failed, the step back's tests among them); its set is now
test_f2_the_file_named_at_run_time_is_the_callers_at_that_call and the step back's own test. The second run at
0eafdecc (baselines green, 728 and 1760 cases): both killed. All 67 killed, 50 by exactly their designed tests, 17 by
those and more (F1a, F1b, F1g also by MAX_WEBHOOK_URL; F2b, F2d, F2j, F2p, F2q, F2r, F2t, F2u, F2x, F2y, F3f, F3h,
F4f, F7i, the broader ones), each listed in results-7015b61f.json and results-F1j-F2y.json.
  * F1a to F1k: the part after a count not cut; MAX, MIN, NUM, COUNT, TOTAL each not a count; the count itself cut;
    the last check reading every part; WEBHOOK not lifting the URL cut (dafd2ef3's rule); a WEBHOOK right after a
    count lifting it; WEBHOOK a secret before the last-part cuts (126d0786's order).
  * F2a to F2y: a reader's or open's file a caller names not judged at the call; a function calling itself judged; a
    function never called naming nothing; a name from a parameter and elsewhere, or a parameter bound again, judged
    at the calls; a keyword-only parameter not one a call names; ** beside a default; self not skipped; a keyword
    argument, a default or a keyword-only default not read; a default read in the caller's file, an argument in the
    helper's; a credential file a caller names not read, or any name one; every argument read as written out; the
    file named at the open's line or in the helper's file; no deferred source followed; a parameter read as written
    out while any call is judged; Q2's order at the caller's line; one step back to every call; a deferred source run
    as named at the open; the shared call index empty (answers.py).
  * F3a to F3i: a function's binding read file-wide (dafd2ef3's rule); a class body's name read as the module's;
    global and nonlocal not followed; the functions around not read; a name bound from a tool model not followed; an
    attribute's binding not kept; a LangChain or a Google call on a tool model not read.
  * F4a to F4f: a name not read through its values (dafd2ef3's rule); an f-string's last name not read; a name's
    first value read whatever it names; a parameter read through the module's name; only the module's names read;
    one step only.
  * F5a to F5d: no role for an item assigned in (dafd2ef3's rule); the assistant's role keeping the put mark; a
    checked value taking the role; the role read as for outside text. F6a to F6c: a checked value put into a list
    the assistant's turn (dafd2ef3's rule); the read under its own get_secret_value() seeded apart, or no such call
    read. F7a to F7i: the ids carrying text (dafd2ef3's rule); an id as an item, or as an attribute, not cleared; any
    source's ids cleared; call_id, id, tool_call_id, response_id each carrying text; the answer's text read as an id.

L82 REWORK 1 (F7 Amendment 39, T1 to T6, MAIN's gate review at 643c6c47; section 16 here). The tests first at bc9d4d26:
31 cases red at 643c6c47, each for its own reason (T1 no place, T2 the id cleared, T3 a credential file, T4 INP-001,
T5 and T6 the word rule), 10 controls green there; with them MAX_RETRIES_API_KEY is no secret (T5: every part after a
count says nothing) and the self-call test's method is load_prompt (T1: a method named read falls back, its own read()
loading the name). The build at 5dd704d9. 8412ebcb added six cases the mutants needed: three red at 643c6c47 (what
another call returns read at once, what an awaited call returns, a name the function binds by = and by for) and three
controls green there by design (the id of an awaited answer read at once, an attribute of the helper's name bound and not
read, TOKEN_MAX_WEBHOOKS_URL). This file at 8412ebcb against 643c6c47's code: 34 red (foxy-extras evidence/l82/rework1).

THE L82 REWORK 1 FALSIFICATION RECORD (2026-11-30, on the laptop; foxy-extras evidence/l82/rework1/falsify, the detached
LF worktree wt-l82-fz at 8412ebcb, this file run whole, each pytest at BelowNormal, the file restored by bytes). 32
mutants designed from the build's diff over 643c6c47, each alone; baseline green (773 cases). All 32 killed, 27 by
exactly their designed tests, 5 by those and more (T1c, T1e and T1g by F2's tests too; T2j by T2's controls; T5d, a
rule reading no part before a count, by 35 tests reading secrets), each listed in results-8412ebcb.json.
  * T1a to T1h: no check that the calls are every use (643c6c47's rule); a function not fully called naming nothing;
    no judged source followed; an attribute's load, or a bare name's, not counted; a name bound counted as a use; each
    file's loads counted on their own; the fallback a credential file.
  * T2a to T2j: every id cleared (643c6c47's rule); a display, or what another call returns, not the project's; the
    followed call's own answer the project's; a call at the root clearing whatever call it is, or never; a name at
    the root clearing whatever it is bound to; an await not passed through at the root, or in a binding; an item not
    read through to the root.
  * T3a to T3c: a name bound another way read through its constant (643c6c47's rule); only the function's own other
    bindings read; the constant read before them. T4a to T4e: no default read (643c6c47's rule); a keyword-only, or a
    positional, default not read; defaults matched from the first parameter; the default binding the module's name.
  * T5a to T5d: only the part right after a count cut (643c6c47's rule); a count as the last part not cut; a count
    found inside a part; the parts before the first count cut instead. T6a, T6b: WEBHOOKS not lifting the URL cut
    (643c6c47's rule); a webhook part after a count lifting it.

L82 REWORK 2 (F7 Amendment 40, T7 to T9, MAIN's gate at 1f7b281f; section 17 here). The tests first at a04b138a: 28
cases red at 1f7b281f, each for its own reason (T7 and T8 no place: a decorated helper, or one imported under another
name or named by a string, judged there by its one call; T9 INP-001 where the id is traced to the answer through next,
list, a comprehension and their kin, and no place where it is read from a list the project built or a module's name),
14 controls green there. The build at 2b147a87; 5ee09bd3 dropped the checks no test could reach, found designing the
mutants. 6fac0def added the cases the mutants needed: ten red at 1f7b281f (a name bound to the answer and also by with,
+=, a tuple target, an import, except, a class, a def, global, a match capture or a match's rest) and five controls
green there (a name bound to a part of itself, an annotation with no value, the module's own code, next with a default
not written out, a comprehension of another name over the answer). This file at 6fac0def against 1f7b281f's code: 38
red (foxy-extras evidence/l82/rework2).

THE L82 REWORK 2 FALSIFICATION RECORD (2026-11-30, on the laptop; foxy-extras evidence/l82/rework2/falsify, the detached
LF worktree wt-l82-fz at 6fac0def, this file run whole, each pytest at BelowNormal, the file restored by bytes). 41
mutants designed from the code's diff over 1f7b281f, each alone; baseline green (830 cases). All 41 killed, each by
exactly its designed tests, each listed in results-6fac0def.json.
  * T7a to T7g: no decorator read (1f7b281f's rule); one caching decorator enough; staticmethod and classmethod, or
    functools.cache, handing the function on; a bare lru_cache read by its name alone; functools read under any name;
    a called decorator not read through its call.
  * T8a to T8f: no import counted; an import under its own name counted too; the other name counted, not the
    function's; no string counted; a string's first dotted part, or the whole string, counted.
  * T9a to T9zb: no await, or no item, walked; no comprehension the answer, one of any name the answer, or none over
    enumerate; the followed call not the answer; next and its kin not read; next's default read whatever it is, or
    next with a default not read; filter not read, or its first argument read; no enumerate; a name being read not the
    answer; a name bound nowhere the answer; a binding another way read as the answer; no parameter the answer; a
    module's code read for parameters; =, an annotated = and :=, or for and comprehension targets read as no binding;
    a name target, an import, global, except, a match capture, a class, a match's rest or a def binding the name
    another way not marked; an annotation with no value marked; every id clearing (F7 at 643c6c47).

L82 REWORK 3 (F7 Amendment 42, T10 to T12, the owner's third round from MAIN's gate at 4e8a7502; section 18 here). The
tests first at ac4b75a1: 7 cases red at 4e8a7502, each for its own reason (T10: MAIN's 22-name chain and a 40-name one
past a bound of three reads of the answer for each binding of the scope, each name's bindings read again for each read
of it; T11: the prompt's last part and a key-shaped value counted as names; T12: MAIN's agent loop and three shapes of a
name rebound to a second AI call, INP-001 or INP-002 there), 2 controls green there. The build at d44d1468. da521826
added the cases the mutants needed: the bound stops the scan, so a loop that never ends is caught too; one case red at
4e8a7502 by the bound (40 names, an id read from each) and one control green there (two names bound from each other in
a loop, both dropping). This file at da521826 against 4e8a7502's code: 8 red (foxy-extras evidence/l82/rework3).

THE L82 REWORK 3 FALSIFICATION RECORD (2026-12-02, on the laptop; foxy-extras evidence/l82/rework3/falsify, the detached
LF worktree wt-l82-fz at da521826, this file run whole, each pytest at BelowNormal with a 600 s limit, the file restored
by bytes). 17 mutants designed from the code's diff over 4e8a7502, each alone; baseline green (841 cases). All 17
killed, 16 by exactly their designed tests, T10a by its designed test and one more (the loop test, whose id is read
several times, each working the names out again past the bound), each listed in results-da521826.json.
  * T10a to T10l: the names worked out again for each id read (no memo); a name that drops judging no name that read it
    again, or no name read recorded; a name that has dropped judged again (a loop that never ends); no name starting as
    the answer; no name judged; a name bound nowhere the answer; a binding another way read as the answer; no parameter
    the answer; a for or comprehension target judged as =; a comprehension's iterable, or next and its kin, read with
    no name held.
  * T11a, T11b: every string's last dotted part counted (4e8a7502's rule); the whole string required to be a name.
  * T12a to T12c: the followed call only (4e8a7502's rule); any call's value the answer; no AI call's answer the
    answer.

L83 (F7 section 12 with Amendment 45, U1 to U8, #794 and #801 to #804; section 19 here). The first step at b81d8ead
(foxy-extras evidence/l83/step0) found that no input reaches a RecursionError in F2's judging (written and name_text
stop at depth 8), so U5's test forces one; Amendment 45 narrowed U3 (b) (a parameter the run did not enter through
counts as the answer), so u7i, whose other branch is such a parameter, raises nothing. The tests first at 5102a0f3: 96
cases red at b81d8ead, each for its own reason (U1: INP-001 where a helper returns the AI call; U2: no place for an id
under the 13 fields the model writes, as attributes and items; U3: no place for a name the scope writes into, 18 ways,
or for a parameter given the answer's parsed text; U4: no place, or INP-001, by the name read in the caller's def body
and then the module's, class bodies counted; U5: one place at a caller, or none; U6: no place for a builtin's name the
project binds, and a helper judged under the project's own staticmethod, classmethod or functools; U7: INP-001 for a
comprehension's reused name, a conditional, and/or, unpacking, u7i and the class bodies' names; U8, in
test_delivery_health.py: no error printed when the first attempt is held back 2 s), 23 controls green there. The
build at 8707fdc8; 7065719f dropped what no result can show, found designing the mutants (name_text's own-parameter
check through the resolver, reached only after written_given has resolved the target; whether a comprehension's if
sees its own generator's target). 953cd5ae added the cases the falsification needed: six red at b81d8ead (an id two
steps under a model-written field; an argument after a * one; a for target only a class body binds; a name after a
starred one; the latest of two generators binding a name; a lambda's parameter named like the answer), one control
green there (a later generator's iterable reading an earlier one's target, under T10's bound), and the drain tests
count their attempts; a052ce15 the falsification's first run's two: a class body's = beside the module's own (red at
b81d8ead) and the agent loop's id sent to a call of its own (green there). This file at a052ce15 against b81d8ead's
code: 102 red, every one of section 19 (foxy-extras evidence/l83/reds).

THE L83 FALSIFICATION RECORD (2026-12-02, on the laptop; foxy-extras evidence/l83/falsify, the detached LF worktree
wt-l83-fz, this file run whole (test_delivery_health.py for U8a and U8b), each pytest at BelowNormal with a 600 s
limit, the file restored by bytes). 80 mutants designed from the diff over b81d8ead, each alone. The first run at
953cd5ae (baselines green, 966 and 65 cases), 04:15 to 04:39: 77 killed, 75 by exactly their designed tests, U3q and
U3v by those and U3B (it reads a parameter given the answer too; the design missed it). U3o and U3p survived:
Amendment 45's agent loop sends its id back into the very call that rebinds the name, whose own answer at its own
prompt is never a place; U4j survived: the resolver reads a module's name only where the module binds it, so a class
body's = alone never reaches assigned. a052ce15 added the two cases. The second run at a052ce15 (baseline green, 967
cases): U3o, U3p, U3q, U3v and U4j killed, each by exactly its designed tests (U3B added to U3o's, U3q's and U3v's,
U4j's moved to the new case's test). All 80 killed (results-953cd5ae.json, results-U3o-U3p-U3q-U3v-U4j.json).
  * U1a, U1b: the scan's AI calls only (b81d8ead's rule); the run's own source only (4e8a7502's rule).
  * U2a to U2p: a field read as an attribute, or as an item, not checked; the field checked at the first step only;
    each of the 13 fields not one the model writes.
  * U3a to U3m: no name written into (b81d8ead's rule); no item, slice or attribute stored to or deleted; del not read;
    no method that adds content read; setattr not read; only the name itself, at no depth; each of the 7 methods not
    one that adds content.
  * U3n to U3w: every parameter the answer (b81d8ead's rule); none; a parameter the run did not enter through not the
    answer (section 12 before Amendment 45); one the call gave the answer not; any argument given the answer, T9's test
    not read; a keyword argument not read; a method's self not skipped; the arguments after a * one read in place; the
    parameters given the answer not handed on; no parameter read as entered.
  * U4a to U4k, R1 to R3: a lambda's parameter, or a comprehension's target, not read; every generator binding, its
    own iterable's names too; the first generator binding a name, not the latest; a class body's own name not read; a
    global, or a nonlocal, name read as the function's; no function around read (b81d8ead's rule); every name the
    module's; a class body's =, or its for, with, := or import, read as its scope's (b81d8ead's rule); a lambda's body,
    a later generator's iterable and every target, or the element, read outside it.
  * U5a, U5b: the RecursionError not caught; the half judgement seeded beside the open (b81d8ead's half entry).
  * U6a to U6f: next and its kin, enumerate, or staticmethod and classmethod Python's whatever binds them (b81d8ead's
    rule); functools bound by importing functools not Python's; functools bound by no scope not Python's; any functools
    Python's (b81d8ead's rule).
  * U7a to U7o: a comprehension's targets bound in the scope, or a class body's names or defs the scope's (b81d8ead's
    rules); no conditional, or no and/or, read; a constant not taken; one part the answer enough; no display paired; a
    tuple target over anything else binding no name; a starred name taking none of the rest; the names after, or
    before, a starred one not paired; a comprehension's target never the answer inside it; a lambda's parameter read
    as the scope's name; a name target only (b81d8ead's reading).
  * U8a, U8b (test_delivery_health.py): the 0.5 s window (b81d8ead's test); the row's retry inside the window.

L83 rework 1 (F7 Amendment 46, V1 to V4: MAIN's gate at 937902df and its whole-branch review; section 20 here). The
tests first at de8878bf: 20 cases red at 937902df, each for its own reason (V1: no place where the project's helper
returns the answer's parsed text, the model's tool arguments, the answer on one branch only, None or a bare return
beside it, or yields its parsed text, as U1's line counted every call of a helper; V2: INP-001, a file named at run
time, for a credential file's name under global or nonlocal bound in the scope that reads it, and for a class body's
global, the module's credential file; INP-003 for a global the function binds by for; V3: INP-001 for the answer given
to *args or **kwargs, on self too; V4: no place where a half map was read after a forced RecursionError, and a second
INP-001 where empty values were), 17 controls green there (MAIN's g1d to g1g, g2d to g2g, g3d, g3e and the control
beside g3d, and the shapes beside them). At b81d8ead: V1's cases INP-001 and its controls INP-001 (no helper's call was
the answer); g2a to g2c INP-003 and g5 INP-001; V3's cases nothing and its controls nothing. The build at 054ebf96.
2427e1c7 added the cases the falsification needed: one red at 937902df (a class body that declares the name global and
binds it itself), two controls green there (a helper handing the answer to a function of its own before returning it;
a comprehension's target named like a global the function around declares and binds); a9fed2ca the falsification's
first run's case: one red at 937902df (a global the function binds to a written-out name beside the module's
sys.argv: INP-001 there; no place at b81d8ead). This file at a9fed2ca against 937902df's code: 22 red, every one of
section 20 (foxy-extras evidence/l83/rework1/reds).

THE L83 REWORK 1 FALSIFICATION RECORD (2026-12-02, on the laptop; foxy-extras evidence/l83/rework1/falsify, the
detached LF worktree wt-l83-fz, this file run whole, each pytest at BelowNormal with a 600 s limit, the file restored by
bytes). 28 mutants designed from the diff over 937902df, each alone. The first run at 2427e1c7 (baseline green, 1007
cases), 12:01 to 12:19: 27 killed, 24 by exactly their designed tests, V2b, V2f and V2h by those and one more (V2b and
V2h the for case, V2f U4's nonlocal case: the design missed them). V2a survived, its design wrong: a credential file's
kind is read through the name's values (name_text), whatever name_written says, so V2's credential cases showed
name_written's own reading only through for. a9fed2ca added the case (a global bound to a written-out name beside the
module's sys.argv). The second run, the ten V2 mutants at a9fed2ca (baseline green, 1008 cases), 12:23 to 12:33: all
ten killed, each by exactly its designed tests (V2a's set the for case and the new one; the missed tests added to
V2b's, V2f's and V2h's). All 28 killed (results-2427e1c7.json, results-V2a-...-V2j.json).
  * V1a to V1j: every call of the helper the answer (937902df's rule); none one step back (b81d8ead's rule); some value
    the helper returns, not every one; its first, or its last, return or yield only; a bare return or yield read as
    the answer; no yield read; a constant read as the answer; decided with none of the helper's own names held;
    decided by the last run started (one step in among them), not the helper's own.
  * V2a to V2j: name_written, or values_of, where Python binds the name only (937902df's rule); a class body's global
    read in the function around (937902df's and b81d8ead's rule); a class body's nonlocal read as its global; N8 not
    read in the declaring scope; the declaring scope read whether or not it binds the name; a global name only; a
    nonlocal name only; a class body never the scope the name is read in; a lambda's or comprehension's own name read
    as the declaring scope's.
  * V3a to V3f: no * or ** parameter given the answer (937902df's rule); a starred argument, or ** at the call, not
    read; some argument the answer, not every one; every positional argument, or every keyword, read for the * or **
    parameter, the named ones' too.
  * V4a, V4b: _around's map, or assigned()'s values, stored before the walk (937902df's rule; assigned()'s b81d8ead's
    too).

L83 rework 2 (F7 Amendment 47, X1 to X4: MAIN's rework 1 gate, its ruling that a constant carries no model text, and its
whole-branch review; section 21 here). The tests first at 69f7303f: 13 cases red at 5e2e18e8, each for its own reason
(X1: no place where the helper returns its own parameter, or a name held only through one, h1 among them, as V1's
verdict counted a parameter the run did not enter through as the answer; X2: INP-001 for None, a bare return or a bare
yield beside the answer, c1, c2 and h2c among them; X3: INP-001 for a name bound to None and then to the answer's item;
X4: a forced RecursionError on the callers' first walk and on the first written check left by_caller, the second open
named at run time from the empty list stored), 8 controls green there (h2, h3, an or of constants, None beside the
parsed text, a parameter read into the AI call, None then the parsed text, a conditional of constants then the answer's
item, the X4 projects unforced). Rework 1's two V1 cases of a constant beside the answer moved to X2, whose ruling
reverses them. a057e979 set two cases right before the build: c3's shape names its loop's target out (MAIN's c3 names it
item, and its send rebinds item to the dict it sends, so T9, every binding in the scope, reads item and call through it
as not the answer whatever X3 does); T9's tuple-target case binds the name to a call, divmod(7, 2), and its old shape
(call, rest = 1, 2: a constant) is X3's own case, red at 5e2e18e8. The build at 6232cb3d. 7cee44b9 added the case the
falsification needed: a name bound only to None, read in a conditional beside the answer's item, INP-001 (X3 as
written), green at 5e2e18e8. At b81d8ead: X1's cases INP-001; X2's and X3's cases of nothing INP-001 (no helper's call
was the answer, and a None binding unmade a name). This file at 7cee44b9 against 5e2e18e8's code: 14 red, every one of
section 21 (foxy-extras evidence/l83/rework2/reds).

THE L83 REWORK 2 FALSIFICATION RECORD (2026-12-02, on the laptop; foxy-extras evidence/l83/rework2/falsify, the
detached LF worktree wt-l83-fz at 7cee44b9, this file run whole, each pytest at BelowNormal with a 600 s limit, the file
restored by bytes). 13 mutants designed from the diff over 5e2e18e8, each alone; baseline green (1029 cases), 17:34 to
17:39. 11 killed, 10 by exactly their designed tests, X2a by its and the two conditional controls of X2 (a returned
conditional of constants passes the same filter; the design missed it). Two expected nothing and changed nothing: the
rule's own "at least one" parts, which no result can show (a step back is made only when the helper returns something
followed, never a constant; a conditional of constants alone is filtered as a constant wherever a binding or a return
is read, and holds nothing followed elsewhere).
  * X1a, X1b: V1's verdict holding the helper's parameters (5e2e18e8's rule); the parameters themselves dropped, a
    name held only through one kept.
  * X2a to X2d: a returned constant, or a bare return or yield, read as a value not the answer (5e2e18e8's rule); a
    conditional, or an and/or, of constants not a constant. X2f, X2g (no result): no value, or no part, at least the
    answer asked for.
  * X3a, X3b: a binding to a constant unmaking the answer (5e2e18e8's rule); a name bound only to constants the answer.
  * X4a to X4c: the callers' list stored before its walk; the first written check, or the callers' walk, outside U5's
    catch (5e2e18e8's rule each).
"""
from __future__ import annotations

import json
import os
import pathlib
import sys

import pytest

from foxy_audit import cli
from foxy_audit.inspector import catalogue
from foxy_audit.inspector import inputs as inputs_module
from foxy_audit.inspector import scan as scanner

WEB, EMAIL, FILE, SEARCH, AI, TOOL = "web", "email", "file", "search", "another AI", "tool result"
DB, CHAT, CLOUD, SPEECH, NAMED = "database", "chat", "cloud or queue", "speech or picture", "file named at run time"
KINDS = (WEB, EMAIL, FILE, SEARCH, AI, TOOL, DB, CHAT, CLOUD, SPEECH, NAMED)
SETTING, STORE, CRED, WRITTEN = "setting", "secrets store", "credential file", "written in the code"
SECRETS = (SETTING, STORE, CRED, WRITTEN)
STOPPED = ("beyond one step", "outside the scanned folder", "stored on an object or in a global",
           "an expression too long to follow", "handed to code it could not find")
CANARY = "c4n4ry" + "-l81-" + "input"
#: Made up, and shaped like a key only once joined at run time.
OPENAI_SHAPED = "sk-" + "l81test" * 3
AWS_SHAPED = "AKIA" + "L81TESTL81TESTL8"
PEM_SHAPED = "-----BEGIN " + "PRIVATE KEY-----\nl81test\n-----END " + "PRIVATE KEY-----"
BEARER_SHAPED = "Bear" + "er " + "l81testl81testl81testl81"
CONN_SHAPED = "postgresql://" + "app:" + "l81pass" + "@db.example.com/app"
JWT_SHAPED = "eyJ" + "l81test" + ".eyJ" + "l81test" + ".l81testsig"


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


def _inputs(root):
    """The inputs follower's result for a project, None before L81."""
    return getattr(scanner.scan(str(root)), "inputs", None)


def _places(root) -> list:
    found = _inputs(root)
    return [] if found is None else list(found.places)


def _line(text: str, mark: str) -> int:
    [n] = [i for i, line in enumerate(text.splitlines(), 1) if line.rstrip().endswith(mark)]
    return n


#: The prompt every source table row reaches: a user message, the text written into it.
PROMPT = '    client.chat.completions.create(model="m", messages=[{"role": "user", "content": text}])  # PROMPT'


def _app(imports: str, body: str, module: str = "", signature: str = "handle(arg)", prompt: str = PROMPT) -> str:
    """One file: the imports, an OpenAI client, `module` at module level, then `handle`, whose `body` binds `text` from
    a source on the line marked SOURCE; the AI call marked PROMPT takes it."""
    is_async = "await " in body or "async " in body or signature.startswith("async ")
    head = f"{'async ' if is_async else ''}def {signature.removeprefix('async ')}:"
    lines = [*filter(None, imports.split("\n")), "from openai import OpenAI", "", "client = OpenAI()",
             *module.split("\n"), "", "", head,
             *("    " + line for line in body.split("\n")), prompt]
    return "\n".join(lines) + "\n"


def _where(text: str, source: str, rel: str = "app.py", function: str | None = "handle",
           place: str = "# PROMPT", origin: str = "# SOURCE") -> dict:
    where = {"file": rel, "line": _line(text, place)}
    if function:
        where["function"] = function
    return {**where, "source_file": rel, "source_line": _line(text, origin), "source": source}


# ── 1 · N1, the sources: each name of the eleven kinds reaches a prompt and raises INP-001 ────────────────────────
HTTP = ("get", "post", "put", "patch", "delete", "head", "options")
SOURCES = [
    # web: a web page or another system's answer the app fetched
    *[(WEB, f"requests.{m}", "import requests", f"text = requests.{m}(arg).text  # SOURCE") for m in HTTP],
    (WEB, "requests.request", "import requests", 'text = requests.request("GET", arg).json()  # SOURCE'),
    (WEB, "a requests.Session's get", "import requests", "s = requests.Session()\ntext = s.get(arg).json()  # SOURCE"),
    *[(WEB, f"httpx.{m}", "import httpx", f"text = httpx.{m}(arg).text  # SOURCE") for m in HTTP],
    (WEB, "httpx.request", "import httpx", 'text = httpx.request("GET", arg).text  # SOURCE'),
    (WEB, "httpx.stream", "import httpx", 'with httpx.stream("GET", arg) as r:  # SOURCE\n    text = r.read()'),
    (WEB, "an httpx.Client's get", "import httpx", "with httpx.Client() as c:\n    text = c.get(arg).text  # SOURCE"),
    (WEB, "an httpx.AsyncClient's post", "import httpx",
     "async with httpx.AsyncClient() as c:\n    r = await c.post(arg)  # SOURCE\n    text = r.text"),
    (WEB, "an aiohttp.ClientSession's get", "import aiohttp",
     "async with aiohttp.ClientSession() as session:\n    async with session.get(arg) as resp:  # SOURCE\n"
     "        text = await resp.text()"),
    (WEB, "urllib.request.urlopen", "import urllib.request", "text = urllib.request.urlopen(arg).read()  # SOURCE"),
    (WEB, "http.client's getresponse", "import http.client",
     'conn = http.client.HTTPSConnection("api.example.com")\nconn.request("GET", arg)\n'
     "text = conn.getresponse().read()  # SOURCE"),
    *[(WEB, f"langchain {n}", f"from langchain_community.document_loaders import {n}",
       f"text = {n}(arg).load()  # SOURCE")
      for n in ("WebBaseLoader", "AsyncHtmlLoader", "RecursiveUrlLoader", "SitemapLoader", "UnstructuredURLLoader",
                "PlaywrightURLLoader", "SeleniumURLLoader", "FireCrawlLoader")],
    *[(WEB, f"llama_index {n}", f"from llama_index.readers.web import {n}",
       f"text = {n}().load_data([arg])  # SOURCE")
      for n in ("SimpleWebPageReader", "TrafilaturaWebReader", "BeautifulSoupWebReader")],
    (WEB, "trafilatura.fetch_url", "import trafilatura", "text = trafilatura.fetch_url(arg)  # SOURCE"),
    (WEB, "trafilatura.extract", "import trafilatura", "text = trafilatura.extract(arg)  # SOURCE"),
    (WEB, "newspaper.Article", "from newspaper import Article", "a = Article(arg)  # SOURCE\na.download()\ntext = a.text"),
    (WEB, "firecrawl's scrape_url", "from firecrawl import FirecrawlApp",
     'app = FirecrawlApp(api_key="k")\ntext = app.scrape_url(arg)  # SOURCE'),
    (WEB, "feedparser.parse", "import feedparser", "text = feedparser.parse(arg)  # SOURCE"),
    (WEB, "selenium's page_source", "from selenium import webdriver",
     "driver = webdriver.Chrome()\ndriver.get(arg)\ntext = driver.page_source  # SOURCE"),
    # F7 Amendment 35, N4: a name Python's library uses (content, fetchall, history) counts on the library's own object
    (WEB, "playwright's Page.content", "from playwright.sync_api import sync_playwright",
     "with sync_playwright() as p:\n    page = p.chromium.launch().new_page()\n    text = page.content()  # SOURCE"),
    (WEB, "playwright's Locator.inner_text", "from playwright.sync_api import sync_playwright",
     'text = arg.locator("main").inner_text()  # SOURCE'),
    # email: an email the app read
    (EMAIL, "imaplib's fetch", "import imaplib",
     'm = imaplib.IMAP4_SSL("imap.example.com")\n_, data = m.fetch(arg, "(RFC822)")  # SOURCE\ntext = data[0][1]'),
    (EMAIL, "poplib's retr", "import poplib", 'p = poplib.POP3_SSL("pop.example.com")\ntext = p.retr(1)  # SOURCE'),
    *[(EMAIL, f"email.{n}", "import email", f"text = email.{n}(arg).get_payload()  # SOURCE")
      for n in ("message_from_bytes", "message_from_string", "message_from_binary_file", "message_from_file")],
    (EMAIL, "email.parser.BytesParser", "from email.parser import BytesParser",
     "text = BytesParser().parsebytes(arg)  # SOURCE"),
    (EMAIL, "email.parser.Parser", "from email.parser import Parser", "text = Parser().parsestr(arg)  # SOURCE"),
    (EMAIL, "mailbox.mbox", "import mailbox", "for msg in mailbox.mbox(arg):  # SOURCE\n    text = msg.get_payload()"),
    (EMAIL, "mailbox.Maildir", "import mailbox",
     "for msg in mailbox.Maildir(arg):  # SOURCE\n    text = msg.get_payload()"),
    (EMAIL, "imap_tools.MailBox", "from imap_tools import MailBox",
     'with MailBox("imap.example.com").login("u", arg) as mb:  # SOURCE\n    for msg in mb.fetch():\n'
     "        text = msg.text"),
    (EMAIL, "the Gmail API's messages().get", "from googleapiclient.discovery import build",
     'service = build("gmail", "v1")\ntext = service.users().messages().get(userId="me", id=arg).execute()  # SOURCE'),
    (EMAIL, "the Gmail API's messages().list", "from googleapiclient.discovery import build",
     'service = build("gmail", "v1")\ntext = service.users().messages().list(userId=arg).execute()  # SOURCE'),
    (EMAIL, "exchangelib's inbox.all", "from exchangelib import Account",
     "account = Account(arg)\nfor item in account.inbox.all():  # SOURCE\n    text = item.text_body"),
    (EMAIL, "exchangelib's inbox.filter", "from exchangelib import Account",
     "account = Account(arg)\nfor item in account.inbox.filter(subject=arg):  # SOURCE\n    text = item.body"),
    *[(EMAIL, f"langchain {n}", f"from langchain_community.document_loaders import {n}",
       f"text = {n}(arg).load()  # SOURCE") for n in ("UnstructuredEmailLoader", "OutlookMessageLoader")],
    (EMAIL, "langchain_google_community.GMailLoader", "from langchain_google_community import GMailLoader",
     "text = GMailLoader(arg).load()  # SOURCE"),
    # file: an uploaded file, or a document read with a document reader
    (FILE, "flask's request.files", "from flask import request", 'text = request.files["doc"].read()  # SOURCE'),
    (FILE, "django's request.FILES", "import django", 'text = arg.FILES["doc"].read()  # SOURCE'),
    (FILE, "streamlit.file_uploader", "import streamlit as st",
     'up = st.file_uploader("Upload")  # SOURCE\ntext = up.read()'),
    (FILE, "pypdf.PdfReader", "from pypdf import PdfReader", "text = PdfReader(arg).pages[0].extract_text()  # SOURCE"),
    (FILE, "PyPDF2.PdfReader", "from PyPDF2 import PdfReader", "text = PdfReader(arg).pages[0].extract_text()  # SOURCE"),
    (FILE, "pdfplumber.open", "import pdfplumber",
     "with pdfplumber.open(arg) as pdf:  # SOURCE\n    text = pdf.pages[0].extract_text()"),
    (FILE, "fitz.open", "import fitz", "text = fitz.open(arg)[0].get_text()  # SOURCE"),
    (FILE, "pymupdf.open", "import pymupdf", "text = pymupdf.open(arg)[0].get_text()  # SOURCE"),
    (FILE, "pdfminer.high_level.extract_text", "from pdfminer.high_level import extract_text",
     "text = extract_text(arg)  # SOURCE"),
    (FILE, "docx.Document", "import docx", "text = docx.Document(arg).paragraphs[0].text  # SOURCE"),
    (FILE, "docx2txt.process", "import docx2txt", "text = docx2txt.process(arg)  # SOURCE"),
    (FILE, "pptx.Presentation", "from pptx import Presentation", "text = Presentation(arg).slides  # SOURCE"),
    (FILE, "openpyxl.load_workbook", "import openpyxl", 'text = openpyxl.load_workbook(arg).active["A1"].value  # SOURCE'),
    (FILE, "pandas.read_excel", "import pandas as pd", "text = pd.read_excel(arg).to_string()  # SOURCE"),
    (FILE, "unstructured's partition", "from unstructured.partition.auto import partition",
     "text = partition(filename=arg)  # SOURCE"),
    (FILE, "unstructured's partition_pdf", "from unstructured.partition.pdf import partition_pdf",
     "text = partition_pdf(filename=arg)  # SOURCE"),
    (FILE, "markitdown.MarkItDown", "from markitdown import MarkItDown",
     "text = MarkItDown().convert(arg).text_content  # SOURCE"),
    (FILE, "docling's DocumentConverter", "from docling.document_converter import DocumentConverter",
     "text = DocumentConverter().convert(arg).document  # SOURCE"),
    *[(FILE, f"langchain {n}", f"from langchain_community.document_loaders import {n}",
       f"text = {n}(arg).load()  # SOURCE")
      for n in ("PyPDFLoader", "PyMuPDFLoader", "PDFPlumberLoader", "UnstructuredPDFLoader", "Docx2txtLoader",
                "UnstructuredWordDocumentLoader", "UnstructuredExcelLoader", "CSVLoader", "TextLoader",
                "UnstructuredFileLoader", "DirectoryLoader", "UnstructuredMarkdownLoader", "JSONLoader")],
    (FILE, "llama_index SimpleDirectoryReader", "from llama_index.core import SimpleDirectoryReader",
     "text = SimpleDirectoryReader(arg).load_data()  # SOURCE"),
    *[(FILE, f"llama_index {n}", f"from llama_index.readers.file import {n}", f"text = {n}().load_data(arg)  # SOURCE")
      for n in ("PDFReader", "DocxReader")],
    (FILE, "llama_parse.LlamaParse", "from llama_parse import LlamaParse", "text = LlamaParse().load_data(arg)  # SOURCE"),
    (FILE, "llama_cloud_services' LlamaParse", "from llama_cloud_services import LlamaParse",
     "text = LlamaParse().load_data(arg)  # SOURCE"),
    # search: a search result, or a result from a document store
    *[(SEARCH, f"a langchain vector store's {m}", "from langchain_community.vectorstores import FAISS",
       f'store = FAISS.load_local("index", None)\ntext = store.{m}(arg)  # SOURCE')
      for m in ("similarity_search", "similarity_search_with_score", "similarity_search_with_relevance_scores",
                "similarity_search_by_vector", "max_marginal_relevance_search", "get_relevant_documents")],
    *[(SEARCH, f"a langchain vector store's {m}", "from langchain_community.vectorstores import FAISS",
       f'store = FAISS.load_local("index", None)\ntext = await store.{m}(arg)  # SOURCE')
      for m in ("asimilarity_search", "asimilarity_search_with_score", "asimilarity_search_with_relevance_scores",
                "asimilarity_search_by_vector", "amax_marginal_relevance_search", "aget_relevant_documents")],
    (SEARCH, "a langchain retriever", "from langchain_community.vectorstores import FAISS",
     'retriever = FAISS.load_local("index", None).as_retriever()  # SOURCE\ntext = retriever.invoke(arg)'),
    (SEARCH, "llama_index retrieve", "from llama_index.core import VectorStoreIndex",
     'index = VectorStoreIndex([])\ntext = index.as_retriever().retrieve(arg)  # SOURCE'),
    (SEARCH, "llama_index aretrieve", "from llama_index.core import VectorStoreIndex",
     'index = VectorStoreIndex([])\ntext = await index.as_retriever().aretrieve(arg)  # SOURCE'),
    (SEARCH, "chromadb's query", "import chromadb",
     'col = chromadb.Client().get_collection("docs")\ntext = col.query(query_texts=[arg])  # SOURCE'),
    (SEARCH, "chromadb's get", "import chromadb",
     'col = chromadb.Client().get_or_create_collection("docs")\ntext = col.get(ids=[arg])  # SOURCE'),
    (SEARCH, "pinecone's query", "from pinecone import Pinecone",
     'index = Pinecone().Index("docs")\ntext = index.query(vector=arg, top_k=3)  # SOURCE'),
    (SEARCH, "qdrant's query_points", "from qdrant_client import QdrantClient",
     'text = QdrantClient().query_points("docs", query=arg)  # SOURCE'),
    (SEARCH, "qdrant's search", "from qdrant_client import QdrantClient",
     'text = QdrantClient().search("docs", query_vector=arg)  # SOURCE'),
    *[(SEARCH, f"weaviate's {m}", "import weaviate", f"text = arg.query.{m}(query=arg)  # SOURCE")
      for m in ("near_text", "hybrid", "bm25")],
    (SEARCH, "elasticsearch's search", "from elasticsearch import Elasticsearch",
     'text = Elasticsearch().search(index="docs", q=arg)  # SOURCE'),
    (SEARCH, "openai's vector_stores.search", "", 'text = client.vector_stores.search("vs", query=arg)  # SOURCE'),
    *[(SEARCH, f"tavily's {m}", "from tavily import TavilyClient", f'text = TavilyClient(api_key="k").{m}(arg)  # SOURCE')
      for m in ("search", "get_search_context", "qna_search", "extract")],
    (SEARCH, "serpapi's GoogleSearch", "from serpapi import GoogleSearch",
     'text = GoogleSearch({"q": arg}).get_dict()  # SOURCE'),
    (SEARCH, "serpapi's Client.search", "import serpapi", 'text = serpapi.Client().search({"q": arg})  # SOURCE'),
    *[(SEARCH, f"{lib}'s DDGS.{m}", f"from {lib} import DDGS", f"text = DDGS().{m}(arg)  # SOURCE")
      for lib in ("ddgs", "duckduckgo_search") for m in ("text", "news")],
    *[(SEARCH, f"exa_py's {m}", "from exa_py import Exa", f'text = Exa("k").{m}(arg)  # SOURCE')
      for m in ("search", "search_and_contents", "get_contents")],
    (SEARCH, "wikipedia.summary", "import wikipedia", "text = wikipedia.summary(arg)  # SOURCE"),
    (SEARCH, "wikipedia.page", "import wikipedia", "text = wikipedia.page(arg).content  # SOURCE"),
    *[(SEARCH, f"langchain {n}", f"from langchain_community.tools import {n}", f"text = {n}().invoke(arg)  # SOURCE")
      for n in ("TavilySearchResults", "DuckDuckGoSearchRun", "DuckDuckGoSearchResults", "WikipediaQueryRun",
                "ArxivQueryRun")],
    *[(SEARCH, f"langchain {n}", f"from langchain_community.utilities import {n}", f"text = {n}().run(arg)  # SOURCE")
      for n in ("GoogleSerperAPIWrapper", "WikipediaAPIWrapper")],
    (SEARCH, "langchain_tavily.TavilySearch", "from langchain_tavily import TavilySearch",
     "text = TavilySearch().invoke(arg)  # SOURCE"),
    # another AI: another call's answer written into a user message
    (AI, "another AI call's answer", "",
     'first = client.chat.completions.create(model="m", messages=[])  # SOURCE\n'
     "text = first.choices[0].message.content"),
    # tool result: a tool's result sent back to the AI (section 8 has each message shape)
    (TOOL, "a tool message", "", 'text = {"role": "tool", "tool_call_id": "1", "content": arg}  # SOURCE'),
    # database: text read from the app's database
    *[(DB, f"{lib}'s {m}", f"import {lib}", f'cur = {lib}.connect("app").cursor()\ncur.execute("SELECT note FROM notes")\n'
       f"text = cur.{m}()  # SOURCE")
      for lib in ("sqlite3", "psycopg", "psycopg2", "pymysql") for m in ("fetchone", "fetchall", "fetchmany")],
    (DB, "mysql.connector's fetchall", "import mysql.connector",
     'cur = mysql.connector.connect().cursor()\ncur.execute("SELECT note FROM notes")\ntext = cur.fetchall()  # SOURCE'),
    *[(DB, f"sqlalchemy's {m}", "from sqlalchemy import create_engine, text as sql",
       f'with create_engine(arg).connect() as conn:\n    text = conn.execute(sql("SELECT note FROM notes")).{m}()'
       "  # SOURCE") for m in ("scalars", "scalar", "scalar_one", "mappings", "fetchall")],
    *[(DB, f"sqlalchemy's query(...).{m}", "from sqlalchemy.orm import Session",
       f"text = arg.query(Note).{m}()  # SOURCE") for m in ("all", "first", "one")],
    (DB, "sqlalchemy's Session.get", "from sqlalchemy.orm import Session",
     "with Session(arg) as session:\n    text = session.get(Note, 1)  # SOURCE"),
    *[(DB, f"django's objects.{m}", "import django", f"text = Note.objects.{m}()  # SOURCE")
      for m in ("get", "filter", "all", "first", "values", "values_list")],
    *[(DB, f"pymongo's {m}", "from pymongo import MongoClient", f'text = MongoClient().app.notes.{m}({{}})  # SOURCE')
      for m in ("find", "find_one", "aggregate")],
    (DB, "redis's get", "import redis", "r = redis.Redis()\ntext = r.get(arg)  # SOURCE"),
    (DB, "redis.from_url's get", "import redis", 'r = redis.from_url("redis://localhost")\ntext = r.get(arg)  # SOURCE'),
    *[(DB, f"redis's {m}", "import redis", f"text = redis.Redis().{m}(arg)  # SOURCE")
      for m in ("hget", "hgetall", "lrange", "mget")],
    # chat: messages read from Slack, Discord or Telegram histories and searches
    *[(CHAT, f"slack_sdk's {m}", "from slack_sdk import WebClient", f'text = WebClient(token="t").{m}(channel=arg)  # SOURCE')
      for m in ("conversations_history", "conversations_replies", "search_messages")],
    (CHAT, "discord's history", "import discord",
     "channel = discord.Client(intents=discord.Intents.default()).get_channel(1)\n"
     "async for msg in channel.history(limit=10):  # SOURCE\n    text = msg.content"),
    *[(CHAT, f"langchain {n}", f"from langchain_community.document_loaders import {n}", f"text = {n}(arg).load()  # SOURCE")
      for n in ("SlackDirectoryLoader", "DiscordChatLoader", "TelegramChatFileLoader", "TelegramChatApiLoader")],
    # cloud or queue: a file from cloud storage, or a message from a queue
    (CLOUD, "boto3's get_object", "import boto3",
     'text = boto3.client("s3").get_object(Bucket="b", Key=arg)["Body"].read()  # SOURCE'),
    (CLOUD, "boto3's Object(...).get", "import boto3",
     'text = boto3.resource("s3").Object("b", arg).get()["Body"].read()  # SOURCE'),
    (CLOUD, "boto3's receive_message", "import boto3",
     'text = boto3.client("sqs").receive_message(QueueUrl=arg)["Messages"][0]["Body"]  # SOURCE'),
    *[(CLOUD, f"google cloud storage's {m}", "from google.cloud import storage",
       f'blob = storage.Client().bucket("b").blob(arg)\ntext = blob.{m}()  # SOURCE')
      for m in ("download_as_text", "download_as_bytes", "download_as_string")],
    (CLOUD, "google cloud storage's Blob.open", "from google.cloud import storage",
     'blob = storage.Client().bucket("b").blob(arg)\nwith blob.open("r") as fh:  # SOURCE\n    text = fh.read()'),
    (CLOUD, "azure's download_blob", "from azure.storage.blob import BlobClient",
     "text = BlobClient.from_blob_url(arg).download_blob().readall()  # SOURCE"),
    (CLOUD, "azure's receive_messages", "from azure.servicebus import ServiceBusClient",
     "text = arg.receive_messages()  # SOURCE"),
    (CLOUD, "azure's receive_message", "from azure.storage.queue import QueueClient",
     "text = arg.receive_message()  # SOURCE"),
    (CLOUD, "kafka.KafkaConsumer", "from kafka import KafkaConsumer",
     'for msg in KafkaConsumer("topic"):  # SOURCE\n    text = msg.value'),
    (CLOUD, "kafka's poll", "from kafka import KafkaConsumer", 'text = KafkaConsumer("topic").poll()  # SOURCE'),
    (CLOUD, "confluent_kafka's poll", "from confluent_kafka import Consumer",
     "msg = Consumer({}).poll(1.0)  # SOURCE\ntext = msg.value()"),
    (CLOUD, "pika's basic_get", "import pika",
     '_, _, text = pika.BlockingConnection().channel().basic_get("q")  # SOURCE'),
    # speech or picture: speech or a picture turned into text
    (SPEECH, "openai's audio.transcriptions.create", "",
     'text = client.audio.transcriptions.create(model="whisper-1", file=arg).text  # SOURCE'),
    (SPEECH, "openai's audio.translations.create", "",
     'text = client.audio.translations.create(model="whisper-1", file=arg).text  # SOURCE'),
    (SPEECH, "whisper's transcribe", "import whisper", 'text = whisper.load_model("base").transcribe(arg)["text"]  # SOURCE'),
    (SPEECH, "faster_whisper's transcribe", "from faster_whisper import WhisperModel",
     'segments, _ = WhisperModel("base").transcribe(arg)  # SOURCE\ntext = [s.text for s in segments]'),
    *[(SPEECH, f"pytesseract.{n}", "import pytesseract", f"text = pytesseract.{n}(arg)  # SOURCE")
      for n in ("image_to_string", "image_to_data")],
    (SPEECH, "easyocr's readtext", "import easyocr", 'text = easyocr.Reader(["en"]).readtext(arg)  # SOURCE'),
    *[(SPEECH, f"google vision's {m}", "from google.cloud import vision",
       f"text = vision.ImageAnnotatorClient().{m}(image=arg)  # SOURCE")
      for m in ("text_detection", "document_text_detection")],
    (SPEECH, "google speech's recognize", "from google.cloud import speech",
     "text = speech.SpeechClient().recognize(config=None, audio=arg)  # SOURCE"),
    *[(SPEECH, f"textract's {m}", "import boto3", f'text = boto3.client("textract").{m}(Document=arg)  # SOURCE')
      for m in ("detect_document_text", "analyze_document")],
    *[(SPEECH, f"speech_recognition's {m}", "import speech_recognition as sr", f"text = sr.Recognizer().{m}(arg)  # SOURCE")
      for m in ("recognize_google", "recognize_whisper")],
    (SPEECH, "assemblyai's transcribe", "import assemblyai as aai", "text = aai.Transcriber().transcribe(arg).text  # SOURCE"),
    (SPEECH, "azure speech's recognize_once", "import azure.cognitiveservices.speech as speechsdk",
     "text = speechsdk.SpeechRecognizer().recognize_once().text  # SOURCE"),
    # file named at run time: a file opened by a name the code does not write out
    (NAMED, "open", "", "with open(arg) as fh:  # SOURCE\n    text = fh.read()"),
    (NAMED, "open for reading and writing", "", 'with open(arg, "r+") as fh:  # SOURCE\n    text = fh.read()'),
    (NAMED, "io.open", "import io", "with io.open(arg) as fh:  # SOURCE\n    text = fh.read()"),
    (NAMED, "codecs.open", "import codecs", 'with codecs.open(arg, "r", "utf-8") as fh:  # SOURCE\n    text = fh.read()'),
    (NAMED, "pathlib.Path.read_text", "import pathlib", "text = pathlib.Path(arg).read_text()  # SOURCE"),
    (NAMED, "pathlib.Path.read_bytes", "import pathlib", "text = pathlib.Path(arg).read_bytes()  # SOURCE"),
    (NAMED, "pathlib.Path.open", "import pathlib", "with pathlib.Path(arg).open() as fh:  # SOURCE\n    text = fh.read()"),
    (NAMED, "a path built from a name, read", "from pathlib import Path",
     'base = Path(arg)\ntext = (base / "notes.txt").read_text()  # SOURCE'),
    (NAMED, "pandas.read_csv on a name not written out (Q6)", "import pandas as pd",
     "text = pd.read_csv(arg).to_string()  # SOURCE"),
    (NAMED, "pandas.read_json on a name not written out (Q6)", "import pandas as pd",
     "text = pd.read_json(arg).to_string()  # SOURCE"),
]


@pytest.mark.parametrize("kind, name, imports, body", SOURCES, ids=[f"{s[0]}: {s[1]}" for s in SOURCES])
def test_each_source_reaches_a_prompt(tmp_path, kind, name, imports, body):
    text = _app(imports, body)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, kind))]


def test_every_kind_has_a_source_row():
    assert {s[0] for s in SOURCES} == set(KINDS)


def test_a_fastapi_upload_is_a_file(tmp_path):
    text = ("from fastapi import UploadFile\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\n"
            "async def handle(doc: UploadFile):  # SOURCE\n    text = await doc.read()\n" + PROMPT + "\n")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, FILE))]


def test_a_document_reader_on_a_name_the_code_writes_out_is_a_source(tmp_path):
    """Q7: D1 names the reader, so the name it is given does not matter."""
    text = _app("from pypdf import PdfReader", 'text = PdfReader("handbook.pdf").pages[0].extract_text()  # SOURCE')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, FILE))]


# ── 2 · what is not a source ─────────────────────────────────────────────────────────────────────────────────────
NOT_SOURCES = [
    # the user's own request to the app, which Foxy's check before the call reads
    ("flask's request.form", "from flask import request", 'text = request.form["q"]'),
    ("flask's request.args", "from flask import request", 'text = request.args.get("q")'),
    ("flask's request.get_json", "from flask import request", "text = request.get_json()"),
    ("flask's request.json", "from flask import request", "text = request.json"),
    ("flask's request.data", "from flask import request", "text = request.data"),
    ("django's request.POST", "import django", 'text = arg.POST["q"]'),
    ("django's request.GET", "import django", 'text = arg.GET["q"]'),
    ("django's request.body", "import django", "text = arg.body"),
    ("input()", "", 'text = input("> ")'),
    ("sys.argv", "import sys", "text = sys.argv[1]"),
    # Q5: a bot's incoming message is the user's request
    ("discord's on_message", "import discord", "text = arg.content"),
    ("telegram's update.message.text", "import telegram", "text = arg.message.text"),
    ("slack_bolt's event text", "import slack_bolt", 'text = arg["text"]'),
    ("botbuilder's activity.text", "import botbuilder", "text = arg.activity.text"),
    # a file whose name the code writes out (and a file opened for writing)
    ("open on a written-out name", "", 'with open("prompt.txt") as fh:\n    text = fh.read()'),
    ("open on a name built from __file__", "import os",
     'with open(os.path.join(os.path.dirname(__file__), "prompt.txt")) as fh:\n    text = fh.read()'),
    ("open on a module constant", "", "with open(PROMPT_FILE) as fh:\n    text = fh.read()"),
    ("open on a local name bound to text", "", 'path = "prompt.txt"\nwith open(path) as fh:\n    text = fh.read()'),
    ("a path built from __file__", "from pathlib import Path",
     'text = (Path(__file__).parent / "prompt.txt").read_text()'),
    ("open for writing", "", 'with open(arg, "w") as fh:\n    text = fh.write("x")'),
    ("pandas.read_csv on a written-out name (Q6)", "import pandas as pd", 'text = pd.read_csv("data.csv").to_string()'),
    # Q8: dropped names
    ("PyPDF2.PdfFileReader", "from PyPDF2 import PdfFileReader", "text = PdfFileReader(arg).getPage(0).extractText()"),
    ("boto3's download_file", "import boto3", 'text = boto3.client("s3").download_file("b", arg, "f")'),
    ("boto3's download_fileobj", "import boto3", 'text = boto3.client("s3").download_fileobj("b", arg, None)'),
    # a setting whose name says no secret
    ("a setting not a secret", "import os", 'text = os.environ["OPENAI_MODEL"]'),
    # a method of a library the file does not import
    ("a search method in a file importing no search library", "", "text = arg.similarity_search(arg)"),
    ("a fetch method in a file importing no database library", "", "text = arg.fetchall()"),
]


@pytest.mark.parametrize("name, imports, body", NOT_SOURCES, ids=[n[0] for n in NOT_SOURCES])
def test_what_is_not_a_source(tmp_path, name, imports, body):
    """Green before L81 by design: nothing is raised."""
    text = _app(imports, body, module='PROMPT_FILE = "prompt.txt"')
    assert _places(_project(tmp_path, {"app.py": text})) == []


# ── 3 · N2, the secrets: INP-003 ─────────────────────────────────────────────────────────────────────────────────
SECRET_SOURCES = [
    (SETTING, "os.environ[...]", "import os", 'text = os.environ["OPENAI_API_KEY"]  # SOURCE', ""),
    (SETTING, "os.environ.get", "import os", 'text = os.environ.get("STRIPE_SECRET_KEY")  # SOURCE', ""),
    (SETTING, "os.getenv", "import os", 'text = os.getenv("DB_PASSWORD")  # SOURCE', ""),
    (SETTING, "dotenv_values", "from dotenv import dotenv_values", 'text = dotenv_values()["GITHUB_TOKEN"]  # SOURCE', ""),
    (SETTING, "dotenv.get_key", "from dotenv import get_key", 'text = get_key(".env", "SLACK_BOT_TOKEN")  # SOURCE', ""),
    # F7 Amendment 35, N6: a name ending URL is no secret, so the reader's row reads WEBHOOK_SECRET (was WEBHOOK_URL)
    (SETTING, "decouple.config", "from decouple import config", 'text = config("WEBHOOK_SECRET")  # SOURCE', ""),
    (SETTING, "django settings", "from django.conf import settings", "text = settings.SECRET_KEY  # SOURCE", ""),
    (SETTING, "configparser by item", "import configparser",
     'cfg = configparser.ConfigParser()\ncfg.read("app.ini")\ntext = cfg["db"]["password"]  # SOURCE', ""),
    (SETTING, "configparser's get", "import configparser",
     'cfg = configparser.ConfigParser()\ntext = cfg.get("db", "password")  # SOURCE', ""),
    (SETTING, "a pydantic settings field", "from pydantic_settings import BaseSettings",
     "text = settings.openai_api_key  # SOURCE",
     'class Settings(BaseSettings):\n    openai_api_key: str = ""\n\n\nsettings = Settings()'),
    (SETTING, "SecretStr.get_secret_value", "", "text = arg.get_secret_value()  # SOURCE", ""),
    (STORE, "aws secrets manager", "import boto3",
     'text = boto3.client("secretsmanager").get_secret_value(SecretId=arg)["SecretString"]  # SOURCE', ""),
    *[(STORE, f"aws ssm {m} with decryption", "import boto3",
       f'text = boto3.client("ssm").{m}(Name=arg, WithDecryption=True)  # SOURCE', "")
      for m in ("get_parameter", "get_parameters", "get_parameters_by_path")],
    (STORE, "hashicorp vault kv v2", "import hvac",
     "text = hvac.Client().secrets.kv.v2.read_secret_version(path=arg)  # SOURCE", ""),
    (STORE, "hashicorp vault kv v1", "import hvac", "text = hvac.Client().secrets.kv.v1.read_secret(arg)  # SOURCE", ""),
    (STORE, "hashicorp vault read", "import hvac", "vault = hvac.Client()\ntext = vault.read(arg)  # SOURCE", ""),
    (STORE, "google secret manager", "from google.cloud import secretmanager",
     "text = secretmanager.SecretManagerServiceClient().access_secret_version(name=arg).payload.data  # SOURCE", ""),
    (STORE, "azure key vault", "from azure.keyvault.secrets import SecretClient",
     'text = SecretClient(vault_url="https://v.example.com", credential=None).get_secret(arg).value  # SOURCE', ""),
    (STORE, "keyring.get_password", "import keyring", 'text = keyring.get_password("app", arg)  # SOURCE', ""),
    (STORE, "keyring.get_credential", "import keyring", 'text = keyring.get_credential("app", arg)  # SOURCE', ""),
    (STORE, "netrc.netrc", "import netrc", "text = netrc.netrc().authenticators(arg)  # SOURCE", ""),
    *[(CRED, f"a file named {name!r}", "", f"with open({name!r}) as fh:  # SOURCE\n    text = fh.read()", "")
      for name in ("server.pem", "client.key", "/home/app/.ssh/id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
                   "/root/.aws/credentials", ".netrc", "service_account.json", "keys/service-account-prod.json")],
    (CRED, "a key file read through pathlib", "from pathlib import Path",
     'text = Path("server.pem").read_text()  # SOURCE', ""),
    (CRED, "a key file named through os.path.join", "import os",
     'with open(os.path.join("/home/app", ".ssh", "id_rsa")) as fh:  # SOURCE\n    text = fh.read()', ""),
]


@pytest.mark.parametrize("kind, name, imports, body, module", SECRET_SOURCES, ids=[f"{s[0]}: {s[1]}" for s in SECRET_SOURCES])
def test_each_secret_reaches_a_prompt(tmp_path, kind, name, imports, body, module):
    text = _app(imports, body, module=module)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-003", _where(text, kind))]


SHAPED = [
    ("an openai key's shape", OPENAI_SHAPED), ("an aws key's shape", AWS_SHAPED), ("a private key block", PEM_SHAPED),
    ("a bearer token", BEARER_SHAPED), ("a connection string with a password", CONN_SHAPED), ("a JWT", JWT_SHAPED),
]


#: Named by their labels only: a value in a test's id would put a secret's shape in every log that names the test.
@pytest.mark.parametrize("label, value", SHAPED, ids=[label for label, _ in SHAPED])
def test_text_shaped_like_a_secret_reaches_a_prompt(tmp_path, label, value):
    text = _app("", f"text = {value!r}  # SOURCE")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-003", _where(text, WRITTEN))]


@pytest.mark.parametrize("value", ["postgresql://db.example.com/app", "https://user@example.com/x", "sk-short",
                                   "eyJ.eyJ.x", "plain words"])
def test_text_not_shaped_like_a_secret_is_no_source(tmp_path, value):
    """Green before L81 by design."""
    assert _places(_project(tmp_path, {"app.py": _app("", f"text = {value!r}")})) == []


#: N2 (a)'s word rule, Q9's endings, and MAIN's cut (Amendment 33.1): (name, a secret?).
SETTING_NAMES = [
    *[(n, True) for n in ("OPENAI_API_KEY", "GITHUB_TOKEN", "OPENAI_WEBHOOK_SECRET", "DB_PASSWORD", "SMTP_PASSWD",
                          "MYSQL_PWD", "GOOGLE_CREDENTIAL", "BASIC_AUTH", "PRIVATE", "TLS_CERT", "SENTRY_DSN",
                          "DATABASE_URL", "REDIS_CONNECTION", "SLACK_WEBHOOK", "SIGNING", "PASSWORD_SALT",
                          "COOKIE", "SESSION", "apiKey", "openai_api_key", "Your GitHub Token", "ORACLE_DSN",
                          "CONFLUENCE_SPACE_KEY", "PGPASSWORD", "MYSQLPASSWD", "CLIENTSECRET", "AUTHTOKEN")],
    # F7 Amendment 35, N6, then F7 Amendment 37, F1 as Amendment 38 narrows it: a name holding the part WEBHOOK is a
    # secret when its last part is URL (a webhook's URL); the other last-part cuts still apply (so not its port)
    ("AGENTSCOUT_WEBHOOK_URL", True),
    *[(n, False) for n in ("ANTHROPIC_SESSION_ID", "WEBHOOK_PORT", "EXECUTOR_SECRET_ARN", "GOOGLE_DRIVE_TOKEN_EXPIRES_AT",
                           "TOKEN_EXPIRES", "AUTH_ENABLED", "ALLOW_ENVIRONMENT_KEY_IN_SANDBOX", "ALLOW_PRIVATE_URLS",
                           "ENABLE_AUTH", "DISABLE_AUTH", "USE_TOKEN", "LANGFUSE_PUBLIC_KEY", "KEYBOARD", "MONKEY",
                           "AUTHOR", "OPENAI_MODEL", "PORT", "APIKEY")],
    # F7 Amendment 35, N6 made a count of tokens a secret; F7 Amendment 37, F1: a part right after MAX says no secret
    ("MODEL_MAX_TOKENS", False),
]


@pytest.mark.parametrize("name, secret", SETTING_NAMES, ids=[n for n, _ in SETTING_NAMES])
def test_the_word_rule_for_a_settings_name(tmp_path, name, secret):
    text = _app("import os", f"text = os.environ[{name!r}]  # SOURCE")
    places = _places(_project(tmp_path, {"app.py": text}))
    assert places == ([("INP-003", _where(text, SETTING))] if secret else []), name


def test_ssm_without_decryption_is_no_secrets_store(tmp_path):
    """Green before L81 by design."""
    text = _app("import boto3", 'text = boto3.client("ssm").get_parameter(Name=arg)')
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_a_key_file_opened_by_a_name_not_written_out_is_a_file_named_at_run_time(tmp_path):
    text = _app("", "with open(arg) as fh:  # SOURCE\n    text = fh.read()")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, NAMED))]


# ── 4 · N3, the places: each shape's prompt arguments, its instructions and its tools ─────────────────────────────
OPENAI = "from openai import OpenAI\n\nclient = OpenAI()\n"
SRC = "    text = requests.get(arg).text  # SOURCE\n"


def _shape(head: str, call: str, imports: str = "import requests") -> str:
    """`head` builds the AI's client at module level; `call` (marked PROMPT) takes `text`, fetched from the web."""
    return f"{imports}\n{head}\n\ndef handle(arg):\n{SRC}    {call}  # PROMPT\n"


ANTHROPIC = "import anthropic\n\nclaude = anthropic.Anthropic()\n"
GENAI = "from google import genai\nfrom google.genai import types\n\ngc = genai.Client()\n"
LEGACY = "import google.generativeai as genai\n"
VERTEX = "from vertexai.generative_models import GenerativeModel\n"
LITELLM = "import litellm\n"
LANGCHAIN = "from langchain_openai import ChatOpenAI\nfrom langchain_core.messages import SystemMessage\n\nllm = ChatOpenAI()\n"
SHAPES = [
    # (label, finding, head, call)
    ("chat messages", "INP-001", OPENAI, 'client.chat.completions.create(model="m", messages=[{"role": "user", "content": text}])'),
    ("chat parse", "INP-001", OPENAI, 'client.chat.completions.parse(model="m", messages=[{"role": "user", "content": text}])'),
    ("chat stream", "INP-001", OPENAI, 'client.chat.completions.stream(model="m", messages=[{"role": "user", "content": text}])'),
    ("chat prediction", "INP-001", OPENAI, 'client.chat.completions.create(model="m", messages=[], prediction={"type": "content", "content": text})'),
    ("chat system message", "INP-002", OPENAI, 'client.chat.completions.create(model="m", messages=[{"role": "system", "content": text}])'),
    ("chat developer message", "INP-002", OPENAI, 'client.chat.completions.create(model="m", messages=[{"role": "developer", "content": text}])'),
    ("chat system message built before", "INP-002", OPENAI,
     'client.chat.completions.create(model="m", messages=[{"role": "system", "content": f"Use: {text}"}, {"role": "user", "content": "hi"}])'),
    *[(f"chat with {kw}", "INP-002", OPENAI,
       f'client.chat.completions.create(model="m", {kw}=[], messages=[{{"role": "user", "content": text}}])')
      for kw in ("tools", "functions")],
    *[(f"chat with {kw}", "INP-002", OPENAI,
       f'client.chat.completions.create(model="m", {kw}="auto", messages=[{{"role": "user", "content": text}}])')
      for kw in ("tool_choice", "function_call")],
    ("chat with tools=None", "INP-001", OPENAI,
     'client.chat.completions.create(model="m", tools=None, messages=[{"role": "user", "content": text}])'),
    ("legacy ChatCompletion.create", "INP-001", "import openai\n", 'openai.ChatCompletion.create(model="m", messages=[{"role": "user", "content": text}])'),
    ("legacy ChatCompletion.acreate", "INP-001", "import openai\n", 'openai.ChatCompletion.acreate(model="m", messages=[{"role": "user", "content": text}])'),
    ("legacy ChatCompletion with functions", "INP-002", "import openai\n",
     'openai.ChatCompletion.create(model="m", functions=[], messages=[{"role": "user", "content": text}])'),
    ("legacy Completion.create", "INP-001", "import openai\n", 'openai.Completion.create(model="m", prompt=text)'),
    ("completions prompt", "INP-001", OPENAI, 'client.completions.create(model="m", prompt=text)'),
    ("completions suffix", "INP-001", OPENAI, 'client.completions.create(model="m", prompt="a", suffix=text)'),
    ("responses input", "INP-001", OPENAI, 'client.responses.create(model="m", input=text)'),
    ("responses stream", "INP-001", OPENAI, 'client.responses.stream(model="m", input=text)'),
    ("responses parse", "INP-001", OPENAI, 'client.responses.parse(model="m", input=text)'),
    ("responses prompt variables", "INP-001", OPENAI,
     'client.responses.create(model="m", input="hi", prompt={"id": "pmpt_1", "variables": {"page": text}})'),
    ("responses instructions", "INP-002", OPENAI, 'client.responses.create(model="m", input="hi", instructions=text)'),
    ("responses developer item", "INP-002", OPENAI,
     'client.responses.create(model="m", input=[{"role": "developer", "content": text}])'),
    ("responses with tools", "INP-002", OPENAI, 'client.responses.create(model="m", tools=[], input=text)'),
    ("responses with tool_choice", "INP-002", OPENAI, 'client.responses.create(model="m", tool_choice="auto", input=text)'),
    ("anthropic messages", "INP-001", ANTHROPIC,
     'claude.messages.create(model="m", max_tokens=9, messages=[{"role": "user", "content": text}])'),
    ("anthropic stream", "INP-001", ANTHROPIC,
     'claude.messages.stream(model="m", max_tokens=9, messages=[{"role": "user", "content": text}])'),
    ("anthropic system", "INP-002", ANTHROPIC, 'claude.messages.create(model="m", max_tokens=9, system=text, messages=[])'),
    ("anthropic system role", "INP-002", ANTHROPIC,
     'claude.messages.create(model="m", max_tokens=9, messages=[{"role": "system", "content": text}])'),
    *[(f"anthropic with {kw}", "INP-002", ANTHROPIC,
       f'claude.messages.create(model="m", max_tokens=9, {kw}=[], messages=[{{"role": "user", "content": text}}])')
      for kw in ("tools", "mcp_servers")],
    ("anthropic with tool_choice", "INP-002", ANTHROPIC,
     'claude.messages.create(model="m", max_tokens=9, tool_choice={"type": "auto"}, messages=[{"role": "user", "content": text}])'),
    ("genai contents", "INP-001", GENAI, 'gc.models.generate_content(model="m", contents=text)'),
    ("genai contents, stream", "INP-001", GENAI, 'gc.models.generate_content_stream(model="m", contents=text)'),
    ("genai system_instruction in a config written at the call", "INP-002", GENAI,
     'gc.models.generate_content(model="m", contents="hi", config=types.GenerateContentConfig(system_instruction=text))'),
    ("genai system_instruction in a dict written at the call", "INP-002", GENAI,
     'gc.models.generate_content(model="m", contents="hi", config={"system_instruction": text})'),
    ("genai tools in a config written at the call", "INP-002", GENAI,
     'gc.models.generate_content(model="m", contents=text, config=types.GenerateContentConfig(tools=[print]))'),
    ("genai tools in a dict written at the call", "INP-002", GENAI,
     'gc.models.generate_content(model="m", contents=text, config={"tools": [print]})'),
    # Google's model and chat places, beside the AI call that uses them (with no AI call nothing is followed)
    ("genai chat history", "INP-001", GENAI, 'gc.chats.create(model="m", history=[text]).send_message("hi")'),
    ("genai chat system_instruction", "INP-002", GENAI,
     'gc.chats.create(model="m", config=types.GenerateContentConfig(system_instruction=text)).send_message("hi")'),
    ("genai send_message", "INP-001", GENAI, 'gc.chats.create(model="m").send_message(text)'),
    ("genai send_message message=", "INP-001", GENAI, 'gc.chats.create(model="m").send_message(message=text)'),
    ("genai send_message_stream", "INP-001", GENAI, 'gc.chats.create(model="m").send_message_stream(text)'),
    ("generativeai system_instruction", "INP-002", LEGACY,
     'genai.GenerativeModel("m", system_instruction=text).generate_content("hi")'),
    ("generativeai generate_content", "INP-001", LEGACY, 'genai.GenerativeModel("m").generate_content(text)'),
    ("generativeai generate_content contents=", "INP-001", LEGACY, 'genai.GenerativeModel("m").generate_content(contents=text)'),
    ("generativeai generate_content_async", "INP-001", LEGACY, 'genai.GenerativeModel("m").generate_content_async(text)'),
    ("generativeai with tools at the call", "INP-002", LEGACY, 'genai.GenerativeModel("m").generate_content(text, tools=[print])'),
    ("generativeai history", "INP-001", LEGACY,
     'genai.GenerativeModel("m").start_chat(history=[text]).send_message("hi")'),
    ("generativeai send_message", "INP-001", LEGACY, 'genai.GenerativeModel("m").start_chat().send_message(text)'),
    ("generativeai send_message_async", "INP-001", LEGACY, 'genai.GenerativeModel("m").start_chat().send_message_async(content=text)'),
    ("vertex system_instruction", "INP-002", VERTEX,
     'GenerativeModel("m", system_instruction=text).generate_content("hi")'),
    ("vertex generate_content", "INP-001", VERTEX, 'GenerativeModel("m").generate_content(text)'),
    ("vertex history", "INP-001", VERTEX, 'GenerativeModel("m").start_chat(history=[text]).send_message("hi")'),
    ("litellm completion, messages second", "INP-001", LITELLM, 'litellm.completion("m", [{"role": "user", "content": text}])'),
    ("litellm completion messages=", "INP-001", LITELLM, 'litellm.completion(model="m", messages=[{"role": "user", "content": text}])'),
    ("litellm acompletion", "INP-001", LITELLM, 'litellm.acompletion(model="m", messages=[{"role": "user", "content": text}])'),
    ("litellm completion system role", "INP-002", LITELLM, 'litellm.completion(model="m", messages=[{"role": "system", "content": text}])'),
    ("litellm completion with tools", "INP-002", LITELLM, 'litellm.completion(model="m", tools=[], messages=[{"role": "user", "content": text}])'),
    ("litellm text_completion, prompt first", "INP-001", LITELLM, "litellm.text_completion(text)"),
    ("litellm atext_completion prompt=", "INP-001", LITELLM, 'litellm.atext_completion(model="m", prompt=text)'),
    ("litellm responses, input first", "INP-001", LITELLM, 'litellm.responses(text, "m")'),
    ("litellm responses instructions", "INP-002", LITELLM, 'litellm.responses("hi", "m", instructions=text)'),
    ("litellm aresponses", "INP-001", LITELLM, 'litellm.aresponses(input=text, model="m")'),
    ("langchain invoke", "INP-001", LANGCHAIN, "llm.invoke(text)"),
    ("langchain stream", "INP-001", LANGCHAIN, "llm.stream(text)"),
    ("langchain batch", "INP-001", LANGCHAIN, "llm.batch([text])"),
    ("langchain ainvoke input=", "INP-001", LANGCHAIN, "llm.ainvoke(input=text)"),
    ("langchain SystemMessage", "INP-002", LANGCHAIN, "llm.invoke([SystemMessage(content=text)])"),
    ("langchain system tuple", "INP-002", LANGCHAIN, 'llm.invoke([("system", text), ("human", "hi")])'),
    ("langchain developer tuple", "INP-002", LANGCHAIN, 'llm.invoke([("developer", text)])'),
    ("langchain system dict", "INP-002", LANGCHAIN, 'llm.invoke([{"role": "system", "content": text}])'),
    ("langchain bind_tools at the call", "INP-002", LANGCHAIN, "llm.bind_tools([print]).invoke(text)"),
]


@pytest.mark.parametrize("label, finding, head, call", SHAPES, ids=[s[0] for s in SHAPES])
def test_each_prompt_argument(tmp_path, label, finding, head, call):
    text = _shape(head, call)
    assert _places(_project(tmp_path, {"app.py": text})) == [(finding, _where(text, WEB, function="handle"))]


def test_a_model_bound_to_tools_earlier_can_run_tools(tmp_path):
    text = ("import requests\n" + LANGCHAIN + "agent = llm.bind_tools([print])\nchain = agent | print\n\n\n"
            "def handle(arg):\n" + SRC + "    chain.invoke(text)  # PROMPT\n")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-002", _where(text, WEB))]


def test_the_chain_a_langchain_call_is_made_on_is_part_of_its_prompt(tmp_path):
    text = ("from langchain_community.vectorstores import FAISS\nfrom langchain_core.prompts import ChatPromptTemplate\n"
            "from langchain_openai import ChatOpenAI\n\nllm = ChatOpenAI()\n"
            'prompt = ChatPromptTemplate.from_messages([("human", "{context} {question}")])\n\n\n'
            "def handle(q):\n"
            '    retriever = FAISS.load_local("index", None).as_retriever()  # SOURCE\n'
            '    chain = {"context": retriever, "question": q} | prompt | llm\n'
            "    return chain.invoke(q)  # PROMPT\n")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, SEARCH))]


@pytest.mark.parametrize("label, call", [
    ("a tool schema", 'client.chat.completions.create(model="m", messages=[], tools=[{"name": text}])'),
    ("previous_response_id", 'client.responses.create(model="m", input="hi", previous_response_id=text)'),
    ("conversation", 'client.responses.create(model="m", input="hi", conversation=text)'),
    ("a model's name", 'client.chat.completions.create(model=text, messages=[])'),
    ("a genai config built away from the call", 'gc.models.generate_content(model="m", contents="hi", config=cfg)'),
    ("litellm atext_completion's first positional, the model", 'litellm.atext_completion(text, prompt="hi")'),
])
def test_what_is_no_prompt_text(tmp_path, label, call):
    """Green before L81 by design: no place."""
    head = GENAI if "gc." in call else LITELLM if "litellm." in call else OPENAI
    text = _shape(head, call).replace(SRC, SRC + "    cfg = types.GenerateContentConfig(system_instruction=text)\n")
    assert _places(_project(tmp_path, {"app.py": text})) == []


# ── 5 · Q1: a method on a source holds it, but the reading methods; a number clears it, an escape does not ─────
@pytest.mark.parametrize("method", ["startswith('x')", "endswith('x')", "count('x')", "find('x')", "rfind('x')",
                                    "index('x')", "rindex('x')", "isdigit()", "isalpha()", "isspace()"])
def test_a_reading_method_gives_no_text(tmp_path, method):
    """Green before L81 by design (MAIN's cut to Q1): a number or a yes or no, never the text."""
    text = _app("import requests", f"text = requests.get(arg).text.{method}")
    assert _places(_project(tmp_path, {"app.py": text})) == []


@pytest.mark.parametrize("check", ["int", "float", "bool", "decimal.Decimal"])
def test_a_number_made_from_it_is_checked(tmp_path, check):
    text = _app("import decimal\nimport requests", f"text = {check}(requests.get(arg).text)")
    found = _inputs(_project(tmp_path, {"app.py": text}))
    assert found is not None and found.places == [] and found.block["checked"] == 1


@pytest.mark.parametrize("escape", ["html.escape", "markupsafe.escape", "shlex.quote", "re.escape",
                                    "os.path.basename", "urllib.parse.quote"])
def test_an_escape_is_no_check(tmp_path, escape):
    text = _app(f"import html\nimport markupsafe\nimport os\nimport re\nimport shlex\nimport urllib.parse\nimport requests",
                f"text = {escape}(requests.get(arg).text)  # SOURCE")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, WEB))]


def test_an_answer_keeps_the_answer_followers_rules(tmp_path):
    """Q1 is for N1 and N2: another AI's answer read through a method the follower does not carry holds nothing."""
    text = _app("", 'first = client.chat.completions.create(model="m", messages=[])\ntext = first.to_json()')
    assert _places(_project(tmp_path, {"app.py": text})) == []


# ── 6 · Q2: order in the source's own function ───────────────────────────────────────────────────────────────────
def test_a_source_after_the_prompt_does_not_reach_it(tmp_path):
    text = (OPENAI + "import requests\n\n\ndef handle(arg):\n    messages = []\n"
            '    client.chat.completions.create(model="m", messages=messages)\n'
            '    messages.append({"role": "user", "content": requests.get(arg).text})\n')
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_a_source_after_the_prompt_in_one_loop_reaches_it(tmp_path):
    text = (OPENAI + "import requests\n\n\ndef handle(arg):\n    messages = []\n    while True:\n"
            '        client.chat.completions.create(model="m", messages=messages)  # PROMPT\n'
            '        messages.append({"role": "user", "content": requests.get(arg).text})  # SOURCE\n')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, WEB))]


def test_a_source_inside_a_long_call_is_not_after_it(tmp_path):
    text = (OPENAI + "import requests\n\n\ndef handle(arg):\n"
            "    client.chat.completions.create(  # PROMPT\n        model=\"m\",\n"
            '        messages=[{"role": "user", "content": requests.get(arg).text}],  # SOURCE\n    )\n')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, WEB))]


def test_order_is_not_read_one_step_back(tmp_path):
    """The source sits after the prompt in the file, in a function of its own: one step back reads no order."""
    text = (OPENAI + "import requests\n\n\ndef handle(arg):\n"
            '    client.chat.completions.create(model="m", messages=[{"role": "user", "content": page}])  # PROMPT\n'
            "    page = fetch(arg)\n\n\ndef fetch(arg):\n    return requests.get(arg).text  # SOURCE\n")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, WEB))]


# ── 7 · an AI call's own answer, and Q3: another AI's answer in one conversation ─────────────────────────────────
def test_an_ai_calls_own_answer_at_its_own_prompt_is_no_place(tmp_path):
    text = (OPENAI + "\n\ndef handle(q):\n    messages = [{\"role\": \"user\", \"content\": q}]\n    while True:\n"
            '        reply = client.chat.completions.create(model="m", messages=messages)\n'
            '        messages.append({"role": "user", "content": f"Go on from: {reply.choices[0].message.content}"})\n')
    assert _places(_project(tmp_path, {"app.py": text})) == []


FIRST = 'first = client.chat.completions.create(model="m", messages=[])  # SOURCE\n'
SECOND = 'client.chat.completions.create(model="m", messages=messages)  # PROMPT\n'
CONVERSATION = [
    # (label, how the first answer goes into `messages`, counted?)
    ("written into an f-string", 'messages = [{"role": "user", "content": f"Check: {first.choices[0].message.content}"}]', True),
    ("written into a user message", 'messages = [{"role": "user", "content": first.choices[0].message.content}]', True),
    ("written into a tool message",
     'messages = [{"role": "tool", "tool_call_id": "1", "content": first.choices[0].message.content}]  # MSG', True),
    ("joined with text by +", 'messages = [{"role": "assistant", "content": "Check: " + first.choices[0].message.content}]', True),
    ("written into a function_call_output item",
     'messages = [{"type": "function_call_output", "call_id": "1", "output": first.choices[0].message.content}]  # MSG',
     True),
    ("an f-string put into the list", 'messages = [f"Check: {first.choices[0].message.content}"]', True),
    ("text joined with %", 'messages = ["Check: %s" % first.choices[0].message.content]', True),
    ("text joined with format", 'messages = ["Check: {}".format(first.choices[0].message.content)]', True),
    ("text joined with join", 'messages = [" ".join([first.choices[0].message.content])]', True),
    ("a HumanMessage", "messages = [HumanMessage(content=first.choices[0].message.content)]", True),
    ("a user tuple", 'messages = [("user", first.choices[0].message.content)]', True),
    ("as the assistant's turn", 'messages = [{"role": "assistant", "content": first.choices[0].message.content}]', False),
    ("the answer object appended", "messages = []\nmessages.append(first.choices[0].message)", False),
    ("the answer object in a list", "messages = [first.choices[0].message]", False),
    ("an AIMessage", "messages = [AIMessage(content=first.choices[0].message.content)]", False),
    ("an assistant tuple", 'messages = [("assistant", first.choices[0].message.content)]', False),
]


@pytest.mark.parametrize("label, put, counted", CONVERSATION, ids=[c[0] for c in CONVERSATION])
def test_another_ais_answer_counts_only_written_into_text_or_a_message_not_the_assistants(tmp_path, label, put, counted):
    text = (OPENAI + "from langchain_core.messages import AIMessage, HumanMessage\n\n\ndef handle():\n    " + FIRST
            + "".join("    " + line + "\n" for line in put.split("\n")) + "    " + SECOND)
    places = _places(_project(tmp_path, {"app.py": text}))
    expected = [("INP-001", _where(text, AI))] if counted else []
    if "# MSG" in put:                                   # the tool message is a tool's result too (section 8)
        expected.append(("INP-001", _where(text, TOOL, origin="# MSG")))
    assert places == expected, label


def test_another_ais_answer_in_a_system_message_is_inp_002(tmp_path):
    text = (OPENAI + "\n\ndef handle():\n    " + FIRST
            + '    messages = [{"role": "system", "content": first.choices[0].message.content}]\n    ' + SECOND)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-002", _where(text, AI))]


def test_another_ais_answer_passed_straight_in_counts(tmp_path):
    text = (OPENAI + "\n\ndef handle():\n"
            '    first = client.responses.create(model="m", input="hi")  # SOURCE\n'
            '    client.responses.create(model="m", input=first.output_text)  # PROMPT\n')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI))]


# ── 8 · Q4: a tool's result, INP-002 in a call that can run tools ─────────────────────────────────────────────────
TOOL_RESULTS = [
    ("a tool message", 'messages = [{"role": "tool", "tool_call_id": "1", "content": arg}]  # SOURCE', ""),
    ("a function message", 'messages = [{"role": "function", "name": "f", "content": arg}]  # SOURCE', ""),
    ("a function_call_output item", 'messages = [{"type": "function_call_output", "call_id": "1", "output": arg}]  # SOURCE', ""),
    ("a tool_result block", 'messages = [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "1", "content": arg}]}]  # SOURCE', ""),
    ("a ToolMessage", 'messages = [ToolMessage(content=arg, tool_call_id="1")]  # SOURCE', "from langchain_core.messages import ToolMessage"),
    ("a FunctionMessage", 'messages = [FunctionMessage(content=arg, name="f")]  # SOURCE', "from langchain_core.messages import FunctionMessage"),
    ("genai's from_function_response", 'messages = [types.Part.from_function_response(name="f", response=arg)]  # SOURCE', "from google.genai import types"),
    ("genai's FunctionResponse", 'messages = [types.FunctionResponse(name="f", response=arg)]  # SOURCE', "from google.genai import types"),
    ("generativeai's protos.FunctionResponse", 'messages = [genai.protos.FunctionResponse(name="f", response=arg)]  # SOURCE', "import google.generativeai as genai"),
]


@pytest.mark.parametrize("label, put, imports", TOOL_RESULTS, ids=[t[0] for t in TOOL_RESULTS])
@pytest.mark.parametrize("tools", [False, True], ids=["no tools", "tools"])
def test_a_tools_result(tmp_path, label, put, imports, tools):
    call = ('client.chat.completions.create(model="m", messages=messages' + (", tools=[]" if tools else "")
            + ")  # PROMPT")
    text = (imports + "\n" if imports else "") + OPENAI + "\n\ndef handle(arg):\n    " + put + "\n    " + call + "\n"
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-002" if tools else "INP-001", _where(text, TOOL))]


def test_a_tools_result_written_out_is_no_source(tmp_path):
    """Green before L81 by design."""
    text = (OPENAI + "\n\ndef handle():\n"
            '    messages = [{"role": "tool", "tool_call_id": "1", "content": "done"}]\n    ' + SECOND)
    assert _places(_project(tmp_path, {"app.py": text})) == []


# ── 9 · D2, the steps, the stops and the mark ────────────────────────────────────────────────────────────────────
def test_one_step_into_a_function_that_makes_the_call(tmp_path):
    text = (OPENAI + "import requests\n\n\ndef ask(page):\n"
            '    client.chat.completions.create(model="m", messages=[{"role": "user", "content": page}])  # PROMPT\n'
            "\n\ndef handle(arg):\n    ask(requests.get(arg).text)  # SOURCE\n")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, WEB, function="ask"))]


def test_one_step_back_from_a_function_returning_the_source(tmp_path):
    text = (OPENAI + "from tools import fetch\n\n\ndef handle(arg):\n    page = fetch(arg)\n"
            '    client.chat.completions.create(model="m", messages=[{"role": "user", "content": page}])  # PROMPT\n')
    tools = "import requests\n\n\ndef fetch(url):\n    return requests.get(url).text  # SOURCE\n"
    root = _project(tmp_path, {"app.py": text, "tools.py": tools})
    expected = {"file": "app.py", "line": _line(text, "# PROMPT"), "function": "handle", "source_file": "tools.py",
                "source_line": _line(tools, "# SOURCE"), "source": WEB}
    assert _places(root) == [("INP-001", expected)]


def test_the_stops_are_counted_by_reason(tmp_path):
    text = (OPENAI + "import requests\nimport somelib\n\n\ndef deeper(page):\n"
            '    client.chat.completions.create(model="m", messages=[{"role": "user", "content": page}])\n'
            "\n\ndef ask(page):\n    deeper(page)\n\n\ndef handle(arg):\n    page = requests.get(arg).text\n"
            "    ask(page)\n    somelib.send(page)\n    handle.last = page\n")
    found = _inputs(_project(tmp_path, {"app.py": text}))
    assert found is not None and found.places == []
    assert found.block["stopped"] == {"beyond one step": 1, "outside the scanned folder": 1,
                                      "stored on an object or in a global": 1, "an expression too long to follow": 0,
                                      "handed to code it could not find": 0}


def test_a_method_on_a_source_is_followed_not_stopped(tmp_path):
    text = _app("import requests", "text = requests.get(arg).json()  # SOURCE")
    found = _inputs(_project(tmp_path, {"app.py": text}))
    assert found is not None and found.block["stopped"]["handed to code it could not find"] == 0


def test_a_line_marked_checked_raises_nothing_and_is_counted(tmp_path):
    text = _app("import requests", "text = requests.get(arg).text",
                prompt=PROMPT.replace("# PROMPT", "# foxy: checked"))
    found = _inputs(_project(tmp_path, {"app.py": text}))
    assert found is not None and found.places == [] and found.block["marked"] == 1


def test_a_call_at_module_level_has_no_function_key(tmp_path):
    text = (OPENAI + "import requests\n\npage = requests.get(\"https://example.com/\").text  # SOURCE\n"
            'client.chat.completions.create(model="m", messages=[{"role": "user", "content": page}])  # PROMPT\n')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, WEB, function=None))]


def test_each_source_is_followed_on_its_own(tmp_path):
    text = (OPENAI + "import os\nimport requests\n\n\ndef handle(arg):\n"
            "    page = requests.get(arg).text  # WEB\n    key = os.environ[\"OPENAI_API_KEY\"]  # KEY\n"
            '    client.chat.completions.create(model="m", messages=[{"role": "user", "content": page + key}])  # PROMPT\n')
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, WEB, origin="# WEB")), ("INP-003", _where(text, SETTING, origin="# KEY"))]


# ── 10 · the report, the page and the terminal (33.3) ────────────────────────────────────────────────────────────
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


#: Two sources of outside text reaching one prompt, one reaching another, a secret, one cleared by a number, one
#: marked, one stored, one handed outside.
EVERYTHING = (OPENAI + "import os\nimport requests\nimport somelib\n\n\ndef handle(arg):\n"
              "    page = requests.get(arg).text  # WEB\n"
              "    with open(arg) as fh:  # NAMED\n        notes = fh.read()\n"
              '    client.chat.completions.create(model="m", messages=[{"role": "user", "content": page + notes}])  # PROMPT\n'
              '    client.responses.create(model="m", input="hi", instructions=page)  # SECOND\n'
              '    key = os.environ["OPENAI_API_KEY"]  # KEY\n'
              '    client.responses.create(model="m", input=key)  # THIRD\n'
              '    size = int(requests.get(arg).text)\n'
              '    client.responses.create(model="m", input=str(size))  # FOURTH\n'
              '    client.responses.create(model="m", input=page)  # foxy: checked\n'
              "    somelib.send(page)\n    handle.last = page\n")


def test_the_report_block(tmp_path, capsys):
    code, _, err = _inspect(capsys, _project(tmp_path, {"app.py": EVERYTHING}), "--no-security")
    assert code == 0, err
    report = _report()
    sources = dict.fromkeys(KINDS, 0)
    sources.update({WEB: 2, NAMED: 1, AI: 5})
    assert report["inputs"] == {
        "calls": 5, "sources": sources, "secrets": {SETTING: 1, STORE: 0, CRED: 0, WRITTEN: 0},
        "reached": 3, "checked": 1, "marked": 1,
        "stopped": {"beyond one step": 0, "outside the scanned folder": 1, "stored on an object or in a global": 1,
                    "an expression too long to follow": 0, "handed to code it could not find": 0}}
    assert list(report["inputs"]["sources"]) == list(KINDS) and list(report["inputs"]["secrets"]) == list(SECRETS)
    assert list(report["inputs"]["stopped"]) == list(STOPPED)
    by_id = {f["id"]: f for f in report["findings"]}
    assert by_id["INP-001"]["where"] == [_where(EVERYTHING, WEB, origin="# WEB"), _where(EVERYTHING, NAMED, origin="# NAMED")]
    assert by_id["INP-002"]["where"] == [_where(EVERYTHING, WEB, place="# SECOND", origin="# WEB")]
    assert by_id["INP-003"]["where"] == [_where(EVERYTHING, SETTING, place="# THIRD", origin="# KEY")]
    assert all(by_id[f]["source"] == "the code" for f in ("INP-001", "INP-002", "INP-003"))
    assert report["answer_paths"]["calls"] == 5          # Q10: the answer follower's block keeps its shape


def test_the_block_is_integers_only(tmp_path, capsys):
    _inspect(capsys, _project(tmp_path, {"app.py": EVERYTHING}), "--no-security")
    block = _report()["inputs"]
    assert set(block) == {"calls", "sources", "secrets", "reached", "checked", "marked", "stopped"}
    assert all(type(v) is int for v in [*(block[k] for k in ("calls", "reached", "checked", "marked")),
                                        *block["sources"].values(), *block["secrets"].values(),
                                        *block["stopped"].values()])


ABOVE = ("Foxy followed text from outside your app, and secrets from your settings, through the code it read to the "
         "prompts of your AI calls. It followed them as it follows an AI's answer: inside the function, one step into a "
         "function of yours, and one step back to the code that called it.")
NO_CALL = "No AI call was found, so nothing going into an AI was followed."
NO_PLACE = "No AI prompt takes text from outside or a secret with no check on the way."
LAST = "A clean result means Foxy found no such path in the code it read. It is not proof that none exists."
#: The place words, one per kind (33.3: the words of the manual's lists).
PHRASES = {
    WEB: "a web page or another system's answer", EMAIL: "an email", FILE: "an uploaded file or a document",
    SEARCH: "a search result or a result from a document store", AI: "another AI's answer", TOOL: "a tool's result",
    DB: "text read from your database", CHAT: "a message read from Slack, Discord or Telegram",
    CLOUD: "a file from cloud storage or a message from a queue", SPEECH: "speech or a picture turned into text",
    NAMED: "a file opened by a name your code does not write out", SETTING: "a setting whose name says it is a secret",
    STORE: "a value from a secrets store", CRED: "a credential file", WRITTEN: "text in your code shaped like a secret",
}


def _section(html: str) -> str:
    start = html.index('<section aria-labelledby="h-inputs">')
    return html[start:html.index("</section>", start) + len("</section>")]


def test_the_page_section_and_its_sentences(tmp_path, capsys):
    _inspect(capsys, _project(tmp_path, {"app.py": EVERYTHING}), "--no-security")
    html = _html()
    section = _section(html)
    assert '<h2 id="h-inputs">What goes into the AI</h2>' in section
    assert section.index(ABOVE) < section.index("<dl") < section.index('id="inp-001"') < section.index(LAST)
    assert section.endswith(f"<p>{LAST}</p></section>")
    assert ("<dt>AI calls whose prompts were read</dt><dd>5</dd>"
            "<dt>Text from outside followed</dt><dd>web (2), email (0), file (0), search (0), another AI (5), tool "
            "result (0), database (0), chat (0), cloud or queue (0), speech or picture (0), file named at run time "
            "(1)</dd>"
            "<dt>Secrets followed</dt><dd>setting (1), secrets store (0), credential file (0), written in the code "
            "(0)</dd>"
            "<dt>AI prompts that take one with no check</dt><dd>3</dd>"
            "<dt>AI prompts that take one after a check</dt><dd>1</dd>"
            "<dt>Lines marked <code># foxy: checked</code></dt><dd>1</dd>"
            "<dt>Not followed further</dt><dd>beyond one step (0), outside the scanned folder (1), stored on an "
            "object or in a global (1), an expression too long to follow (0), handed to code it could not find "
            "(0)</dd>") in section
    n, w = _line(EVERYTHING, "# PROMPT"), _line(EVERYTHING, "# WEB")
    assert (f"<li><code>app.py:{n}</code> in <code>handle</code>, {PHRASES[WEB]} from <code>app.py:{w}</code></li>"
            in section)
    k, t = _line(EVERYTHING, "# KEY"), _line(EVERYTHING, "# THIRD")
    assert f"<li><code>app.py:{t}</code> in <code>handle</code>, {PHRASES[SETTING]} from <code>app.py:{k}</code></li>" in section
    # after "Where the AI's answers go", and the evidence list leaves INP- findings out
    assert html.index('id="h-answers"') < html.index('id="h-inputs"') < html.index('id="h-ran"')
    findings = html[html.index('id="h-findings"'):html.index("</section>", html.index('id="h-findings"'))]
    assert 'id="inp-001"' not in findings


@pytest.mark.parametrize("kind", [*KINDS, *SECRETS])
def test_each_kinds_words_on_the_page(tmp_path, capsys, kind):
    rows: dict = {}
    for row in [*SOURCES, *SECRET_SOURCES]:
        rows.setdefault(row[0], (*row, "")[:5])            # the first row of each kind, with its module text
    if kind == WRITTEN:
        text = _app("", f"text = {OPENAI_SHAPED!r}  # SOURCE")
    else:
        _, _, imports, body, module = rows[kind]
        text = _app(imports, body, module=module)
    _inspect(capsys, _project(tmp_path, {"app.py": text}), "--no-security")
    n, s = _line(text, "# PROMPT"), _line(text, "# SOURCE")
    assert (f"<li><code>app.py:{n}</code> in <code>handle</code>, {PHRASES[kind]} from <code>app.py:{s}</code></li>"
            in _section(_html()))


def test_a_place_at_module_level_on_the_page(tmp_path, capsys):
    text = (OPENAI + "import requests\n\npage = requests.get(\"https://example.com/\").text  # SOURCE\n"
            'client.chat.completions.create(model="m", messages=[{"role": "user", "content": page}])  # PROMPT\n')
    _inspect(capsys, _project(tmp_path, {"app.py": text}), "--no-security")
    n, s = _line(text, "# PROMPT"), _line(text, "# SOURCE")
    assert f"<li><code>app.py:{n}</code>, {PHRASES[WEB]} from <code>app.py:{s}</code></li>" in _section(_html())


def test_the_page_with_no_ai_call(tmp_path, capsys):
    _inspect(capsys, _project(tmp_path, {"app.py": "import requests\n\nrequests.get('https://example.com/')\n"}),
             "--no-security")
    section = _section(_html())
    assert f'<p class="empty">{NO_CALL}</p>' in section and NO_PLACE not in section
    assert section.endswith(f"<p>{LAST}</p></section>")


def test_the_page_with_calls_and_no_place(tmp_path, capsys):
    _inspect(capsys, _project(tmp_path, {"app.py": _app("", 'text = "hello"')}), "--no-security")
    section = _section(_html())
    assert f'<p class="empty">{NO_PLACE}</p>' in section and NO_CALL not in section


def test_the_evidence_lists_sentence_when_only_inp_findings_exist(tmp_path, capsys):
    text = ('import requests\nimport foxy_audit as foxy\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\n'
            '@foxy.audit(policy="default", system_id="desk")\ndef handle(arg):\n'
            '    client.chat.completions.create(model="m", messages=[{"role": "user", "content": requests.get(arg).text}])\n')
    _inspect(capsys, _project(tmp_path, {"app.py": text}), "--no-security")
    assert {f["id"] for f in _report()["findings"]} == {"INP-001"}
    html = _html()
    findings = html[html.index('id="h-findings"'):html.index("</section>", html.index('id="h-findings"'))]
    assert ('<p class="empty">No finding about your evidence was raised. What goes into the AI is in its section '
            "below.</p>") in findings


def test_the_page_lists_twenty_places_then_says_how_many_more(tmp_path, capsys):
    body = "\n".join(f'    client.responses.create(model="m", input=page)  # P{i}' for i in range(23))
    text = (OPENAI + "import requests\n\n\ndef handle(arg):\n    page = requests.get(arg).text\n" + body + "\n")
    _inspect(capsys, _project(tmp_path, {"app.py": text}), "--no-security")
    section = _section(_html())
    assert section.count(f"{PHRASES[WEB]} from") == 20
    assert '<li class="more">and 3 more places, listed in report.json</li>' in section


def _inputs_line(out: str) -> list:
    return [line for line in out.splitlines() if line.startswith("  inputs: ")]


@pytest.mark.parametrize("files, line", [
    ({"app.py": EVERYTHING}, "  inputs: followed 3 sources of outside text and 1 secret: 3 AI prompts take one with "
                             "no check on the way"),
    ({"app.py": _app("import os\nimport requests", 'page = requests.get(arg).text\ntext = page + os.environ["API_KEY"]')},
     "  inputs: followed 1 source of outside text and 1 secret: 1 AI prompt takes one with no check on the way"),
    ({"app.py": _app("import requests", "text = str(int(requests.get(arg).text))")},
     "  inputs: followed 1 source of outside text and 0 secrets: no AI prompt takes one with no check on the way"),
    ({"app.py": _app("", 'text = "hello"')},
     "  inputs: followed 0 sources of outside text and 0 secrets: no AI prompt takes one with no check on the way"),
    ({"app.py": "import requests\n"}, "  inputs: no AI call found, so nothing going into an AI was followed"),
])
def test_the_terminal_line(tmp_path, capsys, files, line):
    code, out, err = _inspect(capsys, _project(tmp_path, files), "--no-security")
    assert code == 0, err
    assert _inputs_line(out) == [line], out
    lines = out.splitlines()
    assert lines.index(line) == [i for i, x in enumerate(lines) if x.startswith("  answers: ")][0] + 1
    code, out, err = _inspect(capsys, "--last")
    assert code == 0 and _inputs_line(out) == [line], out


NOT_SHOWN = "  inputs: not shown: this report's inputs block is not one this version reads"
GOOD = {"calls": 3, "sources": {**dict.fromkeys(KINDS, 0), WEB: 2, AI: 3}, "secrets": {**dict.fromkeys(SECRETS, 0), SETTING: 1},
        "reached": 2, "checked": 0, "marked": 0, "stopped": dict.fromkeys(STOPPED, 0)}


def _planted(block) -> None:
    folder = _report_folder()
    folder.mkdir(parents=True, exist_ok=True)
    report = {"schema": "foxy-inspect-v1", "root": "proj", "summary": {"findings": 0, "high": 0, "medium": 0, "low": 0},
              "findings": [], "audited_functions": [], "while_it_ran": [],
              "coverage": {"files_scanned": 1, "not_parsed": [], "skipped": [], "ai_calls": 0, "unaudited": 0,
                           "limit": ""}}
    if block is not None:
        report["inputs"] = block
    (folder / "report.json").write_text(json.dumps(report), encoding="utf-8")


def test_last_builds_the_line_from_the_integers_only(tmp_path, capsys):
    _planted({**GOOD, "note": CANARY, "sources": {**GOOD["sources"], CANARY: 4}, "stopped": {**GOOD["stopped"], "why": CANARY}})
    code, out, err = _inspect(capsys, "--last")
    assert code == 0 and CANARY not in out + err
    assert _inputs_line(out) == ["  inputs: followed 2 sources of outside text and 1 secret: 2 AI prompts take one "
                                 "with no check on the way"]


@pytest.mark.parametrize("block", [
    {**GOOD, "reached": CANARY}, {**GOOD, "calls": -1}, {**GOOD, "calls": True}, {"calls": 1},
    {**GOOD, "sources": {WEB: 1}}, {**GOOD, "secrets": {**GOOD["secrets"], SETTING: CANARY}}, {**GOOD, "secrets": None},
    {**GOOD, "stopped": {"beyond one step": CANARY}}, {**GOOD, "stopped": None}, [1, 2], CANARY,
    {**GOOD, "calls": 0, "reached": 2},
])
def test_last_never_prints_a_block_it_does_not_read(tmp_path, capsys, block):
    _planted(block)
    code, out, err = _inspect(capsys, "--last")
    assert code == 0 and "Traceback" not in out + err and CANARY not in out + err
    assert _inputs_line(out) == [NOT_SHOWN], out


def test_last_on_a_report_written_before_the_block_prints_no_line(tmp_path, capsys):
    """Green before L81 by design: an older report's missing block reads as "not looked at", so no line."""
    _planted(None)
    code, out, _ = _inspect(capsys, "--last")
    assert code == 0 and _inputs_line(out) == []


def test_fail_on_counts_inp_findings(tmp_path, capsys):
    text = ('import requests\nimport foxy_audit as foxy\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\n'
            '@foxy.audit(policy="default", system_id="desk")\ndef handle(arg):\n'
            '    client.chat.completions.create(model="m", messages=[{"role": "user", "content": requests.get(arg).text}])\n')
    root = _project(tmp_path, {"app.py": text})
    assert _inspect(capsys, root, "--no-security", "--fail-on", "medium")[0] == 1
    assert _inspect(capsys, root, "--no-security", "--fail-on", "high")[0] == 0


def test_q10_an_answer_in_another_prompt_keeps_its_answer_paths_count(tmp_path):
    """Green before L81 by design: the answer follower counts it as before, and raises no OUT finding for it."""
    text = (OPENAI + "\n\ndef handle():\n    " + FIRST
            + '    messages = [{"role": "user", "content": first.choices[0].message.content}]\n    ' + SECOND)
    answers = scanner.scan(str(_project(tmp_path, {"app.py": text}))).answers
    assert answers.places == [] and answers.block["stopped"]["handed to code it could not find"] == 1


# ── 11 · the catalogue (10.4, 33.2) ──────────────────────────────────────────────────────────────────────────────
LLM01 = " OWASP's 2025 list names this LLM01, prompt injection."
LLM02 = " OWASP's 2025 list names this LLM02, sensitive information disclosure."
LLM05 = " OWASP's 2025 list names this LLM05, improper output handling."
LLM06 = " OWASP's 2025 list names this LLM06, excessive agency."
WORDS = {
    "INP-001": ("medium", "Text from outside reaches an AI prompt",
                "Text the app took from outside, such as a web page, an email, a file, a search result or another AI's "
                "answer, is put into a prompt. Whoever wrote that text can hide orders in it that the AI may follow."
                + LLM01,
                "Keep outside text out of the AI's instructions, put it in its own message marked as data, and check "
                "what the AI asks for before your app acts on it."),
    "INP-002": ("high", "Text from outside reaches an AI's instructions, or a call that can run tools",
                "Text the app took from outside is put into the AI's instructions, or into a call that lets the AI run "
                "tools. Hidden orders in it carry the weight of your own instructions, or can make the AI act." + LLM01,
                "Move outside text out of the instructions into its own message, and let a call that holds it run "
                "tools only after a check, or not at all."),
    "INP-003": ("high", "A secret reaches an AI prompt",
                "A password, key or token from the app's settings, a secrets store or a credential file, or text shaped "
                "like one, is put into a prompt. It goes to the AI company with the prompt, and can come back out in "
                "an answer." + LLM02,
                "Never put a secret in a prompt. Give the AI only what it needs, and let your code use the key itself."),
}


def test_the_three_findings_their_words_rows_and_modes():
    for fid, (severity, title, explanation, fix) in WORDS.items():
        f = catalogue.BY_ID.get(fid)
        assert f is not None, fid
        assert (f.severity, f.title, f.explanation, f.fix) == (severity, title, explanation, fix), fid
        assert f.modes == ("light", "deep") and f.rows_by_tag == (), fid
    assert [r.id for r in catalogue.BY_ID["INP-001"].rows] == ["SOC2-004", "HIPAA-011", "GDPR-005", "EUAI-006"]
    assert catalogue.BY_ID["INP-002"].rows == catalogue.BY_ID["INP-001"].rows
    assert catalogue.BY_ID["INP-003"].rows == catalogue.BY_ID["SEC-001"].rows
    assert [f.id for f in catalogue.CATALOGUE][-3:] == ["INP-001", "INP-002", "INP-003"]


def test_every_owasp_number_names_the_2025_list():
    """33.2: the four sentences exactly, and every finding that names OWASP ends with one of them."""
    assert (catalogue._LLM01, catalogue._LLM02, catalogue._LLM05, catalogue._LLM06) == (LLM01, LLM02, LLM05, LLM06)
    named = [f for f in catalogue.CATALOGUE if "OWASP" in f.explanation]
    assert {f.id for f in named} >= {f"OUT-{n:03d}" for n in range(1, 18)} | set(WORDS)
    for f in named:
        assert f.explanation.endswith((LLM01, LLM02, LLM05, LLM06)), f.id
        assert "OWASP lists" not in f.explanation, f.id


# ── 12 · content-blind, and the project is never run ────────────────────────────────────────────────────────────
def test_no_project_text_or_setting_name_reaches_the_report_the_page_or_the_terminal(tmp_path, capsys):
    name = "CANARY_L81_API_KEY"
    text = _app("import os\nimport requests",
                f'page = requests.get(arg + "{CANARY}").text  # {CANARY}\ntext = page + os.environ["{name}"]')
    code, out, err = _inspect(capsys, _project(tmp_path, {"app.py": text}), "--no-security")
    assert code == 0, err
    for said in (out + err, (_report_folder() / "report.json").read_text(encoding="utf-8"), _html()):
        assert CANARY not in said and name not in said
    assert {"INP-001", "INP-003"} <= {f["id"] for f in _report()["findings"]}


def test_a_project_module_is_never_imported(tmp_path, capsys):
    marker = tmp_path / "imported.txt"
    tools = (f"import requests\nopen({str(marker)!r}, 'w').write('ran')\n\n\ndef fetch(url):\n"
             "    return requests.get(url).text\n")
    app = (OPENAI + "from tools import fetch\n\n\ndef handle(arg):\n"
           '    client.chat.completions.create(model="m", messages=[{"role": "user", "content": fetch(arg)}])\n')
    root = _project(tmp_path, {"tools.py": tools, "app.py": app})
    assert [fid for fid, _ in _places(root)] == ["INP-001"]
    code, _, err = _inspect(capsys, root, "--no-security")
    assert code == 0, err
    assert not marker.exists(), "the follower imported or ran the project"


# ── 13 · rework 1 (F7 Amendment 34, R1 to R8): MAIN's probe cases at f6f954d6, and their controls ─────────────────
GEMINI_FIRST = 'first = gc.models.generate_content(model="m", contents="hi")  # SOURCE\n'
CLAUDE_FIRST = 'first = claude.messages.create(model="m", max_tokens=9, messages=[])  # SOURCE\n'
LC_FIRST = 'first = llm.invoke("hi")  # SOURCE\n'


def _two(head: str, first: str, body: str) -> str:
    """Another AI's answer (marked SOURCE) reaching a second call (marked PROMPT) through ``body``; compiled here, so a
    fixture that does not parse fails at once (the falsification found one that read nothing)."""
    text = head + "\n\ndef handle():\n    " + first + "".join("    " + line + "\n" for line in body.split("\n"))
    compile(text, "app.py", "exec")
    return text


#: R1: google-genai's contents and LangChain's ChatMessage take the role written; a Gemini call's text items are the
#: user's turn; outside it, a list whose first item is written out is no role tuple.
R1_CASES = [
    ("another AI's answer in UserContent", GENAI, GEMINI_FIRST,
     'gc.models.generate_content(model="m", contents=[types.UserContent(parts=[types.Part.from_text(text=first.text)])])'
     "  # PROMPT", "INP-001"),
    ("another AI's answer in Content with the user role", GENAI, GEMINI_FIRST,
     'gc.models.generate_content(model="m", contents=[types.Content(role="user", parts=[types.Part.from_text('
     'text=first.text)])])  # PROMPT', "INP-001"),
    ("another AI's answer in Content with the system role", GENAI, GEMINI_FIRST,
     'gc.models.generate_content(model="m", contents=[types.Content(role="system", parts=[first.text])])  # PROMPT',
     "INP-002"),
    ("a Gemini call's text item first", GENAI, GEMINI_FIRST,
     'gc.models.generate_content(model="m", contents=[first.text, "Summarise it"])  # PROMPT', "INP-001"),
    ("a Gemini chat's message list", GENAI, GEMINI_FIRST,
     'gc.chats.create(model="m").send_message([first.text, "Summarise it"])  # PROMPT', "INP-001"),
    # controls: the assistant's turn is not counted
    ("another AI's answer in ModelContent", GENAI, GEMINI_FIRST,
     'gc.models.generate_content(model="m", contents=[types.ModelContent(parts=[types.Part.from_text(text=first.text'
     ")])])  # PROMPT", None),
    ("another AI's answer in Content with the model role", GENAI, GEMINI_FIRST,
     'gc.models.generate_content(model="m", contents=[types.Content(role="model", parts=[first.text])])  # PROMPT',
     None),
    # F7 Amendment 35, N1: a LangChain call's text items are the user's turn (no exception for a list there); the
    # first-item-written-out exception, a tuple's only, is held by the Gemini case above and by R1 (a) to (c)
    ("a LangChain list whose first item is written out", LANGCHAIN, LC_FIRST,
     'llm.invoke(["Summarise:", first.content])  # PROMPT', "INP-001"),
    ("a LangChain ChatMessage with the assistant role", LANGCHAIN + "from langchain_core.messages import ChatMessage\n",
     LC_FIRST, 'llm.invoke([ChatMessage(role="assistant", content=first.content)])  # PROMPT', None),
]


@pytest.mark.parametrize("label, head, first, body, finding", R1_CASES, ids=[c[0] for c in R1_CASES])
def test_r1_the_role_written_and_a_gemini_calls_text_items(tmp_path, label, head, first, body, finding):
    text = _two(head, first, body)
    expected = [(finding, _where(text, AI))] if finding else []
    assert _places(_project(tmp_path, {"app.py": text})) == expected, label


def test_r1_a_gemini_calls_text_item_after_written_out_text(tmp_path):
    """Green at f6f954d6 by design (the list exception let it through there); R1 keeps it counted."""
    text = _two(GENAI, GEMINI_FIRST, 'gc.models.generate_content(model="m", contents=["Summarise:", first.text])'
                                     "  # PROMPT")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI))]


def test_r1_a_model_content_whose_part_is_no_list_is_the_assistants_turn(tmp_path):
    """Added for the falsification (R1's own assistant mark: elsewhere the list a part sits in marks it too); green at
    f6f954d6 by design (the contents list marked it there)."""
    text = _two(GENAI, GEMINI_FIRST, 'gc.models.generate_content(model="m", contents=[types.ModelContent('
                                     "parts=types.Part.from_text(text=first.text))])  # PROMPT")
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_r1_a_gemini_calls_text_item_beside_the_assistants_turn_counts(tmp_path):
    """Added for the falsification (a text item put into the user's turn, beside a model turn holding the same answer);
    red at f6f954d6 (the list's assistant mark covered the text item there)."""
    text = _two(GENAI, GEMINI_FIRST, 'gc.models.generate_content(model="m", contents=[types.ModelContent(parts=['
                                     "types.Part.from_text(text=first.text)]), first.text])  # PROMPT")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI))]


def test_r1_a_gemini_calls_text_item_made_a_number_stays_checked(tmp_path):
    """Added for the falsification (a checked item is not put into the user's turn); green at f6f954d6 by design."""
    text = _two(GENAI, GEMINI_FIRST, 'gc.models.generate_content(model="m", contents=[str(int(first.text)), "Add one"])'
                                     "  # PROMPT")
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_r1_a_chat_message_with_the_system_role_is_inp_002(tmp_path):
    head = LANGCHAIN + "from langchain_core.messages import ChatMessage\n"
    text = _shape(head, 'llm.invoke([ChatMessage(role="system", content=text)])')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-002", _where(text, WEB))]


def test_r2_an_answer_straight_in_the_instructions_counts(tmp_path):
    """MAIN's probe: the same answer is also replayed as an assistant turn in the history."""
    text = _two(ANTHROPIC, CLAUDE_FIRST, 'reply = first.content[0].text\n'
                                         'history = [{"role": "assistant", "content": reply}]\n'
                                         'claude.messages.create(model="m", max_tokens=9, system=reply, messages=history)'
                                         "  # PROMPT")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-002", _where(text, AI))]


R3_CASES = [
    ("an Anthropic reply replayed as an assistant text block",
     'history = [{"role": "assistant", "content": [{"type": "text", "text": first.content[0].text}]}]', None),
    ("an input_text block in an assistant message",
     'history = [{"role": "assistant", "content": [{"type": "input_text", "text": first.content[0].text}]}]', None),
    ("the same text block in a user message",
     'history = [{"role": "user", "content": [{"type": "text", "text": first.content[0].text}]}]', "INP-001"),
]


@pytest.mark.parametrize("label, put, finding", R3_CASES, ids=[c[0] for c in R3_CASES])
def test_r3_a_content_block_takes_its_messages_role(tmp_path, label, put, finding):
    text = _two(ANTHROPIC, CLAUDE_FIRST, put + '\nclaude.messages.create(model="m", max_tokens=9, messages=history)'
                                               "  # PROMPT")
    assert _places(_project(tmp_path, {"app.py": text})) == ([(finding, _where(text, AI))] if finding else []), label


R4_CASES = [
    ("Path.home() and .ssh and id_rsa", "from pathlib import Path",
     'text = open(Path.home() / ".ssh" / "id_rsa").read()  # SOURCE'),
    ("Path.home() and .aws and credentials, read_text", "from pathlib import Path",
     'text = (Path.home() / ".aws" / "credentials").read_text()  # SOURCE'),
    ("credentials.json", "", 'text = open("credentials.json").read()  # SOURCE'),
    ("a client_secret json from Path.cwd()", "from pathlib import Path",
     'text = (Path.cwd() / "client_secret_123.apps.json").read_text()  # SOURCE'),
    ("token.json", "", 'text = open("token.json").read()  # SOURCE'),
    (".env", "", 'text = open(".env").read()  # SOURCE'),
    ("the HOME setting joined with .ssh and id_rsa", "import os",
     'text = open(os.path.join(os.environ["HOME"], ".ssh", "id_rsa")).read()  # SOURCE'),
    ("the USERPROFILE setting and .netrc", "import os",
     'text = open(os.getenv("USERPROFILE") + "/.netrc").read()  # SOURCE'),
]


@pytest.mark.parametrize("label, imports, body", R4_CASES, ids=[c[0] for c in R4_CASES])
def test_r4_a_credential_file_named_from_the_home_folder_or_a_new_name(tmp_path, label, imports, body):
    text = _app(imports, body)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-003", _where(text, CRED))], label


def test_r4_a_credential_file_beside_the_code_read_with_read_text(tmp_path):
    """Added for the falsification (``.parent`` and ``/`` on a path, read with ``read_text``); red at f6f954d6 (no
    source there)."""
    text = _app("from pathlib import Path",
                'text = (Path(__file__).parent / "service_account.json").read_text()  # SOURCE')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-003", _where(text, CRED))]


def test_r4_another_file_in_the_home_folder_is_a_file_named_at_run_time(tmp_path):
    """Green at f6f954d6 by design: the written-out test is unchanged for a name that is no credential file."""
    text = _app("from pathlib import Path", 'text = open(Path.home() / "notes.txt").read()  # SOURCE')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, NAMED))]


R5_CASES = [
    ("outside text in a two-star argument's messages",
     'req = {"model": "m", "messages": [{"role": "user", "content": text}]}', "INP-001"),
    ("outside text in a two-star argument's system message",
     'req = {"model": "m", "messages": [{"role": "system", "content": text}]}', "INP-002"),
]


@pytest.mark.parametrize("label, req, finding", R5_CASES, ids=[c[0] for c in R5_CASES])
def test_r5_a_prompt_passed_with_two_stars(tmp_path, label, req, finding):
    text = f"import requests\n{OPENAI}\n\ndef handle(arg):\n{SRC}    {req}\n    client.chat.completions.create(**req)  # PROMPT\n"
    assert _places(_project(tmp_path, {"app.py": text})) == [(finding, _where(text, WEB))], label


def test_r5_a_two_star_argument_with_no_followed_value_is_no_place(tmp_path):
    """Green at f6f954d6 by design."""
    text = (f"import requests\n{OPENAI}\n\ndef handle(arg):\n{SRC}    req = {{\"model\": \"m\", \"messages\": []}}\n"
            "    client.chat.completions.create(**req)\n")
    assert _places(_project(tmp_path, {"app.py": text})) == []


@pytest.mark.parametrize("label, call", [
    ("a GenerateContentConfig with tools None",
     'gc.models.generate_content(model="m", contents=text, config=types.GenerateContentConfig(tools=None, temperature=0))'),
    ("a config dict with tools None", 'gc.models.generate_content(model="m", contents=text, config={"tools": None})'),
], ids=["config call", "config dict"])
def test_r6_tools_none_is_no_tools(tmp_path, label, call):
    text = _shape(GENAI, call)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, WEB))], label


def test_r7_no_parsed_file_keeps_a_module_table_after_the_scan(tmp_path, monkeypatch):
    from foxy_audit.inspector import answers
    seen = []
    real = answers.follow

    def follow(files, *rest):
        seen.extend(files)
        return real(files, *rest)
    monkeypatch.setattr(answers, "follow", follow)
    scanner.scan(str(_project(tmp_path, {"app.py": _app("import requests", "text = requests.get(arg).text")})))
    assert seen and not [f.rel for f in seen if "_followed_as" in vars(f)]


R8_SETTINGS = 'class Settings(BaseSettings):\n    token: str = ""\n\n\nsettings = Settings()'


def test_r8_a_settings_field_only_on_its_settings_object(tmp_path):
    text = _app("from pydantic_settings import BaseSettings",
                "secret = settings.token  # SOURCE\nother = arg.token\ntext = secret + other", module=R8_SETTINGS)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-003", _where(text, SETTING))]


@pytest.mark.parametrize("label, files", [
    ("an instance made at the read", {"app.py": _app("from pydantic_settings import BaseSettings",
                                                     "text = Settings().token  # SOURCE",
                                                     module='class Settings(BaseSettings):\n    token: str = ""')}),
    ("the settings object imported from another file",
     {"config.py": "from pydantic_settings import BaseSettings\n\n\n" + R8_SETTINGS + "\n",
      "app.py": _app("from config import settings", "text = settings.token  # SOURCE")}),
], ids=["made at the read", "imported"])
def test_r8_the_settings_object_made_here_or_imported(tmp_path, label, files):
    """Green at f6f954d6 by design (any attribute of that name was read there); held after R8."""
    root = _project(tmp_path, files)
    assert _places(root) == [("INP-003", _where(files["app.py"], SETTING))], label


def test_r8_the_same_field_on_another_classs_object_made_or_imported(tmp_path):
    """Added for the falsification (which class made the object, and what the other module binds the name to); red at
    f6f954d6 (each `.token` there a setting)."""
    config = ("from pydantic_settings import BaseSettings\n\n\n" + R8_SETTINGS
              + '\n\n\nclass Chunk:\n    token: str = ""\n\n\nchunk = Chunk()\n')
    app = _app("from config import settings, chunk, Chunk",
               "secret = settings.token  # SOURCE\nimported = chunk.token\nmade = Chunk().token\n"
               "text = secret + imported + made")
    assert _places(_project(tmp_path, {"config.py": config, "app.py": app})) == [("INP-003", _where(app, SETTING))]


# ── 14 · rework 2 (F7 Amendment 35, N1 to N8): MAIN's tests at fe221d83, and their controls ─────────────────────────
LC_HEAD = LANGCHAIN + "from langchain_core.messages import AIMessage\n"

#: N1: for a Gemini call and a LangChain call, text read from another AI's answer and put into a list or a fill is the
#: user's turn; a written assistant role, or the answer object itself put back, is not. Elsewhere it stays the
#: assistant's turn.
N1_CASES = [
    ("Gemini: a list of the answer's text bound to a name", GENAI, GEMINI_FIRST,
     'parts = [first.text]\ngc.models.generate_content(model="m", contents=parts)  # PROMPT', "INP-001"),
    ("Gemini chat: a list of the answer's text bound to a name", GENAI, GEMINI_FIRST,
     'msgs = [first.text]\ngc.chats.create(model="m").send_message(msgs)  # PROMPT', "INP-001"),
    ("LangChain: the answer's text appended", LC_HEAD, LC_FIRST,
     "msgs = []\nmsgs.append(first.content)\nllm.invoke(msgs)  # PROMPT", "INP-001"),
    ("LangChain: a name bound to the answer's text, in a list", LC_HEAD, LC_FIRST,
     "reply = first.content\nllm.invoke([reply])  # PROMPT", "INP-001"),
    # controls
    ("LangChain: the AIMessage itself appended", LC_HEAD, LC_FIRST,
     "msgs = []\nmsgs.append(first)\nllm.invoke(msgs)  # PROMPT", None),
    ("LangChain: the answer's text in an AIMessage", LC_HEAD, LC_FIRST,
     "msgs = []\nmsgs.append(AIMessage(content=first.content))\nllm.invoke(msgs)  # PROMPT", None),
    ("Gemini: the candidate's content put back", GENAI, GEMINI_FIRST,
     'history = [first.candidates[0].content]\ngc.models.generate_content(model="m", contents=history)  # PROMPT',
     None),
    ("OpenAI: the answer's text in a list stays the assistant's", OPENAI, FIRST,
     'messages = [first.choices[0].message.content]\nclient.chat.completions.create(model="m", messages=messages)'
     "  # PROMPT", None),
]


@pytest.mark.parametrize("label, head, first, body, finding", N1_CASES, ids=[c[0] for c in N1_CASES])
def test_n1_text_put_into_a_list_or_a_fill_is_the_users_turn_for_gemini_and_langchain(tmp_path, label, head, first,
                                                                                       body, finding):
    text = _two(head, first, body)
    assert _places(_project(tmp_path, {"app.py": text})) == ([(finding, _where(text, AI))] if finding else []), label


RESP_FIRST = 'first = client.responses.create(model="m", input="hi")  # SOURCE\n'


@pytest.mark.parametrize("label, bind", [
    ("a list display", 'items = [{"role": "user", "content": "hi"}]'),
    ("list()", "items = list()"),
    ("a fill target", 'items = start()\nitems.append({"role": "user", "content": "hi"})'),
], ids=["a list display", "list()", "a fill target"])
def test_n2_plus_equals_on_a_list_carries_as_extend_does(tmp_path, label, bind):
    """openai-cookbook's shape: the model's own output replayed with += is the assistant's turn."""
    text = _two(OPENAI, RESP_FIRST, bind + '\nitems += first.output\nclient.responses.create(model="m", input=items)'
                                          "  # PROMPT")
    assert _places(_project(tmp_path, {"app.py": text})) == [], label


def test_n2_plus_equals_on_text_still_counts(tmp_path):
    """Green at fe221d83 by design."""
    text = _two(OPENAI, RESP_FIRST, 'prompt = "Summarise: "\nprompt += first.output_text\n'
                                    'client.responses.create(model="m", input=prompt)  # PROMPT')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI))]


#: N3: a Gemini model or chat built with tools makes the calls made on it able to run tools.
N3_CASES = [
    ("a GenerativeModel built with tools", LEGACY + 'model = genai.GenerativeModel("m", tools=[print])',
     "model.generate_content(text)", "INP-002"),
    ("a chat started on it", LEGACY + 'model = genai.GenerativeModel("m", tools=[print])',
     "model.start_chat().send_message(text)", "INP-002"),
    ("a chat created with a config holding tools", GENAI,
     'gc.chats.create(model="m", config=types.GenerateContentConfig(tools=[print])).send_message(text)', "INP-002"),
    ("a chat bound to a name, its config a dict",
     GENAI + 'chat = gc.chats.create(model="m", config={"tools": [print]})',
     "chat.send_message(text)", "INP-002"),
    # controls
    ("a GenerativeModel with no tools", LEGACY + 'model = genai.GenerativeModel("m")', "model.generate_content(text)",
     "INP-001"),
    ("a GenerativeModel with tools None", LEGACY + 'model = genai.GenerativeModel("m", tools=None)',
     "model.generate_content(text)", "INP-001"),
    ("a chat whose config holds no tools", GENAI + 'chat = gc.chats.create(model="m", config={"temperature": 0})',
     "chat.send_message(text)", "INP-001"),
]


@pytest.mark.parametrize("label, head, call, finding", N3_CASES, ids=[c[0] for c in N3_CASES])
def test_n3_a_gemini_model_or_chat_built_with_tools(tmp_path, label, head, call, finding):
    text = _shape(head, call)
    assert _places(_project(tmp_path, {"app.py": text})) == [(finding, _where(text, WEB))], label


#: N4: a method name Python's own library uses counts only on a receiver the library's client made.
N4_CASES = [
    ("re's search in a file importing tavily", "import re\nfrom tavily import TavilyClient",
     "text = PATTERN.search(arg).group(1)", 'PATTERN = re.compile(r"(\\w+)")', None),
    ("str's find in a file importing pymongo", "import pymongo", 'text = arg.find(":")', "", None),
    ("subprocess's poll in a file importing kafka", "import subprocess\nimport kafka",
     "proc = subprocess.Popen(arg)\ntext = proc.poll()", "", None),
    # controls
    ("TavilyClient's search", "from tavily import TavilyClient",
     'text = TavilyClient(api_key="k").search(arg)  # SOURCE', "", SEARCH),
    ("a MongoClient collection's find", "import pymongo",
     'text = pymongo.MongoClient()["app"]["notes"].find({})  # SOURCE', "", DB),
    ("a confluent_kafka Consumer's poll", "from confluent_kafka import Consumer",
     'consumer = Consumer({"group.id": "g"})\ntext = consumer.poll(1.0)  # SOURCE', "", CLOUD),
    # added for the falsification (an awaited receiver); green at fe221d83 by design
    ("an async playwright page's content", "from playwright.async_api import async_playwright",
     "async with async_playwright() as p:\n    browser = await p.chromium.launch()\n"
     "    page = await browser.new_page()\n    text = await page.content()  # SOURCE", "", WEB),
]


@pytest.mark.parametrize("label, imports, body, module, kind", N4_CASES, ids=[c[0] for c in N4_CASES])
def test_n4_a_name_pythons_library_uses_counts_only_on_the_librarys_client(tmp_path, label, imports, body, module,
                                                                           kind):
    text = _app(imports, body, module=module)
    assert _places(_project(tmp_path, {"app.py": text})) == ([("INP-001", _where(text, kind))] if kind else []), label


N5_SETTINGS = 'class Settings(BaseSettings):\n    openai_api_key: str = ""'
N5_FACTORY = "\n\n\n@lru_cache\ndef get_settings():\n    return Settings()"


@pytest.mark.parametrize("label, files", [
    ("a cached factory in the file", {"app.py": _app(
        "from functools import lru_cache\nfrom pydantic_settings import BaseSettings",
        "text = get_settings().openai_api_key  # SOURCE", module=N5_SETTINGS + N5_FACTORY)}),
    ("a cached factory imported", {
        "config.py": "from functools import lru_cache\nfrom pydantic_settings import BaseSettings\n\n\n" + N5_SETTINGS
                     + N5_FACTORY + "\n",
        "app.py": _app("from config import get_settings", "text = get_settings().openai_api_key  # SOURCE")}),
    ("a name bound to the factory's object", {"app.py": _app(
        "from functools import lru_cache\nfrom pydantic_settings import BaseSettings",
        "settings = get_settings()\ntext = settings.openai_api_key  # SOURCE", module=N5_SETTINGS + N5_FACTORY)}),
    # added for the falsification (the factory read in the module that binds the object); red at fe221d83
    ("the object another module binds from its factory, imported", {
        "config.py": "from functools import lru_cache\nfrom pydantic_settings import BaseSettings\n\n\n" + N5_SETTINGS
                     + N5_FACTORY + "\n\n\nsettings = get_settings()\n",
        "app.py": _app("from config import settings", "text = settings.openai_api_key  # SOURCE")}),
], ids=["in the file", "imported", "a name bound to it", "another module's object"])
def test_n5_the_cached_settings_factory_gives_the_settings_object(tmp_path, label, files):
    assert _places(_project(tmp_path, files)) == [("INP-003", _where(files["app.py"], SETTING))], label


def test_n5_a_factory_that_may_return_something_else_is_no_settings_object(tmp_path):
    """Green at fe221d83 by design."""
    module = (N5_SETTINGS + "\n\n\ndef get_settings(ready):\n    if ready:\n        return Settings()\n"
              "    return None")
    text = _app("from pydantic_settings import BaseSettings", "text = get_settings(arg).openai_api_key",
                module=module)
    assert _places(_project(tmp_path, {"app.py": text})) == []


#: N6: the word rule's cuts and plurals: (name, a secret?).
N6_NAMES = [
    *[(n, False) for n in ("PWD", "SESSION_TIMEOUT", "TOKEN_LIMIT", "AUTH_URL", "CERT_PATH", "KEY_FILE",
                           "SECRET_NAME", "TOKEN_PREFIX")],
    *[(n, True) for n in ("APP_SECRETS", "DB_CREDENTIALS", "API_KEYS", "AUTH_TOKENS", "DATABASE_URL", "MYSQL_PWD")],
]


@pytest.mark.parametrize("name, secret", N6_NAMES, ids=[n for n, _ in N6_NAMES])
def test_n6_the_word_rules_cuts_and_plurals(tmp_path, name, secret):
    text = _app("import os", f"text = os.environ[{name!r}]  # SOURCE")
    places = _places(_project(tmp_path, {"app.py": text}))
    assert places == ([("INP-003", _where(text, SETTING))] if secret else []), name


@pytest.mark.parametrize("label, imports, body", [
    ("a token.json in a folder from a setting", "import os\nfrom pathlib import Path",
     'text = (Path(os.environ["CONFIG_DIR"]) / "token.json").read_text()  # SOURCE'),
    ("credentials.json joined to a parameter", "import os",
     'text = open(os.path.join(arg, "credentials.json")).read()  # SOURCE'),
    ("an id_rsa in an f-string of a parameter", "", 'text = open(f"{arg}/.ssh/id_rsa").read()  # SOURCE'),
], ids=["a folder from a setting", "joined to a parameter", "an f-string"])
def test_n7_a_credential_file_in_any_folder(tmp_path, label, imports, body):
    text = _app(imports, body)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-003", _where(text, CRED))], label


def test_n7_another_file_in_a_folder_named_at_run_time_stays_a_file_named_at_run_time(tmp_path):
    """Green at fe221d83 by design."""
    text = _app("import os", 'text = open(os.path.join(arg, "notes.txt")).read()  # SOURCE')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, NAMED))]


#: N8: a name the scope or the module also binds by for, with, :=, an import or a parameter is not written out.
N8_CASES = [
    ("a for loop", "import sys", 'path = "default.txt"\nfor path in sys.argv[1:]:\n    text = open(path).read()'
                                 "  # SOURCE", ""),
    ("a with", "", 'path = "default.txt"\nwith choose() as path:\n    text = open(path).read()  # SOURCE', ""),
    ("a walrus", "", 'path = "default.txt"\nif (path := arg):\n    text = open(path).read()  # SOURCE', ""),
    ("an import in the module", "", "text = open(DATA_FILE).read()  # SOURCE",
     'try:\n    from local_settings import DATA_FILE\nexcept ImportError:\n    DATA_FILE = "default.txt"'),
]


@pytest.mark.parametrize("label, imports, body, module", N8_CASES, ids=[c[0] for c in N8_CASES])
def test_n8_a_file_name_bound_more_than_one_way_is_named_at_run_time(tmp_path, label, imports, body, module):
    text = _app(imports, body, module=module)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, NAMED))], label


def test_n8_a_file_name_bound_only_to_text_is_written_out(tmp_path):
    """Green at fe221d83 by design."""
    text = _app("", 'path = "default.txt"\ntext = open(path).read()')
    assert _places(_project(tmp_path, {"app.py": text})) == []


# ── 15 · L82 (F7 Amendment 37, F1 to F7): the inputs follower's fixes, #788 to #794, and their controls ───────────────
#: F1: a word part right after MAX, MIN, NUM, COUNT or TOTAL says no secret; a name holding the part WEBHOOK is a secret
#: when its last part is URL (a WEBHOOK right after a count says nothing either): (name, a secret?).
F1_NAMES = [
    *[(n, False) for n in ("MAX_TOKENS", "NUM_TOKENS", "MODEL_MAX_TOKENS", "MAX_SESSIONS", "MIN_TOKENS",
                           "TOTAL_TOKENS", "COUNT_TOKENS", "MAX_WEBHOOK_RETRIES")],
    ("SLACK_WEBHOOK_URL", True),
    # controls, green at dafd2ef3 by design: L81's secrets stay secrets; only the part right after a count is cut; a
    # flag naming a webhook keeps its first part's cut
    *[(n, True) for n in ("PGPASSWORD", "API_KEYS", "DATABASE_URL", "OPENAI_API_KEY")],
    ("ENABLE_WEBHOOK", False),
    # L82 rework 1, T5 (F7 Amendment 39): every part after a count says nothing, so this is no secret now
    ("MAX_RETRIES_API_KEY", False),
]


@pytest.mark.parametrize("name, secret", F1_NAMES, ids=[n for n, _ in F1_NAMES])
def test_f1_a_count_says_no_secret_and_a_webhook_is_one(tmp_path, name, secret):
    text = _app("import os", f"text = os.environ[{name!r}]  # SOURCE")
    places = _places(_project(tmp_path, {"app.py": text}))
    assert places == ([("INP-003", _where(text, SETTING))] if secret else []), name


#: F1 as F7 Amendment 38 narrows it: a name holding WEBHOOK is a secret when its last part is URL (the URL cut does not
#: apply to it); the other last-part cuts (ID, PORT, PATH and the rest) still apply: (name, a secret?).
F1_WEBHOOK = [("WEBHOOK_PORT", False), ("TELEGRAM_WEBHOOK_PATH", False), ("GITHUB_WEBHOOK_ID", False),
              ("SLACK_WEBHOOK_URL", True), ("WEBHOOK_URL", True),
              # added for the falsification, green at dafd2ef3 and 126d0786 by design: a WEBHOOK right after a count
              # does not lift the URL cut, so another word part does not make the URL a secret either (F1j)
              ("MAX_WEBHOOK_URL", False), ("MAX_WEBHOOK_TOKEN_URL", False)]


@pytest.mark.parametrize("name, secret", F1_WEBHOOK, ids=[n for n, _ in F1_WEBHOOK])
def test_f1_a_webhook_name_keeps_every_last_part_cut_but_url(tmp_path, name, secret):
    """Tests first for Amendment 38: WEBHOOK_PORT, TELEGRAM_WEBHOOK_PATH and GITHUB_WEBHOOK_ID red at 126d0786 (each a
    secret there); the two URLs green there and red at dafd2ef3."""
    text = _app("import os", f"text = os.environ[{name!r}]  # SOURCE")
    places = _places(_project(tmp_path, {"app.py": text}))
    assert places == ([("INP-003", _where(text, SETTING))] if secret else []), name


#: F2: MAIN's probe at dafd2ef3, a helper that opens the file its caller names.
READ_FILE = "\n\ndef read_file(path):\n    with open(path) as fh:  # OPEN\n        return fh.read()\n"
SYSTEM_PROMPT = ('    client.chat.completions.create(model="m", messages=[{"role": "system", "content": system}, '
                 '{"role": "user", "content": q}])  # PROMPT\n')


def _caller(call: str, helper: str = READ_FILE, head: str = OPENAI) -> str:
    """``head``, the helper, then ``handle``, whose instructions are what ``call`` (marked CALL) gives."""
    text = head + helper + f"\n\ndef handle(q, arg):\n    system = {call}  # CALL\n" + SYSTEM_PROMPT
    compile(text, "app.py", "exec")
    return text


def test_f2_mains_probe_a_file_the_caller_writes_out_raises_nothing(tmp_path):
    text = _caller('read_file("prompts/system.md")')
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_f2_a_helper_called_with_a_parameter_of_the_caller_raises_at_that_caller_as_today(tmp_path):
    """Green at dafd2ef3 by design: the finding and the place; where the source is named is the next test's."""
    text = _caller("read_file(arg)")
    places = _places(_project(tmp_path, {"app.py": text}))
    assert [(fid, {k: w[k] for k in ("file", "line", "function", "source")}) for fid, w in places] == [
        ("INP-002", {"file": "app.py", "line": _line(text, "# PROMPT"), "function": "handle", "source": NAMED})]


def test_f2_the_file_named_at_run_time_is_the_callers_at_that_call(tmp_path):
    text = _caller("read_file(arg)")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-002", _where(text, NAMED, origin="# CALL"))]


def test_f2_a_helper_called_both_ways_raises_for_the_second_call_only(tmp_path):
    text = (OPENAI + READ_FILE + "\n\ndef handle(arg):\n"
            '    system = read_file("prompts/system.md")\n'
            '    client.chat.completions.create(model="m", messages=[{"role": "system", "content": system}])\n'
            "    notes = read_file(arg)  # CALL\n"
            '    client.chat.completions.create(model="m", messages=[{"role": "user", "content": notes}])  # PROMPT\n')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, NAMED, origin="# CALL"))]


#: F2: each way a caller writes out the name it passes, or the helper builds it from the parameter and written-out
#: parts: (label, the helper, the call, the head).
F2_WRITTEN = [
    ("a keyword argument", READ_FILE, 'read_file(path="prompts/system.md")', OPENAI),
    ("the parameter's default", READ_FILE.replace("read_file(path)", 'read_file(path="prompts/system.md")'),
     "read_file()", OPENAI),
    ("a name the caller binds to text", READ_FILE, "read_file(PROMPT_FILE)",
     OPENAI + 'PROMPT_FILE = "prompts/system.md"\n'),
    ("a name joined to written-out parts",
     '\n\ndef read_file(name):\n    return open(os.path.join("prompts", name)).read()\n',
     'read_file("system.md")', "import os\n" + OPENAI),
    ("a path made from the parameter", "\n\ndef read_file(path):\n    return Path(path).read_text()\n",
     'read_file("prompts/system.md")', "from pathlib import Path\n" + OPENAI),
    ("pandas' reader", "\n\ndef read_file(path):\n    return pd.read_csv(path).to_string()\n",
     'read_file("data/rows.csv")', "import pandas as pd\n" + OPENAI),
    # added for the falsification (red at dafd2ef3): a keyword-only parameter's default
    ("a keyword-only default", READ_FILE.replace("read_file(path)", 'read_file(*, path="prompts/system.md")'),
     "read_file()", OPENAI),
]


@pytest.mark.parametrize("label, helper, call, head", F2_WRITTEN, ids=[c[0] for c in F2_WRITTEN])
def test_f2_a_name_the_caller_writes_out_gives_no_source(tmp_path, label, helper, call, head):
    text = _caller(call, helper, head)
    assert _places(_project(tmp_path, {"app.py": text})) == [], label


@pytest.mark.parametrize("label, call", [
    ("a keyword argument from a parameter", "read_file(path=arg)"),
    ("arguments spread with *", "read_file(*arg)"),
    ("a name the caller builds from a parameter", 'read_file(os.path.join("prompts", arg))'),
], ids=["a keyword argument", "spread with *", "built from a parameter"])
def test_f2_a_name_the_caller_does_not_write_out_is_named_at_run_time_at_that_call(tmp_path, label, call):
    text = _caller(call, head="import os\n" + OPENAI)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-002", _where(text, NAMED, origin="# CALL"))], label


def test_f2_a_credential_file_the_caller_names_is_a_credential_file_at_that_call(tmp_path):
    text = _caller('read_file("service_account.json")')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-003", _where(text, CRED, origin="# CALL"))]


def test_f2_a_method_called_on_self_is_judged_by_what_it_passes(tmp_path):
    """L82 rework 1, T1: the method is load_prompt (it was read, a name the method's own read() loads too)."""
    text = (OPENAI + "\n\nclass Bot:\n    def load_prompt(self, path):\n        return open(path).read()\n\n"
            "    def handle(self):\n        system = self.load_prompt(\"prompts/system.md\")\n"
            '        client.chat.completions.create(model="m", messages=[{"role": "system", "content": system}])\n')
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_f2_a_call_spreading_arguments_with_two_stars_beside_a_default_names_the_file_at_run_time(tmp_path):
    """Added with the build: ``**`` may give the parameter, so its default is not what the call passes."""
    text = _caller("read_file(**arg)", READ_FILE.replace("read_file(path)", 'read_file(path="prompts/system.md")'))
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-002", _where(text, NAMED, origin="# CALL"))]


def test_f2_a_helper_in_another_file_is_judged_at_each_call(tmp_path):
    """Each argument read in the caller's file (a constant it binds), each default in the helper's (one it binds)."""
    head = "from tools import read_file\n" + OPENAI + 'PROMPT_FILE = "prompts/system.md"\n'
    tools = ('DEFAULT_FILE = "prompts/default.md"\n'
             + READ_FILE.replace("read_file(path)", "read_file(path=DEFAULT_FILE)"))
    for name, call in (("constant", "read_file(PROMPT_FILE)"), ("default", "read_file()")):
        assert _places(_project(tmp_path, {"app.py": _caller(call, "", head), "tools.py": tools}, name)) == [], name
    named = _caller("read_file(arg)", "", head)
    assert _places(_project(tmp_path, {"app.py": named, "tools.py": tools}, "named")) == [
        ("INP-002", _where(named, NAMED, origin="# CALL"))]


#: F2: a helper whose own prompt takes the file it opens.
ASK = ("\n\ndef ask(path):\n    text = open(path).read()\n"
       '    client.chat.completions.create(model="m", messages=[{"role": "user", "content": text}])  # PROMPT\n')


def test_f2_a_helpers_own_prompt_takes_the_file_of_the_call_that_names_it_at_run_time(tmp_path):
    """The helper's open is above its prompt; the call that names the file sits below both (Q2 reads the open)."""
    text = OPENAI + ASK + '\n\ndef handle(arg):\n    ask("prompts/a.md")\n    ask(arg)  # CALL\n'
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, NAMED, function="ask", origin="# CALL"))]


def test_f2_a_helpers_own_prompt_with_every_name_written_out_raises_nothing(tmp_path):
    text = OPENAI + ASK + '\n\ndef handle():\n    ask("prompts/a.md")\n    ask(path="prompts/b.md")\n'
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_f2_a_helper_the_folder_never_calls_names_its_file_where_it_opens_it(tmp_path):
    """Green at dafd2ef3 by design: no call judges it, so the file stays named at run time where it is opened."""
    text = OPENAI + ASK.replace("open(path).read()", "open(path).read()  # OPEN")
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, NAMED, function="ask", origin="# OPEN"))]


@pytest.mark.parametrize("label, helper", [
    ("the parameter rebound in the helper",
     "\n\ndef read_file(path):\n    path = path.strip()\n    return open(path).read()  # OPEN\n"),
    ("a helper that calls itself",
     '\n\ndef read_file(path):\n    if path.endswith("/"):\n        return read_file(path + "index.md")\n'
     "    return open(path).read()  # OPEN\n"),
    # added for the falsification: a name built from a parameter and a setting comes from elsewhere too
    ("a name from a parameter and a setting",
     '\n\ndef read_file(path):\n    return open(os.path.join(os.environ["PROMPT_DIR"], path)).read()  # OPEN\n'),
], ids=["rebound", "calls itself", "a parameter and a setting"])
def test_f2_controls_where_no_call_can_judge_it_the_file_is_named_where_it_is_opened(tmp_path, label, helper):
    """Green at dafd2ef3 by design, as today."""
    text = _caller('read_file("prompts/system.md")', helper, "import os\n" + OPENAI)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-002", _where(text, NAMED, origin="# OPEN"))], label


#: F3: a tool model's name counts only in the scope that binds it (the module's, for a module-level binding).
F3_HEAD = "import requests\nfrom langchain_openai import ChatOpenAI\n"


def test_f3_a_tool_model_counts_only_in_the_function_that_binds_it(tmp_path):
    """MAIN's test: agent's own call stays INP-002; summarise's plain model of the same name is INP-001."""
    text = (F3_HEAD + "\n\ndef agent(arg):\n    llm = ChatOpenAI().bind_tools([])\n"
            "    text = requests.get(arg).text  # WEB\n    llm.invoke(text)  # AGENT\n\n\n"
            "def summarise(page):\n    llm = ChatOpenAI()\n"
            '    llm.invoke(f"Summarise {open(page).read()}")  # SUMMARY\n')
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-002", _where(text, WEB, function="agent", place="# AGENT", origin="# WEB")),
        ("INP-001", _where(text, NAMED, function="summarise", place="# SUMMARY", origin="# SUMMARY"))]


def _f3(module: str, call: str) -> str:
    return (F3_HEAD + module + "\n\ndef handle(arg):\n    text = requests.get(arg).text  # SOURCE\n    " + call
            + "  # PROMPT\n")


def test_f3_the_modules_plain_model_beside_a_function_binding_a_tool_model_of_that_name(tmp_path):
    text = _f3("\nllm = ChatOpenAI()\n\n\ndef agent():\n    llm = ChatOpenAI().bind_tools([])\n    return llm\n",
               "llm.invoke(text)")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, WEB))]


@pytest.mark.parametrize("label, module, call", [
    ("a module-level name a function binds under global",
     "\n\ndef setup():\n    global llm\n    llm = ChatOpenAI().bind_tools([])\n", "llm.invoke(text)"),
    ("a function's name bound to the module's tool model", "\nAGENT = ChatOpenAI().bind_tools([])\n",
     "agent = AGENT | print\n    agent.invoke(text)"),
    ("a function's own tool model", "", "llm = ChatOpenAI().bind_tools([])\n    llm.invoke(text)"),
    # added with the build: a function nested here binding the name under nonlocal
    ("a name a nested function binds under nonlocal", "",
     "llm = ChatOpenAI()\n\n    def setup():\n        nonlocal llm\n        llm = ChatOpenAI().bind_tools([])\n"
     "    setup()\n    llm.invoke(text)"),
], ids=["global", "bound to the module's", "its own", "nonlocal"])
def test_f3_controls_a_tool_model_where_its_scope_binds_one(tmp_path, label, module, call):
    """Green at dafd2ef3 by design."""
    text = _f3(module, call)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-002", _where(text, WEB))], label


def test_f3_a_function_reads_the_tool_model_of_the_function_around_it(tmp_path):
    """Added with the build; green at dafd2ef3 by design."""
    text = (F3_HEAD + "\n\ndef handle(arg):\n    llm = ChatOpenAI().bind_tools([])\n\n    def ask(t):\n"
            "        return llm.invoke(t)  # PROMPT\n\n    text = requests.get(arg).text  # SOURCE\n    ask(text)\n")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-002", _where(text, WEB, function="ask"))]


def test_f3_a_class_bodys_tool_model_is_not_the_modules_name(tmp_path):
    """Added with the build; red at dafd2ef3: a class body's name is its own, as Python reads it."""
    text = _f3("\nllm = ChatOpenAI()\n\n\nclass Tools:\n    llm = ChatOpenAI().bind_tools([])\n", "llm.invoke(text)")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, WEB))]


def test_f3_an_attributes_tool_model_is_still_read_by_its_dotted_name(tmp_path):
    """Added with the build; green at dafd2ef3 by design: self.llm bound in one method, called in another."""
    text = (F3_HEAD + "\n\nclass Bot:\n    def __init__(self):\n        self.llm = ChatOpenAI().bind_tools([])\n\n"
            "    def handle(self, arg):\n        text = requests.get(arg).text  # SOURCE\n"
            "        self.llm.invoke(text)  # PROMPT\n")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-002", _where(text, WEB))]


#: F4: a credential file opened through a name the module or the function writes out.
F4_CASES = [
    ("a module constant", "", "text = open(CREDS_FILE).read()  # SOURCE", 'CREDS_FILE = "service_account.json"'),
    ("a function's own name", "", 'key_file = "id_rsa"\ntext = open(key_file).read()  # SOURCE', ""),
    ("a constant joined to a folder", "import os", "text = open(os.path.join(KEYS_DIR, KEY_FILE)).read()  # SOURCE",
     'KEYS_DIR = "keys"\nKEY_FILE = "deploy.pem"'),
    ("a constant under a path", "from pathlib import Path", 'text = (Path("keys") / KEY_FILE).read_text()  # SOURCE',
     'KEY_FILE = "deploy.pem"'),
    # added with the build (red at dafd2ef3): a name the file's name ends with, read in an f-string; a name bound twice,
    # once to a credential file
    ("a constant at the end of an f-string", "", 'text = open(f"keys/{KEY_FILE}").read()  # SOURCE',
     'KEY_FILE = "deploy.pem"'),
    ("a constant bound twice", "", "text = open(KEY_FILE).read()  # SOURCE",
     'KEY_FILE = "notes.txt"\nif PROD:\n    KEY_FILE = "deploy.pem"'),
]


@pytest.mark.parametrize("label, imports, body, module", F4_CASES, ids=[c[0] for c in F4_CASES])
def test_f4_a_credential_file_through_a_constant(tmp_path, label, imports, body, module):
    text = _app(imports, body, module=module)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-003", _where(text, CRED))], label


def test_f4_another_file_through_a_constant_is_no_source(tmp_path):
    """Green at dafd2ef3 by design."""
    text = _app("", "text = open(NOTES).read()", module='NOTES = "notes.txt"')
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_f4_a_parameter_is_not_the_module_constant_of_its_name(tmp_path):
    """Added with the build; green at dafd2ef3 by design: the parameter hides the module's name."""
    text = _app("", "text = open(path).read()  # SOURCE", module='path = "deploy.pem"', signature="handle(path)")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, NAMED))]


#: F5: a dict literal bound to a name keeps its role for an item assigned into it later.
F5_BODY = ('msg = {"role": "ROLE", "content": ""}\nmsg["content"] = first.choices[0].message.content\n'
           'client.chat.completions.create(model="m", messages=[msg])  # PROMPT')


def test_f5_another_ais_answer_assigned_into_a_user_message_counts(tmp_path):
    text = _two(OPENAI, FIRST, F5_BODY.replace("ROLE", "user"))
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI))]


def test_f5_another_ais_answer_assigned_into_an_assistant_message_is_its_turn(tmp_path):
    """Green at dafd2ef3 by design."""
    text = _two(OPENAI, FIRST, F5_BODY.replace("ROLE", "assistant"))
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_f5_outside_text_assigned_into_a_system_message_is_inp_002(tmp_path):
    text = _app("import requests", 'msg = {"role": "system", "content": ""}\n'
                                   'msg["content"] = requests.get(arg).text  # SOURCE',
                prompt='    client.chat.completions.create(model="m", messages=[msg])  # PROMPT')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-002", _where(text, WEB))]


def test_f5_a_list_of_the_answers_text_assigned_into_an_assistant_message_is_its_turn_at_langchain(tmp_path):
    """Added with the build; red at dafd2ef3: the assistant's role takes the text within, as a written one does (N1)."""
    text = _two(LC_HEAD, LC_FIRST, 'msg = {"role": "assistant", "content": ""}\nmsg["content"] = [first.content]\n'
                                   "llm.invoke([msg])  # PROMPT")
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_f5_a_number_assigned_into_a_user_message_stays_checked(tmp_path):
    """Red at dafd2ef3 for F6's reason (checked 0 there); with F5 it must not take the message's role either."""
    text = _two(OPENAI, FIRST, F5_BODY.replace("ROLE", "user").replace("= first.choices[0].message.content",
                                                                       "= int(first.choices[0].message.content)"))
    found = _inputs(_project(tmp_path, {"app.py": text}))
    assert found is not None and found.places == [] and found.block["checked"] == 1


#: F6: two counts.
F6_SETTINGS = "class Settings(BaseSettings):\n    openai_api_key: SecretStr\n\n\nsettings = Settings()"
F6_IMPORTS = "from pydantic import SecretStr\nfrom pydantic_settings import BaseSettings"


def test_f6_a_number_made_from_another_ais_answer_put_in_a_message_counts_as_checked(tmp_path):
    text = _two(OPENAI, FIRST, "n = int(first.choices[0].message.content)\n"
                               'client.chat.completions.create(model="m", messages=[{"role": "user", "content": n}])'
                               "  # PROMPT")
    found = _inputs(_project(tmp_path, {"app.py": text}))
    assert found is not None and found.places == [] and found.block["checked"] == 1


def test_f6_one_settings_read_under_its_own_get_secret_value_seeds_once(tmp_path):
    text = _app(F6_IMPORTS, "text = settings.openai_api_key.get_secret_value()  # SOURCE", module=F6_SETTINGS)
    found = _inputs(_project(tmp_path, {"app.py": text}))
    assert found is not None and found.places == [("INP-003", _where(text, SETTING))]
    assert found.block["secrets"]["setting"] == 1


def test_f6_the_field_alone_counts_once_as_today(tmp_path):
    """Green at dafd2ef3 by design."""
    text = _app(F6_IMPORTS, "text = settings.openai_api_key  # SOURCE", module=F6_SETTINGS)
    found = _inputs(_project(tmp_path, {"app.py": text}))
    assert found is not None and found.places == [("INP-003", _where(text, SETTING))]
    assert found.block["secrets"]["setting"] == 1


#: F7: an answer's id fields carry no text.
TOOLS_FIRST = ('first = client.responses.create(model="m", input="hi", tools=[{"type": "function", "name": "f"}])'
               "  # SOURCE\n")


def test_f7_openai_cookbooks_call_id_in_a_function_call_output_item_carries_no_text(tmp_path):
    text = _two(OPENAI, TOOLS_FIRST, 'items = []\nitems.append({"type": "function_call_output", '
                                     '"call_id": first.output[0].call_id, "output": "done"})\n'
                                     'client.responses.create(model="m", input=items)  # PROMPT')
    assert _places(_project(tmp_path, {"app.py": text})) == []


@pytest.mark.parametrize("field", ["first.output[0].call_id", "first.id", "first.tool_call_id", "first.response_id",
                                   'first["id"]', 'first["call_id"]'])
def test_f7_each_id_field_of_an_answer_carries_no_text(tmp_path, field):
    text = _two(OPENAI, FIRST, 'client.chat.completions.create(model="m", messages=[{"role": "user", "content": '
                               + field + "}])  # PROMPT")
    assert _places(_project(tmp_path, {"app.py": text})) == [], field


def test_f7_an_id_read_from_a_web_page_still_counts(tmp_path):
    """Added with the build; green at dafd2ef3 by design: only another AI's answer's ids carry no text."""
    text = _app("import requests", 'text = requests.get(arg).json()["id"]  # SOURCE')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, WEB))]


def test_f7_the_answers_text_written_into_the_same_item_still_counts(tmp_path):
    """Green at dafd2ef3 by design: the item is also a tool's result (Q4's source), counted on its own."""
    text = _two(OPENAI, TOOLS_FIRST, 'items = []\nitems.append({"type": "function_call_output", '
                                     '"call_id": first.output[0].call_id, "output": first.output_text})  # ITEM\n'
                                     'client.responses.create(model="m", input=items)  # PROMPT')
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, AI)), ("INP-001", _where(text, TOOL, origin="# ITEM"))]


# ── 16 · L82 rework 1 (F7 Amendment 39, T1 to T6): MAIN's gate review, its six findings and their controls ──────────
#: T1: a helper that opens the file its parameter names and puts it in its own prompt, called once with a name written
#: out (MAIN's probe); each use below hands it on as a value too, so its calls are not every use of it.
T1_HELPER = ("\n\ndef summarise(path):\n    text = open(path).read()  # OPEN\n"
             '    return client.chat.completions.create(model="m", messages=[{"role": "user", "content": text}])'
             '  # PROMPT\n\n\ndef warmup():\n    summarise("README.md")\n')
T1_USES = [
    ("a callback (MAIN's probe)", "from concurrent.futures import ThreadPoolExecutor\n",
     "\n\ndef handle(paths):\n    with ThreadPoolExecutor() as ex:\n        return list(ex.map(summarise, paths))\n"),
    ("an alias (MAIN's probe)", "", "\n\ndef handle(p):\n    run = summarise\n    return run(p)\n"),
    ("functools.partial", "import functools\n", "\n\ndef handle(p):\n    return functools.partial(summarise, p)()\n"),
    ("a thread's target", "import threading\n",
     "\n\ndef handle(p):\n    threading.Thread(target=summarise, args=(p,)).start()\n"),
    ("a decorator's argument", "", "\n\n@register(summarise)\ndef handle(p):\n    return p\n"),
    ("an attribute of its name", "", "\n\ndef handle(p, tools):\n    return tools.summarise\n"),
]


@pytest.mark.parametrize("label, head, use", T1_USES, ids=[c[0] for c in T1_USES])
def test_t1_a_helper_also_handed_on_as_a_value_names_its_file_where_it_opens_it(tmp_path, label, head, use):
    """Red at 643c6c47 (no place there, and no source counted); as at dafd2ef3."""
    text = head + OPENAI + T1_HELPER + use
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, NAMED, function="summarise", origin="# OPEN"))], label


def test_t1_a_method_of_a_common_name_falls_back_where_another_read_is_no_call_of_it(tmp_path):
    """Red at 643c6c47: the helper's own ``open(path).read()`` loads the name ``read`` and is no call of the method, so
    the method's calls are not every use of its name; the file is named at run time where it is opened."""
    text = (OPENAI + "\n\nclass Bot:\n    def read(self, path):\n        return open(path).read()  # OPEN\n\n"
            "    def handle(self):\n        system = self.read(\"prompts/system.md\")\n"
            '        client.chat.completions.create(model="m", messages=[{"role": "system", "content": system}])'
            "  # PROMPT\n")
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-002", _where(text, NAMED, origin="# OPEN"))]


def test_t1_controls_every_use_a_call_of_the_helper_raises_nothing(tmp_path):
    """Green at 643c6c47 by design: each call writes its file out, here and from another file importing it."""
    text = OPENAI + T1_HELPER + '\n\ndef handle():\n    return summarise(path="docs/b.md")\n'
    assert _places(_project(tmp_path, {"app.py": text}, "here")) == []
    other = "from app import summarise\n\n\ndef go():\n    return summarise(\"docs/c.md\")\n"
    assert _places(_project(tmp_path, {"app.py": text, "other.py": other}, "imported")) == []
    # added for the falsification: an attribute of that name bound, not read, is no use of the function
    stored = text + "\n\ndef setup(opts):\n    opts.summarise = False\n"
    assert _places(_project(tmp_path, {"app.py": stored}, "stored")) == []


#: T2: an id field read from a dict or a list the project built carries what was stored there.
T2_CASES = [
    ("a name bound to a dict display (MAIN's probe)", 'item = {"id": first.choices[0].message.content}', 'item["id"]'),
    ("a dict display", "", '{"call_id": first.choices[0].message.content}["call_id"]'),
    ("a name bound to a list of dicts", 'rows = [{"tool_call_id": first.choices[0].message.content}]',
     'rows[0]["tool_call_id"]'),
    ("an item assigned into an empty dict", 'item = {}\nitem["response_id"] = first.choices[0].message.content',
     'item["response_id"]'),
    ("the answer's text parsed", "data = json.loads(first.choices[0].message.content)", 'data["id"]'),
    # added for the falsification: what another call returns, read at once
    ("the answer's text parsed, read at once", "", 'json.loads(first.choices[0].message.content)["id"]'),
]


@pytest.mark.parametrize("label, bind, field", T2_CASES, ids=[c[0] for c in T2_CASES])
def test_t2_an_id_read_from_what_the_project_built_carries_what_was_stored(tmp_path, label, bind, field):
    """Red at 643c6c47 (F7 cleared it there)."""
    body = ((bind + "\n") if bind else "") + ('client.chat.completions.create(model="m", messages=[{"role": "user", '
                                              '"content": ' + field + "}])  # PROMPT")
    text = _two("import json\n" + OPENAI, FIRST, body)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI))], label


@pytest.mark.parametrize("label, bind, field", [
    ("a name bound to the answer's message", "msg = first.choices[0].message", "msg.tool_calls[0].id"),
    ("a loop over the answer's output", "for item in first.output:\n    n = item.call_id", "n"),
    ("the answer's own call", "", 'client.responses.create(model="m", input="hi").id'),
], ids=["the answer's message", "a loop over its output", "its own call"])
def test_t2_controls_an_id_read_from_the_answer_as_the_call_returned_it_carries_no_text(tmp_path, label, bind, field):
    """Green at 643c6c47 by design (F7)."""
    body = ((bind + "\n") if bind else "") + ('client.chat.completions.create(model="m", messages=[{"role": "user", '
                                              '"content": ' + field + "}])  # PROMPT")
    text = _two(OPENAI, FIRST, body)
    assert _places(_project(tmp_path, {"app.py": text})) == [], label


#: T2, added for the falsification: an awaited call, the answer's own and another's.
T2_ASYNC = ("import json\n" + OPENAI + "\n\nasync def parse(text):\n    return json.loads(text)\n\n\nasync def handle():\n"
            '    first = await client.chat.completions.create(model="m", messages=[])  # SOURCE\n    BIND\n'
            '    await client.chat.completions.create(model="m", messages=[{"role": "user", "content": FIELD}])'
            "  # PROMPT\n")


def test_t2_an_id_read_from_what_an_awaited_call_returns_carries_what_was_stored(tmp_path):
    """Red at 643c6c47 (F7 cleared it there)."""
    text = T2_ASYNC.replace("BIND", "data = await parse(first.choices[0].message.content)").replace("FIELD", 'data["id"]')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI))]


def test_t2_control_the_id_of_an_awaited_answer_read_at_once_carries_no_text(tmp_path):
    """Green at 643c6c47 by design (F7)."""
    text = T2_ASYNC.replace("BIND", 'n = (await client.responses.create(model="m", input="hi")).id  # SOURCE2').replace(
        "FIELD", "n")
    assert _places(_project(tmp_path, {"app.py": text})) == []


#: T3: a module constant naming a credential file, and a name the function (or the module) binds another way too.
T3_MODULE = 'path = "service_account.json"'
T3_CASES = [
    ("a for target (MAIN's probe)", "", "for path in arg:\n    text = open(path).read()  # SOURCE", T3_MODULE),
    ("a with target", "", "with choose(arg) as path:\n    text = open(path).read()  # SOURCE", T3_MODULE),
    ("a := target", "", "if (path := arg.strip()):\n    text = open(path).read()  # SOURCE", T3_MODULE),
    ("an import", "", "from settings import path\ntext = open(path).read()  # SOURCE", T3_MODULE),
    ("the module's for target", "", "text = open(path).read()  # SOURCE",
     T3_MODULE + '\nfor path in ("a.txt", "b.txt"):\n    pass'),
    # added for the falsification: the function binds the name by = and by for, as name_written reads it
    ("the function's = and for", "", 'path = "deploy.pem"\nfor path in arg:\n    text = open(path).read()  # SOURCE',
     ""),
]


@pytest.mark.parametrize("label, imports, body, module", T3_CASES, ids=[c[0] for c in T3_CASES])
def test_t3_a_name_bound_another_way_is_not_read_through_the_constant(tmp_path, label, imports, body, module):
    """Red at 643c6c47 (INP-003 there, a credential file): as name_written reads it, a file named at run time."""
    text = _app(imports, body, module=module)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, NAMED))], label


#: T4: a tool-bound model handed to a function as a parameter's default.
T4_HEAD = "from langchain_openai import ChatOpenAI\n"
T4_SUMMARISE = '    return llm.invoke(f"Summarise {open(page).read()}")  # PROMPT\n'
T4_CASES = [
    ("a module tool model as a default (MAIN's probe)",
     "\nllm = ChatOpenAI().bind_tools([])\n\n\ndef summarise(page, llm=llm):\n" + T4_SUMMARISE),
    ("a keyword-only default",
     "\nllm = ChatOpenAI().bind_tools([])\n\n\ndef summarise(page, *, llm=llm):\n" + T4_SUMMARISE),
    # the module's plain model of the name, so the scan reads llm.invoke as an AI call
    ("a tool model made in the default",
     "\nllm = ChatOpenAI()\n\n\ndef summarise(page, llm=ChatOpenAI().bind_tools([])):\n" + T4_SUMMARISE),
    ("the tool model of the function around",
     "\n\ndef outer():\n    llm = ChatOpenAI().bind_tools([])\n\n    def summarise(page, llm=llm):\n    "
     + T4_SUMMARISE),
]


@pytest.mark.parametrize("label, body", T4_CASES, ids=[c[0] for c in T4_CASES])
def test_t4_a_parameters_default_carries_its_tools(tmp_path, label, body):
    """Red at 643c6c47 (INP-001 there)."""
    text = T4_HEAD + body
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-002", _where(text, NAMED, function="summarise", origin="# PROMPT"))], label


def test_t4_control_a_default_read_where_it_is_written_holds_the_plain_model(tmp_path):
    """Green at 643c6c47 by design: the default reads the module's plain model; a function binding a tool model of the
    same name does not reach it (F3)."""
    text = (T4_HEAD + "\nllm = ChatOpenAI()\n\n\ndef agent():\n    llm = ChatOpenAI().bind_tools([])\n    return llm\n"
            "\n\ndef summarise(page, llm=llm):\n" + T4_SUMMARISE)
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, NAMED, function="summarise", origin="# PROMPT"))]


#: T5 and T6: every word part after a count says nothing; a last part that is a count cuts the name; WEBHOOKS lifts
#: the URL cut as WEBHOOK does: (name, a secret?).
T5_NAMES = [
    *[(n, False) for n in ("MAX_OUTPUT_TOKENS", "MAX_NEW_TOKENS", "MAX_COMPLETION_TOKENS", "LLM_MAX_OUTPUT_TOKENS",
                           "NUM_API_KEYS", "API_KEY_COUNT", "TOKEN_MAX", "SESSION_TOTAL")],
    ("SLACK_WEBHOOKS_URL", True),
    # controls, green at 643c6c47 by design: a count word glued into a part is no count; a plural webhook right after a
    # count does not lift the URL cut
    *[(n, True) for n in ("MAXMIND_LICENSE_KEY", "DISCOUNT_API_KEY", "MINIO_SECRET_KEY", "SERVICE_ACCOUNT_KEY")],
    ("MAX_WEBHOOKS_URL", False),
    # added for the falsification, green at 643c6c47 by design: a webhook part after a count does not lift the URL
    # cut for the parts before it
    ("TOKEN_MAX_WEBHOOKS_URL", False),
]


@pytest.mark.parametrize("name, secret", T5_NAMES, ids=[n for n, _ in T5_NAMES])
def test_t5_t6_every_part_after_a_count_says_nothing_and_webhooks_lifts_the_url_cut(tmp_path, name, secret):
    text = _app("import os", f"text = os.environ[{name!r}]  # SOURCE")
    places = _places(_project(tmp_path, {"app.py": text}))
    assert places == ([("INP-003", _where(text, SETTING))] if secret else []), name


# ── 17 · L82 rework 2 (F7 Amendment 40, T7 to T9): MAIN's gate at 1f7b281f, its review and its probes ───────────────
def _t7(head: str, before: str, decorators: str) -> str:
    """T7: T1's helper (MAIN's probe) under ``decorators``, called once with a name written out."""
    text = head + OPENAI + before + T1_HELPER.replace("\n\ndef summarise(", "\n\n" + decorators + "def summarise(", 1)
    compile(text, "app.py", "exec")
    return text


#: T7: a decorator other than staticmethod, classmethod, functools.cache or functools.lru_cache hands the helper on:
#: (label, imports, code before the helper, the decorators).
T7_CASES = [
    ("a route (MAIN's probe)", "from fastapi import FastAPI\n", "\napp = FastAPI()\n", '@app.get("/summary")\n'),
    ("LangChain's tool (MAIN's probe)", "from langchain_core.tools import tool\n", "", "@tool\n"),
    ("a task queue's, called", "from celery import shared_task\n", "", "@shared_task(bind=False)\n"),
    ("the project's own", "", "\n\ndef traced(fn):\n    return fn\n", "@traced\n"),
    ("lru_cache imported under another name", "from functools import lru_cache as memo\n", "", "@memo\n"),
    ("functools imported under another name", "import functools as ft\n", "", "@ft.lru_cache\n"),
    ("the project's own lru_cache", "", "\n\ndef lru_cache(fn):\n    return fn\n", "@lru_cache\n"),
    ("lru_cache and a route", "import functools\nfrom fastapi import FastAPI\n", "\napp = FastAPI()\n",
     '@app.get("/summary")\n@functools.lru_cache\n'),
]


@pytest.mark.parametrize("label, head, before, decorators", T7_CASES, ids=[c[0] for c in T7_CASES])
def test_t7_a_decorated_helper_names_its_file_where_it_opens_it(tmp_path, label, head, before, decorators):
    """Red at 1f7b281f (no place there: its one call judged it); as at dafd2ef3."""
    text = _t7(head, before, decorators)
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, NAMED, function="summarise", origin="# OPEN"))], label


T7_CONTROLS = [
    ("lru_cache from functools", "from functools import lru_cache\n", "@lru_cache\n"),
    ("functools.lru_cache, called", "import functools\n", "@functools.lru_cache(maxsize=None)\n"),
    ("functools.cache", "import functools\n", "@functools.cache\n"),
    ("cache from functools", "from functools import cache\n", "@cache\n"),
]


@pytest.mark.parametrize("label, head, decorators", T7_CONTROLS, ids=[c[0] for c in T7_CONTROLS])
def test_t7_controls_a_cached_helper_is_judged_by_its_calls(tmp_path, label, head, decorators):
    """Green at 1f7b281f by design: every decorator only caches, so its one call, written out, judges it."""
    assert _places(_project(tmp_path, {"app.py": _t7(head, "", decorators)})) == [], label


@pytest.mark.parametrize("decorators, receiver", [
    ("@staticmethod\n", ""), ("@classmethod\n", "cls, "), ("@staticmethod\n    @functools.lru_cache\n", ""),
], ids=["a static method", "a class method", "a static method cached"])
def test_t7_controls_a_static_or_class_method_is_judged_by_its_calls(tmp_path, decorators, receiver):
    """Green at 1f7b281f by design: called on self with a name written out."""
    text = ("import functools\n" + OPENAI + f"\n\nclass Bot:\n    {decorators}    def summarise({receiver}path):\n"
            "        text = open(path).read()  # OPEN\n"
            '        return client.chat.completions.create(model="m", messages=[{"role": "user", "content": text}])'
            '  # PROMPT\n\n    def warmup(self):\n        return self.summarise("README.md")\n')
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == []


#: T8: an import binding the helper under another name, or a string whose last dotted part is its name, is a use:
#: (label, the code above app.py's client, another file or None).
T8_CASES = [
    ("imported under another name (MAIN's probe)", "",
     "from app import summarise as s\n\n\ndef go(p):\n    return s(p)\n"),
    ("__all__ (MAIN's probe)", '__all__ = ["summarise"]\n', None),
    ("getattr with its name", "", 'import app\n\n\ndef go(p):\n    return getattr(app, "summarise")(p)\n'),
    ("a dotted path to it", "",
     'import celery\n\n\ndef go(p):\n    return celery.current_app.send_task("app.summarise", args=[p])\n'),
]


@pytest.mark.parametrize("label, head, other", T8_CASES, ids=[c[0] for c in T8_CASES])
def test_t8_a_helper_used_by_another_name_or_a_string_names_its_file_where_it_opens_it(tmp_path, label, head, other):
    """Red at 1f7b281f (no place there: its one call by its own name judged it); as at dafd2ef3."""
    text = head + OPENAI + T1_HELPER
    files = {"app.py": text, **({"other.py": other} if other else {})}
    assert _places(_project(tmp_path, files)) == [
        ("INP-001", _where(text, NAMED, function="summarise", origin="# OPEN"))], label


def test_t8_controls_a_string_holding_the_name_among_other_words_changes_nothing(tmp_path):
    """Green at 1f7b281f by design: no last dotted part is the name (F2's read_file("prompts/system.md") and its
    other-file case stay in section 15)."""
    text = 'HINT = "summarise this"\nNOTES = "docs/summarise.md"\nOTHER = "app.summarise_all"\n' + OPENAI + T1_HELPER
    assert _places(_project(tmp_path, {"app.py": text})) == []
    other = "from app import summarise as summarise\n\n\ndef go():\n    return summarise(\"docs/c.md\")\n"
    assert _places(_project(tmp_path, {"app.py": OPENAI + T1_HELPER, "other.py": other}, "its own name")) == []


#: T9: the Responses API's answer, and an id read from it put into the next request.
RESP_FIRST = 'first = client.responses.create(model="m", input="hi")  # SOURCE\n'
RESP_NEXT = ('item = {"type": "function_call_output", "call_id": FIELD, "output": "done"}\n'
             'client.responses.create(model="m", input=[item])  # PROMPT')
#: T9: the answer is also a comprehension or generator of its own items, next, iter, list, tuple, sorted, reversed or
#: filter of it, and a for or comprehension target over it or over enumerate of it: (label, the binding, the id read).
T9_ANSWER = [
    ("next over a generator (MAIN's probe)", 'call = next(o for o in first.output if o.type == "function_call")',
     "call.call_id"),
    ("a list comprehension (review 1)", 'calls = [o for o in first.output if o.type == "function_call"]',
     "calls[0].call_id"),
    ("list of the output (review 1)", "calls = list(first.output)", "calls[0].call_id"),
    ("tuple of the output", "calls = tuple(first.output)", "calls[0].call_id"),
    ("the output sorted", "calls = sorted(first.output, key=lambda o: o.type)", "calls[0].call_id"),
    ("next of reversed", "call = next(reversed(first.output))", "call.call_id"),
    ("next of iter, with a default", "call = next(iter(first.output), None)", "call.call_id"),
    ("next of filter", 'call = next(filter(lambda o: o.type == "function_call", first.output))', "call.call_id"),
    ("a comprehension over enumerate", "calls = [o for i, o in enumerate(first.output)]", "calls[0].call_id"),
    ("an annotated =", "call: object = next(o for o in first.output)", "call.call_id"),
    ("a generator bound, then next", "found = (o for o in first.output)\ncall = next(found)", "call.call_id"),
]


@pytest.mark.parametrize("label, bind, field", T9_ANSWER, ids=[c[0] for c in T9_ANSWER])
def test_t9_an_id_traced_to_the_answer_carries_no_text(tmp_path, label, bind, field):
    """Red at 1f7b281f (INP-001 there: T2 read a name bound to another call's result, or to a display, as built)."""
    text = _two(OPENAI, RESP_FIRST, bind + "\n" + RESP_NEXT.replace("FIELD", field))
    assert _places(_project(tmp_path, {"app.py": text})) == [], label


@pytest.mark.parametrize("label, bind, field", [
    ("output[0] bound (MAIN's probe)", "call = first.output[0]", "call.call_id"),
    ("a for loop over enumerate", "for i, o in enumerate(first.output):\n    n = o.call_id", "n"),
    ("a := target", "if (call := next(o for o in first.output)):\n    n = call.call_id", "n"),
    # added for the falsification: a name bound to a part of itself; an annotation with no value binds nothing
    ("a slice of itself", "calls = first.output\ncalls = calls[1:]", "calls[0].call_id"),
    ("an annotation with no value", "call: object\ncall = first.output[0]", "call.call_id"),
], ids=["output[0] bound", "a for loop over enumerate", "a := target", "a slice of itself", "an annotation"])
def test_t9_controls_an_id_traced_to_the_answer_carries_no_text(tmp_path, label, bind, field):
    """Green at 1f7b281f by design (F7)."""
    text = _two(OPENAI, RESP_FIRST, bind + "\n" + RESP_NEXT.replace("FIELD", field))
    assert _places(_project(tmp_path, {"app.py": text})) == [], label


def test_t9_control_an_id_traced_to_the_answer_at_module_level_carries_no_text(tmp_path):
    """Green at 1f7b281f by design (F7); added for the falsification: a module's code has no parameters."""
    text = OPENAI + RESP_FIRST + "call = first.output[0]\n" + RESP_NEXT.replace("FIELD", "call.call_id") + "\n"
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == []


_MATCH = pytest.mark.skipif(sys.version_info < (3, 10), reason="match is Python 3.10's")
#: T9, added for the falsification: a name bound to the answer and another way too, after the prompt (or, for global,
#: before the answer): (the code before the answer, the code after the prompt). L83 rework 2: the tuple target's value
#: is a call (it was 1, 2: under X3 a constant neither makes nor unmakes the answer; that shape is X3's own case).
T9_OTHER = [
    pytest.param("", 'with open("log.txt") as call:\n    pass', id="with"),
    pytest.param("", "call += 1", id="+="),
    pytest.param("", "call, rest = divmod(7, 2)", id="a tuple target"),
    pytest.param("", "from tools import call", id="an import"),
    pytest.param("", "try:\n    pass\nexcept Exception as call:\n    pass", id="except"),
    pytest.param("", "class call:\n    pass", id="a class"),
    pytest.param("", "def call():\n    pass", id="a def"),
    pytest.param("global call\n    ", "", id="global"),
    pytest.param("", "match 1:\n    case call:\n        pass", id="a match capture", marks=_MATCH),
    pytest.param("", "match {}:\n    case {**call}:\n        pass", id="a match's rest", marks=_MATCH),
]


@pytest.mark.parametrize("before, after", T9_OTHER)
def test_t9_a_name_bound_to_the_answer_and_another_way_carries_what_it_holds(tmp_path, before, after):
    """Red at 1f7b281f (no place there: T2 cleared a name it did not read as built)."""
    body = "call = first.output[0]\n" + RESP_NEXT.replace("FIELD", "call.call_id") + ("\n" + after if after else "")
    text = _two(OPENAI, before + RESP_FIRST, body)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI))]


def test_t9_controls_an_id_read_from_a_parameter_carries_no_text(tmp_path):
    """Green at 1f7b281f by design: (b), the answer handed to a helper as it is."""
    text = (OPENAI + "\n\ndef reply(resp):\n    " + RESP_NEXT.replace("FIELD", "resp.output[0].call_id").replace(
        "\n", "\n    ") + "\n\n\ndef handle():\n    " + RESP_FIRST + "    return reply(first)\n")
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == []


T9_TEXT = "first.choices[0].message.content"
T9_PROMPT = 'client.chat.completions.create(model="m", messages=[{"role": "user", "content": FIELD}])  # PROMPT'
#: T9: an id read from what the project stored: a for or comprehension target over its list, or a module's name.
T9_STORED = [
    ("a for loop over a list built (MAIN's probe)", f'rows = [{{"id": {T9_TEXT}}}]\nfor r in rows:\n    x = r["id"]',
     "x"),
    ("a module's list (MAIN's probe)", f'HIST.append({{"id": {T9_TEXT}}})', 'HIST[-1]["id"]'),
    ("enumerate over a list built", f'rows = [{{"id": {T9_TEXT}}}]\nfor i, r in enumerate(rows):\n    x = r["id"]',
     "x"),
    ("a comprehension over a list built", f'rows = [{{"id": {T9_TEXT}}}]\nids = [r["id"] for r in rows]', "ids[0]"),
    ("a module's dict", f'LAST["id"] = {T9_TEXT}', 'LAST["id"]'),
]


@pytest.mark.parametrize("label, bind, field", T9_STORED, ids=[c[0] for c in T9_STORED])
def test_t9_an_id_read_from_what_the_project_stored_carries_it(tmp_path, label, bind, field):
    """Red at 1f7b281f (no place there: T2 cleared a name the scope bound no other way than for, or none)."""
    body = bind + "\n" + T9_PROMPT.replace("FIELD", field)
    text = _two(OPENAI + "\nHIST = []\nLAST = {}\n", FIRST, body)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI))], label


@pytest.mark.parametrize("label, bind, field", [
    ("bound to the answer and to a dict", f'r = first.choices[0]\nr = {{"id": {T9_TEXT}}}', 'r["id"]'),
    ("next over a list built", f'rows = [{{"id": {T9_TEXT}}}]\nr = next(iter(rows))', 'r["id"]'),
    # added for the falsification: a default that is not written out; a comprehension of another name over the answer
    ("next with a default not written out", f'r = next(iter(first.choices), {{"id": {T9_TEXT}}})', 'r["id"]'),
    ("a comprehension of another name", f'row = {{"id": {T9_TEXT}}}\nrows = [row for c in first.choices]',
     'rows[0]["id"]'),
], ids=["the answer and a dict", "next over a list built", "next with a default", "another name's comprehension"])
def test_t9_controls_an_id_read_from_what_the_project_stored_carries_it(tmp_path, label, bind, field):
    """Green at 1f7b281f by design (T2)."""
    body = bind + "\n" + T9_PROMPT.replace("FIELD", field)
    text = _two(OPENAI, FIRST, body)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI))], label


# ── 18 · L82 rework 3 (F7 Amendment 42, T10 to T12): MAIN's gate at 4e8a7502, its review and its probes ──────────────
def _chain(n: int, broken: int = 0, every: bool = False) -> str:
    """T10: MAIN's chain (foxy-extras evidence/l82/gate/rework2/chain_n22_app.py at 22 names, with the marks): each
    name bound twice from the one before, the last one's call_id sent back; ``broken``: that name bound once instead,
    to the answer's text parsed; ``every``: an id read from each name too."""
    text = ("import json\n" if broken else "") + "from openai import OpenAI\nclient = OpenAI()\n\ndef go(q):\n"
    text += '    first = client.responses.create(model="m", input=q)  # SOURCE\n    a0 = first\n'
    for i in range(1, n):
        text += (f"    a{i} = json.loads(a{i - 1}.output_text)\n" if i == broken
                 else f"    a{i} = a{i - 1}.x\n    a{i} = a{i - 1}.y\n")
    if every:
        text += "    ids = [" + ", ".join(f"a{i}.id" for i in range(n)) + "]\n"
    text += (f'    item = {{"type": "function_call_output", "call_id": a{n - 1}.call_id, "output": "done"}}\n'
             '    return client.responses.create(model="m", input=[item])  # PROMPT\n')
    compile(text, "app.py", "exec")
    return text


class _PastTheBound(BaseException):
    """T10: raised through the scan, which stops on it (no ``except Exception`` takes it)."""


def _read_once(monkeypatch) -> None:
    """T10: each run's reads of the answer (``_Run.answer``) but the one an id asks for itself, held to three for each
    binding its scope makes; past that the scan stops, so a rule that reads a name's bindings again for each read of
    it, or a loop that never ends, is caught at once."""
    reads = {}
    answer = inputs_module._Run.answer

    def read(self, node, *rest):
        if sys._getframe(1).f_code.co_name != "an_id":
            reads[self] = reads.get(self, 0) + 1
            if reads[self] > 3 * sum(map(len, self.bindings().values())):
                raise _PastTheBound(f"the run of {self.call} read the answer {reads[self]} times")
        return answer(self, node, *rest)
    monkeypatch.setattr(inputs_module._Run, "answer", read)


@pytest.mark.parametrize("n, every", [(22, False), (40, False), (40, True)],
                         ids=["22 names (MAIN's probe)", "40 names", "40 names, an id read from each"])
def test_t10_a_chain_of_names_each_bound_twice_reads_each_name_once(tmp_path, monkeypatch, n, every):
    """Red at 4e8a7502 by the bound (MAIN timed 22 names at 66 s there, each name's bindings read again for each read
    of it; 40 would take hours). The ids are traced to the answer through every binding, so no place, as at
    4e8a7502. The ids read from each name are added for the falsification: the names worked out once per run, not
    once per id."""
    _read_once(monkeypatch)
    assert _places(_project(tmp_path, {"app.py": _chain(n, every=every)})) == []


def test_t10_two_names_bound_from_each_other_that_drop_are_judged_once_each(tmp_path, monkeypatch):
    """Added for the falsification: each name is bound from the other in a loop, and one also to the answer's text
    parsed, so both drop; neither is judged again once it has dropped (a loop that never ends otherwise). The id
    carries that text."""
    _read_once(monkeypatch)
    body = ("a = first.output[0]\nb = a\nfor _ in range(3):\n    a = b\n    b = json.loads(a.output_text)\n"
            + RESP_NEXT.replace("FIELD", "b.call_id"))
    text = _two("import json\n" + OPENAI, RESP_FIRST, body)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI))]


def test_t10_control_a_chain_broken_by_the_parsed_text_carries_it(tmp_path):
    """Green at 4e8a7502 by design: the 21st of 40 names is bound once, to the answer's text parsed (Amendment 39), so
    no name after it is the answer, and the last one's call_id carries that text."""
    text = _chain(40, broken=20)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))]


def test_t11_a_string_counts_only_where_its_last_dotted_part_is_a_name(tmp_path, monkeypatch):
    """Red at 4e8a7502 (the prompt's last part and the key-shaped value counted there): after the sources walk, the
    counted names hold summarise (its call and the dotted string) and no other text; T8 keeps its place."""
    seen = []
    kinds = inputs_module._Sources.kinds

    def spy(self, *args):
        found = kinds(self, *args)
        seen.append(self.loads)
        return found
    monkeypatch.setattr(inputs_module._Sources, "kinds", spy)
    text = (f'HINT = "Summarise this page. Keep it short"\nKEY = "{OPENAI_SHAPED}"\nTASK = "tasks.summarise"\n'
            + OPENAI + T1_HELPER)
    places = _places(_project(tmp_path, {"app.py": text}))
    [loads] = {id(d): d for d in seen}.values()
    assert " Keep it short" not in loads
    assert OPENAI_SHAPED not in loads
    assert [k for k in loads if not k.isidentifier()] == []
    assert loads["summarise"] == 2
    assert places == [("INP-001", _where(text, NAMED, function="summarise", origin="# OPEN"))]


#: T12: MAIN's agent loop (foxy-extras evidence/l82/gate/rework2/e_agent_loop_app.py), openai-cookbook's live_api.py
#: cut down: the name bound to the first call is rebound to the next one, which sends the tool outputs back.
T12_LOOP = (OPENAI + '\n\ndef run(q):\n    response = client.responses.create(model="m", input=q, tools=[])\n'
            '    while True:\n        calls = [o for o in response.output if o.type == "function_call"]\n'
            "        if not calls:\n            return response.output_text\n"
            '        items = [{"type": "function_call_output", "call_id": c.call_id, "output": "done"}'
            " for c in calls]\n"
            '        response = client.responses.create(model="m", input=items, tools=[])\n')


def test_t12_an_id_read_from_an_agent_loops_answers_carries_no_text(tmp_path):
    """Red at 4e8a7502 (INP-002 there: T9's (a) was the followed call only, so a name rebound to the next call was not
    the answer); as at 643c6c47 and 1f7b281f."""
    compile(T12_LOOP, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": T12_LOOP})) == []


RESP_AGAIN = 'response = client.responses.create(model="m", input="hi")  # SOURCE\n'
#: T12: the name rebound to a second AI call, an id of its answer put into a third request: (label, the second call,
#: the third).
T12_TWO = [
    ("its id in a user message", 'response = client.responses.create(model="m", input="more")',
     T9_PROMPT.replace("FIELD", "response.id")),
    ("its item's call_id in a tool output", 'response = client.responses.create(model="m", input="more")',
     RESP_NEXT.replace("FIELD", "response.output[0].call_id")),
    ("a chat answer's id", 'response = client.chat.completions.create(model="m", messages=[])',
     T9_PROMPT.replace("FIELD", "response.id")),
]


@pytest.mark.parametrize("label, second, third", T12_TWO, ids=[c[0] for c in T12_TWO])
def test_t12_an_id_read_from_a_second_ai_calls_answer_carries_no_text(tmp_path, label, second, third):
    """Red at 4e8a7502 (INP-001 there, from each call: a name bound to another AI call was not the answer)."""
    text = _two(OPENAI, RESP_AGAIN, second + "\n" + third)
    assert _places(_project(tmp_path, {"app.py": text})) == [], label


def test_t12_control_a_name_rebound_to_what_a_web_call_returns_carries_it(tmp_path):
    """Green at 4e8a7502 by design: a web call is no AI call, so the name is not the answer, and its id carries what
    each call returned (Amendment 39's item["id"], T2's json.loads and T9's stored cases stay in sections 16 and 17)."""
    body = ('response = requests.post("https://x.example", json={"q": response.output_text}).json()  # WEB\n'
            + T9_PROMPT.replace("FIELD", 'response["id"]'))
    text = _two("import requests\n" + OPENAI, RESP_AGAIN, body)
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, AI)), ("INP-001", _where(text, WEB, origin="# WEB"))]


# ── 19 · L83 (F7 section 12 with Amendment 45, U1 to U7): MAIN's probes at b81d8ead and their controls ──────────────
#: MAIN's probes (foxy-extras evidence/l83/main/make_l83_probes.py), with the marks: the Responses API's answer (marked
#: SOURCE), and what is read from it sent in the next request (marked PROMPT).
U_FIRST = '    first = client.responses.create(model="m", input=q)  # SOURCE\n'
U_SEND = ('    item = {"type": "function_call_output", "call_id": FIELD, "output": "done"}\n'
          '    return client.responses.create(model="m", input=[item])  # PROMPT\n')
U_ASK = '\n\ndef ask(q):\n    return client.responses.create(model="m", input=q)  # SOURCE\n'
U_CHAT = 'client.chat.completions.create(model="m", messages=[{"role": "user", "content": FIELD}])'
U_CLAUDE = 'claude.messages.create(model="m", max_tokens=9, messages=[{"role": "user", "content": FIELD}])'
U_GO = "\n\ndef go(q):\n    first = ask(q)\n    call = first.output[0]\n"


def _send(field: str, indent: str = "") -> str:
    return "".join(indent + line + "\n" for line in U_SEND.replace("FIELD", field).splitlines())


def _go(head: str, body: str, field: str, signature: str = "go(q)") -> str:
    """``head``, then ``signature``'s function: MAIN's first call, ``body``, and ``field`` sent in the next request;
    compiled here, so a fixture that does not parse fails at once."""
    text = (head + f"\n\ndef {signature}:\n" + U_FIRST + "".join("    " + line + "\n" for line in body.split("\n") if line)
            + _send(field))
    compile(text, "app.py", "exec")
    return text


#: U1 (#803): the answer of the project's own helper that returns the AI call, read where the helper is called.
U1_CASES = [
    ("a helper (u1a)", {"app.py": OPENAI + U_ASK + U_GO + _send("call.call_id")}),
    ("its answer read inline (u1b)",
     {"app.py": OPENAI + U_ASK + "\n\ndef go(q):\n    cid = ask(q).output[0].call_id\n" + _send("cid")}),
    ("the helper in another file (u1c)",
     {"llm.py": OPENAI + U_ASK, "app.py": "from llm import ask\n" + OPENAI + U_GO + _send("call.call_id")}),
    ("async (u1d)", {"app.py": "from openai import AsyncOpenAI\n\nclient = AsyncOpenAI()\n"
                     '\n\nasync def ask(q):\n    return await client.responses.create(model="m", input=q)  # SOURCE\n'
                     "\n\nasync def go(q):\n    first = await ask(q)\n    call = first.output[0]\n"
                     + _send("call.call_id").replace("return client", "return await client")}),
    ("a method (u1e)", {"app.py": OPENAI + "\n\nclass Bot:\n    def ask(self, q):\n"
                        '        return client.responses.create(model="m", input=q)  # SOURCE\n\n'
                        "    def go(self, q):\n        first = self.ask(q)\n        call = first.output[0]\n"
                        + _send("call.call_id", "    ")}),
]


@pytest.mark.parametrize("label, files", U1_CASES, ids=[c[0] for c in U1_CASES])
def test_u1_an_id_read_from_a_helpers_answer_carries_no_text(tmp_path, label, files):
    """Red at b81d8ead (INP-001 there: T12 read only the scan's AI calls, so the run one step back, whose source is
    the call of the helper, read no answer); nothing at 4e8a7502."""
    for text in files.values():
        compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, files)) == [], label


def test_u1_control_the_text_of_a_helpers_answer_still_counts(tmp_path):
    """Green at b81d8ead by design (u1f): the answer's text is no id."""
    text = OPENAI + U_ASK + "\n\ndef go(q):\n    first = ask(q)\n" + _send("first.output_text")
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))]


#: U2 (#804, 1): the fields the libraries fill with what the model wrote (foxy-extras evidence/l83/step0/README.md).
U2_FIELDS = ("arguments", "parsed_arguments", "parsed", "output_parsed", "parsed_output", "input", "custom", "args",
             "partial_args", "action", "actions", "operation", "code")
U2_CASES = [
    ("an Anthropic tool_use block's input (u2a)",
     ANTHROPIC + "\n\ndef go(q):\n    resp = " + U_CLAUDE.replace("FIELD", "q") + "  # SOURCE\n"
     '    for block in resp.content:\n        ref = block.input["id"]\n        '
     + U_CLAUDE.replace("FIELD", "ref") + "  # PROMPT\n"),
    ("a name bound from the block's input",
     ANTHROPIC + "\n\ndef go(q):\n    resp = " + U_CLAUDE.replace("FIELD", "q") + "  # SOURCE\n"
     '    for block in resp.content:\n        inp = block.input\n        ref = inp["id"]\n        '
     + U_CLAUDE.replace("FIELD", "ref") + "  # PROMPT\n"),
    ("structured output's parsed (u2b)",
     OPENAI + "\n\ndef go(q):\n    first = " + U_CHAT.replace("FIELD", "q") + "  # SOURCE\n"
     "    ref = first.choices[0].message.parsed.id\n    return " + U_CHAT.replace("FIELD", "ref") + "  # PROMPT\n"),
    # added for the falsification: the field read more than one step above the id
    ("an id deeper under the block's input",
     ANTHROPIC + "\n\ndef go(q):\n    resp = " + U_CLAUDE.replace("FIELD", "q") + "  # SOURCE\n"
     '    for block in resp.content:\n        ref = block.input["user"]["id"]\n        '
     + U_CLAUDE.replace("FIELD", "ref") + "  # PROMPT\n"),
    ("the Responses API's output_parsed (u2c)", _go(OPENAI, "ref = first.output_parsed.id", "ref")),
    ("a tool call's parsed_arguments (u2d)",
     OPENAI + "\n\ndef go(q):\n    first = " + U_CHAT.replace("FIELD", "q") + "  # SOURCE\n"
     "    call = first.choices[0].message.tool_calls[0]\n    ref = call.function.parsed_arguments[\"id\"]\n"
     "    return " + U_CHAT.replace("FIELD", "ref") + "  # PROMPT\n"),
    *[(f"{field} as an attribute", _go(OPENAI, f"ref = first.output[0].{field}.id", "ref")) for field in U2_FIELDS],
    *[(f"{field} as an item", _go(OPENAI, f'ref = first.output[0]["{field}"]["id"]', "ref")) for field in U2_FIELDS],
]


@pytest.mark.parametrize("label, text", U2_CASES, ids=[c[0] for c in U2_CASES])
def test_u2_an_id_inside_what_the_model_wrote_carries_it(tmp_path, label, text):
    """Red at b81d8ead (no place there: F7 cleared an id field read anywhere under the answer); as at dafd2ef3."""
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))], label


U2_CONTROLS = [
    ("a tool_use block's own id in a tool_result (u2e)",
     ANTHROPIC + "\n\ndef go(q):\n    resp = " + U_CLAUDE.replace("FIELD", "q") + "  # SOURCE\n"
     '    for block in resp.content:\n        res = {"type": "tool_result", "tool_use_id": block.id, "content": "ok"}\n'
     '        claude.messages.create(model="m", max_tokens=9, messages=[{"role": "user", "content": [res]}])'
     "  # PROMPT\n"),
    ("a tool call's own id in a tool message (u2f)",
     OPENAI + "\n\ndef go(q):\n    first = " + U_CHAT.replace("FIELD", "q") + "  # SOURCE\n"
     "    call = first.choices[0].message.tool_calls[0]\n"
     '    return client.chat.completions.create(model="m", messages=[{"role": "tool", "tool_call_id": call.id, '
     '"content": "ok"}])  # PROMPT\n'),
]


@pytest.mark.parametrize("label, text", U2_CONTROLS, ids=[c[0] for c in U2_CONTROLS])
def test_u2_controls_an_id_the_api_gives_carries_no_text(tmp_path, label, text):
    """Green at b81d8ead by design: the id names the block or the tool call (F7)."""
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [], label


#: U3 (a) (#804, 2): a name the scope writes into: each way of writing (an item, an attribute, a slice, at any depth;
#: =, an annotated =, +=, del; setattr; a method that adds content, on it or on an item or attribute of it).
U3_WRITES = ['call["note"] = "x"', 'call.note = "x"', "call[0:1] = []", 'call["a"]["b"] = 1', 'call.meta["k"] = 1',
             'call["n"]: int = 1', 'call["n"] += 1', 'del call["n"]', 'setattr(call, "note", "x")', "call.append(1)",
             "call.extend([1])", "call.insert(0, 1)", "call.update({})", 'call.setdefault("k", 1)', "call.add(1)",
             'call.__setitem__("k", 1)', "call.items.append(1)", 'call["k"].append(1)']


@pytest.mark.parametrize("write", U3_WRITES)
def test_u3_a_name_the_scope_writes_into_is_not_the_answer(tmp_path, write):
    """Red at b81d8ead (no place there: a store into an item or attribute of a name was no binding of it)."""
    text = _go(OPENAI, "call = first.output[0]\n" + write, "call.call_id")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))]


@pytest.mark.parametrize("body", ["call.model_dump()", 'box = {}\nbox["c"] = call'],
                         ids=["a method that adds nothing", "written into another name"])
def test_u3_controls_a_name_read_or_put_elsewhere_stays_the_answer(tmp_path, body):
    """Green at b81d8ead by design: nothing is written into the name."""
    text = _go(OPENAI, "call = first.output[0]\n" + body, "call.call_id")
    assert _places(_project(tmp_path, {"app.py": text})) == []


def _step(store: str, read: str) -> str:
    text = (OPENAI + "\n\ndef step(state):\n    out = " + U_CHAT.replace("FIELD", '"hi"') + "  # SOURCE\n    "
            + store + "\n    return " + U_CHAT.replace("FIELD", read) + "  # PROMPT\n")
    compile(text, "app.py", "exec")
    return text


@pytest.mark.parametrize("label, text", [
    ("the text stored under a parameter's id (u3a)", _step('state["id"] = out.choices[0].message.content',
                                                           'state["id"]')),
    ("a parameter's update (u3c)", _step('state.update({"id": out.choices[0].message.content})', 'state["id"]')),
], ids=["u3a", "u3c"])
def test_u3_the_text_stored_under_a_parameters_id_carries_it(tmp_path, label, text):
    """Red at b81d8ead (no place there: T9's (b) held the parameter as the answer); as at dafd2ef3."""
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="step"))], label


def test_u3_control_the_text_stored_under_another_key_carries_it(tmp_path):
    """Green at b81d8ead by design (u3g): no id field."""
    text = _step('state["key"] = out.choices[0].message.content', 'state["key"]')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="step"))]


def test_u3_an_item_of_a_list_of_the_answers_items_replaced_by_its_text_carries_it(tmp_path):
    """Red at b81d8ead (u3d; no place there: the list stayed the answer); as at dafd2ef3."""
    text = _go(OPENAI, 'rows = list(first.output)\nrows[0] = {"call_id": first.output_text}', 'rows[0]["call_id"]')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))]


def _reply(params: str, field: str, call: str, head: str = OPENAI) -> str:
    """``reply`` sends ``field`` back; ``go`` makes MAIN's first call and calls ``call``."""
    text = (head + f"\n\ndef reply({params}):\n" + _send(field) + "\n\ndef go(q):\n" + U_FIRST + f"    return {call}\n")
    compile(text, "app.py", "exec")
    return text


def test_u3_a_parameter_given_the_answers_parsed_text_carries_it(tmp_path):
    """Red at b81d8ead (u3e; no place there: T9's (b) held any parameter as the answer); as at dafd2ef3."""
    text = _reply("data", 'data["call_id"]', "reply(json.loads(first.output_text))", "import json\n" + OPENAI)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="reply"))]


@pytest.mark.parametrize("label, params, call", [
    ("the answer as it is (u3f)", "resp", "reply(first)"),
    ("by keyword", "resp", "reply(resp=first)"),
    ("an item of it", "resp", "reply(first.output[0])"),
    ("second, beside other text", "note, resp", "reply(first.output_text, first)"),
], ids=["u3f", "by keyword", "an item", "second"])
def test_u3_controls_a_parameter_given_the_answer_is_the_answer(tmp_path, label, params, call):
    """Green at b81d8ead by design: the caller's argument is the answer by T9's own test."""
    text = _reply(params, "resp.output[0].call_id" if "item" not in label else "resp.call_id", call)
    assert _places(_project(tmp_path, {"app.py": text})) == [], label


def test_u3_controls_a_method_given_the_answer_on_self_is_the_answer(tmp_path):
    """Green at b81d8ead by design: the call on self gives its first argument to the parameter after self."""
    text = (OPENAI + "\n\nclass Bot:\n    def reply(self, resp):\n" + _send("resp.output[0].call_id", "    ")
            + "\n    def go(self, q):\n    " + U_FIRST + "        return self.reply(first)\n")
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_u3_a_parameter_given_the_answer_beside_one_given_its_text(tmp_path):
    """Red at b81d8ead (no place there: both parameters held as the answer): only the one given the text carries."""
    text = (OPENAI + "\n\ndef reply(resp, data):\n"
            '    item = {"type": "function_call_output", "call_id": resp.output[0].call_id, "output": "done"}\n'
            '    client.responses.create(model="m", input=[item])\n'
            '    other = {"type": "function_call_output", "call_id": data["call_id"], "output": "done"}\n'
            '    return client.responses.create(model="m", input=[other])  # PROMPT\n'
            "\n\ndef go(q):\n" + U_FIRST + '    return reply(first, {"call_id": first.output_text})\n')
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="reply"))]


def test_u3_a_parameter_given_the_answer_after_a_starred_argument_carries_what_it_holds(tmp_path):
    """Added for the falsification, red at b81d8ead (no place there: every parameter held as the answer): after a *
    argument no parameter is known to take the answer."""
    text = _reply("resp, other", "other.output[0].call_id", "reply(*q, first)")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="reply"))]


def test_u3_control_an_agent_loop_taking_its_first_answer_as_a_parameter(tmp_path):
    """Green at b81d8ead by design (Amendment 45): a parameter the run did not enter through holds nothing it follows,
    so it counts as the answer, and the name rebound to the next AI call stays the answer. Added for the falsification:
    the loop's id sent to a call of its own as well (in Amendment 45's shape the id goes back into the very call that
    rebinds the name, whose own answer at its own prompt is never a place, so that shape cannot show the rule)."""
    item = '        item = {"type": "function_call_output", "call_id": response.output[0].call_id, "output": "done"}\n'
    for sent in ('        response = client.responses.create(model="m", input=[item])  # SOURCE\n',
                 '        client.responses.create(model="m", input=[item])  # PROMPT\n'
                 '        response = client.responses.create(model="m", input="next")  # SOURCE\n'):
        text = OPENAI + "\n\ndef loop(response):\n    while True:\n" + item + sent
        compile(text, "app.py", "exec")
        assert _places(_project(tmp_path, {"app.py": text}, f"loop{len(sent)}")) == []


def test_u3_control_a_parameter_rebound_to_the_answers_parsed_text_carries_it(tmp_path):
    """Green at b81d8ead by design (Amendment 45): the name is bound to the parsed text too, so it is not the answer."""
    text = _go("import json\n" + OPENAI, "resp = json.loads(first.output_text)", 'resp["call_id"]', "go(q, resp)")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))]


#: U4 (#804, 3): a helper that opens the file its parameter names (F2), called from code that names it.
U_SUMM = ("\n\ndef summarise(path):\n    with open(path) as fh:  # OPEN\n        text = fh.read()\n"
          "    return " + U_CHAT.replace("FIELD", "text") + "  # PROMPT\n")


def _summ(head: str, code: str) -> str:
    text = "import sys\n" + head + OPENAI + U_SUMM + code
    compile(text, "app.py", "exec")
    return text


U4_NAMED = [
    ("a lambda's parameter (u4a)", "", '\n\ndef main():\n    p = "README.md"\n    summarise(p)\n'
     "    return list(map(lambda p: summarise(p), sys.argv[1:]))  # CALL\n"),
    ("a nested function's free name (u4b)", 'p = "README.md"\n', "\n\ndef main():\n    p = sys.argv[1]\n\n"
     "    def inner():\n        return summarise(p)  # CALL\n    return inner()\n"),
    ("a comprehension's target (u4c)", "", '\n\ndef main():\n    p = "README.md"\n    summarise(p)\n'
     "    return [summarise(p) for p in sys.argv[1:]]  # CALL\n"),
    ("a name only a class body binds", "", '\n\nclass Paths:\n    p = "README.md"\n\n\ndef main():\n'
     "    return summarise(p)  # CALL\n"),
    ("a for target in the function around", 'p = "README.md"\n', "\n\ndef main():\n    for p in sys.argv[1:]:\n"
     "        pass\n\n    def inner():\n        return summarise(p)  # CALL\n    return inner()\n"),
]


@pytest.mark.parametrize("label, head, code", U4_NAMED, ids=[c[0] for c in U4_NAMED])
def test_u4_a_name_python_binds_to_no_written_out_text_names_the_file_at_that_call(tmp_path, label, head, code):
    """Red at b81d8ead (no place there: F2 read the name in the caller's def body and then the module's, class bodies
    counted, and found text written out); as at dafd2ef3, here at the caller's line."""
    text = _summ(head, code)
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, NAMED, function="summarise", origin="# CALL"))], label


def test_u4_a_nested_functions_own_open_of_a_free_name(tmp_path):
    """Red at b81d8ead (u4d; no place there, nor at dafd2ef3: the open read the module's p, not main's)."""
    text = ('import sys\np = "README.md"\n' + OPENAI + "\n\ndef main():\n    p = sys.argv[1]\n\n    def inner():\n"
            "        with open(p) as fh:  # OPEN\n            text = fh.read()\n"
            "        return " + U_CHAT.replace("FIELD", "text") + "  # PROMPT\n    return inner()\n")
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, NAMED, function="inner", origin="# OPEN"))]


U4_WRITTEN = [
    ("the function around writes it out (u4e)", "", '\n\ndef main():\n    p = "README.md"\n\n    def inner():\n'
     "        return summarise(p)\n    return inner()\n"),
    ("a class body's own name", 'p = sys.argv[1]\n', '\n\nclass Job:\n    p = "README.md"\n    out = summarise(p)\n'),
    ("a nonlocal name", "", '\n\ndef main():\n    p = "README.md"\n\n    def inner():\n        nonlocal p\n'
     "        return summarise(p)\n    return inner()\n"),
    # added for the falsification: a class body's for target is the class's, not the module's (N8's names)
    ("a for target only a class body binds", 'p = "README.md"\n',
     "\n\nclass Paths:\n    for p in sys.argv[1:]:\n        pass\n\n\ndef main():\n    return summarise(p)\n"),
    # added at the falsification's first run (U4j survived): a class body's = beside the module's own
    ("a class body's name beside the module's", 'p = "README.md"\n',
     "\n\nclass Paths:\n    p = sys.argv[1]\n\n\ndef main():\n    return summarise(p)\n"),
]


@pytest.mark.parametrize("label, head, code", U4_WRITTEN, ids=[c[0] for c in U4_WRITTEN])
def test_u4_a_name_python_binds_to_written_out_text_gives_no_source(tmp_path, label, head, code):
    """Red at b81d8ead (INP-001 there: the name read in the caller's def body and then the module's)."""
    assert _places(_project(tmp_path, {"app.py": _summ(head, code)})) == [], label


def test_u4_controls_a_global_name_and_sys_argv(tmp_path):
    """Green at b81d8ead by design: a global name is the module's (written out, no place); sys.argv names the file
    at run time at the call (u4f)."""
    text = _summ('p = "README.md"\n', "\n\ndef main():\n    global p\n    return summarise(p)\n")
    assert _places(_project(tmp_path, {"app.py": text}, "global")) == []
    text = _summ("", "\n\ndef main():\n    return summarise(sys.argv[1])  # CALL\n")
    assert _places(_project(tmp_path, {"app.py": text}, "argv")) == [
        ("INP-001", _where(text, NAMED, function="summarise", origin="# CALL"))]


@pytest.mark.parametrize("first", ["a", "b"], ids=["sys.argv first", "the forced caller first"])
def test_u5_a_judgement_a_recursion_error_stops_is_no_judgement(tmp_path, monkeypatch, first):
    """U5 (#804, 4). No real input reaches this at b81d8ead: _Sources.written and name_text stop at depth 8 and read a
    deeper name as not written out, and a file deep enough to pass Python's own limit does not parse (foxy-extras
    evidence/l83/step0). So the RecursionError is forced, on the second caller's argument. Red at b81d8ead: with
    sys.argv first, one place at that caller (the half entry seeded); with the forced caller first, none (the empty
    entry seeded, the open given no kind). After U5 the open names its file at run time, either order."""
    written = inputs_module._Sources.written

    def forced(self, node, depth=0):
        if isinstance(node, inputs_module.ast.Name) and node.id == "deep":
            raise RecursionError("forced")
        return written(self, node, depth)
    monkeypatch.setattr(inputs_module._Sources, "written", forced)
    a = "\n\ndef a():\n    return summarise(sys.argv[1])\n"
    b = '\n\ndef b():\n    deep = "README.md"\n    return summarise(deep)\n'
    text = _summ("", a + b if first == "a" else b + a)
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, NAMED, function="summarise", origin="# OPEN"))]


#: U6 (#801, 1): a builtin's name the project binds: (label, the project's def, the binding, the id read).
U6_CASES = [
    ("def tuple (u6a)", 'def tuple(x):\n    return [{"call_id": x.output_text}]', "rows = tuple(first)",
     'rows[0]["call_id"]'),
    ("def next (u6b)", 'def next(x):\n    return {"call_id": x.output_text}', "row = next(first)", 'row["call_id"]'),
    *[(f"def {name}", f'def {name}(x):\n    return [{{"call_id": x.output_text}}]', f"rows = {name}(first)",
       'rows[0]["call_id"]') for name in ("iter", "list", "sorted", "reversed")],
    ("def filter", 'def filter(f, x):\n    return [{"call_id": x.output_text}]', "rows = filter(None, first)",
     'rows[0]["call_id"]'),
    ("def enumerate", 'def enumerate(x):\n    return [(0, {"call_id": x.output_text})]',
     "for i, row in enumerate(first):\n    ref = row[\"call_id\"]", "ref"),
]


@pytest.mark.parametrize("label, define, bind, field", U6_CASES, ids=[c[0] for c in U6_CASES])
def test_u6_a_builtins_name_the_project_binds_is_not_pythons(tmp_path, label, define, bind, field):
    """Red at b81d8ead (no place there: the name was read as Python's whatever the file binds); as at dafd2ef3."""
    text = _go(OPENAI + "\n\n" + define + "\n", bind, field)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))], label


def test_u6_controls_a_project_function_and_pythons_list(tmp_path):
    """Green at b81d8ead by design: build is no builtin (u6d); Python's list of the answer is the answer (u6e)."""
    text = _go(OPENAI + '\n\ndef build(x):\n    return [{"call_id": x.output_text}]\n', "rows = build(first)",
               'rows[0]["call_id"]')
    assert _places(_project(tmp_path, {"app.py": text}, "build")) == [("INP-001", _where(text, AI, function="go"))]
    text = _go(OPENAI, "rows = list(first.output)", "rows[0].call_id")
    assert _places(_project(tmp_path, {"app.py": text}, "list")) == []


@pytest.mark.parametrize("label, head, before, decorators", [
    ("the project's own staticmethod", "", "\n\ndef staticmethod(fn):\n    return fn\n", "@staticmethod\n"),
    ("the project's own classmethod", "", "\n\ndef classmethod(fn):\n    return fn\n", "@classmethod\n"),
    ("another module as functools", "import mytools as functools\n", "", "@functools.lru_cache\n"),
    ("a name functools the project binds", "", "\n\nfunctools = None\n", "@functools.cache\n"),
], ids=["staticmethod", "classmethod", "import as functools", "functools bound"])
def test_u6_a_decorator_named_like_pythons_that_the_project_binds_hands_the_helper_on(tmp_path, label, head, before,
                                                                                         decorators):
    """Red at b81d8ead (no place there: the helper judged by its one call, written out); as at dafd2ef3."""
    text = _t7(head, before, decorators)
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, NAMED, function="summarise", origin="# OPEN"))], label


def test_u6_control_functools_named_but_never_bound_is_pythons(tmp_path):
    """Green at b81d8ead by design: no scope binds functools, so it is read as Python's, as before."""
    assert _places(_project(tmp_path, {"app.py": _t7("", "", "@functools.lru_cache\n")})) == []


U7_NONE = [
    ("the answer's name reused in a comprehension (u7c)",
     'call = first.output[0]\nnames = [call for call in ["a", "b"]]', "call.call_id"),
    ("a conditional (u7d)", "call = first.output[0] if first.output else None", "call.call_id"),
    ("and (u7e)", "call = first.output and first.output[0]", "call.call_id"),
    ("a starred target (u7f)", "call, *_ = first.output", "call.call_id"),
    ("a tuple target (u7g)", "(call,) = first.output", "call.call_id"),
    ("or with a constant", "call = first.output[0] or None", "call.call_id"),
    ("a tuple over a display", "call, extra = first.output[0], json.loads(first.output_text)", "call.call_id"),
    ("a starred name over a display", "first_call, *rest = first.output[0], first.output[1]", "rest[0].call_id"),
    ("a nested target over a display", "(call, n), m = (first.output[0], 1), 2", "call.call_id"),
    ("a list target", "[call] = first.output", "call.call_id"),
    # added for the falsification: a name after a starred one; the latest of two generators binding a name
    ("a name after a starred one over a display", "head, *mid, call = json.loads(first.output_text), 1, first.output[0]",
     "call.call_id"),
    ("the latest generator binding a name", "ids = [n.call_id for n in json.loads(first.output_text) for n in "
     "first.output]", "ids[0]"),
]


@pytest.mark.parametrize("label, bind, field", U7_NONE, ids=[c[0] for c in U7_NONE])
def test_u7_an_id_picked_from_answers_carries_no_text(tmp_path, label, bind, field):
    """Red at b81d8ead (INP-001 there: a comprehension's target bound the name another way; no conditional, and/or
    or unpacking read)."""
    text = _go("import json\n" + OPENAI, bind, field)
    assert _places(_project(tmp_path, {"app.py": text})) == [], label


U7_CARRIES = [
    ("a branch not the answer", "call = first.output[0] if q else json.loads(first.output_text)", 'call["call_id"]'),
    ("an operand not the answer (u7j)", "call = first.output[0] or json.loads(first.output_text)", 'call["call_id"]'),
    ("the unpacked value not the answer (u7k)", "call, *_ = json.loads(first.output_text)", 'call["call_id"]'),
    ("the display's other value", "call, extra = first.output[0], json.loads(first.output_text)", 'extra["call_id"]'),
    ("a starred name over other values", "head, *rest = first.output[0], json.loads(first.output_text)",
     'rest[0]["call_id"]'),
]


@pytest.mark.parametrize("label, bind, field", U7_CARRIES, ids=[c[0] for c in U7_CARRIES])
def test_u7_controls_a_value_not_picked_from_answers_carries_it(tmp_path, label, bind, field):
    """Green at b81d8ead by design: a branch, an operand or an unpacked value is the answer's parsed text."""
    text = _go("import json\n" + OPENAI, bind, field)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))], label


def test_u7_a_branch_that_is_a_parameter_the_run_did_not_enter_through(tmp_path):
    """Red at b81d8ead (u7i; INP-001 there, no conditional read). By Amendment 45's (b), a parameter the run did not
    enter through holds nothing it follows and counts as the answer, so the conditional is the answer (section 12 had
    u7i INP-001, before the narrowing)."""
    text = _go(OPENAI, "call = first.output[0] if q else other", "call.call_id", "go(q, other)")
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_u7_a_lambdas_parameter_named_like_the_answer_carries_what_it_is_given(tmp_path):
    """Added for the falsification, red at b81d8ead (no place there: the lambda's call read as the scope's): a lambda's
    parameter is its own, here given the answer's parsed text."""
    text = ("import json\n" + OPENAI + "\n\ndef go(q):\n" + U_FIRST + "    call = first.output[0]\n"
            '    send = lambda call: client.responses.create(model="m", input=[{"type": "function_call_output", '
            '"call_id": call.call_id, "output": "done"}])  # PROMPT\n'
            "    return send(json.loads(first.output_text))\n")
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))]


def test_u7_a_later_generators_iterable_reads_an_earlier_ones_target(tmp_path, monkeypatch):
    """Added for the falsification, green at b81d8ead by design (both generators bound the name in the scope there):
    a later generator's iterable reads the name an earlier one binds, so the reading ends; a generator read as binding
    the names of its own iterable reads them again and again, past T10's bound."""
    _read_once(monkeypatch)
    text = _go(OPENAI, "ids = [c.call_id for c in first.output for c in c.parts]", "ids[0]")
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_u7_controls_a_for_target_over_enumerate_and_a_comprehension_over_another_list(tmp_path):
    """Green at b81d8ead by design: a for loop's tuple target over the answer (u7h); a comprehension's target over a
    list that is not the answer carries it (Amendment 45)."""
    text = _go(OPENAI, "for i, call in enumerate(first.output):\n    pass", "call.call_id")
    assert _places(_project(tmp_path, {"app.py": text}, "for")) == []
    text = (OPENAI + "\nimport json\n\n\ndef go(q):\n" + U_FIRST + "    other = json.loads(first.output_text)\n"
            '    items = [{"type": "function_call_output", "call_id": c.call_id, "output": "done"} for c in other]\n'
            '    return client.responses.create(model="m", input=items)  # PROMPT\n')
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text}, "other")) == [("INP-001", _where(text, AI, function="go"))]


@pytest.mark.parametrize("name", ["w1m_class_attr_app.py", "w1m_class_method_app.py", "w1m_control_app.py"])
def test_u7_a_class_bodys_names_are_not_the_modules(tmp_path, name):
    """Rework 2's probes (foxy-extras evidence/l82/gate/rework2): red at b81d8ead for the two class files (INP-001
    there: the class body's call read as a module binding); the control green there by design."""
    head = "from openai import OpenAI\nclient = OpenAI()\n"
    cls = {"w1m_class_attr_app.py": "\nclass Model:\n    call = None\n\n",
           "w1m_class_method_app.py": "\nclass Model:\n    def call(self):\n        pass\n\n",
           "w1m_control_app.py": ""}[name]
    text = (head + cls + '\nfirst = client.responses.create(model="m", input="q")  # SOURCE\ncall = first.output[0]\n'
            'item = {"type": "function_call_output", "call_id": call.call_id, "output": "done"}\n'
            'client.responses.create(model="m", input=[item])  # PROMPT\n')
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == []



# ── 20 · L83 rework 1 (F7 Amendment 46, V1 to V4): MAIN's gate probes and their controls ─────────────────────────────
#: MAIN's gate probes (foxy-extras evidence/l83/gate/make_gate_probes.py), with the marks. V1 (#803, finding 1): a call
#: of the project's own helper is the answer only where every value the helper returns is the answer.
V_JSON = "import json\n" + OPENAI
V_ASK = '\n\ndef ask(q):\n    r = client.responses.create(model="m", input=q)  # SOURCE\n'


def _helper(helper: str, go: str, field: str, head: str = V_JSON) -> str:
    """``head``, the helper ``ask`` (its AI call marked SOURCE, then ``helper``), and ``go``: ``go``'s lines, then
    ``field`` sent in the next request; compiled here, so a fixture that does not parse fails at once."""
    indent = "    " if go.rstrip().endswith(":") else ""
    text = (head + V_ASK + helper + "\n\ndef go(q):\n" + "".join("    " + line + "\n" for line in go.split("\n") if line)
            + _send(field, indent))
    compile(text, "app.py", "exec")
    return text


V1_TEXT = [
    ("its parsed text (g1a)", "    return json.loads(r.output_text)\n", "data = ask(q)", 'data["call_id"]'),
    ("the model's tool arguments (g1b)", "    return json.loads(r.output[0].arguments)\n", "args = ask(q)",
     'args["call_id"]'),
    ("the answer on one branch, its parsed text on the other (g1c)",
     "    if q == 1:\n        return r\n    return json.loads(r.output_text)\n", "data = ask(q)", 'data["call_id"]'),
    ("its parsed text on the first branch, the answer on the other",
     "    if q == 1:\n        return json.loads(r.output_text)\n    return r\n", "data = ask(q)", 'data["call_id"]'),
    ("a generator yielding the answer, then its parsed text", "    yield r\n    yield json.loads(r.output_text)\n",
     "for data in ask(q):", 'data["call_id"]'),
]


@pytest.mark.parametrize("label, helper, go, field", V1_TEXT, ids=[c[0] for c in V1_TEXT])
def test_v1_an_id_read_from_a_helper_that_returns_more_than_the_answer_carries_it(tmp_path, label, helper, go, field):
    """Red at 937902df (no place there: U1 counted every call of the helper as the answer); INP-001 at b81d8ead (its
    helper's call one step back was never the answer). The helper's call is the answer only where every value it
    returns or yields is the answer by T9's own test, decided in the helper's run: the model's text is not. (Rework 2,
    X2: a constant or a bare return neither makes nor unmakes it; the two such cases rework 1 had here moved to X2.)"""
    text = _helper(helper, go, field)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))], label


V1_ANSWER = [
    ("an item of the answer (g1d)", "    return r.output[0]\n", "call = ask(q)", "call.call_id"),
    ("the answer from a name bound to it", "    out = r\n    return out\n", "first = ask(q)",
     "first.output[0].call_id"),
    ("the answer on both branches", "    if q == 1:\n        return r\n    return r.output[0]\n", "call = ask(q)",
     "call.output[0].call_id"),
    ("a generator yielding the answer", "    yield r\n", "for resp in ask(q):", "resp.output[0].call_id"),
]


@pytest.mark.parametrize("label, helper, go, field", V1_ANSWER, ids=[c[0] for c in V1_ANSWER])
def test_v1_controls_a_helper_that_returns_only_the_answer(tmp_path, label, helper, go, field):
    """Green at 937902df by design (U1's premise, #803's): every value the helper returns is the answer, by T9's test
    in the helper's run (its own names read there), so its call is the answer where it is called."""
    assert _places(_project(tmp_path, {"app.py": _helper(helper, go, field)})) == [], label


def test_v1_controls_the_ai_call_returned_and_two_helpers_deep(tmp_path):
    """Green at 937902df by design: a helper that returns the AI call (g1e); a helper two levels deep (g1f, g1g), out
    of reach at every commit (the run goes one step back), nothing either way."""
    text = OPENAI + U_ASK + "\n\ndef go(q):\n    first = ask(q)\n" + _send("first.output[0].call_id")
    assert _places(_project(tmp_path, {"app.py": text}, "g1e")) == []
    two = "import json\n" + OPENAI + U_ASK + "\n\ndef ask2(q):\n    return INNER\n"
    for name, inner, field in (("g1f", "ask(q)", "first.output[0].call_id"),
                               ("g1g", "json.loads(ask(q).output_text)", 'first["call_id"]')):
        text = two.replace("INNER", inner) + "\n\ndef go(q):\n    first = ask2(q)\n" + _send(field)
        compile(text, "app.py", "exec")
        assert _places(_project(tmp_path, {"app.py": text}, name)) == [], name


def test_v1_control_a_helper_that_hands_the_answer_on_before_returning_it(tmp_path):
    """Added for the falsification, green at 937902df by design: the helper hands the answer to a function of its own
    (one step in, whose run returns the parsed text) and then returns the answer; the decision is the helper's run's,
    made where the run one step back is made, never a run one step in."""
    head = V_JSON + "\n\ndef note(x):\n    return json.loads(x.output_text)\n"
    text = _helper("    note(r)\n    return r\n", "first = ask(q)", "first.output[0].call_id", head)
    assert _places(_project(tmp_path, {"app.py": text})) == []


#: V2 (findings 2 and 5): a credential file's name under global or nonlocal. Each opens CRED and sends what it read.
V_READ = ("    with open(CRED) as fh:  # SOURCE\n        data = fh.read()\n    return " + U_CHAT.replace("FIELD", "data")
          + "  # PROMPT\n")
V_SA = 'CRED = "service_account.json"\n'


def _nested(text: str) -> str:
    return "".join("    " + line + "\n" if line else "\n" for line in text.split("\n")[:-1])


V2_CRED = [
    ("global, bound in the function (g2a)", OPENAI + "\n\ndef load():\n    global CRED\n    " + V_SA + V_READ, "load"),
    ("global, the module's None (g2b)", OPENAI + "CRED = None\n\n\ndef load():\n    global CRED\n    " + V_SA + V_READ,
     "load"),
    ("nonlocal, bound in the function (g2c)", OPENAI + "\n\ndef outer():\n    CRED = None\n\n    def load():\n"
     "        nonlocal CRED\n        " + V_SA + _nested(V_READ) + "    return load()\n", "load"),
    ("a class body's global (g5)", OPENAI + V_SA + "\n\ndef outer(arg):\n    CRED = arg\n\n    class C:\n"
     "        global CRED\n" + _nested(V_READ.replace("return", "out =")) + "    return C\n", "outer"),
]


@pytest.mark.parametrize("label, text, function", V2_CRED, ids=[c[0] for c in V2_CRED])
def test_v2_a_global_or_nonlocal_credential_files_name_keeps_its_kind(tmp_path, label, text, function):
    """Red at 937902df (INP-001, a file named at run time there: U4's resolver read the module's or the function
    around's = only); g2a to g2c INP-003 at b81d8ead (it read the function's own = first), g5 INP-001 there too (a class
    body's code read in the function around it). A name the function or class body it is read in declares global or
    nonlocal takes that scope's own values where it binds the name, else the module's (a class body's global among
    them) or the function around's."""
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-003", _where(text, CRED, function=function))], label


V2_KEPT = [
    ("a local name (g2d)", OPENAI + "\n\ndef load():\n    " + V_SA + V_READ, "load"),
    ("the module's name (g2e)", OPENAI + V_SA + "\n\ndef load():\n" + V_READ, "load"),
    ("nonlocal, bound only in the function around", OPENAI + "\n\ndef outer():\n    " + V_SA + "\n    def load():\n"
     "        nonlocal CRED\n" + _nested(V_READ) + "    return load()\n", "load"),
    ("global, bound only in the module", OPENAI + V_SA + "\n\ndef load():\n    global CRED\n" + V_READ, "load"),
    ("a class body's nonlocal, the function around's", OPENAI + "CRED = None\n\n\ndef outer():\n    " + V_SA
     + "\n    class C:\n        nonlocal CRED\n" + _nested(V_READ.replace("return", "out =")) + "    return C\n",
     "outer"),
]


@pytest.mark.parametrize("label, text, function", V2_KEPT, ids=[c[0] for c in V2_KEPT])
def test_v2_controls_a_credential_files_name_read_where_python_binds_it(tmp_path, label, text, function):
    """Green at 937902df by design: a name read where Python binds it, the scope it is read in binding nothing of it
    itself (g2d, g2e; a global or nonlocal the scope only reads; a class body's nonlocal, the function around's)."""
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-003", _where(text, CRED, function=function))], label


V2_NAMED = [
    ("global, bound in another function (g2f)", OPENAI + "CRED = None\n\n\ndef setup():\n    global CRED\n    " + V_SA
     + "\n\ndef load():\n" + V_READ),
    ("global, sys.argv in another function (g2g)", "import sys\n" + OPENAI + "CRED = None\n\n\ndef setup():\n"
     "    global CRED\n    CRED = sys.argv[1]\n\n\ndef load():\n" + V_READ),
]


@pytest.mark.parametrize("label, text", V2_NAMED, ids=[c[0] for c in V2_NAMED])
def test_v2_controls_a_global_bound_in_another_function(tmp_path, label, text):
    """Green at 937902df by design (g2f out of reach at every commit: the module's own = is read, never another
    function's; g2g a control): the open names its file at run time."""
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, NAMED, function="load"))], label


def test_v2_a_global_the_function_binds_by_for_is_read_there(tmp_path):
    """Red at 937902df (INP-003 there: the module's = read); INP-001 at b81d8ead, as V2 reads the function's own names
    (N8: a name it binds by for is not written out)."""
    text = (OPENAI + V_SA + "\n\ndef load(paths):\n    global CRED\n    for CRED in paths:\n        pass\n" + V_READ)
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, NAMED, function="load"))]


def test_v2_a_class_bodys_global_bound_in_the_class_body(tmp_path):
    """Added for the falsification, red at 937902df (INP-001 there: the module's None read): a class body that declares
    the name global and binds it itself gives its own values."""
    text = OPENAI + "CRED = None\n\n\nclass C:\n    global CRED\n    " + V_SA + V_READ.replace("return", "out =")
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-003", _where(text, CRED, function=None))]


def test_v2_control_a_comprehensions_target_named_like_a_declared_global(tmp_path):
    """Added for the falsification, green at 937902df by design: a comprehension's target is its own, whatever the
    function around declares and binds by that name (U4 first): the open names its file at run time."""
    text = (OPENAI + "\n\ndef load(paths):\n    global CRED\n    " + V_SA
            + "    texts = [open(CRED).read() for CRED in paths]  # SOURCE\n    return "
            + U_CHAT.replace("FIELD", "texts[0]") + "  # PROMPT\n")
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, NAMED, function="load"))]


def test_v2_a_global_the_function_binds_to_written_out_text_names_no_file_at_run_time(tmp_path):
    """Added at the falsification's first run (V2a survived: a credential file's kind is read through its values, so
    V2's credential cases showed name_written's own reading only through for). Red at 937902df (INP-001 there: the
    module's sys.argv read); no place at b81d8ead: the function's own = names the file in its code."""
    text = ("import sys\n" + OPENAI + "PATH = sys.argv[1]\n\n\ndef load():\n    global PATH\n    PATH = \"notes.txt\"\n"
            + V_READ.replace("CRED", "PATH"))
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == []


#: V3 (finding 3): the answer given to *args or **kwargs.
def _varargs(params: str, body: str, field: str, call: str, head: str = OPENAI) -> str:
    """``reply(params)``: ``body``, then ``field`` sent back; ``go`` makes MAIN's first call and calls ``call``."""
    text = (head + f"\n\ndef reply({params}):\n" + body + _send(field) + "\n\ndef go(q):\n" + U_FIRST
            + f"    return {call}\n")
    compile(text, "app.py", "exec")
    return text


V3_GIVEN = [
    ("*resps (g3a)", "*resps", "    call = resps[0].output[0]\n", "call.call_id", "reply(first)"),
    ("**kw (g3b)", "**kw", '    call = kw["resp"].output[0]\n', "call.call_id", "reply(resp=first)"),
    ("a named one, then *resps (g3c)", "tag, *resps", "    call = resps[0].output[0]\n", "call.call_id",
     'reply("t", first)'),
    ("*resps beside a named one given the parsed text", "tag, *resps", "", "resps[0].output[0].call_id",
     "reply(json.loads(first.output_text), first)"),
    ("**kw beside a named one given the parsed text", "resp, **kw", "", 'kw["other"].output[0].call_id',
     "reply(resp=json.loads(first.output_text), other=first)"),
]


@pytest.mark.parametrize("label, params, body, field, call", V3_GIVEN, ids=[c[0] for c in V3_GIVEN])
def test_v3_the_answer_given_to_args_or_kwargs_is_the_answer(tmp_path, label, params, body, field, call):
    """Red at 937902df (INP-001 there: U3 (b) gave only the named parameters the answer); nothing at b81d8ead. A call
    gives the * parameter the answer when every positional argument past the named ones is the answer by T9's test,
    and the ** parameter when every keyword no named parameter takes is."""
    text = _varargs(params, body, field, call, V_JSON)
    assert _places(_project(tmp_path, {"app.py": text})) == [], label


def test_v3_a_method_given_the_answer_on_self_to_args_is_the_answer(tmp_path):
    """Red at 937902df (INP-001 there), as the * parameter's own cases: a call on self gives its first argument past
    self's place."""
    text = (OPENAI + "\n\nclass Bot:\n    def reply(self, *resps):\n" + _send("resps[0].output[0].call_id", "    ")
            + "\n    def go(self, q):\n    " + U_FIRST + "        return self.reply(first)\n")
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == []


V3_NOT = [
    ("*rows given the parsed text (g3d)", "*rows", 'rows[0]["call_id"]', "reply(json.loads(first.output_text))"),
    ("*resps given the answer and its parsed text", "*resps", 'resps[1]["call_id"]',
     "reply(first, json.loads(first.output_text))"),
    ("*resps after a starred argument", "*resps", "resps[0].output[0].call_id", "reply(first, *q)"),
    ("**kw beside a ** argument", "**kw", 'kw["resp"].output[0].call_id', "reply(resp=first, **q)"),
]


@pytest.mark.parametrize("label, params, field, call", V3_NOT, ids=[c[0] for c in V3_NOT])
def test_v3_controls_args_or_kwargs_given_more_than_the_answer_carry_it(tmp_path, label, params, field, call):
    """Green at 937902df by design (g3d a place the tip finds rightly; MAIN's control beside it): a * or ** parameter
    given anything but the answer, or what a starred argument or ** at the call holds, carries what it holds."""
    text = _varargs(params, "", field, call, V_JSON)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="reply"))], label


def test_v3_controls_a_named_parameter_given_the_answer(tmp_path):
    """Green at 937902df by design (g3e)."""
    text = _varargs("resp", "    call = resp.output[0]\n", "call.call_id", "reply(first)")
    assert _places(_project(tmp_path, {"app.py": text})) == []


#: V4 (finding 4): a map or a scope's values stored only once their walk is done.
def test_v4_a_scopes_comprehensions_read_after_a_walk_an_error_stopped(tmp_path, monkeypatch):
    """V4 (finding 4). No real input is known to reach this: _around's walk keeps its own stack. So a RecursionError is
    forced on go's first walk (at its nested def), which stops the first AI call's run (follow counts it). Red at
    937902df: the half map was stored, so the second call's run read the comprehension's c as go's own c (the
    answer's item) and cleared the id. After V4 the map is stored only when its walk is done: c is the comprehension's
    target over the parsed text, INP-001."""
    head = inputs_module._a._head
    raised = []

    def forced(node):
        if not raised and getattr(node, "name", "") == "trap" and sys._getframe(1).f_code.co_name == "_around":
            raised.append(node)
            raise RecursionError("forced")
        return head(node)
    monkeypatch.setattr(inputs_module._a, "_head", forced)
    text = (V_JSON + '\n\ndef go(q):\n    zero = client.responses.create(model="m", input=q)\n' + U_FIRST
            + "    other = json.loads(first.output_text)\n    c = first.output[0]\n"
            '    items = [{"type": "function_call_output", "call_id": c.call_id, "output": "done"} for c in other]\n'
            '    client.responses.create(model="m", input=items)  # PROMPT\n\n    def trap():\n        pass\n')
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))]
    assert raised


def test_v4_a_scopes_values_read_after_a_walk_an_error_stopped(tmp_path, monkeypatch):
    """V4 (finding 4). No real input is known to reach this (as U5's). A RecursionError is forced on the first walk of
    b's own = (assigned), under F2's judging of b's call, which U5 turns into no judgement (the helper's open names
    its file at run time). Red at 937902df: the empty values were stored, so b's own open read deep as bound to
    nothing written out and named its file at run time too. After V4 b's open reads deep as written out: no place."""
    own = inputs_module._a._own
    raised = []

    def forced(stmts, *rest, **kw):
        body = list(stmts)
        if (not raised and sys._getframe(1).f_code.co_name == "assigned" and body
                and isinstance(body[0], inputs_module.ast.Assign) and getattr(body[0].targets[0], "id", "") == "deep"):
            raised.append(body)
            raise RecursionError("forced")
        return own(stmts, *rest, **kw)
    monkeypatch.setattr(inputs_module._a, "_own", forced)
    b = ('\n\ndef b():\n    deep = "README.md"\n    with open(deep) as fh:\n        text = fh.read()\n'
         "    " + U_CHAT.replace("FIELD", "text") + "\n    return summarise(deep)\n")
    text = _summ("", b)
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, NAMED, function="summarise", origin="# OPEN"))]
    assert raised


# ── 21 · L83 rework 2 (F7 Amendment 47, X1 to X4): MAIN's rework 1 gate probes and their controls ──────────────────────
#: MAIN's probes (foxy-extras evidence/l83/gate/rework1: make_rw1_review_probes.py's h, make_choice_probes.py's c), with
#: the marks. X1 (finding 1): a value the helper returns that comes from its caller is not the answer.
def _ask(signature: str, helper: str, go: str, field: str, head: str = V_JSON) -> str:
    """:func:`_helper` with the helper's own signature (``ask(...)``)."""
    text = _helper(helper, go, field, head).replace("def ask(q):", f"def {signature}:", 1)
    compile(text, "app.py", "exec")
    return text


X1_PARAM = [
    ("its own parameter when given (h1)", "ask(q, fb=None)", "    if fb:\n        return fb\n    return r\n",
     "first = ask(q)\ndata = ask(q, json.loads(first.output_text))", 'data["call_id"]'),
    ("the same helper, the answer's id read where it is called", "ask(q, fb=None)",
     "    if fb:\n        return fb\n    return r\n", "first = ask(q)", "first.output[0].call_id"),
    ("a name bound only to its parameter", "ask(q, prev=None)",
     "    last = prev\n    if prev:\n        return last\n    return r\n", "first = ask(q)", "first.output[0].call_id"),
    ("a name bound to its parameter and to the answer", "ask(q, fb=None)",
     "    out = r\n    if fb:\n        out = fb\n    return out\n", "first = ask(q)", "first.output[0].call_id"),
]


@pytest.mark.parametrize("label, signature, helper, go, field", X1_PARAM, ids=[c[0] for c in X1_PARAM])
def test_x1_a_helper_that_returns_what_its_caller_gave_it_is_not_the_answer(tmp_path, label, signature, helper, go,
                                                                             field):
    """Red at 5e2e18e8 (no place there: V1's verdict, in the helper's own run, counted a parameter the run did not
    enter through as the answer, Amendment 45's (b)); INP-001 at b81d8ead. A value the helper returns that is its
    parameter, or a name held only through one, comes from its caller, not the AI call inside it."""
    text = _ask(signature, helper, go, field)
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))], label


def test_x1_control_a_helper_whose_parameter_goes_into_the_ai_call(tmp_path):
    """Green at 5e2e18e8 by design: the parameter is read into the AI call, and the AI call is what it returns."""
    text = (V_JSON + '\n\ndef ask(q, model="m"):\n    r = client.responses.create(model=model, input=q)  # SOURCE\n'
            "    return r\n\n\ndef go(q):\n    first = ask(q)\n" + _send("first.output[0].call_id"))
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == []


#: X2 (the executor's question; findings 2 and 3): a constant, a bare return or the end of the helper beside the answer.
X2_NONE = [
    ("None beside the answer (c1)", "    if not r.output:\n        return None\n    return r\n", "first = ask(q)",
     "first.output[0].call_id"),
    ("a bare return beside the answer (c2)", "    if not q:\n        return\n    return r\n", "first = ask(q)",
     "first.output[0].call_id"),
    ("None first, then the answer (h2c)", "    if not q:\n        return None\n    return r\n", "first = ask(q)",
     "first.output[0].call_id"),
    ("a bare yield beside yielding the answer", "    yield\n    yield r\n", "for resp in ask(q):",
     "resp.output[0].call_id"),
]


@pytest.mark.parametrize("label, helper, go, field", X2_NONE, ids=[c[0] for c in X2_NONE])
def test_x2_a_constant_beside_the_answer_neither_makes_nor_unmakes_it(tmp_path, label, helper, go, field):
    """Red at 5e2e18e8 (INP-001 there: V1 read a constant, a bare return or a bare yield as a value not the answer);
    INP-001 at b81d8ead, nothing at 937902df. A constant carries no model text (MAIN's ruling, Amendment 47)."""
    assert _places(_project(tmp_path, {"app.py": _helper(helper, go, field)})) == [], label


X2_KEPT = [
    ("the end of the helper beside the answer (h2)", "    if q:\n        return r\n"),
    ("a conditional of constants beside the answer (h3)",
     '    if q == 1:\n        return r\n    return "a" if q else "b"\n'),
    ("an or of constants beside the answer", '    if q == 1:\n        return r\n    return None or ""\n'),
]


@pytest.mark.parametrize("label, helper", X2_KEPT, ids=[c[0] for c in X2_KEPT])
def test_x2_controls_the_end_or_a_conditional_of_constants_beside_the_answer(tmp_path, label, helper):
    """Green at 5e2e18e8 by design (h2: the end of a function is no value V1 read; h3 and the or: U7 (b) counted a
    conditional of constants as the answer); X2 keeps them as nothing, by its own premise."""
    assert _places(_project(tmp_path, {"app.py": _helper(helper, "first = ask(q)", "first.output[0].call_id")})) == []


def test_x2_controls_a_constant_beside_the_parsed_text(tmp_path):
    """Green at 5e2e18e8 by design: None beside the answer's parsed text; the call is the answer only where every
    other value it returns is: INP-001."""
    text = _helper("    if not q:\n        return None\n    return json.loads(r.output_text)\n", "data = ask(q)",
                   'data["call_id"]')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))]


#: X3 (c3, on main too): a name's binding to a constant.
X3_NONE = [
    ("None, then an item of the answer in a loop (c3's shape)",
     'call = None\nfor out in first.output:\n    if out.type == "function_call":\n        call = out'),
    ("None, then an item of the answer", "call = None\ncall = first.output[0]"),
    ("an annotated None, then an item of the answer", "call: object = None\ncall = first.output[0]"),
    ("an item of the answer, then a tuple target binding it to a constant (T9's tuple case to rework 2)",
     "call = first.output[0]\ncall, rest = 1, 2"),
]


@pytest.mark.parametrize("label, body", X3_NONE, ids=[c[0] for c in X3_NONE])
def test_x3_a_names_binding_to_a_constant_neither_makes_nor_unmakes_the_answer(tmp_path, label, body):
    """Red at 5e2e18e8 (INP-001 there, and at every commit since T9: a name bound to None beside the answer was not the
    answer). A constant carries no model text, so the name is the answer when every other binding of it is. c3's
    shape names the loop's target ``out``: MAIN's c3 names it ``item``, which its send rebinds to the dict it sends, so
    there T9 (every binding in the scope) still reads ``item``, and through it ``call``, as not the answer."""
    assert _places(_project(tmp_path, {"app.py": _go(OPENAI, body, "call.call_id")})) == [], label


def test_x3_control_none_then_the_parsed_text(tmp_path):
    """Green at 5e2e18e8 by design: None, then the answer's parsed text: the name carries it, INP-001."""
    text = _go("import json\n" + OPENAI, "call = None\ncall = json.loads(first.output_text)", 'call["call_id"]')
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))]


def test_x3_control_a_conditional_of_constants_then_an_item_of_the_answer(tmp_path):
    """Green at 5e2e18e8 by design (U7 (b) counted a conditional of constants as the answer); under X3 and U7 (b)'s
    one part, the conditional is a constant's binding, neither making nor unmaking the answer: no place."""
    text = _go(OPENAI, 'call = None if q else ""\ncall = first.output[0]', "call.call_id")
    assert _places(_project(tmp_path, {"app.py": text})) == []


def test_x3_control_a_name_bound_only_to_a_constant_is_not_the_answer(tmp_path):
    """Added for the falsification, green at 5e2e18e8 by design: X3 as written, a name bound only to constants is not
    the answer, so a conditional of it and the answer's item is not the answer either: INP-001 (named in the DONE)."""
    text = _go(OPENAI, "spare = None\ncall = spare if q else first.output[0]", "call.call_id")
    assert _places(_project(tmp_path, {"app.py": text})) == [("INP-001", _where(text, AI, function="go"))]


#: X4 (finding 6): the callers' list stored only when its walk is done, and U5's catch over the whole judgement.
X4_SUMM = ("\n\ndef summarise(path, other):\n    with open(path) as fh:  # OPEN\n        text = fh.read()\n"
           "    with open(other) as gh:  # OTHER\n        more = gh.read()\n"
           "    return " + U_CHAT.replace("FIELD", "text + more") + "  # PROMPT\n"
           '\n\ndef main():\n    return summarise("README.md", "NOTES.md")\n')


def test_x4_the_callers_read_after_a_walk_an_error_stopped(tmp_path, monkeypatch):
    """X4 (finding 6). No real input is known to reach this (as U5's and V4's). A RecursionError is forced on the
    first walk of summarise's callers (follow's callers, at its first call), under F2's judging of the first open.
    Red at 5e2e18e8: the error left by_caller (its catch began after self.callers), and an empty list was stored
    before the walk. After X4: the first open names its file at run time; the second, judged by a fresh walk, is
    given its name by the call (written out): no place."""
    function = inputs_module._a._Follower.function
    raised = []

    def forced(self, *args):
        if not raised and sys._getframe(1).f_code.co_name == "callers":
            raised.append(args)
            raise RecursionError("forced")
        return function(self, *args)
    monkeypatch.setattr(inputs_module._a._Follower, "function", forced)
    text = "import sys\n" + OPENAI + X4_SUMM
    compile(text, "app.py", "exec")
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, NAMED, function="summarise", origin="# OPEN"))]
    assert raised


def test_x4_a_judgement_the_first_written_check_stops(tmp_path, monkeypatch):
    """X4 (finding 6). No real input is known to reach this. A RecursionError is forced on the first written_given
    check, before the callers are read. Red at 5e2e18e8 (the error left by_caller); after X4 the open names its file
    at run time, as U5 has it for an error inside the judgement."""
    written_given = inputs_module._Sources.written_given
    raised = []

    def forced(self, *args):
        if not raised:
            raised.append(args)
            raise RecursionError("forced")
        return written_given(self, *args)
    monkeypatch.setattr(inputs_module._Sources, "written_given", forced)
    text = _summ("", '\n\ndef main():\n    return summarise("README.md")\n')
    assert _places(_project(tmp_path, {"app.py": text})) == [
        ("INP-001", _where(text, NAMED, function="summarise", origin="# OPEN"))]
    assert raised


def test_x4_control_the_same_projects_unforced(tmp_path):
    """Green at 5e2e18e8 by design: without the error both projects' files are named in the code: no place."""
    text = "import sys\n" + OPENAI + X4_SUMM
    assert _places(_project(tmp_path, {"app.py": text}, "two")) == []
    text = _summ("", '\n\ndef main():\n    return summarise("README.md")\n')
    assert _places(_project(tmp_path, {"app.py": text}, "one")) == []
