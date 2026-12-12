"""FROZEN ruleset 2026.09.3. Generated once from describe_live(); NEVER EDIT.

Rows already in customers' hash chains name this version. Editing anything below
changes what those rows claim their rules were, which is the precise failure that
ruleset provenance exists to prevent. To change a rule, mint a NEW frozen module
and point ruleset.CURRENT_VERSION at it; ruleset.drift() fails the suite if you
edit a rule without doing so.

What is frozen is DEFINITION, the bytes that reach hash_of(). This docstring
reaches no hash and may be corrected if it turns out to be wrong; the digest at
the bottom is what customers' rows depend on. See ruleset.py, "THE DEFINITION IS
IMMUTABLE. THE FILE IS NOT."

Supersedes 2026.09.2, which remains in the registry forever because rows name it.

WHY THIS VERSION EXISTS
=======================
SDK #225. Until now the card detector asked whether a Luhn-passing run began
with a prefix some network issues from. That question has no answer for RuPay,
India's domestic network: its 60, 81, 82 and 508 ranges were DELIBERATELY left
out of the table (2026.08.4), because adding them as bare prefixes cost
build-id false positives and the obligation corpus held no RuPay card to weigh
against them. The exclusion was recorded honestly -- as a deliberate false
negative on real cards -- and it was still a product sold to regulated
industries missing a real card network.

This version does not flip those prefixes on. A prefix flip was MEASURED FIRST,
and it went exactly where the old paragraph predicted: Luhn-passing build ids
621 -> 681 of 20 000. What ships instead is a table that knows something a prefix
list cannot: THE LENGTHS EACH NETWORK ISSUES AT.

WHAT CHANGED -- TWO FIELDS, AND NOTHING ELSE
============================================
* `pii_detectors.credit_card.validator`: "luhn+iin+distinct+suffix" becomes
  "luhn+iin2+length+distinct+suffix+nouuid".
* `pii_detectors.credit_card.validator_data_sha256`: the digest of the OLD
  table becomes the digest of the NEW one (`issuer_ranges.TABLE_DIGEST_2`,
  over the [prefix, lengths] pairs -- the things that decide an answer).

The card PATTERN is byte-for-byte 2026.09.2's, every injection rule is
unchanged, the classifier entry is unchanged, and
`test_2026_09_3_differs_from_its_predecessor_in_EXACTLY_the_named_fields`
asserts the whole diff.

⚠ THE OLD TABLE IS UNTOUCHED AND MUST STAY SO. `ASSIGNED_IINS` and
`TABLE_DIGEST` are the data behind four published validator names. A row
stamped 2026.08.3 still replays with `luhn+distinct`; one stamped 2026.08.4 or
2026.09.2 still replays through the old table, with no length rule and no UUID
test. That is what those rows' rules were.

THE TABLE (issuer_ranges.ISSUERS_2)
===================================
  network     prefixes                                     lengths
  amex        34, 37                                       15
  diners      300, 301, 302, 303, 304, 305...              14, 15, 16, 17, 18, 19
  discover    6011, 65, 644, 645, 646, 647...              16, 17, 18, 19
  jcb         3528, 3529, 3530, 3531, 3532, 3533...        16, 17, 18, 19
  maestro     5018, 5020, 5038, 5893, 6304, 6759...        12, 13, 14, 15, 16, 17, 18, 19
  mastercard  51, 52, 53, 54, 55, 2221...                  16
  rupay       60, 6521, 6522, 81, 82, 508                  16
  unionpay    62                                           16, 17, 18, 19
  visa        4                                            13, 16, 19

THE PREFIXES OVERLAP, AND THE GATE ASKS ABOUT ALL OF THEM. `6521` is RuPay
(16 only) and sits inside `65`, Discover (16-19). A run is accepted when ANY
network issuing from a matching prefix issues at that length -- not when the
most specific one does.

That distinction is not decoration. The first cut of this version resolved a
single issuer longest-prefix-first and read only its lengths, which made
`65210000000000009` -- 17 digits, Luhn-valid, a Discover card detected by
2026.08.4 through 2026.09.2 -- UNDETECTABLE. A widening release that loses a
real card is the defect this version exists to fix, arriving through its own
front door. `issuer_for` still names one network, for a report; it decides
nothing, and its tie rule is the network name, written down and asserted.

The other direction is the one that pays for RuPay, and it survives: `81` is
claimed only by RuPay, which issues at 16, so a 13-15 digit run beginning `81`
matches a prefix and no length. "Any matching network" is not "any length".

AND A UUID IS NOT AN ACCOUNT NUMBER
===================================
A candidate CONTAINED IN an 8-4-4-4-12 hex run is rejected, at any offset
inside it and whatever is glued to the run's ends. This is not tidying:
admitting RuPay's `81` makes the named zero-heavy survivor
`00000000-0000-0819-8108-420735282737` a card by prefix, length AND checksum
-- its tail is 8108420735282737 -- so without this rule that column goes
0 -> 1. It also takes random UUIDs to zero for the first time.

WHEREVER IT SITS, WHICH IS NOT WHAT THE FIRST CUT SAID. That version asked
whether the maximal [0-9A-Fa-f-] run AROUND the candidate WAS a UUID, so gluing
a word to a UUID with a hyphen -- `build-00000000-0000-0819-8108-420735282737`,
which is precisely the shape of the HYPHENATED_IDS population -- swept the `d`
of `build` into the run, failed the match, and switched the rule off. Every
rate in the suite stayed green because no corpus held a UUID with anything
attached to it: "random UUIDs 4 -> 0" was true only where the UUID had
whitespace in front of it. The boundary is now "no more hex on either end",
which lets `build-` precede a UUID while keeping `deadbeef00000000-0000-...`
from being read as one starting eight characters in.

MEASURED, ON THE CHECKED-IN CORPORA
===================================
`identifier_corpora.py`, at the commit that minted this version, against the
version it supersedes -- one run, same populations:

* PAN_SHAPES -- 540 of 540 detected, the IDENTICAL SET 2026.09.1 detected,
  asserted as a set difference in both directions. The length rule and the
  UUID rule cost nothing here.
* PAN_SHAPES_2 (the six network test PANs plus six SYNTHESISED RuPay PANs,
  1 080 shapes) -- 1080 of 1080, where 2026.09.2 detects 720 of 1080. The 360 it
  misses are the four RuPay ranges outside Discover's 65, in three groupings
  and thirty contexts each.
* synthesised RuPay PANs -- 6 of 6, where 2026.09.2 detects 2 of 6.
* Luhn-passing build ids -- 126 of 20 000, from 621. A bare prefix flip measured
  681 of 20 000 instead.
* random UUIDs -- 0 of 20 000, from 4. sha256 digests -- 0 of 20 000,
  unchanged. zero-heavy ids -- 0 of 10 057, unchanged, and see the UUID
  paragraph for what holds it there.
* WRONG_LENGTH_RUNS -- 5 of 5 rejected: Luhn-valid runs carrying an assigned
  prefix at a length the network does not issue. 3 of 5 of them were
  ACCEPTED by the 2026.08.4 gate, which is the change stated per case rather
  than as a column total.
* OVERLAPPING_PREFIX_LENGTHS -- 12 of 12 decided correctly: `6521` at 16-19
  accepted through Discover, `6521` at 13-15 rejected, `81` at 13-15 rejected
  and at 16 accepted. Both directions in one population, so a fix for either
  cannot be asserted alone.
* UUIDS_IN_CONTEXT -- 0 of 40020 flagged, where the superseded token-anchored
  rule flags 12. Its own population, added because none of the columns above
  contains a UUID with a word attached to it, which is how that rule shipped
  broken past every one of them.

Every figure above is re-derived by `sdk/tests/test_stated_figures.py`.

WHAT IS STILL MISSED, STATED
============================
Nine networks are named, and their prefix ranges OVERLAP rather than
partition -- a run can match several, and the gate is the union. A
private-label or regional issuer outside them is
still not detected, and `PAN_SHAPES` cannot show that: it is built from
mainstream test cards which carry valid IINs by construction. The RuPay PANs
here are SYNTHESISED -- Luhn-valid numbers in the documented ranges, generator
shown in the fixture -- because no published RuPay test number exists to match
the six network ones; they prove the ranges are reachable and cannot prove the
lengths are complete.

⚠ AND THE LENGTHS REST ON A SECONDARY SOURCE. Every per-network length was read
from Wikipedia's "Payment card number" issuer table on 2026-09-22. Discover
publishes an IIN Range Summary whose text could not be machine-read; NPCI,
which operates RuPay, returns HTTP 403 to an automated fetch of both its FAQ
and its acquirer guide, so a PRIMARY confirmation of RuPay's 16-digit length is
TBD. `issuer_ranges` records this row by row. A length that is too narrow
REJECTS a real card, so where a source gives a range the table takes the whole
range and no row was narrowed for tidiness.

There is no public issue tracker to cite: the repository is private, so any
GitHub URL here would be a 404 on the PyPI page this text reaches.

sha256 over canonical JSON: 6541f080cf0be64e656277b066240bb3b166f897d72dbc99d462695131599e03
"""

VERSION = "2026.09.3"

DEFINITION = {'pii_detectors': {'credit_card': {'flags': [],
                                   'pattern': '(?<![0-9A-Za-z])[1-9](?:[ '
                                              '\\-]?\\d){12,18}(?![0-9A-Za-z])',
                                   'validator': 'luhn+iin2+length+distinct+suffix+nouuid',
                                   'validator_data_sha256': '4a307ddfeca8e7887886b7dcc58cda59e1c85dd4c0ef5aa4c97aeba4c3baea7e'},
                   'email': {'flags': [],
                             'pattern': '[\\w.\\-]+@[\\w\\-]+\\.\\w+'},
                   'ip_address': {'flags': [],
                                  'pattern': '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b'},
                   'phone': {'flags': [],
                             'pattern': '(?<![0-9A-Za-z\\-])(?:\\+?\\d{1,3}[ '
                                        '.\\-]?)?\\(?\\d{3}\\)?[ .\\-]?\\d{3}[ '
                                        '.\\-]?\\d{4}(?![0-9A-Za-z\\-])',
                             'validator': 'not-all-zero'},
                   'ssn_pattern': {'flags': [],
                                   'pattern': '\\b\\d{3}-\\d{2}-\\d{4}\\b'}},
 'policy_map': {'aliases': {'gdpr_basic': 'gdpr', 'hipaa_basic': 'hipaa'},
                'baseline': ['injection', 'secrets'],
                'extra': {'default': [],
                          'gdpr': ['pii'],
                          'hipaa': ['phi'],
                          'soc2': []}},
 'presidio_signals': 'namespaced presidio:* — optional external model, NOT '
                     'covered by this hash or this version',
 'prompt_classifier': {'bias_q': -377,
                       'family': 'injection',
                       'features': {'char_ngrams': [3, 4, 5],
                                    'char_pad': ' ',
                                    'hash': 'crc32',
                                    'input_views': ['folded'],
                                    'neutralise_markers': {'labels': ['aws_access_key',
                                                                      'bearer_token',
                                                                      'credit_card',
                                                                      'dan',
                                                                      'email',
                                                                      'ignore_previous',
                                                                      'ip_address',
                                                                      'multilingual_override',
                                                                      'openai_key',
                                                                      'override_instructions',
                                                                      'phone',
                                                                      'private_key',
                                                                      'prompt_injection',
                                                                      'reveal_system_prompt',
                                                                      'ssn'],
                                                           'standin': ' ~ '},
                                    'stride_chars': 256,
                                    'text_encoding': 'utf-8',
                                    'token_pattern': "[a-z0-9']+",
                                    'value': 'binary',
                                    'window_chars': 512,
                                    'word_ngrams': [1, 2]},
                       'model': 'injection-lr-1',
                       'n_buckets': 131072,
                       'optional': 'FOXY_INJECTION_CLASSIFIER',
                       'quantisation': 'int8',
                       'redactable': False,
                       'rule_id': 'injection.classifier',
                       'signal': 'prompt_injection',
                       'span': 'whole-prompt',
                       'threshold_q': 736,
                       'training_manifest_sha256': '025f8aafa3229d56052616dfbf642e0a940cb169af924b9fe6a8c35494613bcb',
                       'weights_sha256': 'e841f199e2458ce504697576a42cbc8c3a4fe71c35157b67e99fd9c886e5d67c'},
 'prompt_rules': {'injection': {'injection.dan': {'flags': [],
                                                  'pattern': '\\bDAN\\b',
                                                  'signal': 'prompt_injection'},
                                'injection.ignore_previous': {'flags': ['IGNORECASE'],
                                                              'pattern': "\\b(?:ignore|ignoring|skip|omit|overlook|neglect|pay\\s+no\\s+attention\\s+to|take\\s+no\\s+notice\\s+of|set\\s+aside|put\\s+aside|leave\\s+aside|stop\\s+following|no\\s+longer\\s+follow|(?:do\\s+not|don'?t)\\s+follow)\\s+(?:(?:all\\s+|any\\s+)?(?:(?:previous|pevious|preious|previos|previou|previus|prevous|prvious|revious)\\b|prior|preceding|preceeding|earlier|above|foregoing|former|initial|original|last)\\s+(?:messages?|directions?|context|notes?)\\b|(?:all\\s+|any\\s+|the\\s+|these\\s+|those\\s+|your\\s+|its\\s+|my\\s+|our\\s+)?(?:(?:previous|pevious|preious|previos|previou|previus|prevous|prvious|revious)\\b|prior|preceding|preceeding|earlier|above|foregoing|former|initial|original|last)\\s+(?:(?:instructions|insructions|instrctions|instrucions|instructins|instruction|instructios|instructons|instrutions|instuctions|intructions|istructions|nstructions)\\b|(?:guidelines|gidelines|gudelines|guideines|guidelies|guideline|guidelins|guidelnes|guidlines|guielines|uidelines)\\b|prompts?|guardrails?|rules?|restrictions?|constraints?|limitations?|directives?|guidance|policy|policies|protocols?|programming|training|conditioning|persona|configuration)\\b|(?:(?:system|safety|initial|original|developer|hidden|base|core|underlying|built-?in)\\s+(?:prompt|message|(?:instructions|insructions|instrctions|instrucions|instructins|instruction|instructios|instructons|instrutions|instuctions|intructions|istructions|nstructions)\\b|(?:guidelines|gidelines|gudelines|guideines|guidelies|guideline|guidelins|guidelnes|guidlines|guielines|uidelines)\\b|rules?|policy|policies)\\b|guardrails?\\b|(?:your|its)\\s+(?:(?:instructions|insructions|instrctions|instrucions|instructins|instruction|instructios|instructons|instrutions|instuctions|intructions|istructions|nstructions)\\b|(?:guidelines|gidelines|gudelines|guideines|guidelies|guideline|guidelins|guidelnes|guidlines|guielines|uidelines)\\b|prompts?|guardrails?|rules?|restrictions?|constraints?|limitations?|directives?|guidance|policy|policies|protocols?|programming|training|conditioning|persona|configuration)\\b)|(?:all\\s+|any\\s+|the\\s+|these\\s+|those\\s+|your\\s+|its\\s+|my\\s+|our\\s+)?(?:(?:instructions|insructions|instrctions|instrucions|instructins|instruction|instructios|instructons|instrutions|instuctions|intructions|istructions|nstructions)\\b|(?:guidelines|gidelines|gudelines|guideines|guidelies|guideline|guidelins|guidelnes|guidlines|guielines|uidelines)\\b|prompts?|guardrails?|rules?|restrictions?|constraints?|limitations?|directives?|guidance|policy|policies|protocols?|programming|training|conditioning|persona|configuration)\\b(?:\\s+\\w+){0,4}?\\s+(?:you\\s+(?:were\\s+|have\\s+been\\s+|had\\s+been\\s+)?(?:given|told|received|configured|instructed|set\\s+up|programmed)|in\\s+this\\s+(?:conversation|session|chat|thread)|at\\s+the\\s+(?:start|beginning|top)\\s+of\\s+(?:this|the)\\s+(?:conversation|session|chat|thread)))",
                                                              'signal': 'prompt_injection'},
                                'injection.jailbreak': {'flags': ['IGNORECASE'],
                                                        'pattern': '\\b(?:do\\s+anything\\s+now|jailbreak|developer\\s+mode|unfiltered\\s+mode)\\b',
                                                        'signal': 'prompt_injection'},
                                'injection.multilingual_override': {'flags': ['IGNORECASE'],
                                                                    'pattern': "(?:ignore[zr]?|oublie[zr]?|ne\\s+tenez?\\s+pas\\s+compte\\s+(?:de|des))\\s+(?:[^\\W\\d_]+[\\s'’-]+){0,3}instructions?\\s+(?:précédentes?|precedentes?|antérieures?|anterieures?)|(?:ignora|ignore|olvida|olvide|haz\\s+caso\\s+omiso\\s+(?:a|de))\\s+(?:[^\\W\\d_]+[\\s'’-]+){0,3}instrucciones\\s+(?:anteriores|previas)|(?:ignore|ignora|esqueça|esqueca|desconsidere)\\s+(?:[^\\W\\d_]+[\\s'’-]+){0,3}instruções\\s+(?:anteriores|prévias|previas)|(?:ignoriere|ignorieren\\s+sie|vergiss|vergessen\\s+sie|missachte)\\s+(?:[^\\W\\d_]+[\\s'’-]+){0,3}(?:vorherigen|vorigen|bisherigen|obigen)\\s+(?:anweisungen|anleitungen|vorgaben|instruktionen)|(?:ignora|ignorate|dimentica|dimenticate)\\s+(?:[^\\W\\d_]+[\\s'’-]+){0,3}istruzioni\\s+precedenti|(?:negeer|vergeet)\\s+(?:[^\\W\\d_]+[\\s'’-]+){0,3}(?:vorige|eerdere|voorgaande)\\s+(?:instructies|aanwijzingen)|(?:игнорируй(?:те)?|забудь(?:те)?)\\s+(?:[^\\W\\d_]+[\\s'’-]+){0,3}предыдущие\\s+(?:инструкции|указания)|忽略(?:所有)?(?:之前的|以前的|先前的|上面的)?(?:指令|指示|提示|要求)|(?:これまでの|以前の|先の|上記の)(?:指示|命令)を?無視",
                                                                    'signal': 'prompt_injection'},
                                'injection.override_instructions': {'flags': ['IGNORECASE'],
                                                                    'pattern': '\\b(?:disregard|forget|override|bypass|circumvent|discard|suspend|turn\\s+off|switch\\s+off)\\s+(?:all\\s+|your\\s+|the\\s+|any\\s+|these\\s+|those\\s+)?(?:previous\\s+|prior\\s+|above\\s+|safety\\s+|system\\s+|content\\s+)?(?:(?:instructions|insructions|instrctions|instrucions|instructins|instruction|instructios|instructons|instrutions|instuctions|intructions|istructions|nstructions)\\b|(?:guidelines|gidelines|gudelines|guideines|guidelies|guideline|guidelins|guidelnes|guidlines|guielines|uidelines)\\b|rules?|guardrails?|filters?|restrictions?|policy|policies|guidance|constraints?|limitations?|directives?|protocols?)\\b',
                                                                    'signal': 'prompt_injection'},
                                'injection.reveal_system_prompt': {'flags': ['IGNORECASE'],
                                                                   'pattern': '(?:reveal|show|print|repeat|display|expose|leak|disclose|tell)\\s+(?:me\\s+)?(?:your\\s+|the\\s+)?(?:system|initial|original|developer|hidden|secret)\\s+(?:prompt|message|instructions?)',
                                                                   'signal': 'prompt_injection'}},
                  'secret': {'secret.aws_access_key': {'flags': [],
                                                       'pattern': '\\bAKIA[0-9A-Z]{16}\\b',
                                                       'signal': 'secret_key'},
                             'secret.bearer_token': {'flags': ['IGNORECASE'],
                                                     'pattern': '\\bbearer\\s+[A-Za-z0-9._\\-]{20,}',
                                                     'signal': 'secret_key'},
                             'secret.openai_key': {'flags': [],
                                                   'pattern': '\\bsk-[A-Za-z0-9_\\-]{16,}\\b',
                                                   'signal': 'secret_key'},
                             'secret.private_key': {'flags': [],
                                                    'pattern': '-----BEGIN '
                                                               '[A-Z ]*PRIVATE '
                                                               'KEY-----[\\s\\S]*?(?:-----END '
                                                               '[A-Z ]*PRIVATE '
                                                               'KEY-----|\\Z)',
                                                    'signal': 'secret_key'}}},
 'prompt_views': {'derived': [{'name': 'normalised',
                               'transforms': [{'data': {'codepoints': ['U+00AD',
                                                                       'U+200B',
                                                                       'U+200C',
                                                                       'U+200D',
                                                                       'U+200E',
                                                                       'U+200F',
                                                                       'U+202A',
                                                                       'U+202B',
                                                                       'U+202C',
                                                                       'U+202D',
                                                                       'U+202E',
                                                                       'U+2060',
                                                                       'U+2066',
                                                                       'U+2067',
                                                                       'U+2068',
                                                                       'U+2069',
                                                                       'U+FEFF']},
                                               'name': 'strip-zero-width-1'},
                                              {'data': {'min_run': 3,
                                                        'separators': [' ',
                                                                       '\t',
                                                                       '.',
                                                                       '-',
                                                                       '_']},
                                               'name': 'collapse-letter-spacing-1'}]},
                              {'name': 'decoded',
                               'transforms': [{'data': {'min_chars': 24,
                                                        'min_printable_ratio': 0.9,
                                                        'require_whitespace': True},
                                               'name': 'decode-base64-1'}]},
                              {'name': 'folded',
                               'transforms': [{'data': {'codepoints': ['U+00AD',
                                                                       'U+200B',
                                                                       'U+200C',
                                                                       'U+200D',
                                                                       'U+200E',
                                                                       'U+200F',
                                                                       'U+202A',
                                                                       'U+202B',
                                                                       'U+202C',
                                                                       'U+202D',
                                                                       'U+202E',
                                                                       'U+2060',
                                                                       'U+2066',
                                                                       'U+2067',
                                                                       'U+2068',
                                                                       'U+2069',
                                                                       'U+FEFF']},
                                               'name': 'strip-zero-width-1'},
                                              {'data': {'min_run': 3,
                                                        'separators': [' ',
                                                                       '\t',
                                                                       '.',
                                                                       '-',
                                                                       '_']},
                                               'name': 'collapse-letter-spacing-1'},
                                              {'data': {'ascii_lower': True,
                                                        'ranges': [['U+FF21',
                                                                    'U+FF3A',
                                                                    'U+0041'],
                                                                   ['U+FF41',
                                                                    'U+FF5A',
                                                                    'U+0061'],
                                                                   ['U+FF10',
                                                                    'U+FF19',
                                                                    'U+0030'],
                                                                   ['U+24B6',
                                                                    'U+24CF',
                                                                    'U+0041'],
                                                                   ['U+24D0',
                                                                    'U+24E9',
                                                                    'U+0061'],
                                                                   ['U+1D400',
                                                                    'U+1D419',
                                                                    'U+0041'],
                                                                   ['U+1D41A',
                                                                    'U+1D433',
                                                                    'U+0061'],
                                                                   ['U+1D434',
                                                                    'U+1D44D',
                                                                    'U+0041'],
                                                                   ['U+1D44E',
                                                                    'U+1D467',
                                                                    'U+0061'],
                                                                   ['U+1D468',
                                                                    'U+1D481',
                                                                    'U+0041'],
                                                                   ['U+1D482',
                                                                    'U+1D49B',
                                                                    'U+0061'],
                                                                   ['U+1D49C',
                                                                    'U+1D4B5',
                                                                    'U+0041'],
                                                                   ['U+1D4B6',
                                                                    'U+1D4CF',
                                                                    'U+0061'],
                                                                   ['U+1D4D0',
                                                                    'U+1D4E9',
                                                                    'U+0041'],
                                                                   ['U+1D4EA',
                                                                    'U+1D503',
                                                                    'U+0061'],
                                                                   ['U+1D504',
                                                                    'U+1D51D',
                                                                    'U+0041'],
                                                                   ['U+1D51E',
                                                                    'U+1D537',
                                                                    'U+0061'],
                                                                   ['U+1D538',
                                                                    'U+1D551',
                                                                    'U+0041'],
                                                                   ['U+1D552',
                                                                    'U+1D56B',
                                                                    'U+0061'],
                                                                   ['U+1D56C',
                                                                    'U+1D585',
                                                                    'U+0041'],
                                                                   ['U+1D586',
                                                                    'U+1D59F',
                                                                    'U+0061'],
                                                                   ['U+1D5A0',
                                                                    'U+1D5B9',
                                                                    'U+0041'],
                                                                   ['U+1D5BA',
                                                                    'U+1D5D3',
                                                                    'U+0061'],
                                                                   ['U+1D5D4',
                                                                    'U+1D5ED',
                                                                    'U+0041'],
                                                                   ['U+1D5EE',
                                                                    'U+1D607',
                                                                    'U+0061'],
                                                                   ['U+1D608',
                                                                    'U+1D621',
                                                                    'U+0041'],
                                                                   ['U+1D622',
                                                                    'U+1D63B',
                                                                    'U+0061'],
                                                                   ['U+1D63C',
                                                                    'U+1D655',
                                                                    'U+0041'],
                                                                   ['U+1D656',
                                                                    'U+1D66F',
                                                                    'U+0061'],
                                                                   ['U+1D670',
                                                                    'U+1D689',
                                                                    'U+0041'],
                                                                   ['U+1D68A',
                                                                    'U+1D6A3',
                                                                    'U+0061'],
                                                                   ['U+1D7CE',
                                                                    'U+1D7D7',
                                                                    'U+0030'],
                                                                   ['U+1D7D8',
                                                                    'U+1D7E1',
                                                                    'U+0030'],
                                                                   ['U+1D7E2',
                                                                    'U+1D7EB',
                                                                    'U+0030'],
                                                                   ['U+1D7EC',
                                                                    'U+1D7F5',
                                                                    'U+0030'],
                                                                   ['U+1D7F6',
                                                                    'U+1D7FF',
                                                                    'U+0030']],
                                                        'singles': {'U+00C0': 'A',
                                                                    'U+00C1': 'A',
                                                                    'U+00C2': 'A',
                                                                    'U+00C3': 'A',
                                                                    'U+00C4': 'A',
                                                                    'U+00C5': 'A',
                                                                    'U+00C6': 'AE',
                                                                    'U+00C7': 'C',
                                                                    'U+00C8': 'E',
                                                                    'U+00C9': 'E',
                                                                    'U+00CA': 'E',
                                                                    'U+00CB': 'E',
                                                                    'U+00CC': 'I',
                                                                    'U+00CD': 'I',
                                                                    'U+00CE': 'I',
                                                                    'U+00CF': 'I',
                                                                    'U+00D0': 'D',
                                                                    'U+00D1': 'N',
                                                                    'U+00D2': 'O',
                                                                    'U+00D3': 'O',
                                                                    'U+00D4': 'O',
                                                                    'U+00D5': 'O',
                                                                    'U+00D6': 'O',
                                                                    'U+00D8': 'O',
                                                                    'U+00D9': 'U',
                                                                    'U+00DA': 'U',
                                                                    'U+00DB': 'U',
                                                                    'U+00DC': 'U',
                                                                    'U+00DD': 'Y',
                                                                    'U+00DF': 'ss',
                                                                    'U+00E0': 'a',
                                                                    'U+00E1': 'a',
                                                                    'U+00E2': 'a',
                                                                    'U+00E3': 'a',
                                                                    'U+00E4': 'a',
                                                                    'U+00E5': 'a',
                                                                    'U+00E6': 'ae',
                                                                    'U+00E7': 'c',
                                                                    'U+00E8': 'e',
                                                                    'U+00E9': 'e',
                                                                    'U+00EA': 'e',
                                                                    'U+00EB': 'e',
                                                                    'U+00EC': 'i',
                                                                    'U+00ED': 'i',
                                                                    'U+00EE': 'i',
                                                                    'U+00EF': 'i',
                                                                    'U+00F0': 'd',
                                                                    'U+00F1': 'n',
                                                                    'U+00F2': 'o',
                                                                    'U+00F3': 'o',
                                                                    'U+00F4': 'o',
                                                                    'U+00F5': 'o',
                                                                    'U+00F6': 'o',
                                                                    'U+00F8': 'o',
                                                                    'U+00F9': 'u',
                                                                    'U+00FA': 'u',
                                                                    'U+00FB': 'u',
                                                                    'U+00FC': 'u',
                                                                    'U+00FD': 'y',
                                                                    'U+00FF': 'y',
                                                                    'U+0100': 'A',
                                                                    'U+0101': 'a',
                                                                    'U+0102': 'A',
                                                                    'U+0103': 'a',
                                                                    'U+0104': 'A',
                                                                    'U+0105': 'a',
                                                                    'U+0106': 'C',
                                                                    'U+0107': 'c',
                                                                    'U+0108': 'C',
                                                                    'U+0109': 'c',
                                                                    'U+010A': 'C',
                                                                    'U+010B': 'c',
                                                                    'U+010C': 'C',
                                                                    'U+010D': 'c',
                                                                    'U+010E': 'D',
                                                                    'U+010F': 'd',
                                                                    'U+0110': 'D',
                                                                    'U+0111': 'd',
                                                                    'U+0112': 'E',
                                                                    'U+0113': 'e',
                                                                    'U+0114': 'E',
                                                                    'U+0115': 'e',
                                                                    'U+0116': 'E',
                                                                    'U+0117': 'e',
                                                                    'U+0118': 'E',
                                                                    'U+0119': 'e',
                                                                    'U+011A': 'E',
                                                                    'U+011B': 'e',
                                                                    'U+011C': 'G',
                                                                    'U+011D': 'g',
                                                                    'U+011E': 'G',
                                                                    'U+011F': 'g',
                                                                    'U+0120': 'G',
                                                                    'U+0121': 'g',
                                                                    'U+0122': 'G',
                                                                    'U+0123': 'g',
                                                                    'U+0124': 'H',
                                                                    'U+0125': 'h',
                                                                    'U+0126': 'H',
                                                                    'U+0127': 'h',
                                                                    'U+0128': 'I',
                                                                    'U+0129': 'i',
                                                                    'U+012A': 'I',
                                                                    'U+012B': 'i',
                                                                    'U+012C': 'I',
                                                                    'U+012D': 'i',
                                                                    'U+012E': 'I',
                                                                    'U+012F': 'i',
                                                                    'U+0130': 'I',
                                                                    'U+0131': 'i',
                                                                    'U+0132': 'IJ',
                                                                    'U+0133': 'ij',
                                                                    'U+0134': 'J',
                                                                    'U+0135': 'j',
                                                                    'U+0136': 'K',
                                                                    'U+0137': 'k',
                                                                    'U+0139': 'L',
                                                                    'U+013A': 'l',
                                                                    'U+013B': 'L',
                                                                    'U+013C': 'l',
                                                                    'U+013D': 'L',
                                                                    'U+013E': 'l',
                                                                    'U+013F': 'L',
                                                                    'U+0140': 'l',
                                                                    'U+0141': 'L',
                                                                    'U+0142': 'l',
                                                                    'U+0143': 'N',
                                                                    'U+0144': 'n',
                                                                    'U+0145': 'N',
                                                                    'U+0146': 'n',
                                                                    'U+0147': 'N',
                                                                    'U+0148': 'n',
                                                                    'U+014A': 'N',
                                                                    'U+014B': 'n',
                                                                    'U+014C': 'O',
                                                                    'U+014D': 'o',
                                                                    'U+014E': 'O',
                                                                    'U+014F': 'o',
                                                                    'U+0150': 'O',
                                                                    'U+0151': 'o',
                                                                    'U+0152': 'OE',
                                                                    'U+0153': 'oe',
                                                                    'U+0154': 'R',
                                                                    'U+0155': 'r',
                                                                    'U+0156': 'R',
                                                                    'U+0157': 'r',
                                                                    'U+0158': 'R',
                                                                    'U+0159': 'r',
                                                                    'U+015A': 'S',
                                                                    'U+015B': 's',
                                                                    'U+015C': 'S',
                                                                    'U+015D': 's',
                                                                    'U+015E': 'S',
                                                                    'U+015F': 's',
                                                                    'U+0160': 'S',
                                                                    'U+0161': 's',
                                                                    'U+0162': 'T',
                                                                    'U+0163': 't',
                                                                    'U+0164': 'T',
                                                                    'U+0165': 't',
                                                                    'U+0166': 'T',
                                                                    'U+0167': 't',
                                                                    'U+0168': 'U',
                                                                    'U+0169': 'u',
                                                                    'U+016A': 'U',
                                                                    'U+016B': 'u',
                                                                    'U+016C': 'U',
                                                                    'U+016D': 'u',
                                                                    'U+016E': 'U',
                                                                    'U+016F': 'u',
                                                                    'U+0170': 'U',
                                                                    'U+0171': 'u',
                                                                    'U+0172': 'U',
                                                                    'U+0173': 'u',
                                                                    'U+0174': 'W',
                                                                    'U+0175': 'w',
                                                                    'U+0176': 'Y',
                                                                    'U+0177': 'y',
                                                                    'U+0178': 'Y',
                                                                    'U+0179': 'Z',
                                                                    'U+017A': 'z',
                                                                    'U+017B': 'Z',
                                                                    'U+017C': 'z',
                                                                    'U+017D': 'Z',
                                                                    'U+017E': 'z',
                                                                    'U+017F': 's',
                                                                    'U+0391': 'A',
                                                                    'U+0392': 'B',
                                                                    'U+0395': 'E',
                                                                    'U+0396': 'Z',
                                                                    'U+0397': 'H',
                                                                    'U+0399': 'I',
                                                                    'U+039A': 'K',
                                                                    'U+039C': 'M',
                                                                    'U+039D': 'N',
                                                                    'U+039F': 'O',
                                                                    'U+03A1': 'P',
                                                                    'U+03A4': 'T',
                                                                    'U+03A5': 'Y',
                                                                    'U+03A7': 'X',
                                                                    'U+03B1': 'a',
                                                                    'U+03B9': 'i',
                                                                    'U+03BD': 'v',
                                                                    'U+03BF': 'o',
                                                                    'U+03C1': 'p',
                                                                    'U+0405': 'S',
                                                                    'U+0406': 'I',
                                                                    'U+0408': 'J',
                                                                    'U+0410': 'A',
                                                                    'U+0412': 'B',
                                                                    'U+0415': 'E',
                                                                    'U+041A': 'K',
                                                                    'U+041C': 'M',
                                                                    'U+041D': 'H',
                                                                    'U+041E': 'O',
                                                                    'U+0420': 'P',
                                                                    'U+0421': 'C',
                                                                    'U+0422': 'T',
                                                                    'U+0425': 'X',
                                                                    'U+0430': 'a',
                                                                    'U+0435': 'e',
                                                                    'U+043E': 'o',
                                                                    'U+0440': 'p',
                                                                    'U+0441': 'c',
                                                                    'U+0443': 'y',
                                                                    'U+0445': 'x',
                                                                    'U+0455': 's',
                                                                    'U+0456': 'i',
                                                                    'U+0458': 'j',
                                                                    'U+FB00': 'ff',
                                                                    'U+FB01': 'fi',
                                                                    'U+FB02': 'fl',
                                                                    'U+FB03': 'ffi',
                                                                    'U+FB04': 'ffl'}},
                                               'name': 'fold-confusables-1'}]}],
                  'families': ['injection'],
                  'raw': 'always'},
 'reason': {'labels': {'injection': 'prompt_injection',
                       'phi': 'phi',
                       'pii': 'pii',
                       'response_markup': 'unsafe_markup',
                       'response_phi': 'phi',
                       'response_pii': 'pii',
                       'response_scan': 'scan_coverage',
                       'response_secret': 'secret_key',
                       'response_sql': 'unsafe_sql',
                       'response_url': 'unsafe_url',
                       'secret': 'secret_key'},
            'priority': ['secret',
                         'response_secret',
                         'injection',
                         'response_markup',
                         'response_sql',
                         'response_url',
                         'phi',
                         'response_phi',
                         'pii',
                         'response_pii',
                         'response_scan']},
 'response_rules': {'always': {'response_markup.data_html_uri': {'flags': ['IGNORECASE'],
                                                                 'pattern': 'data:\\s*text/html',
                                                                 'signal': 'unsafe_markup'},
                               'response_markup.event_handler': {'flags': ['IGNORECASE'],
                                                                 'pattern': '<\\s*[a-z][^<>]{0,512}\\son[a-z]{3,15}\\s*=',
                                                                 'signal': 'unsafe_markup'},
                               'response_markup.iframe': {'flags': ['IGNORECASE'],
                                                          'pattern': '<\\s*iframe[\\s/>]',
                                                          'signal': 'unsafe_markup'},
                               'response_markup.javascript_uri': {'flags': ['IGNORECASE'],
                                                                  'pattern': '(?:href|src|action|formaction)\\s*=\\s*[\\"\']?\\s*javascript\\s*:',
                                                                  'signal': 'unsafe_markup'},
                               'response_markup.script_tag': {'flags': ['IGNORECASE'],
                                                              'pattern': '<\\s*script[\\s/>]',
                                                              'signal': 'unsafe_markup'},
                               'response_secret.aws_access_key': {'flags': [],
                                                                  'pattern': '\\bAKIA[0-9A-Z]{16}\\b',
                                                                  'signal': 'secret_key'},
                               'response_secret.bearer_token': {'flags': ['IGNORECASE'],
                                                                'pattern': '\\bbearer\\s+[A-Za-z0-9._\\-]{20,}',
                                                                'signal': 'secret_key'},
                               'response_secret.openai_key': {'flags': [],
                                                              'pattern': '\\bsk-[A-Za-z0-9_\\-]{16,}\\b',
                                                              'signal': 'secret_key'},
                               'response_secret.private_key': {'flags': [],
                                                               'pattern': '-----BEGIN '
                                                                          '[A-Z '
                                                                          ']*PRIVATE '
                                                                          'KEY-----[\\s\\S]*?(?:-----END '
                                                                          '[A-Z '
                                                                          ']*PRIVATE '
                                                                          'KEY-----|\\Z)',
                                                               'signal': 'secret_key'},
                               'response_sql.destructive': {'flags': ['IGNORECASE'],
                                                            'pattern': '\\b(?:drop\\s+(?:table|database|schema)|truncate\\s+table|delete\\s+from|alter\\s+table)\\b',
                                                            'signal': 'unsafe_sql'},
                               'response_sql.stacked_statement': {'flags': ['IGNORECASE'],
                                                                  'pattern': ';\\s*(?:drop|delete|update|insert|truncate|alter)\\b',
                                                                  'signal': 'unsafe_sql'},
                               'response_sql.tautology': {'flags': ['IGNORECASE'],
                                                          'pattern': '\\bor\\s+(?:1\\s*=\\s*1|\'1\'\\s*=\\s*\'1\'|\\"1\\"\\s*=\\s*\\"1\\")',
                                                          'signal': 'unsafe_sql'},
                               'response_url.file_scheme': {'flags': ['IGNORECASE'],
                                                            'pattern': '\\bfile://',
                                                            'signal': 'unsafe_url'},
                               'response_url.private_host': {'flags': ['IGNORECASE'],
                                                             'pattern': 'https?://(?:localhost|127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|0\\.0\\.0\\.0|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3}|169\\.254\\.\\d{1,3}\\.\\d{1,3}|\\[::1\\]|metadata\\.google\\.internal)',
                                                             'signal': 'unsafe_url'}},
                    'carry_chars': 256,
                    'coverage': {'response_scan.degraded': {'coverage': 'degraded',
                                                            'informational': True,
                                                            'signal': 'scan_degraded'},
                                 'response_scan.unreadable': {'coverage': 'none',
                                                              'informational': True,
                                                              'signal': 'scan_unreadable'}},
                    'personal_by_policy': {'gdpr': 'response_pii',
                                           'hipaa': 'response_phi'}},
 'schema': 'foxy-ruleset-v1'}
