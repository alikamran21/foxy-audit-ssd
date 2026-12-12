"""FROZEN ruleset 2026.09.1. Generated once from describe_live(); NEVER EDIT.

Rows already in customers' hash chains name this version. Editing anything below
changes what those rows claim their rules were, which is the precise failure that
ruleset provenance exists to prevent. To change a rule, mint a NEW frozen module
and point ruleset.CURRENT_VERSION at it; ruleset.drift() fails the suite if you
edit a rule without doing so.

What is frozen is DEFINITION, the bytes that reach hash_of(). This docstring
reaches no hash and may be corrected if it turns out to be wrong; the digest at
the bottom is what customers' rows depend on. See ruleset.py, "THE DEFINITION IS
IMMUTABLE. THE FILE IS NOT."

Supersedes 2026.08.5, which remains in the registry forever because rows name it.

WHY THIS VERSION EXISTS
=======================
SDK #219. A stray separated digit in front of a card number hid it: the card
candidate treats a space or hyphen as an internal separator, so
`item 1 4111111111111111` was one 17-digit run, which fails Luhn, and
`finditer` never retried from the `4`. 36 of the 540 obligation shapes -- every
`item 1 <PAN>` and `line 12 <PAN>` -- were lost to exactly that, identically in
1.8.0 and every release since, and docs/known-issues.md carried it as a known
defect from the 1.9.0 review onward.

WHAT CHANGED -- ONE FIELD
=========================
`pii_detectors.credit_card.validator`: "luhn+iin+distinct" becomes
"luhn+iin+distinct+suffix". Nothing else in the definition moved; the field
list is identical and the pattern is byte-for-byte 2026.08.5's. The test
`test_2026_09_1_differs_from_its_predecessor_in_EXACTLY_the_named_fields`
asserts the diff.

The new validator applies the 2026.08.4 gate (Luhn, not one repeated digit,
begins with an assigned issuer prefix) to the whole candidate first and then,
failing that, to the digits from each position that follows a SEPARATOR,
leftmost first. The first position that passes is where the PAN begins, and
`redact` replaces the text from there -- `item 1 [REDACTED:credit_card]`,
the customer's `item 1 ` kept. Leftmost first means a candidate 2026.08.5
accepted is accepted at the same offset with the same span; only candidates
whose whole run failed can now succeed. SEPARATOR BOUNDARIES ONLY: letting the
PAN start inside an unbroken digit run turned 16-digit build ids whose tails
pass Luhn into cards -- measured at 621 -> 1 677 of 20 000 hyphenated ids --
and with the boundary rule the count is 621 -> 621.

A NEW NAME, not a redefinition. A row stamped 2026.08.5 recorded
"luhn+iin+distinct" and `introspect.replay` still runs it whole-run only, so
`item 1 4111111111111111` replays as NO match under 2026.08.5 and as
`phi.credit_card` at the PAN's own span under this version. Both are what the
respective rules did; the test
`test_a_2026_08_5_row_replays_with_the_stray_digit_still_hiding_the_card` pins it.

MEASURED, ON THE CHECKED-IN CORPORA
===================================
`identifier_corpora.py`, at the commit that minted this version, against the
version it supersedes:

* PAN_SHAPES -- 540 of 540 detected. Under 2026.08.5: 504 of 540, the same
  36 missed since 1.8.0.
* hyphenated build ids -- 621 of 20 000 still read as a card. Unchanged.
* sha256 digests -- 0 of 20 000. Unchanged. random UUIDs -- 4 of 20 000.
  Unchanged. zero-heavy ids -- 0 of 10 057. Unchanged.

Every figure above is re-derived by `sdk/tests/test_stated_figures.py`, which
extracts figure claims from this docstring and requires each to match a
measurement. A number here that drifts fails the suite instead of shipping.

The same caveat 2026.08.4 carried still holds: PAN_SHAPES is built from
mainstream test cards which all carry valid IINs by construction, so a regional
or private-label issuer outside the table -- RuPay's 60, 81, 82 and 508 ranges
-- is a known false negative this corpus cannot see. A corpus only disproves
what it contains; that lesson was #219's and it survives #219's fix.

There is no public issue tracker to cite: the repository is private, so any
GitHub URL here would be a 404 on the PyPI page this text reaches.

sha256 over canonical JSON: 7c7b2829538daa87791f126f79af43f6838923a39e74d98f175210319de9eb4f
"""

VERSION = "2026.09.1"

DEFINITION = {'pii_detectors': {'credit_card': {'flags': [],
                                   'pattern': '(?<![0-9A-Za-z])[1-9](?:[ '
                                              '\\-]?\\d){12,18}(?![0-9A-Za-z])',
                                   'validator': 'luhn+iin+distinct+suffix',
                                   'validator_data_sha256': 'da701750bb3d6ae78700831ca37fe4ef70c9c1fbf103f91ab3f22c549ce2ab8b'},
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
                                               'name': 'decode-base64-1'}]}],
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
