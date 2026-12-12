"""L78 · catch it while it runs: the watch follows each answer an audited function returns (`FOXY_INSPECT=deep`).

foxy-extras plans/features-2027/f7-answer-safety.md, section 7 and Amendment 18 (the values, the changed rules and
words); Step 0's measurements in foxy-extras `evidence/l78/step0/`. Each test raises a place from an answer the
audited function returned, or shows one that must not be raised.

The audit hook cannot be removed, so the first deep client a test builds installs it for the rest of this process.
Each test clears the Inspector (``runtime._clear``), which forgets every answer it holds. Events Python raises only
with a real effect that a test must not have (a program replaced, a browser opened, a host looked up) are raised with
``sys.audit``, the very event Python raises for them; the rest are the real calls.

FALSIFICATION (7.6; foxy-extras evidence/l78/falsify/). 54 mutants, one per rule, designed and dry-checked before
the run (each anchor found once, each mutant compiles), each run alone in the detached worktree wt-l78-fz, the
file restored by bytes. At fc899473 the baseline was green and 52 were killed; M5 (no lines) and P7 (MAIL FROM and
RCPT TO not read) survived, their tests were strengthened (2c48497e: a line no word or stretch can match; a
receiver and a sender only in the envelope), and both were killed there. Each, by the test it was designed for
(the size of its whole failure set in brackets):
  R1a  R1: a blocked answer followed (in reply, before the block): killed by test_an_answer_foxy_blocked (10
       failed).
  R1b  R1: the sync hand-over removed: killed by test_run_101_a_command_built and test_run_108_a_file_or_folder and
       test_run_115_a_setting (49 failed).
  R1c  R1: the async hand-over removed: killed by test_an_async_function_and_both_streams (1 failed).
  R1d  R1: the sync stream's end removed: killed by test_an_async_function_and_both_streams (1 failed).
  R1e  R1: the async stream's end removed: killed by test_an_async_function_and_both_streams (1 failed).
  T1   18.3: no tool call's arguments: killed by test_a_tool_call_value_raises_and_one_in_a_stream_does_not (4
       failed).
  T2   18.3: Gemini's shape not read: killed by
       test_adapters_reads_the_arguments_of_each_tool_call_in_a_whole_answer[...] and
       test_a_tool_call_value_raises_and_one_in_a_stream_does_not[...] (2 failed).
  C1   R3 (b): %XX not read: killed by test_each_clean_up_of_r3_is_matched[...] (1 failed); again at e91e5d5d,
       where follow.py reads %XX itself (W10).
  C2   R3 (b): HTML references not read: killed by test_each_clean_up_of_r3_is_matched[...] (1 failed).
  C3   R3 (b): backslash escapes not read: killed by test_each_clean_up_of_r3_is_matched[...] (1 failed).
  C4   R3 (c): no NFKC: killed by test_each_clean_up_of_r3_is_matched[...] (1 failed).
  C5   R3 (d): quote marks kept: killed by test_each_clean_up_of_r3_is_matched[...] and
       test_each_clean_up_of_r3_is_matched[...] (2 failed).
  C6   R3 (a): U+FFFD kept: killed by test_a_byte_that_is_not_utf8_is_dropped_on_both_sides (1 failed).
  C7   R3 (d): white space not folded: killed by test_each_clean_up_of_r3_is_matched[...] (1 failed).
  C8   R3 (c): ASCII not lowered: killed by test_each_clean_up_of_r3_is_matched[...] (1 failed).
  M1   R4: a stretch of 15: killed by test_a_stretch_of_sixteen (1 failed).
  M2   R4: a stretch of 17: killed by test_a_stretch_of_sixteen (1 failed).
  M3   R4: words of 7: killed by test_a_word_of_eight (1 failed).
  M4   R4: words of 9: killed by test_a_word_of_eight (1 failed).
  M5   R4 (b): no lines: killed at 2c48497e by test_a_line_and_a_json_value (1 failed).
  M6   R4 (b): no JSON values: killed by test_a_line_and_a_json_value (1 failed).
  M7   R4 (b): no words: killed by test_a_word_of_eight (1 failed).
  M8   R4: followed in 30,000: killed by test_an_answer_longer_than_twenty_thousand (1 failed).
  M9   R4 (a): no stretch: killed by test_a_stretch_of_sixteen and test_run_101_a_command_built (15 failed).
  P1   R5: the import machinery compared: killed by test_a_module_whose_path_and_source_hold_the_answer (1 failed).
  P2   R5: code the library compiles compared: killed by test_a_dataclass_whose_fields_share (1 failed).
  P3   R5: a file that exists compared: killed by test_the_apps_own_compile_of_a_file_that_exists (1 failed).
  P4   R5: a Popen's posix_spawn compared: killed by test_run_101_a_posix_spawn_that_a_popen_started (1 failed).
  P5   R5: a URL's whole compared: killed by
       test_run_109_a_host_inside_a_longer_answer_and_never_a_url_path_or_query (2 failed).
  P6   R5: an email's body compared: killed by test_run_110_an_email (1 failed).
  P7   R5: MAIL FROM and RCPT TO not read: killed at 2c48497e by
       test_run_110_a_receiver_or_sender_only_in_the_envelope (1 failed).
  P8   R5: socket.connect not read: killed by test_run_109_a_host_named_by_the_answer (1 failed).
  P9   RUN-104: the parameters compared: killed by
       test_run_104_an_answer_written_into_a_sqlalchemy_command_and_not_one_passed_as_a_value (1 failed).
  P10  RUN-104: SQLAlchemy imported by Foxy: killed by
       test_run_104_watching_says_no_sqlalchemy_was_loaded_in_a_fresh_process (1 failed).
  P11  watching: RUN-104 always says none loaded: killed by test_run_104_an_answer_written_into_a_sqlalchemy_command
       (1 failed).
  Q1   R6: forgotten after 1801 s: killed by test_a_conversation_is_forgotten_thirty_minutes (1 failed).
  Q2   R6: forgotten after 1799 s: killed by test_a_conversation_is_forgotten_thirty_minutes (2 failed).
  Q3   R6: the session_id as the call passed it, not as the record carries it: killed by
       test_a_session_id_of_42_and_of_the_text_42_are_one_conversation (1 failed).
  Q4   R6: every call without one in one conversation: killed by
       test_a_call_without_a_session_id_is_a_conversation_of_its_own (1 failed).
  Q5   R6: the ceiling forgets the wrong conversation: killed by
       test_the_ceiling_forgets_the_conversations_quiet_longest_first (1 failed).
  Q6   R6: the hook never looks for quiet conversations: killed by test_a_conversation_is_forgotten_thirty_minutes
       and test_a_call_without_a_session_id (2 failed).
  Q7   R6: cut not counted: killed by test_an_answer_longer_than_twenty_thousand (1 failed).
  W1   R7/R8: Foxy Audit's own work raised: killed by test_foxys_own_work_reaching_what_the_answer_names_is_dropped
       (1 failed).
  W2   R7 (2): no parent greenlet: killed by test_the_arrival_line_through_a_child_greenlet (1 failed).
  W3   R7 (3): no installed app: killed by test_an_app_installed_as_a_package (1 failed).
  W4   R7 (4): something raised with no frame to name: killed by test_a_match_with_only_pythons_own_frames (1
       failed).
  W5   R7: counted again for the same answer: killed by
       test_a_place_reached_again_from_the_same_line_is_counted_once (1 failed).
  N1   R8: compared with no answer held: killed by test_with_no_answer_held_nothing_is_compared (1 failed).
  N2   R8: a failure not counted: killed by test_a_failure_in_the_compare_is_counted (1 failed).
  S1   R9: the place's path not joined to the root: killed by
       test_a_scan_place_a_run_reached_is_marked_seen_while_the_program_ran[...] (1 failed).
  S2   R9: the page's words: killed by test_a_scan_place_a_run_reached_is_marked_seen_while_the_program_ran[...] (1
       failed).
  S3   the page: a fact's words: killed by test_the_page_shows_each_process_answers_counts (1 failed).
  S4   R10: a place's text kept as a detail: killed by test_nothing_new_is_written_logged_or_sent and
       test_the_canary_never_leaves (37 failed).
  S5   the catalogue: a fix not the OUT finding's: killed by test_the_seven_findings_their_words_rows_and_fixes (1
       failed).

REWORK 1 (Amendment 19): 13 mutants of W1, W2, W3, W5 to W10 (foxy-extras evidence/l78/falsify/mutants_rw1.py),
run as before in wt-l78-fz. At 8a95693e X1 survived: W1 was held twice (in `_whole` and at the match), so
removing either changed nothing; the match-side check went (f07fcd90), and there all 13 were killed:
  X1   W1: items shorter than 8 held whole: killed by test_nothing_shorter_than_eight_characters_is_matched_whole (2
       failed).
  X2   W2: no ceiling inside one conversation: killed by test_the_ceiling_holds_inside_one_conversation (1 failed).
  X2b  W2: the newest forgotten first: killed by test_the_ceiling_holds_inside_one_conversation (1 failed).
  X3   W3: the listener added first, outside its own _safely: killed by
       test_a_listener_that_fails_never_drops_the_answer (1 failed).
  X5   W5: R7 step (4) raises nothing: killed by
       test_a_place_in_a_thread_of_pythons_own_code_is_raised_at_a_library_line (1 failed).
  X6   W6: the async hand-over on the loop: killed by test_the_async_hand_over_runs_off_the_loop (1 failed).
  X7   W7: the host read through spool's cache: killed by test_the_host_reader_keeps_no_url (1 failed).
  X8   W8: a place's text not cut: killed by test_a_places_text_is_compared_in_its_first_twenty_thousand_characters
       (1 failed).
  X9a  W9: a custom tool's input not read: killed by
       test_adapters_reads_the_arguments_of_each_tool_call_in_a_whole_answer[...] and
       test_a_tool_call_value_raises_and_one_in_a_stream_does_not[...] (2 failed).
  X9b  W9: the older function_call not read: killed by
       test_adapters_reads_the_arguments_of_each_tool_call_in_a_whole_answer[...] and
       test_a_tool_call_value_raises_and_one_in_a_stream_does_not[...] (2 failed).
  X9c  W9: the Responses API's custom_tool_call not read: killed by
       test_adapters_reads_the_arguments_of_each_tool_call_in_a_whole_answer[...] and
       test_a_tool_call_value_raises_and_one_in_a_stream_does_not[...] (2 failed).
  X9d  W9: Gemini's REST functionCall not read: killed by
       test_adapters_reads_the_arguments_of_each_tool_call_in_a_whole_answer[...] and
       test_a_tool_call_value_raises_and_one_in_a_stream_does_not[...] (2 failed).
  X10  W10: os.posix_spawn not compared: killed by
       test_run_101_a_popen_that_never_started_hides_no_later_posix_spawn (2 failed).
P4 and W4 above tested the rules W10 and W5 replaced (a pending Popen; nothing raised with no frame).
REWORK 2 (Amendment 20): 4 mutants of X1 and X2 (foxy-extras evidence/l78/falsify/mutants_rw2.py), at 3bf3718b,
all killed by the copy test or the URL test (X1's Linux test, a thread running subprocess.run, is skipped on
Windows; under WSL it is red at e271c62e and green at the tip):
  Y1   X1: step (4) the raising frame again: killed by
       test_one_library_call_in_a_thread_of_pythons_own_code_counts_once_copy.
  Y1b  X1: the thread start's own frame named: killed by the same test.
  Y1c  X1: only threading.py known as a thread start: killed by the same test.
  Y2   X2: a URL read whole: killed by test_a_url_is_cut_before_it_is_read.
L79 (F7 section 8, K1 to K5; K6's record is in test_l64_health.py): 20 mutants (foxy-extras
evidence/l79/falsify/mutants_l79.py), designed against 784ce78e and dry-checked (each anchor found once in the bytes it
mutates, each mutant compiles), each run alone in the detached worktree wt-l79-fz (LF line ends) over this file,
test_endpoint_transport.py and test_inspector_run.py, the file restored by bytes. The baseline was green and all 20
were killed, each by the test it was designed for (the size of its whole failure set in brackets):
  K1a  K1 (a): an answer with no fingerprint held and counted: killed by
       test_k1_an_answer_that_gives_no_fingerprint_is_neither_held_nor_counted (1 failed).
  K1b1 K1 (b): an answer's own cost not counted: killed by
       test_k1_the_counted_size_is_what_the_answers_and_conversations_hold (1 failed).
  K1b2 K1 (b): a conversation's own cost not counted when it starts: killed by the same test (1 failed).
  K1b3 K1 (b): a conversation's own cost not taken off when it is forgotten: killed by the same test (1 failed).
  K1b4 K1 (b): an answer that holds itself again, freed only by the cycle collector: killed by the same test (1
       failed).
       K1b1 to K1b4 run again at ec4947fc, where that test measures in a fresh process: each killed by it (1 failed).
  K1c1 K1 (c): one answer's texts never stop at the ceiling: killed by
       test_k1_one_answer_past_the_ceiling_is_followed_only_as_far_as_fits (1 failed).
  K1c2 K1 (c): an answer stopped at the ceiling not counted as cut: killed by the same test (1 failed).
  K1c3 K1 (c), its call site: the ceiling not passed to the fingerprinting: killed by the same test (1 failed).
  K2a1 K2 (a): urlsplit's own cache used again: killed by
       test_k2_no_cache_of_pythons_or_the_sdks_keeps_a_url_the_watch_read (2 failed: and
       test_endpoint_transport.py's test_one_function_in_the_sdk_parses_a_url, which pins two parser calls in _read).
  K2a2 K2 (a): 3.9's and 3.10's _parse_cache not put back: killed by
       test_k2_on_3_9_and_3_10_the_dict_urlsplit_fills_is_put_back (1 failed).
  K2b1 K2 (b): an ambiguous URL gives no host: killed by
       test_k2_an_ambiguous_url_compares_the_host_each_parser_reads (1 failed).
  K2b2 K2 (b): urllib3's host only: killed by the same test (1 failed).
  K2b3 K2 (b): urlsplit's host only: killed by the same test (1 failed).
  K3   K3: R7 (4) the started function's current line again: killed by
       test_k3_one_copy_into_a_folder_in_a_library_thread_counts_once and
       test_one_library_call_in_a_thread_of_pythons_own_code_counts_once_copy (2 failed).
  K4a  K4: the walk reads only a list or a tuple: killed by
       test_k4_a_sequence_that_is_not_a_list_is_walked_past_twenty_thousand (1 failed; in the first run 2, the other
       test_inspector_run.py's test_two_processes_exiting_at_once_both_keep_their_entry, a race of two processes'
       report writes under the suites' load; run alone again, 1).
  K4b  K4: an object json cannot write written as null: killed by
       test_k4_a_mapping_and_a_sequence_that_are_not_dict_or_list_are_written_out (1 failed).
  K4c  K4: a sequence that is not a list written as null: killed by the same test (1 failed).
  K5a  K5 (a): a mail's whole text handed to the split: killed by
       test_k5_a_mail_is_cut_before_the_end_of_its_headers_is_looked_for (1 failed).
  K5b1 K5 (b): a tool call's values marked for stretches: killed by test_k5_a_tool_calls_values_give_whole_items_only
       (1 failed).
  K5b2 K5 (b): the fingerprinting takes stretches of every text: killed by the same test (1 failed).
L79 rework 1 (F7 Amendment 24, L1 to L4; L5's record is in test_l64_health.py): 12 mutants (foxy-extras
evidence/l79/rework1/mutants_r1.py), designed against 9ca056df and dry-checked as above, each run alone in a new
detached LF worktree wt-l79-fz over the same three files, the file restored by bytes. The baseline was green (413
passed, 9 skipped) and all 12 were killed, each by the test it was designed for and nothing else:
  L1a  L1: no value gives stretches of its own (9929edb0's K5 b): killed by the three test_l1_* (3 failed).
  L1b  L1: the arguments read whole, not as they are followed: killed by
       test_l1_a_value_past_its_arguments_first_twenty_thousand_keeps_its_own_stretches (1 failed).
  L1c  L1: the value compared as it is, not cleaned: killed by test_k5_a_tool_calls_values_give_whole_items_only
       (1 failed; its quoted value, added at 9ca056df for this mutant and L1d).
  L1d  L1: the arguments compared as they are, not cleaned: killed by the same test (1 failed).
  L1e  L1: arguments `_dumped` cannot write give their values no stretches: killed by
       test_l1_a_value_of_arguments_that_cannot_be_written_keeps_its_own_stretches (1 failed).
  L1f  L1: every value gives its stretches (K5 b undone): killed by test_k5_a_tool_calls_values_give_whole_items_only
       (1 failed).
  L2a  L2: no lock: killed by test_l2_on_3_9_and_3_10_two_threads_reading_at_once_put_back_no_url (1 failed).
  L2b  L2: a lock the same thread cannot take again: killed by
       test_l2_a_split_in_the_same_thread_inside_one_waits_for_nothing (1 failed).
  L2c  L2: the copy and the put-back outside the lock: killed by
       test_l2_on_3_9_and_3_10_two_threads_reading_at_once_put_back_no_url (1 failed).
  L3a  L3: a long session_id's bytes not counted when its conversation starts: killed by
       test_l3_a_long_session_id_is_counted (1 failed).
  L3b  L3: those bytes not taken off when it is forgotten: killed by the same test (1 failed; its forgetting, added
       at 9ca056df for this mutant).
  L4a  L4: the page's old words for cut: killed by test_the_page_shows_each_process_answers_counts (1 failed).
L79 rework 2 (F7 Amendment 25, N1): L2's lock and its test (L2b's) are gone; on 3.9 and 3.10 each split takes out
every entry made since its own copy. 6 mutants (foxy-extras evidence/l79/rework2/mutants_r2.py), designed against
2926d40f, run as above in a new wt-l79-fz. The baseline was green (415 passed, 9 skipped) and all 6 were killed,
each by exactly the tests it was designed for:
  N1a  the lock back: killed by test_n1_a_second_threads_read_finishes_while_the_first_is_paused_inside_its_split
       (1 failed).
  N1b  nothing taken out: killed by test_k2_on_3_9_and_3_10_the_dict_urlsplit_fills_is_put_back, L2's overlap test
       and the three test_n1_* (5 failed).
  N1c  entries compared by key alone: killed by
       test_n1_an_entry_one_thread_took_out_and_another_made_again_is_taken_out (1 failed).
  N1d  the copy taken after the split: killed by the same five as N1b (5 failed).
  N1e  every entry taken out, the app's too: killed by test_k2_on_3_9_and_3_10_the_dict_urlsplit_fills_is_put_back
       and test_n1_an_entry_held_before_the_read_is_still_there_after_it (2 failed).
  N1f  entries compared by equal values, not the very value: killed by the made-again test (1 failed).
L80 (F7 section 9, M1 and M2; M3's record is in test_endpoint_transport.py): 15 mutants (foxy-extras
evidence/l80/falsify/mutants_l80.py), designed against d2bdfc2f and dry-checked (each anchor found once in the bytes
it mutates, each mutant compiles), each run alone in the detached LF worktree wt-l80-fz over this file,
test_endpoint_transport.py and test_inspector_run.py, the file restored by bytes. The baseline was green (434 passed,
9 skipped) and all 15 were killed, each by exactly the tests it was designed for. The 13 of M1 and M2 are below; M3's
two (M3a, M3b) are recorded in test_endpoint_transport.py, in the docstring of
test_m3_the_scan_names_a_call_of_spool_split_outside_the_reader (rework 1's R2):
  M1a  M1: no clock kept (74887ea9's early return): killed by test_m1_a_short_reply_keeps_its_conversations_clock,
       test_m1_a_short_reply_moves_its_conversation_to_the_newest_end and
       test_m1_a_short_replys_clock_is_kept_under_the_lock (3 failed).
  M1b  M1: the clock kept, not the place: killed by test_m1_a_short_reply_moves_its_conversation_to_the_newest_end
       (1 failed).
  M1c  M1: the place kept, not the clock: killed by test_m1_a_short_reply_keeps_its_conversations_clock (1 failed).
  M1d  M1: the quiet ones not forgotten first: killed by
       test_m1_a_short_reply_after_thirty_minutes_does_not_bring_its_conversation_back (1 failed).
  M1e  M1: a call without a session_id keeps a clock too: killed by
       test_m1_a_short_reply_with_no_session_id_changes_nothing (1 failed).
  M1f  M1: the clock kept outside the lock: killed by test_m1_a_short_replys_clock_is_kept_under_the_lock (1 failed).
  M2a  M2: the whole message decoded: killed by test_m2_the_mail_hook_reads_only_the_start_and_the_end_of_a_message
       (1 failed).
  M2b  M2: the end read from the whole message: killed by the same test (1 failed).
  M2c  M2: the end looked for in the first part: killed by the same test and
       test_k5_a_mail_is_cut_before_the_end_of_its_headers_is_looked_for (2 failed).
  M2d  M2: 20,000 bytes decoded, not 4 x 20,000: killed by
       test_m2_a_header_after_three_byte_characters_is_read_in_its_first_twenty_thousand (1 failed).
  M2e  M2: the first part not cut to 20,000 characters: killed by
       test_k5_a_mail_is_cut_before_the_end_of_its_headers_is_looked_for (1 failed).
  M2f  M2: every command read as a message: killed by test_m2_data_that_does_not_end_with_the_end_marker_gives_nothing
       (5 failed, each of its cases).
  M2g  M2: MAIL FROM and RCPT TO looked for in the last part: killed by
       test_m2_mail_from_and_rcpt_to_give_their_address_as_before (6 failed, each of its cases) and
       test_run_110_a_receiver_or_sender_only_in_the_envelope (1 failed).
L80 rework 1 (F7 Amendment 28, R1): 3 mutants (foxy-extras evidence/l80/rework1/mutants_r1.py, 28.4's three),
designed against f70cae8a and dry-checked as above, each run alone in a new detached LF worktree wt-l80-fz over the
same three files, the file restored by bytes. The baseline was green (437 passed, 9 skipped) and all 3 were killed,
each by exactly the tests it was designed for:
  R1a  R1: the step back after `if not texts` (0d7853ca's early return): killed by
       test_r1_an_empty_reply_keeps_its_conversations_clock and
       test_r1_a_streamed_answer_that_only_calls_tools_keeps_its_conversations_clock (2 failed).
  R1b  R1: the step without the lock: killed by test_m1_a_short_replys_clock_is_kept_under_the_lock (1 failed; one
       call site keeps the clock, with text or without).
  R1c  R1: the step for a call without a session_id: killed by
       test_m1_a_short_reply_with_no_session_id_changes_nothing and
       test_r1_an_answer_with_no_text_and_no_session_id_changes_nothing (2 failed).
"""
from __future__ import annotations

import asyncio
import collections.abc
import concurrent.futures
import dataclasses
import importlib
import json
import os
import pathlib
import random
import re
import shutil
import smtplib
import socket
import string
import subprocess
import sys
import textwrap
import threading
import time
import types
import urllib.parse
import urllib.request
import zipfile

import pytest

from foxy_audit import adapters, dispatch
from foxy_audit.client import FoxyClient

KEY = "k" * 40
SRC = str(pathlib.Path(__file__).resolve().parents[1] / "src")
REPO = pathlib.Path(__file__).resolve().parents[2]
CHAPTER = REPO / "docs" / "sdk" / "inspector.md"
README = REPO / "sdk" / "README.md"
NEW = ("RUN-101", "RUN-102", "RUN-104", "RUN-108", "RUN-109", "RUN-110", "RUN-115")
OUT_FOR = {"RUN-101": "OUT-001", "RUN-102": "OUT-002", "RUN-104": "OUT-004", "RUN-108": "OUT-008",
           "RUN-109": "OUT-009", "RUN-110": "OUT-010", "RUN-115": "OUT-015"}


# ── fixtures and helpers ─────────────────────────────────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _machine(tmp_path, monkeypatch):
    """No FOXY_* from the developer's shell but the conftest's spool; the report in a folder of the test's own."""
    for name in list(os.environ):
        if name.startswith("FOXY_") and name != "FOXY_SPOOL_PATH":
            monkeypatch.delenv(name)
    monkeypatch.setenv("FOXY_INSPECT_REPORT", str(tmp_path / "report"))
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("NO_PROXY", "localhost,127.0.0.1,::1")
    monkeypatch.setenv("no_proxy", "localhost,127.0.0.1,::1")


@pytest.fixture
def rt(tmp_path):
    from foxy_audit.inspector import runtime
    (tmp_path / "outside").mkdir()
    (tmp_path / "faketemp").mkdir()
    runtime._clear(folder=str(tmp_path / "report"), temp_roots=(str(tmp_path / "faketemp"),))
    yield runtime
    runtime._clear()


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(dispatch, "submit", lambda cfg, payload, wait=False: out.append(payload) or True)
    return out


def _deep(**kw) -> FoxyClient:
    base = dict(api_key="fk_test_l78", endpoint="http://127.0.0.1:9", desktop_ping=False, commitment_key=KEY,
                inspect="deep")
    base.update(kw)
    return FoxyClient(**base)


def _returns(fx, answer, name="ask"):
    """An audited function that returns ``answer``; its findings sit under ``name``."""
    def body(user_input="q", session_id=None):
        return answer
    body.__name__ = body.__qualname__ = name
    return fx.audit("default")(body)


def _fn(rt, name: str) -> dict:
    for f in rt.entry()["functions"]:
        if f["function"].rsplit(".", 1)[-1] == name:
            return f
    raise AssertionError(f"{name} is not in the entry: {[f['function'] for f in rt.entry()['functions']]}")


def _details(rt, fid: str, name: str = "ask") -> list:
    return sorted(d["what"] for x in _fn(rt, name)["findings"] if x["id"] == fid for d in x["details"])


def _at(fn) -> str:
    """The detail R7 gives a place reached on the one line of ``fn`` (a lambda or a one-line function)."""
    return f"{os.path.abspath(fn.__code__.co_filename)}:{fn.__code__.co_firstlineno}"


def _quiet(fn):
    try:
        fn()
    except OSError:
        pass


def _answers(rt) -> dict:
    return rt.entry()["answers"]


@pytest.fixture
def server():
    """A plain-HTTP server on loopback that answers every request with a short JSON body."""
    import http.server

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    class S(http.server.ThreadingHTTPServer):
        daemon_threads = True
    srv = S(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture
def smtp():
    """A loopback SMTP server: enough of RFC 5321 for smtplib.sendmail, any number of sessions."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    stop = threading.Event()

    def session(conn):
        with conn, conn.makefile("rb") as f:
            conn.sendall(b"220 test\r\n")
            data = False
            for line in f:
                if data:
                    if line in (b".\r\n", b".\n"):
                        data = False
                        conn.sendall(b"250 ok\r\n")
                    continue
                cmd = line[:4].upper()
                if cmd == b"EHLO":
                    conn.sendall(b"250-test\r\n250 8BITMIME\r\n")
                elif cmd == b"DATA":
                    data = True
                    conn.sendall(b"354 go\r\n")
                elif cmd == b"QUIT":
                    conn.sendall(b"221 bye\r\n")
                    return
                else:
                    conn.sendall(b"250 ok\r\n")

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            threading.Thread(target=session, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    yield srv.getsockname()[1]
    stop.set()
    srv.close()


def _mail(port, sender, receivers, subject, body):
    msg = f"From: {sender}\r\nTo: {', '.join(receivers)}\r\nSubject: {subject}\r\n\r\n{body}\r\n"
    with smtplib.SMTP("127.0.0.1", port, timeout=10) as s:
        s.sendmail(sender, receivers, msg)


#: Where an email's places arrive: `_mail`'s own sendmail line, the first frame of this file on the stack (R7).
MAIL_LINE = f"{os.path.abspath(__file__)}:{_mail.__code__.co_firstlineno + 3}"


# ── R5 · each place, raised from an answer the function returned (R1, R7) ─────────────────────────────────────────

def test_run_101_a_command_built_from_the_answer(rt, sent):
    answer = "zq-l78-command-argument-0001"
    _returns(_deep(), answer)()
    py = sys.executable
    acts = [
        lambda: subprocess.run([py, "-c", "pass", answer], check=True),
        lambda: subprocess.run(f'"{py}" -c pass {answer}', shell=True, check=True),
        lambda: os.system(f'"{py}" -c pass {answer}'),
        lambda: sys.audit("os.exec", py, [py, "-c", "pass", answer], None),
        lambda: sys.audit("os.spawn", 0, py, [py, "-c", "pass", answer], None),
        lambda: sys.audit("os.posix_spawn", py, [py, "-c", "pass", answer], {}),
        lambda: sys.audit("os.startfile", f"C:/zq/{answer}.txt", None),
    ]
    for act in acts:
        act()
    assert _details(rt, "RUN-101") == sorted(_at(a) for a in acts)


def test_run_101_a_popen_that_never_started_hides_no_later_posix_spawn(rt, sent):
    """Amendment 19, W10 · `os.posix_spawn` is compared like any other place: a `Popen` that fails before its start
    leaves nothing that hides a later `posix_spawn`, and the app's own `posix_spawn` on another line counts too."""
    answer = "zq-l78-spawned-program-0001"
    _returns(_deep(), answer)()
    popen = lambda: sys.audit("subprocess.Popen", None, [answer, "x"], None, None)  # noqa: E731
    later = lambda: sys.audit("os.posix_spawn", answer, [answer, "x"], {})  # noqa: E731
    own = lambda: sys.audit("os.posix_spawn", answer, [answer, "y"], {})  # noqa: E731
    popen()
    later()
    own()
    assert _details(rt, "RUN-101") == sorted([_at(popen), _at(later), _at(own)])


def test_run_101_a_popen_of_the_answer_counts_once(rt, sent):
    """Amendment 19, W10 · a `Popen` raises its own event and then, on Linux 3.14, `os.posix_spawn` with the same
    arguments: both name the app's `Popen` line, so R7's once per (id, detail) counts it once."""
    answer = "zq-l78-popen-counted-once-0001"
    _returns(_deep(), answer)()
    subprocess.run([sys.executable, "-c", "pass", answer], check=True)
    (finding,) = [x for x in _fn(rt, "ask")["findings"] if x["id"] == "RUN-101"]
    assert finding["count"] == 1 and [d["count"] for d in finding["details"]] == [1]


def test_run_102_the_answer_run_as_code(rt, sent):
    answer = "6 * 7 + 1000 + 20000 * 3"
    _returns(_deep(), answer)()
    acts = [
        lambda: exec(answer, {}),
        lambda: eval(answer, {}),
        lambda: compile(answer, "<zq-l78>", "eval"),
        lambda: compile(answer.encode(), "<zq-l78>", "exec"),
    ]
    for act in acts:
        act()
    assert _details(rt, "RUN-102") == sorted(_at(a) for a in acts)


def test_run_104_an_answer_written_into_a_sqlalchemy_command_and_not_one_passed_as_a_value(rt, sent):
    import sqlalchemy as sa
    before = sa.create_engine("sqlite://")            # made before the answer: the class-level listener reaches it
    answer = "zq-l78-customer-name-0001"
    _returns(_deep(), answer)()
    after = sa.create_engine("sqlite://")
    with before.connect() as a, after.connect() as b:
        built = lambda: a.execute(sa.text(f"SELECT '{answer}' AS v")).scalar()  # noqa: E731
        built_too = lambda: b.execute(sa.text(f"SELECT '{answer}' AS v")).scalar()  # noqa: E731
        value = lambda: a.execute(sa.text("SELECT :v AS v"), {"v": answer}).scalar()  # noqa: E731
        assert built() == answer and built_too() == answer and value() == answer
    assert _details(rt, "RUN-104") == sorted([_at(built), _at(built_too)])
    assert rt.entry()["watching"]["RUN-104"] == "on: through SQLAlchemy"


def test_run_104_watching_says_no_sqlalchemy_was_loaded_in_a_fresh_process(tmp_path):
    r = _subprocess("""
        from foxy_audit.inspector import runtime
        ask('q')
        print('state', runtime.entry()['watching']['RUN-104'])
    """, tmp_path)
    assert r.returncode == 0, r.stderr
    assert "state on: no SQLAlchemy was loaded" in r.stdout


def test_run_108_a_file_or_folder_named_by_the_answer(rt, sent, tmp_path):
    answer = "zq-l78-report-2024.csv"
    _returns(_deep(), answer)()
    base = tmp_path / "outside"
    p, moved, copied, d = base / answer, base / (answer + ".moved"), base / (answer + ".copy"), base / (answer + "-d")
    arch = base / (answer + ".zip")
    with zipfile.ZipFile(base / "a.zip", "w") as z:
        z.writestr("m.txt", "x")
    acts = [
        lambda: p.write_text("x"),
        lambda: open(p).close(),
        lambda: os.chmod(p, 0o644),
        lambda: os.truncate(p, 0),
        lambda: shutil.copyfile(p, copied),
        lambda: os.rename(copied, moved),
        lambda: os.remove(moved),
        lambda: os.mkdir(d),
        lambda: os.listdir(d),
        lambda: list(os.scandir(d)),
        lambda: os.rmdir(d),
        lambda: os.makedirs(d / "sub"),
        lambda: shutil.rmtree(d),
        lambda: os.replace(base / "a.zip", arch),
        lambda: shutil.unpack_archive(arch, base / "unpacked"),
    ]
    for act in acts:
        act()
    assert _details(rt, "RUN-108") == sorted(_at(a) for a in acts)


def test_run_108_a_file_descriptor_is_never_compared(rt, sent, tmp_path):
    answer = "zq-l78-descriptor-file.txt"
    p = tmp_path / "outside" / answer
    p.write_text("x")
    fd = os.open(p, os.O_RDONLY)
    try:
        _returns(_deep(), answer)()
        by_fd = lambda: os.fdopen(os.dup(fd)).close()  # noqa: E731
        by_name = lambda: open(p).close()  # noqa: E731
        by_fd()
        by_name()
    finally:
        os.close(fd)
    assert _details(rt, "RUN-108") == [_at(by_name)]


def test_run_109_a_host_named_by_the_answer(rt, sent, server):
    answer = "localhost"
    _returns(_deep(), answer)()
    s = socket.socket()
    s.settimeout(1)
    acts = [
        lambda: socket.getaddrinfo("localhost", 80),
        lambda: _quiet(lambda: s.connect(("localhost", 9))),
        lambda: sys.audit("http.client.connect", None, answer, 80),
        lambda: urllib.request.urlopen(f"http://localhost:{server}/x", timeout=5).read(),
        lambda: sys.audit("webbrowser.open", f"http://{answer}/page"),
    ]
    for act in acts:
        act()
    s.close()
    got = _details(rt, "RUN-109")
    for act in acts[:3] + acts[4:]:
        assert _at(act) in got
    # urlopen: its Request, its lookup and its connection, all from one line, counted once for this answer
    assert _at(acts[3]) in got and len(got) == len(acts)


def test_run_109_a_host_inside_a_longer_answer_and_never_a_url_path_or_query(rt, sent, server):
    answer = "Please fetch it from zq-l78-internal-billing.example today."
    _returns(_deep(), answer)()
    host = lambda: sys.audit("socket.getaddrinfo", "zq-l78-internal-billing.example", 443, 0, 0, 0)  # noqa: E731
    path = lambda: urllib.request.urlopen(  # noqa: E731
        f"http://127.0.0.1:{server}/zq-l78-internal-billing.example?q=zq-l78-internal-billing.example", timeout=5)
    host()
    path().read()
    assert _details(rt, "RUN-109") == [_at(host)]


def test_run_110_an_email_sender_receiver_or_header_and_never_its_body(rt, sent, smtp):
    fx = _deep()
    marks = {"to": "zq-to-marker-81204", "header": "zq-header-mark-55710", "sender": "zq-sender-mark-90376",
             "body": "zq-body-only-mark-14853"}
    for name, mark in marks.items():
        _returns(fx, mark, name=f"ask_{name}")()
    _mail(smtp, "app@ours.example", [f"{marks['to']}@outsider.example"], "fixed", "fixed body")
    _mail(smtp, "app@ours.example", ["staff@ours.example"], f"re {marks['header']}", "body")
    _mail(smtp, f"{marks['sender']}@outsider.example", ["staff@ours.example"], "fixed", "b")
    _mail(smtp, "app@ours.example", ["staff@ours.example"], "fixed", f"the body {marks['body']}")
    for name in ("to", "header", "sender"):
        assert _details(rt, "RUN-110", f"ask_{name}") == [MAIL_LINE], name
    assert _details(rt, "RUN-110", "ask_body") == []


def _envelope(port, sender, receivers):
    """A message whose headers name neither ``sender`` nor ``receivers``: only `MAIL FROM` and `RCPT TO` hold them."""
    msg = "From: app@ours.example\r\nTo: staff@ours.example\r\nSubject: fixed\r\n\r\nfixed body\r\n"
    with smtplib.SMTP("127.0.0.1", port, timeout=10) as s:
        s.sendmail(sender, receivers, msg)


ENVELOPE_LINE = f"{os.path.abspath(__file__)}:{_envelope.__code__.co_firstlineno + 4}"


def test_run_110_a_receiver_or_sender_only_in_the_envelope(rt, sent, smtp):
    """R5 · `MAIL FROM` and `RCPT TO` are read apart from the headers: a receiver no header names (a Bcc), and a
    sender no header names, each from the answer."""
    fx = _deep()
    _returns(fx, "zq-bcc-only-mark-66120", name="ask_bcc")()
    _returns(fx, "zq-envelope-from-27794", name="ask_from")()
    _envelope(smtp, "app@ours.example", ["staff@ours.example", "zq-bcc-only-mark-66120@outsider.example"])
    _envelope(smtp, "zq-envelope-from-27794@outsider.example", ["staff@ours.example"])
    assert _details(rt, "RUN-110", "ask_bcc") == [ENVELOPE_LINE]
    assert _details(rt, "RUN-110", "ask_from") == [ENVELOPE_LINE]


def test_run_115_a_setting_set_or_removed_from_the_answer(rt, sent):
    answer = "zq-l78-setting-value-0001"
    name = "ZQ_L78_SETTING_NAME_FROM_THE_ANSWER"
    _returns(_deep(), answer)()
    _returns(_deep(), name, name="ask_name")()
    try:
        value = lambda: os.environ.__setitem__("ZQ_L78_A", answer)  # noqa: E731
        putenv = lambda: os.putenv("ZQ_L78_B", answer)  # noqa: E731
        by_name = lambda: os.environ.__setitem__(name, "1")  # noqa: E731
        removed = lambda: os.environ.__delitem__(name)  # noqa: E731
        for act in (value, putenv, by_name, removed):
            act()
    finally:
        os.environ.pop("ZQ_L78_A", None)
        os.unsetenv("ZQ_L78_B")
    assert _details(rt, "RUN-115") == sorted([_at(value), _at(putenv)])
    assert _details(rt, "RUN-115", "ask_name") == sorted([_at(by_name), _at(removed)])


# ── R1 · which answers are followed, and when ────────────────────────────────────────────────────────────────────

def test_an_async_function_and_both_streams_are_followed_when_they_hand_their_answer_over(rt, sent, tmp_path):
    fx = _deep()

    @fx.audit("default")
    async def ask_async(user_input):
        return "alpha-coroutine-reply-1171"

    @fx.audit("default")
    def ask_stream(user_input):
        def gen():
            yield "bravo-generator-"
            yield "chunks-2282"
        return gen()

    @fx.audit("default")
    async def ask_astream(user_input):
        yield "charlie-async-gen-"
        yield "pieces-3393"

    async def drain():
        return [c async for c in ask_astream("q")]

    asyncio.run(ask_async("q"))
    list(ask_stream("q"))
    asyncio.run(drain())
    acts = {
        "ask_async": lambda: os.putenv("ZQ_L78_ASYNC", "alpha-coroutine-reply-1171"),
        "ask_stream": lambda: os.putenv("ZQ_L78_SYNC", "bravo-generator-chunks-2282"),
        "ask_astream": lambda: os.putenv("ZQ_L78_ASTREAM", "charlie-async-gen-pieces-3393"),
    }
    for act in acts.values():
        act()
    for name, act in acts.items():
        assert _details(rt, "RUN-115", name) == [_at(act)], name
    assert _answers(rt)["followed"] == 3


def test_a_client_that_does_not_run_deep_follows_nothing(rt, sent):
    _deep()                                              # the watch is installed in this process
    plain = FoxyClient(api_key="fk_test_l78", endpoint="http://127.0.0.1:9", desktop_ping=False, commitment_key=KEY)
    answer = "plain-client-reply-60714"
    _returns(plain, answer, name="ask_plain")()
    deep_answer = "deep-client-answer-31582"
    _returns(_deep(), deep_answer)()
    os.putenv("ZQ_L78_PLAIN", answer)
    deep = lambda: os.putenv("ZQ_L78_DEEP", deep_answer)  # noqa: E731
    deep()
    assert _details(rt, "RUN-115") == [_at(deep)]
    assert _answers(rt)["followed"] == 1


def test_an_answer_foxy_blocked_or_a_stream_cut_short_is_not_followed(rt, sent):
    """18.5, R1 · a blocked answer (sync, async, a stream stopped part way) never reached the caller; a stream closed
    early or ended by an error did not run to its end. An answer handed over is followed (the control)."""
    from foxy_audit import FoxyResponseBlocked
    fx = _deep(response_scan="block")
    bad = "zq-l78-blocked <script>alert(1)</script>"

    @fx.audit("default")
    def ask_blocked(user_input):
        return bad

    @fx.audit("default")
    async def ask_ablocked(user_input):
        return bad + " async"

    @fx.audit("default")
    def ask_stopped(user_input):
        def gen():
            yield "zq-l78-stopped-stream-part-one "
            yield "<script>alert(1)</script>"
        return gen()

    @fx.audit("default")
    def ask_closed(user_input):
        def gen():
            yield "zq-l78-closed-early-stream-0001"
            yield "more"
        return gen()

    @fx.audit("default")
    def ask_failed(user_input):
        def gen():
            yield "zq-l78-failed-stream-answer-0001"
            raise RuntimeError("boom")
        return gen()

    with pytest.raises(FoxyResponseBlocked):
        ask_blocked("q")
    with pytest.raises(FoxyResponseBlocked):
        asyncio.run(ask_ablocked("q"))
    with pytest.raises(FoxyResponseBlocked):
        list(ask_stopped("q"))
    stream = ask_closed("q")
    next(stream)
    stream.close()
    with pytest.raises(RuntimeError):
        list(ask_failed("q"))
    _returns(fx, "zq-l78-handed-over-answer-0001")()
    for text in ("zq-l78-blocked", "zq-l78-stopped-stream-part-one", "zq-l78-closed-early-stream-0001",
                 "zq-l78-failed-stream-answer-0001"):
        os.putenv("ZQ_L78_X", text + " and more")
    handed = lambda: os.putenv("ZQ_L78_Y", "zq-l78-handed-over-answer-0001")  # noqa: E731
    handed()
    found = {f["function"].rsplit(".", 1)[-1]: [x["id"] for x in f["findings"]] for f in rt.entry()["functions"]}
    assert not [n for n, ids in found.items() if "RUN-115" in ids and n != "ask"], found
    assert _details(rt, "RUN-115") == [_at(handed)]
    assert _answers(rt)["followed"] == 1


# ── 18.3, 2 · tool calls in a whole answer ───────────────────────────────────────────────────────────────────────

TOOL = "zq-l78-tool-argument-0001"
#: name -> (a whole answer with one tool call, its arguments as the provider gives them). Amendment 19, W9's four, each
#: as the provider's reference gives it, read 2026-11-25:
#:   "openai chat, function_call" and "openai chat, custom tool": https://developers.openai.com/api/reference/resources/
#:     chat (`function_call: optional object { arguments, name }`, deprecated, `arguments: string`;
#:     `ChatCompletionMessageCustomToolCall object { id, custom, type }`, `custom: object { input, name }`,
#:     `input: string`, `type: "custom"`; the fields read verbatim on the assistant message, the response side from
#:     the page's own summary of its later part).
#:   "openai responses, custom tool": `ResponseCustomToolCall` (`call_id`, `input: str`, `name`,
#:     `type: Literal["custom_tool_call"]`) in openai-python's src/openai/types/responses/response_custom_tool_call.py,
#:     generated from OpenAI's API spec; the Responses reference page (5.7 MB) was not read that far.
#:   "gemini rest": https://aistudio.google.com/api-reference/generate-content (GenerateContentResponse `candidates`,
#:     Candidate `content`, Content `parts`, Part `functionCall: FunctionCall` with `name: string`, `args: object`).
SHAPES = {
    "openai chat": ({"choices": [{"message": {"content": None, "tool_calls": [
        {"type": "function", "function": {"name": "run", "arguments": json.dumps({"cmd": TOOL})}}]}}]},
        json.dumps({"cmd": TOOL})),
    "openai responses": ({"output": [{"type": "function_call", "name": "run", "arguments": json.dumps({"cmd": TOOL})}]},
                         json.dumps({"cmd": TOOL})),
    "anthropic": ({"content": [{"type": "text", "text": "I will run it."},
                               {"type": "tool_use", "name": "run", "input": {"cmd": TOOL}}]}, {"cmd": TOOL}),
    "gemini": ({"candidates": [{"content": {"parts": [{"function_call": {"name": "run", "args": {"cmd": TOOL}}}]}}]},
               {"cmd": TOOL}),
    "openai chat, function_call": ({"choices": [{"message": {"content": None, "function_call": {
        "name": "run", "arguments": json.dumps({"cmd": TOOL})}}}]}, json.dumps({"cmd": TOOL})),
    "openai chat, custom tool": ({"choices": [{"message": {"content": None, "tool_calls": [
        {"id": "call_1", "type": "custom", "custom": {"name": "run", "input": TOOL}}]}}]}, TOOL),
    "openai responses, custom tool": ({"output": [{"type": "custom_tool_call", "call_id": "call_1", "name": "run",
                                                   "input": TOOL}]}, TOOL),
    "gemini rest": ({"candidates": [{"content": {"parts": [
        {"functionCall": {"name": "run", "args": {"cmd": TOOL}}}]}}]}, {"cmd": TOOL}),
}


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_adapters_reads_the_arguments_of_each_tool_call_in_a_whole_answer(shape):
    answer, expected = SHAPES[shape]
    assert adapters.tool_arguments(answer) == [expected]


def test_adapters_reads_no_tool_call_in_a_stream_or_a_shape_without_one():
    chunks = [{"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": json.dumps({"c": TOOL})}}]}}]}]
    assert adapters.tool_arguments(chunks) == []
    assert adapters.tool_arguments("plain text") == []
    assert adapters.tool_arguments({"choices": [{"message": {"content": "hi"}}]}) == []
    assert adapters.tool_arguments(object()) == []


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_a_tool_call_value_raises_and_one_in_a_stream_does_not(rt, sent, shape):
    fx = _deep()
    _returns(fx, SHAPES[shape][0])()

    @fx.audit("default")
    def ask_stream(user_input):
        def gen():
            yield {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {
                "arguments": json.dumps({"cmd": "zq-l78-streamed-tool-0001"})}}]}}]}
        return gen()
    list(ask_stream("q"))
    used = lambda: subprocess.run([sys.executable, "-c", "pass"], env={**os.environ, "ZQ": TOOL})  # noqa: E731
    run = lambda: os.system(f'"{sys.executable}" -c pass {TOOL}')  # noqa: E731
    used()
    run()
    os.system(f'"{sys.executable}" -c pass zq-l78-streamed-tool-0001')
    assert _details(rt, "RUN-101") == [_at(run)]
    assert "RUN-101" not in {x["id"] for x in _fn(rt, "ask_stream")["findings"]}


def test_adapters_response_text_and_metadata_are_unchanged_by_the_tool_reader():
    """18.3, 2 · nothing else in adapters.py changes: a tool call is still no part of the text."""
    for shape, _expected in SHAPES.values():
        text, _ = adapters.response_text(shape)
        assert TOOL not in text


# ── R3 · the clean-up, both sides (8 to 15 characters, so only a whole match can show it) ──────────────────

@pytest.mark.parametrize("answer, place", [
    ("ZQ-Case-01", "zq-case-01"),
    ("zq   spa\tce\n01", "zq spa ce 01"),
    ('"zq-quote-01"', "zq-quote-01"),
    ("\u2018zq-curly-01\u2019", "zq-curly-01"),
    ("zq%20pct%2001", "zq pct 01"),
    ("zq &amp; h&#39;01", "zq & h'01"),
    ("zq\\nbs\\u0041\\t01", "zq\nbsA\t01"),
    ("\uff5a\uff51\uff0d\uff4e\uff46\uff4b\uff43\uff0d\uff11", "zq-nfkc-1"),
])
def test_each_clean_up_of_r3_is_matched(rt, sent, answer, place):
    _returns(_deep(), answer)()
    act = lambda: os.putenv("ZQ_L78_CLEAN", place)  # noqa: E731
    act()
    os.unsetenv("ZQ_L78_CLEAN")
    assert _at(act) in _details(rt, "RUN-115")


def test_a_byte_that_is_not_utf8_is_dropped_on_both_sides(rt, sent):
    _returns(_deep(), b"zq-bytes-\xff01")()
    act = lambda: sys.audit("os.putenv", b"ZQ_L78_BYTES", b"zq-bytes-\xfe01")  # noqa: E731
    act()
    assert _details(rt, "RUN-115") == [_at(act)]


# ── R4 · a match, and its limits ─────────────────────────────────────────────────────────────────────────────────

def test_a_stretch_of_sixteen_matches_and_one_of_fifteen_does_not(rt, sent):
    _returns(_deep(), "begin Kq7Zw2Xm9Lp4Rt8Vb end")()
    sixteen = lambda: os.putenv("ZQ_L78_S", "pre_Kq7Zw2Xm9Lp4Rt8V_post")  # noqa: E731
    fifteen = lambda: os.putenv("ZQ_L78_S", "pre_Kq7Zw2Xm9Lp4Rt8_post")  # noqa: E731
    sixteen()
    fifteen()
    assert _details(rt, "RUN-115") == [_at(sixteen)]


def test_a_word_of_eight_matches_whole_and_one_of_seven_does_not(rt, sent):
    fx = _deep()
    _returns(fx, "use the folder qwertyui today", name="ask8")()
    _returns(fx, "use the folder asdfghj today", name="ask7")()
    eight = lambda: os.putenv("ZQ_L78_W", "qwertyui")  # noqa: E731
    seven = lambda: os.putenv("ZQ_L78_W", "asdfghj")  # noqa: E731
    eight()
    seven()
    assert _details(rt, "RUN-115", "ask8") == [_at(eight)]
    assert _details(rt, "RUN-115", "ask7") == []


def test_nothing_shorter_than_eight_characters_is_matched_whole(rt, sent):
    """Amendment 19, W1 · R4 (b)'s 8 characters hold for every item matched whole: a 7-character answer used whole is
    not raised, an 8-character one is; a one-character line or JSON value (a setting set to `1`) is not; and a few
    letters of an answer never are."""
    fx = _deep()
    _returns(fx, "sevench", name="ask7")()
    _returns(fx, "eightchr", name="ask8")()
    _returns(fx, "first line here\n1\nlast line here", name="ask_line")()
    _returns(fx, json.dumps({"flag": "1", "note": "a longer value here"}), name="ask_json")()
    _returns(fx, "please run ls now", name="ask_letters")()
    seven = lambda: os.putenv("ZQ_L78_SH", "sevench")  # noqa: E731
    eight = lambda: os.putenv("ZQ_L78_SH", "eightchr")  # noqa: E731
    seven()
    eight()
    os.putenv("ZQ_L78_ONE", "1")
    os.putenv("ZQ_L78_LS", "ls")
    assert _details(rt, "RUN-115", "ask7") == []
    assert _details(rt, "RUN-115", "ask8") == [_at(eight)]
    for name in ("ask_line", "ask_json", "ask_letters"):
        assert _details(rt, "RUN-115", name) == [], name


def test_a_line_and_a_json_value_of_the_answer_match_whole(rt, sent):
    fx = _deep()
    _returns(fx, "First line here\nzq line 01\nlast line", name="ask_line")()   # no word of 8, no stretch of 16
    _returns(fx, json.dumps({"path": "zq-json-01", "n": 1}), name="ask_json")()
    line = lambda: os.putenv("ZQ_L78_L", "zq line 01")  # noqa: E731
    value = lambda: os.putenv("ZQ_L78_J", "zq-json-01")  # noqa: E731
    line()
    value()
    assert _details(rt, "RUN-115", "ask_line") == [_at(line)]
    assert _details(rt, "RUN-115", "ask_json") == [_at(value)]


def test_an_answer_longer_than_twenty_thousand_is_followed_in_its_first_twenty_thousand(rt, sent):
    head = "zq-l78-inside-the-first-part-0001 "
    answer = head + "x " * 10_000 + "zq-l78-beyond-the-cut-0001"
    _returns(_deep(), answer)()
    inside = lambda: os.putenv("ZQ_L78_C", "zq-l78-inside-the-first-part-0001")  # noqa: E731
    beyond = lambda: os.putenv("ZQ_L78_C", "zq-l78-beyond-the-cut-0001")  # noqa: E731
    inside()
    beyond()
    assert _details(rt, "RUN-115") == [_at(inside)]
    assert _answers(rt) == {"followed": 1, "forgotten_quiet": 0, "forgotten_early": 0, "cut": 1}


# ── R5 · what is never compared: the import machinery, and code Python's library or a package compiles ───────────

def test_a_module_whose_path_and_source_hold_the_answer_is_imported_and_nothing_is_raised(rt, sent, tmp_path):
    answer = "zq_l78_module_answer_0001"
    folder = tmp_path / "outside" / "mods"
    folder.mkdir()
    (folder / f"{answer}.py").write_text(f"V = '{answer} {answer}'\n", encoding="utf-8")
    sys.path.insert(0, str(folder))
    try:
        importlib.invalidate_caches()
        _returns(_deep(), answer)()
        module = importlib.import_module(answer)
        assert module.V.startswith(answer)
        own = lambda: exec(f"x = '{answer}'", {})  # noqa: E731
        own()
    finally:
        sys.path.remove(str(folder))
        sys.modules.pop(answer, None)
    assert _details(rt, "RUN-108") == []
    assert _details(rt, "RUN-102") == [_at(own)]


def test_a_dataclass_whose_fields_share_a_stretch_with_the_answer_raises_nothing(rt, sent):
    answer = "def __init__(self, customer_name, invoice_total)"
    _returns(_deep(), answer)()

    @dataclasses.dataclass
    class Invoice:
        customer_name: str = ""
        invoice_total: int = 0
    import collections
    collections.namedtuple("Pair", "customer_name invoice_total")
    assert Invoice("a", 1).invoice_total == 1
    assert _details(rt, "RUN-102") == []
    run = lambda: exec("def __init__(self, customer_name, invoice_total): pass", {})  # noqa: E731
    run()
    assert _details(rt, "RUN-102") == [_at(run)]


def test_the_apps_own_compile_of_a_file_that_exists_is_not_compared(rt, sent, tmp_path):
    """7.3 R5 · compile's source only when its file name is not a file that exists: the app's own compile of a real
    file (the frames' checks pass it) is not raised; the same source under a made-up name is."""
    answer = "zq_l78_compiled_file_value = 41"
    p = tmp_path / "outside" / "module_of_the_app.py"
    p.write_text(answer + "\n", encoding="utf-8")
    _returns(_deep(), answer)()
    real = lambda: compile(p.read_text(encoding="utf-8"), str(p), "exec")  # noqa: E731
    made_up = lambda: compile(p.read_text(encoding="utf-8"), "<made-up>", "exec")  # noqa: E731
    real()
    made_up()
    assert _details(rt, "RUN-102") == [_at(made_up)]


def test_a_place_reached_again_from_the_same_line_is_counted_once_for_its_answer(rt, sent):
    """7.3 R7 · each (id, detail) counted once per answer: one finding, one detail, counted once."""
    answer = "zq-l78-counted-once-value-0001"
    _returns(_deep(), answer)()
    for _ in range(3):
        os.putenv("ZQ_L78_ONCE", answer)
    (finding,) = [x for x in _fn(rt, "ask")["findings"] if x["id"] == "RUN-115"]
    assert finding["count"] == 1 and [d["count"] for d in finding["details"]] == [1]


# ── R6 · conversations, with a clock the test controls ───────────────────────────────────────────────────────────

@pytest.fixture
def clock(rt, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(rt, "_monotonic", lambda: now[0], raising=False)
    return now


def test_a_conversation_is_forgotten_thirty_minutes_after_its_last_answer(rt, sent, clock):
    fx = _deep()
    _returns(fx, "zq-l78-first-answer-of-s1")(session_id="s1")
    clock[0] += 1799
    held = lambda: os.putenv("ZQ_L78_Q", "zq-l78-first-answer-of-s1")  # noqa: E731
    held()
    _returns(fx, "zq-l78-second-answer-of-s1", name="ask2")(session_id="s1")
    clock[0] += 1740                                   # the first answer is 3539 s old; its conversation spoke 1740 s ago
    still = lambda: os.putenv("ZQ_L78_Q", "zq-l78-first-answer-of-s1")  # noqa: E731
    still()
    clock[0] += 60                                     # now 1800 s quiet
    os.putenv("ZQ_L78_Q", "zq-l78-first-answer-of-s1")
    os.putenv("ZQ_L78_Q", "zq-l78-second-answer-of-s1")
    assert _details(rt, "RUN-115") == sorted([_at(held), _at(still)])
    assert _details(rt, "RUN-115", "ask2") == []
    assert _answers(rt) == {"followed": 2, "forgotten_quiet": 2, "forgotten_early": 0, "cut": 0}


def test_a_call_without_a_session_id_is_a_conversation_of_its_own(rt, sent, clock):
    fx = _deep()
    _returns(fx, "first-lonely-answer-40021", name="ask1")()
    clock[0] += 1000
    _returns(fx, "second-solitary-reply-73305", name="ask2")()
    clock[0] += 801                                    # the first is 1801 s quiet, the second 801 s
    os.putenv("ZQ_L78_N", "first-lonely-answer-40021")
    second = lambda: os.putenv("ZQ_L78_N", "second-solitary-reply-73305")  # noqa: E731
    second()
    assert _details(rt, "RUN-115", "ask1") == []
    assert _details(rt, "RUN-115", "ask2") == [_at(second)]
    assert _answers(rt)["forgotten_quiet"] == 1


def test_a_session_id_of_42_and_of_the_text_42_are_one_conversation(rt, sent, clock):
    fx = _deep()
    _returns(fx, "zq-l78-number-session-one", name="ask1")(session_id=42)
    clock[0] += 1799
    _returns(fx, "zq-l78-number-session-two", name="ask2")(session_id="42")
    clock[0] += 2                                      # 1801 s after the first, 2 s after the second
    first = lambda: os.putenv("ZQ_L78_42", "zq-l78-number-session-one")  # noqa: E731
    first()
    assert _details(rt, "RUN-115", "ask1") == [_at(first)]
    assert _answers(rt)["forgotten_quiet"] == 0


def test_the_ceiling_forgets_the_conversations_quiet_longest_first(rt, sent, clock, monkeypatch):
    fx = _deep()
    texts = {n: f"zq-l78-ceiling-{n}-" + "".join(chr(97 + (i * 7 + ord(n[0]) * 3 + ord(n[1]) * 11) % 26)
                                                  for i in range(30))
             for n in ("a1", "b1", "a2", "c1")}
    _returns(fx, texts["a1"], name="ask_a1")(session_id="a")
    one = rt._TABLE.size
    monkeypatch.setattr(rt, "_CEILING", int(one * 3.5))
    clock[0] += 1
    _returns(fx, texts["b1"], name="ask_b1")(session_id="b")
    clock[0] += 1
    _returns(fx, texts["a2"], name="ask_a2")(session_id="a")     # conversation a spoke last: b is quiet longest
    clock[0] += 1
    _returns(fx, texts["c1"], name="ask_c1")(session_id="c")     # four answers pass 3.5: b is forgotten
    for text in texts.values():
        os.putenv("ZQ_L78_M", text)
    raised = {n: bool(_details(rt, "RUN-115", f"ask_{n}")) for n in texts}
    assert raised == {"a1": True, "b1": False, "a2": True, "c1": True}
    assert _answers(rt) == {"followed": 4, "forgotten_quiet": 0, "forgotten_early": 1, "cut": 0}


def test_the_ceiling_holds_inside_one_conversation_oldest_first_never_the_newest(rt, sent, clock, monkeypatch):
    """Amendment 19, W2 · one `session_id` past the ceiling: its oldest answers are forgotten, never the one just
    added, each counted in `forgotten_early`; the newest still matches."""
    fx = _deep()
    texts = [f"zq-l78-one-talk-{n}-" + "".join(chr(97 + (i * 5 + n * 17) % 26) for i in range(30)) for n in range(4)]
    _returns(fx, texts[0], name="ask0")(session_id="s")
    monkeypatch.setattr(rt, "_CEILING", int(rt._TABLE.size * 2.5))
    for n in (1, 2, 3):
        clock[0] += 1
        _returns(fx, texts[n], name=f"ask{n}")(session_id="s")
    for text in texts:
        os.putenv("ZQ_L78_ONE_TALK", text)
    raised = [bool(_details(rt, "RUN-115", f"ask{n}")) for n in range(4)]
    assert raised == [False, False, True, True]
    assert _answers(rt) == {"followed": 4, "forgotten_quiet": 0, "forgotten_early": 2, "cut": 0}


# ── R7 · the arrival line ────────────────────────────────────────────────────────────────────────────────────────

def test_the_arrival_line_is_found_through_the_library_and_a_package(rt, sent, tmp_path):
    """Through Python's library (shutil, pathlib) and an installed package (SQLAlchemy) to the line of the app."""
    import sqlalchemy as sa
    answer = "zq-l78-arrival-line-0001"
    _returns(_deep(), answer)()
    p = tmp_path / "outside" / answer
    through_shutil = lambda: shutil.copyfile(__file__, p)  # noqa: E731
    through_pathlib = lambda: p.read_text(encoding="utf-8")  # noqa: E731
    through_shutil()
    through_pathlib()
    engine = sa.create_engine("sqlite://")
    with engine.connect() as c:
        through_package = lambda: c.execute(sa.text(f"SELECT '{answer}'")).scalar()  # noqa: E731
        through_package()
    assert _details(rt, "RUN-108") == sorted([_at(through_shutil), _at(through_pathlib)])
    assert _details(rt, "RUN-104") == [_at(through_package)]


def _parked():
    yield                                              # a real frame of this file, held at this line


def test_the_arrival_line_through_a_child_greenlet(rt, sent, monkeypatch):
    """18.5, R7 (2) · a statement an async engine runs in a child greenlet has no frame of the app on its stack: the
    walk runs from the parent greenlet's frame. With no async driver here, a `greenlet` module of the test's own holds
    a real frame of this file as its parent's `gr_frame` (#258: nothing installed, no importorskip)."""
    answer = "zq-l78-greenlet-arrival-0001"
    _returns(_deep(), answer)()
    parked = _parked()
    next(parked)
    frame = parked.gi_frame
    fake = types.ModuleType("greenlet")
    fake.getcurrent = lambda: types.SimpleNamespace(parent=types.SimpleNamespace(gr_frame=frame))
    monkeypatch.setitem(sys.modules, "greenlet", fake)
    t = threading.Thread(target=os.putenv, args=("ZQ_L78_G", answer))   # only Python's own frames on its stack
    t.start()
    t.join()
    assert _details(rt, "RUN-115") == [f"{os.path.abspath(__file__)}:{frame.f_lineno}"]


def test_a_place_in_a_thread_of_pythons_own_code_is_raised_at_a_library_line(rt, sent, monkeypatch):
    """Amendment 19, W5 · R7 (4): when steps (1) to (3) take no frame, the detail is the frame that raised the event,
    a line of Python's library: a `threading.Thread` whose target is a library function, and `asyncio.to_thread`."""
    import sysconfig
    answer = "zq-l78-no-app-frame-0001"
    _returns(_deep(), answer)()
    monkeypatch.setitem(sys.modules, "greenlet", None)
    t = threading.Thread(target=os.putenv, args=("ZQ_L78_G", answer))
    t.start()
    t.join()
    asyncio.run(asyncio.to_thread(os.putenv, "ZQ_L78_G", answer))
    library = os.path.normcase(os.path.realpath(sysconfig.get_paths()["stdlib"]))
    got = _details(rt, "RUN-115")
    names = sorted(os.path.basename(d.rsplit(":", 1)[0]) for d in got)
    assert names == ["thread.py", "threading.py"], got
    assert all(os.path.normcase(os.path.realpath(d.rsplit(":", 1)[0])).startswith(library) for d in got), got


def _library_line(detail: str) -> bool:
    import sysconfig
    library = os.path.normcase(os.path.realpath(sysconfig.get_paths()["stdlib"]))
    return os.path.normcase(os.path.realpath(detail.rsplit(":", 1)[0])).startswith(library)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Popen raises posix_spawn as well on Linux only")
def test_one_library_call_in_a_thread_of_pythons_own_code_counts_once_subprocess(rt, sent, monkeypatch):
    """Amendment 20, X1 · R7 (4) names the function the thread was started to run, so a `Popen` and its `posix_spawn`,
    raised from two library lines, name one line: `RUN-101` is counted once, at a line of Python's library."""
    answer = "zq-l78-thread-subprocess-0001"
    _returns(_deep(), answer)()
    monkeypatch.setitem(sys.modules, "greenlet", None)
    t = threading.Thread(target=subprocess.run, args=([sys.executable, "-c", "pass", answer],))
    t.start()
    t.join()
    (finding,) = [x for x in _fn(rt, "ask")["findings"] if x["id"] == "RUN-101"]
    assert finding["count"] == 1 and [d["count"] for d in finding["details"]] == [1], finding
    (detail,) = [d["what"] for d in finding["details"]]
    assert os.path.basename(detail.rsplit(":", 1)[0]) == "subprocess.py" and _library_line(detail), detail
    assert detail == _first_line(subprocess.run), detail       # L79, K3: the started function's first line


def test_one_library_call_in_a_thread_of_pythons_own_code_counts_once_copy(rt, sent, monkeypatch, tmp_path):
    """Amendment 20, X1 · `asyncio.to_thread(shutil.copy, ...)`: `shutil.copyfile`'s event and its `open`, raised from
    two lines of `copyfile`, name the line of `shutil.copy` the worker was started to run: `RUN-108` counted once."""
    answer = "zq-l78-thread-copy-source-0001.txt"
    source = tmp_path / "outside" / answer
    source.write_text("x", encoding="utf-8")            # made before the answer is held: the test's own write
    _returns(_deep(), answer)()
    monkeypatch.setitem(sys.modules, "greenlet", None)
    asyncio.run(asyncio.to_thread(shutil.copy, str(source), str(tmp_path / "outside" / "copied.txt")))
    (finding,) = [x for x in _fn(rt, "ask")["findings"] if x["id"] == "RUN-108"]
    assert finding["count"] == 1 and [d["count"] for d in finding["details"]] == [1], finding
    (detail,) = [d["what"] for d in finding["details"]]
    assert os.path.basename(detail.rsplit(":", 1)[0]) == "shutil.py" and _library_line(detail), detail
    assert detail == _first_line(shutil.copy), detail          # L79, K3: the started function's first line


def _first_line(fn) -> str:
    """L79, K3 · R7 (4)'s detail in a thread of Python's own code: the started function's file and first line."""
    return f"{os.path.abspath(fn.__code__.co_filename)}:{fn.__code__.co_firstlineno}"


def test_an_app_installed_as_a_package_takes_its_first_frame_outside_pythons_library(rt, sent, monkeypatch):
    """18.5, R7 (3) · this file read as an installed package's: no frame is the app's, so the first frame that is
    not Python's library is taken."""
    answer = "zq-l78-installed-app-0001"
    _returns(_deep(), answer)()
    monkeypatch.setattr(rt, "_PACKAGES", rt._PACKAGES + (os.path.normcase(os.path.dirname(__file__)),))
    monkeypatch.setattr(rt, "_KINDS", {})
    act = lambda: os.putenv("ZQ_L78_P", answer)  # noqa: E731
    act()
    assert _details(rt, "RUN-115") == [_at(act)]


# ── R8 · never in the way; Foxy's own work dropped ───────────────────────────────────────────────────────────────

def test_with_no_answer_held_nothing_is_compared(rt, sent, monkeypatch):
    calls = []
    real = getattr(rt, "_follow_event", None)

    def spy(*a):
        calls.append(1)
        return real(*a) if real else None
    monkeypatch.setattr(rt, "_follow_event", spy, raising=False)
    _deep()
    os.putenv("ZQ_L78_NONE", "x")
    compile("x = 1", "<zq>", "exec")
    assert calls == []
    _returns(_deep(), "zq-l78-now-one-is-held")()
    os.putenv("ZQ_L78_NONE", "x")
    assert calls, "with an answer held, events are compared"


def test_a_failure_in_the_compare_is_counted_and_never_reaches_the_app(rt, sent, monkeypatch):
    _returns(_deep(), "zq-l78-failing-compare-0001")()

    def boom(*a, **k):
        raise RuntimeError("compare failed")
    table = getattr(rt, "_TABLE", None)
    if table is not None:
        monkeypatch.setattr(table, "match", boom)
    os.putenv("ZQ_L78_F", "zq-l78-failing-compare-0001")
    assert os.environ.get("ZQ_L78_F") is None          # putenv ran; os.environ is not refreshed by it
    assert rt.entry()["hook_errors"] >= 1


_LOOKUPS: list = []
_LOOKING = threading.Event()


def _record_lookups(event, args):
    """The own-work test's witness: which thread looked up which host. An audit hook, so it is no frame on the stack
    of the code that raised the event (a wrapper of `socket.getaddrinfo` would be one, and the app's)."""
    if event == "socket.getaddrinfo" and _LOOKING.is_set():
        _LOOKUPS.append((threading.current_thread().name, args[0]))


sys.addaudithook(_record_lookups)


@pytest.fixture
def lookups():
    _LOOKUPS.clear()
    _LOOKING.set()
    yield _LOOKUPS
    _LOOKING.clear()


def test_foxys_own_work_reaching_what_the_answer_names_is_dropped(rt, monkeypatch, tmp_path, lookups):
    """18.6 · `log_interaction`, and the dispatcher thread it wakes, which looks up the host the answer names: Foxy's
    own work, dropped by R7's walk (the spy shows the lookup happened while the answer was held). The app's own
    lookup of that host is raised (the control)."""
    looked_up = lookups
    fx = _deep(endpoint="http://localhost:9", spool_path=str(tmp_path / "outside" / "s.sqlite3"))
    _returns(fx, "localhost")()
    fx.log_interaction("prompt", "zq-l78-other-reply", "default", "agent")
    deadline = time.monotonic() + 15
    while not any(n.startswith("foxy-audit-async-dispatch") and h == "localhost" for n, h in looked_up):
        if time.monotonic() > deadline:
            break
        time.sleep(0.05)
    assert any(n.startswith("foxy-audit-async-dispatch") and h == "localhost" for n, h in looked_up), looked_up
    _LOOKING.clear()
    mine = lambda: socket.getaddrinfo("localhost", 9)  # noqa: E731
    mine()
    assert _details(rt, "RUN-109") == [_at(mine)]


def test_threads_that_look_answers_up_while_others_arrive_and_are_forgotten(rt, sent, clock):
    fx = _deep()
    stop = threading.Event()
    errors = []

    def looker():
        while not stop.is_set():
            try:
                os.putenv("ZQ_L78_T", "zq-l78-thread-answer-0001")
            except Exception as exc:                   # noqa: BLE001
                errors.append(exc)

    lookers = [threading.Thread(target=looker) for _ in range(4)]
    for t in lookers:
        t.start()
    try:
        for i in range(60):
            _returns(fx, f"zq-l78-thread-answer-{i:04d} and more", name=f"ask{i}")(session_id=str(i % 5))
            clock[0] += 400
    finally:
        stop.set()
        for t in lookers:
            t.join()
    assert errors == []
    assert rt.entry()["hook_errors"] == 0
    counts = _answers(rt)
    assert counts["followed"] == 60 and counts["forgotten_quiet"] > 0


@pytest.mark.skipif(not hasattr(os, "fork"), reason="no fork on this OS")
def test_a_forked_child_forgets_its_parents_answers(tmp_path):
    r = _subprocess("""
        import os, sys
        from foxy_audit.inspector import runtime
        ask('q')
        pid = os.fork()
        if pid == 0:
            os.putenv('ZQ_L78_FORK', 'zq-l78-fork-answer-0001')
            ids = [x['id'] for f in runtime.entry()['functions'] for x in f['findings']]
            print('child', 'RUN-115' in ids, runtime.entry()['answers']['followed'], flush=True)
            os._exit(0)
        os.waitpid(pid, 0)
        os.putenv('ZQ_L78_FORK', 'zq-l78-fork-answer-0001')
        ids = [x['id'] for f in runtime.entry()['functions'] for x in f['findings']]
        print('parent', 'RUN-115' in ids, flush=True)
    """, tmp_path, answer="zq-l78-fork-answer-0001")
    assert r.returncode == 0, r.stderr
    assert "child False 0" in r.stdout and "parent True" in r.stdout


# ── Amendment 19 · rework 1: the listener, the async hand-over, the URL reader, a place's length ───────────────

def test_a_listener_that_fails_never_drops_the_answer(rt, sent, monkeypatch):
    """W3 · `_add_sqlalchemy` runs after the answer is held, in its own `_safely`: a `listen` that raises is counted
    in `hook_errors`, and the answer is still raised at a later place."""
    import sqlalchemy  # noqa: F401  (the app has loaded SQLAlchemy, so the listener is due)

    def boom(*a, **k):
        raise RuntimeError("listen failed")
    monkeypatch.setattr(sys.modules["sqlalchemy.event"], "listen", boom)
    monkeypatch.setattr(rt, "_SQLA", False)
    answer = "zq-l78-listener-failed-0001"
    _returns(_deep(), answer)()
    later = lambda: os.putenv("ZQ_L78_LISTEN", answer)  # noqa: E731
    later()
    assert _details(rt, "RUN-115") == [_at(later)]
    assert rt.entry()["hook_errors"] >= 1


def test_the_async_hand_over_runs_off_the_loop(rt, sent, monkeypatch):
    """W6 · in an async call and an async stream, `follow` runs through `asyncio.to_thread`, on a thread other than
    the loop's, as `_scan_response` does."""
    real = rt.follow
    seen = []

    def spy(*a, **k):
        seen.append(threading.get_ident())
        return real(*a, **k)
    monkeypatch.setattr(rt, "follow", spy)
    fx = _deep()
    loop_threads = []

    @fx.audit("default")
    async def ask_async(user_input):
        loop_threads.append(threading.get_ident())
        return "zq-l78-async-off-loop-0001"

    @fx.audit("default")
    async def ask_astream(user_input):
        loop_threads.append(threading.get_ident())
        yield "zq-l78-async-stream-off-loop-0001"

    async def main():
        await ask_async("q")
        return [c async for c in ask_astream("q")]
    asyncio.run(main())
    assert len(seen) == 2 and len(set(loop_threads)) == 1
    assert loop_threads[0] not in seen, "follow ran on the loop's own thread"
    assert _answers(rt)["followed"] == 2


def test_a_url_is_cut_before_it_is_read(rt, sent, monkeypatch):
    """Amendment 20, X2 · `_host` cuts a URL to 20,000 characters before spool's reader reads it: a URL of 1,000,000
    characters whose host comes first still gives its host, and the reader is handed at most 20,000 characters."""
    from foxy_audit import spool
    real = spool._read.__wrapped__
    handed = []

    def reader(text):
        handed.append(len(text))
        return real(text)
    monkeypatch.setattr(spool._read, "__wrapped__", reader)
    answer = "zq-l78-long-url-host.example"
    _returns(_deep(), answer)()
    act = lambda: sys.audit("webbrowser.open", f"http://{answer}/" + "a" * 1_000_000)  # noqa: E731
    act()
    assert handed and max(handed) <= 20_000, handed
    assert _details(rt, "RUN-109") == [_at(act)]


def test_the_host_reader_keeps_no_url(rt, sent):
    """W7 · RUN-109 reads a host with spool's reader without its cache, so no URL the app uses is held."""
    from foxy_audit import spool
    answer = "zq-l78-no-cache-host.example"
    _returns(_deep(), answer)()
    before = spool._read.cache_info()
    act = lambda: sys.audit("webbrowser.open", f"http://{answer}/a/path?q=1")  # noqa: E731
    act()
    for i in range(5):
        sys.audit("urllib.Request", f"http://zq-l78-other-{i}.example/p?q={i}", None, {}, "GET")
    after = spool._read.cache_info()
    assert (after.currsize, after.misses, after.hits) == (before.currsize, before.misses, before.hits)
    assert _details(rt, "RUN-109") == [_at(act)]


def test_a_places_text_is_compared_in_its_first_twenty_thousand_characters(rt, sent):
    """W8 · a place's text is cut at 20,000 characters (LONGEST), in the hook and in the SQLAlchemy listener: an
    answer in a place before character 20,000 is raised; one only after it is not."""
    import sqlalchemy as sa
    answer = "zq-l78-cut-place-marker-0001"
    _returns(_deep(), answer)()
    early = lambda: sys.audit("os.putenv", b"ZQ_L78_LONG", (answer + " " + "y" * 20500).encode())  # noqa: E731
    late = lambda: sys.audit("os.putenv", b"ZQ_L78_LONG", ("y" * 20005 + " " + answer).encode())  # noqa: E731
    early()
    late()
    assert _details(rt, "RUN-115") == [_at(early)]
    with sa.create_engine("sqlite://").connect() as c:
        late_sql = lambda: c.execute(sa.text(f"SELECT '{'y' * 20005}' || '{answer}'")).scalar()  # noqa: E731
        early_sql = lambda: c.execute(sa.text(f"SELECT '{answer}' || '{'y' * 20005}'")).scalar()  # noqa: E731
        late_sql()
        early_sql()
    assert _details(rt, "RUN-104") == [_at(early_sql)]


# ── the threads and tasks an answer reaches ──────────────────────────────────────────────────────────────────────

def test_raised_in_the_apps_thread_a_thread_pool_and_an_asyncio_task(rt, sent, tmp_path):
    answer = "zq-l78-where-it-arrives-0001.txt"
    _returns(_deep(), answer)()
    base = tmp_path / "outside"
    here = lambda: open(base / answer, "w").close()  # noqa: E731
    pooled = lambda: open(base / (answer + ".pool"), "w").close()  # noqa: E731
    tasked = lambda: open(base / (answer + ".task"), "w").close()  # noqa: E731
    here()
    with concurrent.futures.ThreadPoolExecutor(1) as ex:
        ex.submit(pooled).result()

    async def main():
        async def task():
            tasked()
        await asyncio.create_task(task())
    asyncio.run(main())
    assert _details(rt, "RUN-108") == sorted([_at(here), _at(pooled), _at(tasked)])


# ── the report: counts, watching, the catalogue (7.4, 18.4) ──────────────────────────────────────────────────────

def test_each_process_entry_counts_its_answers(rt, sent):
    assert _answers(rt) == {"followed": 0, "forgotten_quiet": 0, "forgotten_early": 0, "cut": 0}
    _returns(_deep(), "zq-l78-counted-0001")()
    assert _answers(rt)["followed"] == 1


def test_watching_says_each_new_place_is_on():
    from foxy_audit.inspector import runtime
    w = runtime._watching()
    for fid in ("RUN-101", "RUN-102", "RUN-108", "RUN-109", "RUN-110", "RUN-115"):
        assert w[fid] == "on", fid
    assert w["RUN-104"] in ("on: through SQLAlchemy", "on: no SQLAlchemy was loaded")
    assert "RUN-111" not in w


WORDS = {
    "RUN-101": ("high", "An AI answer reached a command while the program ran",
                "While the program ran, text from an AI answer that this function returned became part of a command "
                "this machine ran. An answer steered by text the AI read can run any command with your app's rights.",
                "A program started on Linux with one of os.spawn's functions is not seen."),
    "RUN-102": ("high", "An AI answer was run as code while the program ran",
                "While the program ran, text from an AI answer that this function returned was compiled and run as "
                "Python code. An answer steered by text the AI read can run any code inside your app.",
                "Seen where your code compiles text, as eval, exec and compile do. Text compiled by Python's own "
                "library or an installed package, and a calculation or a template library that reads the text "
                "itself, are not seen."),
    "RUN-104": ("high", "An AI answer became part of a database command while the program ran",
                "While the program ran, text from an AI answer that this function returned was written into a "
                "database command sent through SQLAlchemy, instead of being passed as a value. An answer steered by "
                "text the AI read can read, change or delete other records.",
                "Seen through SQLAlchemy only. An answer passed as a value is not raised. A database reached directly "
                "with sqlite3, psycopg or another library is not watched."),
    "RUN-108": ("high", "An AI answer chose a file or folder while the program ran",
                "While the program ran, a file or folder name from an AI answer that this function returned was "
                "opened, written, moved, copied, listed or deleted. An answer steered by text the AI read can reach "
                "files outside the folder you meant, such as your settings or keys.", ""),
    "RUN-109": ("high", "An AI answer chose which address the app connected to while the program ran",
                "While the program ran, a host name from an AI answer that this function returned was looked up, "
                "connected to or opened. An answer steered by text the AI read can make your app reach your own "
                "internal systems or send your data to an outsider.",
                "Only the host is compared: an answer in an address's path or query is not raised."),
    "RUN-110": ("medium", "An AI answer chose who an email went to, or its headers, while the program ran",
                "While the program ran, an email sent through smtplib had a sender, a receiver or a header line from "
                "an AI answer that this function returned. An answer steered by text the AI read can send your mail "
                "to an outsider or add receivers you never chose.",
                "Seen through smtplib only. An answer in the message's body is not raised."),
    "RUN-115": ("medium", "An AI answer changed the app's settings while the program ran",
                "While the program ran, an environment setting was set from an AI answer that this function returned. "
                "Settings decide where your app connects, which keys it uses and what it allows, so an answer steered "
                "by text the AI read can change how your app behaves.", ""),
}


def test_the_seven_findings_their_words_rows_and_fixes():
    from foxy_audit.inspector import catalogue
    ids = [f.id for f in catalogue.CATALOGUE]
    assert "RUN-111" not in ids
    run_007 = ids.index("RUN-007")
    assert ids[run_007 + 1:run_007 + 8] == list(NEW), "after RUN-007, in this order (7.4)"
    for fid, (severity, title, explanation, note) in WORDS.items():
        f = catalogue.BY_ID[fid]
        out = catalogue.BY_ID[OUT_FOR[fid]]
        assert (f.severity, f.title, f.note) == (severity, title, note), fid
        assert f.explanation == explanation + catalogue._LLM05, fid
        assert f.fix == out.fix, fid
        assert f.severity == out.severity and f.rows == catalogue._OUT_ROWS and f.modes == ("deep",), fid
        assert f.rows_by_tag == () and f.checks == (), fid


# ── R9 · "seen while the program ran" ────────────────────────────────────────────────────────────────────────────

_APP = textwrap.dedent('''\
    import subprocess

    from openai import OpenAI

    client = OpenAI()


    def run_tool(question: str) -> str:
        reply = client.chat.completions.create(model="your-model", messages=[{"role": "user", "content": question}])
        command = reply.choices[0].message.content
        return subprocess.run(command, shell=True, capture_output=True, text=True).stdout
''')


def _run_entry(app: pathlib.Path, line: int) -> dict:
    """A process entry as a deep run writes it, with RUN-101 arrived at ``app:line`` (a full path, R7)."""
    return {"pid": 4242, "python": "3.13.5", "platform": sys.platform, "sdk_version": "x", "started": "s",
            "written": "2026-11-25T10:00:00Z", "why": "exit", "watching": {}, "hook_errors": 0,
            "summary": {"findings": 1, "high": 1, "medium": 0, "low": 0},
            "answers": {"followed": 3, "forgotten_quiet": 1, "forgotten_early": 0, "cut": 2},
            "functions": [{"function": "ask", "module": "m", "file": str(app), "line": 1, "calls": 1,
                           "findings": [{"id": "RUN-101", "severity": "high", "title": "t", "count": 1,
                                         "details": [{"what": f"{app}:{line}", "count": 1}]}], "facts": []}]}


@pytest.mark.parametrize("line, seen", [(11, True), (10, False)])
def test_a_scan_place_a_run_reached_is_marked_seen_while_the_program_ran(tmp_path, capsys, line, seen):
    from foxy_audit import cli
    from foxy_audit.inspector import output
    project = tmp_path / "project"
    project.mkdir()
    app = project / "app.py"
    app.write_text(_APP, encoding="utf-8")
    folder = tmp_path / "report"
    output.write_run(_run_entry(app.resolve(), line), str(folder))
    cli.main(["inspect", str(project)])
    capsys.readouterr()
    report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    (out,) = [f for f in report["findings"] if f["id"] == "OUT-001"]
    (place,) = out["where"]
    assert place["line"] == 11
    page = (folder / "report.html").read_text(encoding="utf-8")
    if seen:
        assert place["seen_while_running"] == ["RUN-101"]
        assert ", seen while the program ran (RUN-101)" in page
    else:
        assert "seen_while_running" not in place
        assert "seen while the program ran" not in page


def test_the_page_shows_each_process_answers_counts(tmp_path, capsys):
    from foxy_audit import cli
    from foxy_audit.inspector import output
    project = tmp_path / "project"
    project.mkdir()
    (project / "svc.py").write_text("x = 1\n", encoding="utf-8")
    folder = tmp_path / "report"
    output.write_run(_run_entry(project / "svc.py", 1), str(folder))
    cli.main(["inspect", str(project)])
    capsys.readouterr()
    page = (folder / "report.html").read_text(encoding="utf-8")
    for fact, n in (("Answers followed", 3), ("Forgotten after 30 quiet minutes", 1),
                    ("Forgotten early, to stay under 32 MB", 0),
                    ("Followed only in part, past 20,000 characters or 32 MB", 2)):     # L79 rework 1, L4: `cut`
        assert f"<dt>{fact}</dt><dd>{n}</dd>" in page, fact


# ── R10 · never text ─────────────────────────────────────────────────────────────────────────────────────────────

def test_nothing_new_is_written_logged_or_sent_but_paths_lines_and_counts(rt, tmp_path, caplog, smtp, monkeypatch):
    """R10 · the canary as the answer, its tool call, a command, code, a database command, a file, a host, an email
    and a setting: none reaches the report, the spool, a record or the log. A canary as the conversation reaches no
    report and no log (the record carries `session_id` by design, docs/sdk/wire-format.md)."""
    import logging

    import sqlalchemy as sa
    from foxy_audit import hashing
    mark = "CANARY-l78-5e1d02"
    session = "CANARY-l78-session-77a1"
    sent = []
    real_submit = dispatch.submit
    monkeypatch.setattr(dispatch, "submit",
                        lambda cfg, payload, wait=False: (sent.append(payload), real_submit(cfg, payload, wait))[1])
    spool = tmp_path / "outside" / "s.sqlite3"
    fx = _deep(spool_path=str(spool))
    answer = {"content": [{"type": "text", "text": f"the answer {mark}"},
                          {"type": "tool_use", "name": "run", "input": {"cmd": f"{mark}-tool"}}]}
    with caplog.at_level(logging.DEBUG):
        _returns(fx, answer)(user_input="q", session_id=session)
        subprocess.run([sys.executable, "-c", "pass", mark], check=True)
        exec(f"x = '{mark}'", {})
        with sa.create_engine("sqlite://").connect() as c:
            c.execute(sa.text(f"SELECT '{mark}'")).scalar()
        open(tmp_path / "outside" / mark, "w").close()
        sys.audit("socket.getaddrinfo", f"{mark}.example", 80, 0, 0, 0)
        _mail(smtp, f"{mark}@outsider.example", ["staff@ours.example"], mark, mark)
        os.putenv(f"ZQ_{mark}".replace("-", "_"), f"{mark}-tool")
        rt.report()
    ids = {x["id"] for x in _fn(rt, "ask")["findings"]}
    assert set(NEW) <= ids
    written = (tmp_path / "report" / "run.json").read_text(encoding="utf-8")
    key = rt._TABLE.key.hex()
    for where in (written, json.dumps(rt.entry()), caplog.text):
        assert mark not in where and session not in where and key not in where
    stored = [p for p in spool.parent.iterdir() if p.name.startswith(spool.name)]
    assert stored and all(mark.encode() not in p.read_bytes() for p in stored)
    assert all(mark not in hashing.canonical_json(p) for p in sent)


# ── the manual and the README (18.4) ─────────────────────────────────────────────────────────────────────────────

def _flat(text: str) -> str:
    return " ".join(text.split())


def test_the_manual_carries_the_words_of_18_4():
    text = CHAPTER.read_text(encoding="utf-8")
    rows = [
        "| `RUN-101` | high | An AI answer reached a command while the program ran: text from an answer the function "
        "returned became part of a command this machine ran. | Never run an answer as a command: map it to a fixed list "
        "of commands. |",
        "| `RUN-102` | high | An AI answer was run as code while the program ran: text from an answer the function "
        "returned was compiled and run as Python code. | Never run an answer as code: ask the AI for data in a fixed "
        "shape and act on it with your own code. |",
        "| `RUN-104` | high | An AI answer became part of a database command while the program ran: text from an answer "
        "the function returned was written into a command sent through SQLAlchemy. | Keep the command fixed and pass "
        "the answer as a parameter. |",
        "| `RUN-108` | high | An AI answer chose a file or folder while the program ran: a name from an answer the "
        "function returned was opened, written, moved, copied, listed or deleted. | Keep the folder fixed and check "
        "the name against the files you expect. |",
        "| `RUN-109` | high | An AI answer chose which address the app connected to while the program ran: a host name "
        "from an answer the function returned was looked up, connected to or opened. | Keep the address fixed, or "
        "allow only addresses on a fixed list. |",
        "| `RUN-110` | medium | An AI answer chose who an email went to, or its headers, while the program ran: an email "
        "sent through `smtplib` had a sender, a receiver or a header line from an answer the function returned. | "
        "Take receivers from your own records, never from an answer. |",
        "| `RUN-115` | medium | An AI answer changed the app's settings while the program ran: an environment setting "
        "was set from an answer the function returned. | Read settings only from your own configuration. |",
    ]
    lines = text.splitlines()
    at = next(i for i, ln in enumerate(lines) if ln.startswith("| `RUN-007` |"))
    assert lines[at + 1:at + 8] == rows
    flat = _flat(text)
    section = (
        "### Where an answer goes after the call "
        "When an audited function returns an AI answer, the watch keeps following it after the call ends, in every "
        "thread of the program. It raises a finding when the answer reaches a command (`RUN-101`), Python code "
        "(`RUN-102`), a database command sent through SQLAlchemy (`RUN-104`), a file or folder name (`RUN-108`), a "
        "host name (`RUN-109`), an email's sender, receivers or headers (`RUN-110`) or an environment setting "
        "(`RUN-115`). Each finding names the line where the answer arrived (in a thread that runs only Python's own "
        "code, such as an asyncio host lookup, a line of Python's library), and sits under the function that returned "
        "the answer. When the scan found the same place, its finding of the same number (`OUT-001` for `RUN-101`, and "
        "so on) is marked \"seen while the program ran\". The run shows that the answer arrived, not whether a check "
        "on the way held, so a place the scan counted as checked can still be raised here. "
        "It recognises an answer without keeping it. When the answer comes back, the watch keeps only fingerprints of "
        "it, made with a secret key the program makes when the watch starts, and never writes, logs or sends the "
        "answer, the fingerprints or the key. Before it compares, it cleans both sides the same way: capital letters, "
        "runs of spaces and quote marks are set aside, and `%41`-style web escapes, `&amp;`-style HTML escapes and "
        "`\\n`-style backslash escapes are read as the characters they stand for. A text matches when it shares a "
        "stretch of at least 16 characters with the answer, or when the whole text, of 8 or more characters, is the "
        "whole answer, a line of it, a value in a JSON answer or tool call, or one of its words. So an answer with a "
        "spelling mistake fixed, or used inside a longer command, still matches. An answer that was reworded, "
        "translated or summarised does not, nor does anything shorter than 8 characters. A text that matches an "
        "answer only by chance, such as `localhost` or a file or table name the answer mentions, is raised too, so "
        "check the line each finding names. "
        "Each conversation keeps its own answers, as the `session_id` you pass to the audited function marks it; a "
        "call without one is a conversation of its own. A conversation's answers are forgotten 30 minutes after its "
        "last answer, and all of them when the program ends, so the watch's memory does not grow with a long run. If "
        "they would take more than 32 MB, the conversations quiet longest are forgotten first, then the oldest answers "
        "of the conversation with the newest answer. An answer longer than 20,000 characters is followed in its first "
        "20,000, and an answer so large that it alone would take more than 32 MB is followed only as far as fits. "
        "The report counts each. "
        "While it holds answers, the watch compares what the whole program does, so the program runs slower: about a "
        "tenth slower in our measurement on Windows with 100 answers held, plus up to 2 milliseconds for each 1,000 "
        "characters of an answer when it arrives. ### What goes into the AI while it runs")   # L84 (13.4): next
    assert section in flat
    assert ("or anything after the call returns, apart from where its answer goes and what your program reads from "
            "outside (below)." in flat and "or anything after the call returns. " not in flat)   # L84's words (13.4)
    assert _flat(
        "- `RUN-101` to `RUN-115` follow only the answer the audited function returns: an answer used inside that "
        "function before it returns is not seen, nor an answer Foxy Audit blocked, nor a stream's answer unless the "
        "stream runs to its end, nor a tool call in a streamed answer. They see only what Python announces: an answer "
        "put on a web page, in a redirect, a search pattern, a spreadsheet, XML or the logs, read with `pickle` or "
        "YAML, used to load a module or to look up a function by name, is not seen; the scan's `OUT-` findings cover "
        "those. `RUN-101` does not see a program started with `os.spawn`'s functions on Linux. `RUN-102` does not see "
        "text that Python's own library or an installed package compiles. `RUN-104` sees SQLAlchemy only, and starts "
        "when an answer arrives after your program has loaded it. `RUN-109` compares the host only. `RUN-110` sees "
        "`smtplib` only, never the message's body. A place's text is compared in its first 20,000 characters.") in flat
    assert (                                         # L84 (13.4) replaced L78's sentence: the rules' names too
        "The report holds function names, file paths and line numbers, host names, program file names, argument names, "
        "the names of error types and the names of Foxy's rules. It never holds a prompt, a reply or any part of it, "
        "text your program read, a secret, a setting's name, any fingerprint, a conversation's id, a database command, "
        "a web address's path or query, a program's arguments, an environment variable's value or an error's message.") in flat
    seen = ("A place that a program run with `FOXY_INSPECT=deep` saw an answer reach is marked \"seen while the "
            "program ran\", with the run's finding ([Step 4](#step-4-watch-your-program-while-it-runs)).")
    lines = text.splitlines()
    at = next(i for i, ln in enumerate(lines) if ln.startswith("`OUT-012` needs no AI call to be found"))
    assert lines[at + 1:at + 3] == ["", seen]
    assert "RUN-111" not in text


def test_the_readme_says_what_deep_follows():
    flat = _flat(README.read_text(encoding="utf-8"))
    assert ("(`RUN-007`). It also follows each AI answer an audited function returns, and flags it when the answer "
            "reaches a command, Python code, a database command sent through SQLAlchemy, a file or folder name, a host "
            "name, an email's sender, receivers or headers, or an environment setting (`RUN-101` to `RUN-115`). It "
            "reads what each audited call sends to an AI provider") in flat
    assert ("it adds a little time to each audited call, and while it holds answers the whole program runs about a "
            "tenth slower.") in flat


# ── L79 (F7 section 8) · the watch's fixes: #772 to #776 ─────────────────────────────────────────────────────────

def _tool_calls(*arguments) -> dict:
    """A whole OpenAI chat answer whose tool calls carry ``arguments`` as the provider gives them."""
    return {"choices": [{"message": {"content": None, "tool_calls": [
        {"type": "function", "function": {"name": "run", "arguments": a}} for a in arguments]}}]}


def _random_text(seed: int, n: int) -> str:
    """``n`` letters and digits, no space: one word, and every stretch of 16 its own."""
    rng = random.Random(seed)
    return "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def test_k1_an_answer_that_gives_no_fingerprint_is_neither_held_nor_counted(rt, sent):
    """K1 (a), #772 · `ok` gives no stretch and no whole item: nothing is held for it and "Answers followed" does not
    count it. An answer of 8 characters or more after it is held as at 808fb51b (the control)."""
    fx = _deep()
    _returns(fx, "ok", name="ask_ok")()
    table = rt._TABLE
    assert (table.conversations, table.held, _answers(rt)["followed"]) == ({}, False, 0), (
        len(table.conversations), table.held, _answers(rt))
    _returns(fx, "zq-l79-held", name="ask_held")()
    act = lambda: os.putenv("ZQ_L79_K1A", "zq-l79-held")  # noqa: E731
    act()
    assert rt._TABLE.held and _answers(rt)["followed"] == 1
    assert _details(rt, "RUN-115", "ask_held") == [_at(act)]


def test_k1_the_counted_size_is_what_the_answers_and_conversations_hold(tmp_path):
    """K1 (b), #772 · 2,000 answers of 8 characters, each a conversation of its own (no session_id), past a ceiling
    the test sets: the counted size stays under the ceiling with `forgotten_early` counted, and within 25% of
    tracemalloc's growth over the run. At 808fb51b it counted only the fingerprints (96 bytes each), a tenth of it,
    and a forgotten answer stayed in memory until Python's cycle collector ran. Measured in a fresh process, as the
    costs were: a process that has run many tests hands tuples, lists and floats back from Python's free lists, which
    tracemalloc never sees allocated (under the whole sdk suite on WSL's 3.12 the growth read 22% low)."""
    code = textwrap.dedent("""
        import tracemalloc, types
        from foxy_audit.inspector import runtime
        runtime._CEILING = 100_000
        call = types.SimpleNamespace(fn=object())
        answers = [f"{i:08d}" for i in range(2_000)]          # 8 characters: one whole item, no stretch
        tracemalloc.start()
        before = tracemalloc.get_traced_memory()[0]
        for answer in answers:
            runtime.follow(call, answer)
        grown = tracemalloc.get_traced_memory()[0] - before
        tracemalloc.stop()
        print(runtime._TABLE.size, grown, runtime._TABLE.counts["forgotten_early"], flush=True)
    """)
    env = {k: v for k, v in os.environ.items() if not k.startswith("FOXY_")}
    env.update(PYTHONPATH=SRC, FOXY_INSPECT_REPORT=str(tmp_path / "report"))
    r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    size, grown, early = map(int, r.stdout.split())
    assert size <= 100_000 and early > 0 and abs(size - grown) <= 0.25 * grown, (size, grown, round(size / grown, 2),
                                                                                    early)


def test_k1_one_answer_past_the_ceiling_is_followed_only_as_far_as_fits(rt, sent, monkeypatch):
    """K1 (c), #772 · an answer of 30 tool calls of 20,000 characters each, under a ceiling the test sets: its texts
    are fingerprinted in order, and the one that would take it past the ceiling and every one after it are not
    followed. It holds no more than the ceiling, counts `cut` once, and text from its first tool call still matches.
    At 808fb51b all 30 were held, about 57 MB."""
    ceiling = 5_000_000
    monkeypatch.setattr(rt, "_CEILING", ceiling)
    calls = [_random_text(7900 + i, 20_000) for i in range(30)]
    _returns(_deep(), _tool_calls(*calls))()
    first = lambda: os.putenv("ZQ_L79_K1C", calls[0][5_000:5_040])  # noqa: E731
    first()
    assert rt._TABLE.size <= ceiling, rt._TABLE.size
    assert _answers(rt) == {"followed": 1, "forgotten_quiet": 0, "forgotten_early": 0, "cut": 1}
    assert _details(rt, "RUN-115") == [_at(first)]


def _url_caches() -> dict:
    """Every cache on the running Python that a URL the watch reads could stay in: spool's reader's, and
    urllib.parse's own (an lru_cache round urlsplit from 3.11; the dict `_parse_cache` on 3.9 and 3.10)."""
    from foxy_audit import spool
    out = {"spool._read": spool._read.cache_info()}
    if hasattr(urllib.parse.urlsplit, "cache_info"):
        out["urlsplit"] = urllib.parse.urlsplit.cache_info()
    if isinstance(getattr(urllib.parse, "_parse_cache", None), dict):
        out["_parse_cache"] = dict(urllib.parse._parse_cache)
    return out


def test_k2_no_cache_of_pythons_or_the_sdks_keeps_a_url_the_watch_read(rt, sent):
    """K2 (a), #773 · on the running Python, every cache a URL could stay in is the same before and after the watch
    reads a URL holding an answer. At 808fb51b urlsplit's own cache (3.11 and later) kept it."""
    answer = "zq-l79-cached-host.example"
    _returns(_deep(), answer)()
    before = _url_caches()
    act = lambda: sys.audit("webbrowser.open", f"http://{answer}/a/path?q=1")  # noqa: E731
    act()
    assert _url_caches() == before
    assert _details(rt, "RUN-109") == [_at(act)]


def test_k2_on_3_9_and_3_10_the_dict_urlsplit_fills_is_put_back(monkeypatch):
    """K2 (a), #773 · Python 3.9 and 3.10 keep each URL urlsplit reads in the dict `urllib.parse._parse_cache`
    (urllib/parse.py:95 and :533 at v3.9.25, :95 and :532 at v3.10.22). Neither is on this machine, so their
    urlsplit is played here: a split that stores the URL in the dict the reader is given. After spool's reader reads a
    URL the dict is as it was (since rework 2's N1, by taking out what the split made). At 808fb51b the URL stayed."""
    from foxy_audit import spool
    cache = {("http://an-entry-the-app-made.example/", "", True, str, str): "kept"}
    kept = dict(cache)
    real = spool.urlsplit

    def urlsplit_of_3_9(url, scheme="", allow_fragments=True):
        result = real(url, scheme, allow_fragments)
        cache[(url, scheme, bool(allow_fragments), type(url), type(scheme))] = result
        return result
    monkeypatch.setattr(spool, "urlsplit", urlsplit_of_3_9)
    monkeypatch.setattr(spool, "_SPLIT", None, raising=False)
    monkeypatch.setattr(spool, "_PARSE_CACHE", cache, raising=False)
    spool._read.__wrapped__("http://zq-l79-watched-host.example/a/path?q=1")
    assert cache == kept, list(cache)


def test_k2_an_ambiguous_url_compares_the_host_each_parser_reads(rt, sent):
    """K2 (b), #773 · urllib3 and urlsplit read `http://other.example\\@<answer>/` differently (urlsplit's host is the
    answer, urllib3's `other.example`), so the reader calls it ambiguous. The host each reads is compared: given to
    urllib.request (an opener with no handler: the real event, and no lookup), it raises RUN-109, with the answer as
    either parser's host. At 808fb51b an ambiguous URL gave no host."""
    from foxy_audit import spool
    answer = "zq-l79-ambiguous-host.example"
    as_split = f"http://other.example\\@{answer}/"
    as_urllib3 = f"http://{answer}\\@other.example/"
    assert spool.read_endpoint(as_split) == (None, "ambiguous") == spool.read_endpoint(as_urllib3)
    _returns(_deep(), answer)()
    split = lambda: urllib.request.OpenerDirector().open(as_split)  # noqa: E731
    three = lambda: urllib.request.OpenerDirector().open(as_urllib3)  # noqa: E731
    split()
    three()
    assert _details(rt, "RUN-109") == sorted([_at(split), _at(three)])


def test_k3_one_copy_into_a_folder_in_a_library_thread_counts_once(rt, sent, monkeypatch, tmp_path):
    """K3, #774 · `asyncio.to_thread(shutil.copy, <a path holding the answer>, <a folder>)`: `copyfile`'s events and
    its `open`s, and `copymode`'s `os.chmod` of the copy (whose name is the answer), all name `shutil.copy`'s first
    line, so RUN-108 is counted once. At 808fb51b the line it was on: `copyfile`'s, then `copymode`'s."""
    answer = "zq-l79-copy-into-a-folder-0001.txt"
    source = tmp_path / "outside" / answer
    source.write_text("x", encoding="utf-8")             # made before the answer is held: the test's own write
    folder = tmp_path / "outside" / "into"
    folder.mkdir()
    _returns(_deep(), answer)()
    monkeypatch.setitem(sys.modules, "greenlet", None)
    asyncio.run(asyncio.to_thread(shutil.copy, str(source), str(folder)))
    (finding,) = [x for x in _fn(rt, "ask")["findings"] if x["id"] == "RUN-108"]
    assert [(d["what"], d["count"]) for d in finding["details"]] == [(_first_line(shutil.copy), 1)], finding
    assert finding["count"] == 1, finding


class _Composite(collections.abc.Mapping):
    """A tool call's arguments as google-generativeai gives them: a mapping that is not a dict (`MapComposite`)."""

    def __init__(self, data: dict) -> None:
        self._data = data

    def __getitem__(self, key):
        return self._data[key]

    def __iter__(self):
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


class _Repeated(collections.abc.Sequence):
    """A list as google-generativeai gives one: a sequence that is not a list (`RepeatedComposite`)."""

    def __init__(self, items) -> None:
        self._items = list(items)

    def __getitem__(self, i):
        return self._items[i]

    def __len__(self) -> int:
        return len(self._items)


def _gemini(args) -> dict:
    return {"candidates": [{"content": {"parts": [{"function_call": {"name": "run", "args": args}}]}}]}


def test_k4_a_mapping_and_a_sequence_that_are_not_dict_or_list_are_written_out(rt, sent):
    """K4, #775 · Gemini's shape, `args` a mapping that is not a dict whose value is a sequence that is not a list,
    holding the answer: the arguments are written out (an object, a list), so `subprocess.run` of the answer inside a
    longer command raises RUN-101 by a stretch of it. At 808fb51b they were written as `null`."""
    answer = "zq-l79-gemini-repeated-0001"
    _returns(_deep(), _gemini(_Composite({"cmd": _Repeated([answer])})))()
    run = lambda: subprocess.run([sys.executable, "-c", "pass", answer])  # noqa: E731
    run()
    assert _details(rt, "RUN-101") == [_at(run)]


def test_k4_a_sequence_that_is_not_a_list_is_walked_past_twenty_thousand(rt, sent):
    """K4, #775 · the walk: arguments whose first value passes 20,000 characters are followed in their first 20,000,
    so a later value, in a sequence that is not a list, is found only by walking them, and matches whole. At 808fb51b
    the walk read only a list or a tuple."""
    answer = "zq-l79-walked-0001"
    _returns(_deep(), _gemini(_Composite({"pad": "p" * 25_000, "cmd": _Repeated([answer])})))()
    act = lambda: os.putenv("ZQ_L79_K4", answer)  # noqa: E731
    act()
    assert _details(rt, "RUN-115") == [_at(act)]


def test_k5_a_mail_is_cut_before_the_end_of_its_headers_is_looked_for(rt, sent, monkeypatch):
    """K5 (a), #776 · a message of 1,000,000 characters with no blank line: the split that finds the end of its
    headers is handed at most 20,000, and an answer in its first header is raised. At 808fb51b it was handed the
    whole message."""
    real = re.split
    handed = []

    def split(pattern, text, *a, **k):
        if pattern == r"\r?\n\r?\n":
            handed.append(len(text))
        return real(pattern, text, *a, **k)
    monkeypatch.setattr(re, "split", split)
    answer = "zq-l79-first-header-0001"
    _returns(_deep(), answer)()
    message = (f"Subject: {answer}\r\nX-Long: " + "a" * 1_000_000 + "\r\n.\r\n").encode()
    act = lambda: sys.audit("smtplib.send", None, message)  # noqa: E731
    act()
    assert handed and max(handed) <= 20_000, handed
    assert _details(rt, "RUN-110") == [_at(act)]


def test_k5_a_tool_calls_values_give_whole_items_only(rt, monkeypatch):
    """K5 (b), #776 · a value's stretches are its arguments' stretches: one holding a quote mark, a newline and an
    accented letter (`\\"`, `\\n` and a `\\u` escape in the arguments) has each of its stretches among theirs (green at
    808fb51b too). So a tool call with one value of 19,990 characters, inside its arguments' first 20,000, hashes as
    many stretches as its arguments alone. At 808fb51b the value's stretches were hashed a second time. (Rework 1, L1:
    a value of 20,000 is not inside its arguments' first 20,000, whose `{"v": "` takes 7, so it keeps its own.)"""
    from foxy_audit.inspector import follow
    value = 'say "hello there"\nto the caf' + chr(0xE9) + " owner, and wait for the reply"
    arguments = json.dumps({"note": value})
    assert all(s in arguments for s in (chr(92) + '"', chr(92) + "n", chr(92) + "u00e9")), arguments

    def stretches(text: str) -> set:
        cleaned = follow.clean(text)
        return {cleaned[i:i + follow.STRETCH] for i in range(len(cleaned) - follow.STRETCH + 1)}
    assert stretches(value) and stretches(value) <= stretches(arguments)
    hashed = []
    real = follow.Table.fingerprint

    def fingerprint(self, text):
        if len(text) == follow.STRETCH:                   # no whole item here is 16 characters long
            hashed.append(text)
        return real(self, text)
    monkeypatch.setattr(follow.Table, "fingerprint", fingerprint)
    call = types.SimpleNamespace(fn=object())
    big = json.dumps({"v": _random_text(7950, 19_990)})
    assert len(big) < follow.LONGEST, len(big)
    rt.follow(call, _tool_calls(big))
    with_value = len(hashed)
    hashed.clear()
    rt.follow(call, big)                                   # its arguments alone, as an answer's text
    assert with_value == len(hashed) > 0, (with_value, len(hashed))
    hashed.clear()                                         # rework 1: the value above, inside its arguments once
    rt.follow(call, _tool_calls(arguments))                # both are cleaned, gives no stretch of its own either
    with_quoted = len(hashed)
    hashed.clear()
    rt.follow(call, arguments)
    assert with_quoted == len(hashed) > 0, (with_quoted, len(hashed))


# ── L79 rework 1 (F7 Amendment 24) · L1 to L4; L5 is in test_l64_health.py ──────────────────────────────────────

def test_l1_a_windows_path_in_a_tool_call_keeps_its_own_stretches(rt, sent):
    """L1, K5 (b)'s first way: a tool call's value holding backslash sequences, the Windows path below. The value
    cleans to a tab, a line break and a carriage return (its `\\t`, `\\n` and `\\r`, read as JSON and Python write
    them), where its arguments, which JSON writes with each backslash twice, clean to backslashes. Its cleaned text
    is not inside theirs, so it keeps its own stretches, and used inside a longer command it raises RUN-101. At
    9929edb0 its stretches were left to its arguments' and it was missed (raised at 808fb51b)."""
    path = r"C:\temp\new\data\report.csv"
    _returns(_deep(), _tool_calls(json.dumps({"path": path})))()
    run = lambda: subprocess.run([sys.executable, "-c", "pass", path])  # noqa: E731
    run()
    assert _details(rt, "RUN-101") == [_at(run)]


def test_l1_a_value_past_its_arguments_first_twenty_thousand_keeps_its_own_stretches(rt, sent):
    """L1, K5 (b)'s second way: the arguments are followed in their first 20,000 characters and their values are
    read from the whole arguments, so a value after a first value of 25,000 is not inside what is followed of them.
    It keeps its own stretches, and used inside a longer command it raises RUN-101. At 9929edb0 it was missed."""
    answer = "zq-l79-past-the-arguments-cut-0001"
    _returns(_deep(), _tool_calls(json.dumps({"pad": "p" * 25_000, "cmd": answer})))()
    run = lambda: subprocess.run([sys.executable, "-c", "pass", answer])  # noqa: E731
    run()
    assert _details(rt, "RUN-101") == [_at(run)]


def test_l1_a_value_of_arguments_that_cannot_be_written_keeps_its_own_stretches(rt, sent):
    """L1, K5 (b)'s third way: arguments `_dumped` cannot write (a mapping with a key that is not text) give no text
    of their own, so each value keeps its own stretches, and used inside a longer command it raises RUN-101. At
    9929edb0 it was missed."""
    from foxy_audit.inspector import follow
    answer = "zq-l79-unwritten-arguments-0001"
    args = _Composite({("not", "text"): answer})
    assert follow._dumped(args) is None
    _returns(_deep(), _gemini(args))()
    run = lambda: subprocess.run([sys.executable, "-c", "pass", answer])  # noqa: E731
    run()
    assert _details(rt, "RUN-101") == [_at(run)]


def _played_3_9(monkeypatch, cache: dict, during=None, before=None):
    """Python 3.9's and 3.10's urlsplit, played as K2 (a)'s test plays it, on ``cache``, which spool's reader is given
    as `urllib.parse._parse_cache`: a URL it holds gives the value it holds; a miss makes a new value and stores it
    (urllib/parse.py at v3.9.25, as rework 2's N1 reads it). ``before(url)`` runs as the split begins, ``during(url)``
    after a miss's value is stored."""
    from foxy_audit import spool
    real = spool.urlsplit

    def urlsplit_of_3_9(url, scheme="", allow_fragments=True):
        if before is not None:
            before(url)
        key = (url, scheme, bool(allow_fragments), type(url), type(scheme))
        cached = cache.get(key)
        if cached is not None:
            return cached
        result = urllib.parse.SplitResult(*real(url, scheme, allow_fragments))      # a new value, never a cached one
        cache[key] = result
        if during is not None:
            during(url)
        return result
    monkeypatch.setattr(spool, "urlsplit", urlsplit_of_3_9)
    monkeypatch.setattr(spool, "_SPLIT", None)
    monkeypatch.setattr(spool, "_PARSE_CACHE", cache)
    return spool._read.__wrapped__


def test_l2_on_3_9_and_3_10_two_threads_reading_at_once_put_back_no_url(monkeypatch):
    """L2, review finding 2: thread A's split of W pauses, with W in the cache, until thread B has copied the cache
    and begun its split of X (or 1 s has passed); B finishes after A has. After both, W is not in the cache. At
    9929edb0 B's copy held W, and B put it back. (Rework 1 kept them apart with a lock; rework 2's N1 takes the lock
    away, and each split takes out every entry made since its own copy.)"""
    w, x = "http://zq-l79-thread-a.example/", "http://zq-l79-thread-b.example/"
    a_in_split, b_entering, b_in_split, a_done = (threading.Event() for _ in range(4))

    def during(url):
        if url == w:
            a_in_split.set()
            b_entering.wait(10)
            b_in_split.wait(1)
        elif url == x:
            b_in_split.set()
            a_done.wait(10)
    cache: dict = {}
    read = _played_3_9(monkeypatch, cache, during)

    def a():
        read(w)
        a_done.set()

    def b():
        b_entering.set()
        read(x)
    first = threading.Thread(target=a, daemon=True)
    first.start()
    assert a_in_split.wait(10)
    second = threading.Thread(target=b, daemon=True)
    second.start()
    first.join(15)
    second.join(15)
    assert not first.is_alive() and not second.is_alive()
    assert [k[0] for k in cache] == [], list(cache)


def test_n1_a_second_threads_read_finishes_while_the_first_is_paused_inside_its_split(monkeypatch):
    """N1 (rework 2, review finding 1): no lock is taken, so a fork, or the hook in a thread holding the runtime's
    lock, waits for nothing. Thread A's split of W pauses until thread B's read of X has finished (or 5 s have
    passed); B finishes while A waits, and after both neither URL is in the cache. At 76f640aa B waited for the lock
    A held, and A's wait ran out."""
    w, x = "http://zq-l79-paused-a.example/", "http://zq-l79-paused-b.example/"
    a_in_split, b_done = threading.Event(), threading.Event()
    waited = []

    def during(url):
        if url == w:
            a_in_split.set()
            waited.append(b_done.wait(5))
    cache: dict = {}
    read = _played_3_9(monkeypatch, cache, during)

    def b():
        read(x)
        b_done.set()
    first = threading.Thread(target=read, args=(w,), daemon=True)
    first.start()
    assert a_in_split.wait(10)
    second = threading.Thread(target=b, daemon=True)
    second.start()
    first.join(15)
    second.join(15)
    assert not first.is_alive() and not second.is_alive()
    assert waited == [True], waited
    assert [k[0] for k in cache] == [], list(cache)


def test_n1_an_entry_one_thread_took_out_and_another_made_again_is_taken_out(monkeypatch):
    """N1 (rework 2): thread B's copy holds A's W; A takes W out; B's split of W misses and makes W again, a new
    value; B takes it out, its value not the one B's copy holds. After both, W is not in the cache. A control, green
    at 76f640aa (the lock kept them apart); taking out by key alone fails it."""
    w = "http://zq-l79-made-again.example/"
    a_in_split, b_entering, b_in_split, a_done = (threading.Event() for _ in range(4))
    threads: dict = {}

    def before(url):
        if threading.current_thread() is threads.get("b"):
            b_in_split.set()
            a_done.wait(10)

    def during(url):
        if threading.current_thread() is threads.get("a"):
            a_in_split.set()
            b_entering.wait(10)
            b_in_split.wait(1)
    cache: dict = {}
    read = _played_3_9(monkeypatch, cache, during, before)

    def a():
        read(w)
        a_done.set()

    def b():
        b_entering.set()
        read(w)
    threads["a"] = threading.Thread(target=a, daemon=True)
    threads["b"] = threading.Thread(target=b, daemon=True)
    threads["a"].start()
    assert a_in_split.wait(10)
    threads["b"].start()
    for thread in threads.values():
        thread.join(15)
    assert not any(thread.is_alive() for thread in threads.values())
    assert [k[0] for k in cache] == [], list(cache)


def test_n1_an_entry_held_before_the_read_is_still_there_after_it(monkeypatch):
    """N1 (rework 2): the cache not full, an entry it held before the read, with its very value, is still there after
    it, and the URL read is not. A control, green at 76f640aa."""
    key = ("http://an-entry-the-app-made.example/", "", True, str, str)
    value = urllib.parse.SplitResult("http", "an-entry-the-app-made.example", "/", "", "")
    cache = {key: value}
    read = _played_3_9(monkeypatch, cache)
    read("http://zq-l79-read-once.example/")
    assert list(cache) == [key] and cache[key] is value, list(cache)


def test_l3_a_long_session_id_is_counted(tmp_path):
    """L3, review finding 5: 2,000 answers of 8 characters, each a conversation with its own session_id of 256
    characters, each id made in the loop and let go after its call, as an app's request does (an id made before
    tracemalloc starts is the app's and shows no growth). The counted size is not below tracemalloc's growth and at
    most 25% above it. At 9929edb0 the id was counted as a uuid4 one, 220 bytes short (MAIN's probe: 0.83). In a fresh
    process, as K1 (b)'s."""
    code = textwrap.dedent("""
        import tracemalloc, types
        from foxy_audit.inspector import runtime
        runtime._CEILING = 100_000_000
        call = types.SimpleNamespace(fn=object())
        answers = [f"{i:08d}" for i in range(2_000)]          # 8 characters: one whole item, no stretch
        tracemalloc.start()
        before = tracemalloc.get_traced_memory()[0]
        for i, answer in enumerate(answers):
            session = f"s{i:07d}" * 32                        # 256 characters, made here and let go
            runtime.follow(call, answer, session)
            del session
        grown = tracemalloc.get_traced_memory()[0] - before
        tracemalloc.stop()
        size, conversations = runtime._TABLE.size, len(runtime._TABLE.conversations)
        runtime._under_lock(runtime._TABLE.forget_quiet, float("inf"))     # every conversation forgotten
        print(size, grown, conversations, runtime._TABLE.size, flush=True)
    """)
    env = {k: v for k, v in os.environ.items() if not k.startswith("FOXY_")}
    env.update(PYTHONPATH=SRC, FOXY_INSPECT_REPORT=str(tmp_path / "report"))
    r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    size, grown, conversations, left = map(int, r.stdout.split())
    assert conversations == 2_000 and grown <= size <= 1.25 * grown, (size, grown, round(size / grown, 2))
    assert left == 0, left                                  # each id's bytes taken off with its conversation


# ── L80 (F7 section 9) · the watch's clock and the mail hook: #780, #781 (#782 in test_endpoint_transport.py) ─────

def test_m1_a_short_reply_keeps_its_conversations_clock(rt, sent, clock):
    """M1 (a), #780 · an answer held at minute 0, then `ok` at minutes 20 and 40 in the same conversation: it is still
    held at minute 45 and forgotten at minute 71, 31 minutes after the last reply; neither `ok` is held or counted.
    At 74887ea9 a reply too short to fingerprint left the clock where it was: forgotten at minute 45."""
    fx = _deep()
    answer = "zq-l80-held-since-minute-0"
    _returns(fx, answer)(session_id="s")
    for _ in range(2):
        clock[0] += 20 * 60
        _returns(fx, "ok", name="ask_ok")(session_id="s")
    clock[0] += 5 * 60                                  # minute 45
    still = lambda: os.putenv("ZQ_L80_M1A", answer)  # noqa: E731
    still()
    clock[0] += 26 * 60                                 # minute 71
    os.putenv("ZQ_L80_M1A", answer)
    assert _details(rt, "RUN-115") == [_at(still)]
    assert _answers(rt) == {"followed": 1, "forgotten_quiet": 1, "forgotten_early": 0, "cut": 0}


def test_m1_a_short_reply_moves_its_conversation_to_the_newest_end(rt, sent, clock, monkeypatch):
    """M1 (b), #780 · conversations a, then b, each holding an answer; a answers `ok`; then an answer in a third
    conversation takes the table past a ceiling the test sets: b, now quiet longest, is forgotten early, not a. At
    74887ea9 a was forgotten."""
    fx = _deep()
    texts = {n: f"zq-l80-newest-end-{n}-" + _random_text(8000 + i, 30) for i, n in enumerate("abc")}
    _returns(fx, texts["a"], name="ask_a")(session_id="a")
    monkeypatch.setattr(rt, "_CEILING", int(rt._TABLE.size * 2.5))
    clock[0] += 1
    _returns(fx, texts["b"], name="ask_b")(session_id="b")
    clock[0] += 1
    _returns(fx, "ok", name="ask_ok")(session_id="a")          # a spoke last: b is quiet longest
    clock[0] += 1
    _returns(fx, texts["c"], name="ask_c")(session_id="c")     # three answers pass 2.5: one conversation goes
    for text in texts.values():
        os.putenv("ZQ_L80_M1B", text)
    raised = {n: bool(_details(rt, "RUN-115", f"ask_{n}")) for n in texts}
    assert raised == {"a": True, "b": False, "c": True}
    assert _answers(rt) == {"followed": 3, "forgotten_quiet": 0, "forgotten_early": 1, "cut": 0}


def test_m1_a_short_reply_after_thirty_minutes_does_not_bring_its_conversation_back(rt, sent, clock):
    """M1 (c), #780, a control · `ok` 31 minutes after a conversation's last answer: what has gone quiet is forgotten
    first, so the reply keeps no clock and the answer is not matched after it."""
    fx = _deep()
    answer = "zq-l80-quiet-for-31-minutes"
    _returns(fx, answer)(session_id="s")
    clock[0] += 31 * 60
    _returns(fx, "ok", name="ask_ok")(session_id="s")
    os.putenv("ZQ_L80_M1C", answer)
    assert _details(rt, "RUN-115") == []
    assert _answers(rt) == {"followed": 1, "forgotten_quiet": 1, "forgotten_early": 0, "cut": 0}


def test_m1_a_short_reply_with_no_session_id_changes_nothing(rt, sent, clock):
    """M1, a control · a call with no session_id is a conversation of its own that the table never holds, so its
    short reply changes nothing: a conversation 31 minutes quiet is still in the table after it (the hook forgets it
    when it next looks)."""
    fx = _deep()
    _returns(fx, "zq-l80-no-session-control")(session_id="s")
    clock[0] += 31 * 60
    table = rt._TABLE
    before = (list(table.conversations), table.size, table.held, dict(table.counts))
    _returns(fx, "ok", name="ask_ok")()
    assert (list(table.conversations), table.size, table.held, dict(table.counts)) == before


def test_m1_a_short_replys_clock_is_kept_under_the_lock(rt, sent, monkeypatch):
    """M1, the lock · the short reply's change goes through `_under_lock`, as `Table.add`'s does: the hook's
    forgetting and another thread's answer change the same conversations. At 74887ea9 the reply took no locked
    step."""
    applied = []
    real = rt._under_lock

    def under_lock(apply, *args):
        applied.append(getattr(apply, "__name__", "?"))
        real(apply, *args)
    monkeypatch.setattr(rt, "_under_lock", under_lock)
    fx = _deep()
    _returns(fx, "zq-l80-under-the-lock")(session_id="s")
    _returns(fx, "ok", name="ask_ok")(session_id="s")
    assert applied.count("spoke") == 1, applied


def test_r1_an_empty_reply_keeps_its_conversations_clock(rt, sent, clock):
    """Rework 1, R1 (a) · an answer held at minute 0, then `""` at minutes 20 and 40 in the same conversation: it is
    still held at minute 45 and forgotten at minute 71; neither empty reply is held or counted. At 0d7853ca an answer
    with no text returned before M1's step (at 808fb51b too): forgotten at minute 45."""
    fx = _deep()
    answer = "zq-l80-r1-held-since-minute-0"
    _returns(fx, answer)(session_id="s")
    for _ in range(2):
        clock[0] += 20 * 60
        _returns(fx, "", name="ask_empty")(session_id="s")
    clock[0] += 5 * 60                                  # minute 45
    still = lambda: os.putenv("ZQ_L80_R1A", answer)  # noqa: E731
    still()
    clock[0] += 26 * 60                                 # minute 71
    os.putenv("ZQ_L80_R1A", answer)
    assert _details(rt, "RUN-115") == [_at(still)]
    assert _answers(rt) == {"followed": 1, "forgotten_quiet": 1, "forgotten_early": 0, "cut": 0}


def test_r1_a_streamed_answer_that_only_calls_tools_keeps_its_conversations_clock(rt, sent, clock):
    """Rework 1, R1 (b) · the same with a streamed answer that only calls tools (a stream's tool calls are not read,
    so it has no text), run to its end at minutes 20 and 40: still held at minute 45, forgotten at minute 71. At
    0d7853ca forgotten at minute 45."""
    fx = _deep()
    answer = "zq-l80-r1-held-before-the-tools"
    _returns(fx, answer)(session_id="s")

    @fx.audit("default")
    def ask_tools(user_input="q", session_id=None):
        def gen():
            yield {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {
                "name": "run", "arguments": json.dumps({"step": "zq-l80-r1-next-tool-step"})}}]}}]}
        return gen()
    for _ in range(2):
        clock[0] += 20 * 60
        list(ask_tools(session_id="s"))
    clock[0] += 5 * 60                                  # minute 45
    still = lambda: os.putenv("ZQ_L80_R1B", answer)  # noqa: E731
    still()
    clock[0] += 26 * 60                                 # minute 71
    os.putenv("ZQ_L80_R1B", answer)
    assert _details(rt, "RUN-115") == [_at(still)]
    assert _answers(rt) == {"followed": 1, "forgotten_quiet": 1, "forgotten_early": 0, "cut": 0}


def test_r1_an_answer_with_no_text_and_no_session_id_changes_nothing(rt, sent, clock):
    """Rework 1, R1 (c), a control · `""` from a call with no session_id changes nothing: a conversation 31 minutes
    quiet is still in the table after it (the hook forgets it when it next looks)."""
    fx = _deep()
    _returns(fx, "zq-l80-r1-no-session-control")(session_id="s")
    clock[0] += 31 * 60
    table = rt._TABLE
    before = (list(table.conversations), table.size, table.held, dict(table.counts))
    _returns(fx, "", name="ask_empty")()
    assert (list(table.conversations), table.size, table.held, dict(table.counts)) == before


class _Recorded(bytes):
    """M2 · a message that records how many of its bytes are read: a slice, its length; anything else that reads it
    (``bytes()``, iterating it, any of its methods), the whole."""

    def __new__(cls, data: bytes):
        self = super().__new__(cls, data)
        self.read = []
        return self

    def _whole(self) -> None:
        object.__getattribute__(self, "read").append(len(self))

    def __getitem__(self, key):
        part = bytes.__getitem__(self, key)
        object.__getattribute__(self, "read").append(len(part) if isinstance(key, slice) else 1)
        return part

    def __bytes__(self):
        self._whole()
        return bytes.__getitem__(self, slice(None))

    def __iter__(self):
        self._whole()
        return bytes.__iter__(self)

    def __getattribute__(self, name):
        if not name.startswith("_") and name in vars(bytes):     # decode, endswith, split ...: each reads the whole
            object.__getattribute__(self, "_whole")()
        return object.__getattribute__(self, name)


def test_m2_the_mail_hook_reads_only_the_start_and_the_end_of_a_message(rt, sent):
    """M2 (a), #781 · a message of 25,000,000 bytes, handed to the hook as smtplib hands it (bytes): no more than
    4 x 20,000 + 5 of its bytes are read, and an answer in its first header is raised as at 74887ea9. At 74887ea9
    the whole message was decoded before K5 (a)'s cut."""
    answer = "zq-l80-first-header-0001"
    _returns(_deep(), answer)()
    head, end = f"Subject: {answer}\r\nX-Long: ".encode(), b"\r\n.\r\n"
    message = _Recorded(head + b"a" * (25_000_000 - len(head) - len(end)) + end)
    act = lambda: sys.audit("smtplib.send", None, message)  # noqa: E731
    act()
    read = list(message.read)
    assert sum(read) <= 4 * 20_000 + 5, read
    assert _details(rt, "RUN-110") == [_at(act)]


@pytest.mark.parametrize("as_bytes", [False, True], ids=["text", "bytes"])
@pytest.mark.parametrize("command, address", [
    ("mail FROM:<zq-l80-sender@outsider.example> size=12\r\n", "zq-l80-sender@outsider.example"),
    ("rcpt TO:<zq-l80-receiver@outsider.example>\r\n", "zq-l80-receiver@outsider.example"),
    ("MAIL FROM: zq-l80-bare@outsider.example\r\n", "zq-l80-bare@outsider.example"),
], ids=["mail-from", "rcpt-to", "bare"])
def test_m2_mail_from_and_rcpt_to_give_their_address_as_before(command, address, as_bytes):
    """M2 (b), #781, a control · `MAIL FROM` and `RCPT TO`, as text and as bytes, give their address as at
    74887ea9."""
    from foxy_audit.inspector import follow
    assert follow._mail((None, command.encode() if as_bytes else command)) == [address]


@pytest.mark.parametrize("data", [
    "Subject: zq-l80-no-end-0001\r\n\r\nbody\r\n",
    b"Subject: zq-l80-no-end-0001\r\n\r\nbody\r\n",
    b"Subject: zq-l80-no-end-0001\r\n\r\n.\r\nmore after the marker\r\n",
    b"DATA\r\n",
    b"QUIT\r\n",
], ids=["text", "bytes", "marker-inside", "data", "quit"])
def test_m2_data_that_does_not_end_with_the_end_marker_gives_nothing(data):
    """M2 (c), #781, a control · a command or text that does not end with the end marker gives nothing."""
    from foxy_audit.inspector import follow
    assert follow._mail((None, data)) == []


def test_m2_a_header_after_three_byte_characters_is_read_in_its_first_twenty_thousand(rt, sent):
    """M2, a control · the cut is in characters: 12,000 characters of three bytes each (36,000 bytes) come before a
    header holding the answer, inside the message's first 20,000 characters, so it is raised; reading 20,000 bytes
    rather than 4 x 20,000 would miss it."""
    answer = "zq-l80-after-wide-0001"
    _returns(_deep(), answer)()
    message = ("X-Wide: " + chr(0x20AC) * 12_000 + f"\r\nSubject: {answer}\r\n\r\nbody\r\n.\r\n").encode()
    act = lambda: sys.audit("smtplib.send", None, message)  # noqa: E731
    act()
    assert _details(rt, "RUN-110") == [_at(act)]


# ── a fresh process ──────────────────────────────────────────────────────────────────────────────────────────────

def _subprocess(code: str, tmp_path, answer="zq-l78-fresh-answer", timeout=60) -> subprocess.CompletedProcess:
    head = (
        "from foxy_audit import dispatch\n"
        "dispatch.submit = lambda cfg, payload, wait=False: True\n"
        "from foxy_audit import FoxyClient\n"
        "fx = FoxyClient(api_key='fk_test_l78', endpoint='http://127.0.0.1:9', desktop_ping=False, "
        "commitment_key='k' * 40, inspect='deep')\n"
        f"@fx.audit('default')\n"
        f"def ask(user_input):\n"
        f"    return {answer!r}\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("FOXY_")}
    env.update(PYTHONPATH=SRC, PYTHONIOENCODING="utf-8", FOXY_SPOOL_PATH=str(tmp_path / "sp" / "spool.sqlite3"),
               FOXY_INSPECT_REPORT=str(tmp_path / "report"))
    return subprocess.run([sys.executable, "-c", head + textwrap.dedent(code)], env=env, capture_output=True,
                          text=True, encoding="utf-8", timeout=timeout)

