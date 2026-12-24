"""Regression tests for verify.py: a fixture that writes one member name
twice in a JSON object outside the two §5.1 bodies fails to load, a member
spelled in another case is not read as the fixture member, a fixture
whose verifierState the checks cannot use, or whose top-level value is not
a JSON object, prints one FAIL block, after which the run goes on to the
next fixture, a verifierState agentBindings, seenNonces or trustedIssuers
that is not an array or null is a fixture error, as is an agentBindings
entry that is not an object, an agentBindings entry's agentDid, algorithm or
publicKeyHex or a clockRfc3339 that is missing or is not a string, a
seenNonces or trustedIssuers entry that is not a non-empty string, a
challengeResponse fixture with no verifierState object and a fixture of
another fixtureType whose verifierState is neither an object nor null, a
timestamp with no UTC
offset is not read in the machine's local time zone, a timestamp is read,
signed and compared as the Go verifier reads, signs and compares it, and
the walk that looks for a repeated member name stays within a memory bound
over 10,000 nested arrays and a time bound over 9,999 nested arrays around
1,000,000 zeros. The §5.1 checks read the challenge body: the five fields a
response echoes must equal it, the bound-key and nonce checks read its
agentDid and nonce, and the trusted-issuer check runs fifth. A signed field
holding a character outside ASCII goes into the signed payload as its UTF-8
bytes, as in the Go verifier, and a fixture file is read as UTF-8 under the
C locale. A fixture file that is not UTF-8, or that holds an unpaired
surrogate escape in a string value, fails to load. A fixture whose fixtureType is missing, null, "" or "otherType"
prints the SKIP line the Go verifier prints, with an empty fixtureType for
the first three, and one whose fixtureType is any other value that is not a
string is a fixture error. Before check 1, a §5.1 body in which an object writes one
member name twice, or which has a member its section does not give it, is
REJECT [PARSE_ERROR] with the line the Go verifier prints. A
trustScoreComposition fixture whose expected.composition contradicts its
verdict fails.

Run from this directory:
    python3 -m unittest -v test_verify
"""

from __future__ import annotations

import base64
import codecs
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest
from datetime import datetime, timedelta
from fractions import Fraction
from pathlib import Path
from typing import Callable, Iterator

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import verify

FIXTURES = Path(__file__).resolve().parent.parent.parent / "fixtures"
REPLAY = FIXTURES / "challenge-response-replay.json"
VALID = FIXTURES / "challenge-response-valid.json"
COMPOSITION = FIXTURES / "trust-score-measured-at-included-weight-0.50.json"
UNSCORED = FIXTURES / "trust-score-unscored-zero-event-agent.json"
LOAD_ERRORS = FIXTURES / "load-errors"
AGENT_BOUND_KEY = FIXTURES.parent / "vectors" / "agent-bound-key.json"
# The table of pinned §6.1 scores both verifiers' unit tests read;
# ../go/verify_test.go reads the same file.
SCORE_ROUNDING_TABLE = Path(__file__).resolve().parent.parent / "testdata" / "trust-score-rounding.json"

# The local time zones the time-zone tests run under, each with its UTC
# offset in hours on 2026-05-28: UTC, a zone behind it and a zone ahead of it.
TIME_ZONES = (("UTC", 0), ("America/Denver", -6), ("Asia/Tokyo", 9))


def member_text(text: str, name: str) -> str:
    """The one member name written in text, as text: its quoted name, ": "
    and its value as written."""
    key = json.dumps(name) + ": "
    if text.count(key) != 1:
        raise AssertionError(f"the fixture writes {key} {text.count(key)} times, want once")
    start = text.index(key)
    _, end = json.JSONDecoder().raw_decode(text, start + len(key))
    return text[start:end]


def append_member(text: str, member: str) -> str:
    """text with member written as text after the last member of its
    top-level object."""
    if not text.endswith("\n}\n"):
        raise AssertionError("the fixture does not end with the } of its top-level object")
    return text[: -len("\n}\n")] + ",\n  " + member + "\n}\n"


def edited(text: str, edit: Callable[[dict], object]) -> str:
    """The fixture text with edit applied to its parsed document, written
    back as JSON."""
    doc = json.loads(text)
    edit(doc)
    return json.dumps(doc, indent=2) + "\n"


def run_main(*paths: Path) -> tuple[int, str, str]:
    """verify.main over the file paths, in order, with its exit code,
    standard output and standard error."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = verify.main(["verify.py", *map(str, paths)])
    return code, out.getvalue(), err.getvalue()


def run_text(text: str) -> tuple[Path, int, str, str]:
    """run_main over a file holding text, with the file's path."""
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "fixture.json"
        path.write_text(text, encoding="utf-8")
        return (path, *run_main(path))


@contextlib.contextmanager
def local_time_zone(name: str) -> Iterator[None]:
    """The process's local time zone set to the zone name inside the block,
    as TZ=name sets it for a new process."""
    saved = os.environ.get("TZ")
    os.environ["TZ"] = name
    time.tzset()
    try:
        yield
    finally:
        if saved is None:
            del os.environ["TZ"]
        else:
            os.environ["TZ"] = saved
        time.tzset()


def sign_as_written(doc: dict, **signed: str) -> None:
    """Signs the challenge in doc with the agent's bound key over the
    canonical payload, encoded as UTF-8, that holds issuedAt and expiresAt
    as written, or as the strings signed names for them (issuedAt=...,
    expiresAt=...)."""
    seed = bytes.fromhex(json.loads(AGENT_BOUND_KEY.read_text(encoding="utf-8"))["seedHex"])
    challenge = dict(doc["challengeResponse"]["challenge"], **signed)
    payload = "|".join(challenge[k] for k in ("challenge", "agentDid", "nonce", "issuedAt", "expiresAt"))
    signature = Ed25519PrivateKey.from_private_bytes(seed).sign(payload.encode("utf-8"))
    doc["challengeResponse"]["response"]["signature"] = base64.b64encode(signature).decode("ascii").rstrip("=")


class RepeatedWrapperMemberTest(unittest.TestCase):
    """A fixture that writes one member name twice in a JSON object outside
    challengeResponse fails to load, whatever the two copies hold, and counts
    as a fail with no verdict. The cases are built from the replay fixture,
    whose REJECT [NONCE_REPLAY] rests on verifierState.seenNonces. A member
    spelled in another case is another name: it repeats nothing and is not
    read as the member, so the verdict stays, as it does for the shipped
    fixture. ../go/verify_test.go builds the same cases and expects the same
    lines."""

    def setUp(self) -> None:
        self.text = REPLAY.read_text(encoding="utf-8")

    def test_repeated_member_is_a_load_error(self) -> None:
        state = member_text(self.text, "verifierState")
        seen = member_text(self.text, "seenNonces")
        members = json.loads(state.removeprefix('"verifierState": '))
        del members["seenNonces"]
        repeats = [
            (
                "verifierState twice, the later copy without seenNonces",
                append_member(self.text, '"verifierState": ' + json.dumps(members)),
                "verifierState",
            ),
            ("verifierState twice, both copies the same", append_member(self.text, state), "verifierState"),
            (
                "seenNonces twice in one verifierState",
                self.text.replace(seen, seen + ",\n    " + seen, 1),
                "verifierState.seenNonces",
            ),
            (
                "the empty name twice in the top-level object",
                append_member(append_member(self.text, '"": 1'), '"": 2'),
                "",
            ),
            (
                "two unpaired surrogate escapes, each decoded to U+FFFD",
                append_member(append_member(self.text, '"\\ud800": 1'), '"\\udbff": 2'),
                chr(0xFFFD),
            ),
        ]
        for name, text, member in repeats:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(
                    out,
                    f"FAIL  {path}\n       parse error: {verify._quote_ascii(member)}: duplicate member name\n\n"
                    "summary: 0 pass, 1 fail (1 fixtures)\n",
                )
                self.assertEqual(err, "")
                self.assertEqual(code, 1)

    def test_repeat_nested_past_the_recursion_limit(self) -> None:
        depth = sys.getrecursionlimit() + 100
        text = append_member(self.text, '"note": ' + "[" * depth + '{"a": 1, "a": 2}' + "]" * depth)
        try:
            json.loads(text)
        except RecursionError:
            self.skipTest("json.loads on this interpreter does not read the document")
        path, code, out, err = run_text(text)
        member = "note" + "[0]" * depth + ".a"
        self.assertEqual(
            out,
            f"FAIL  {path}\n       parse error: {verify._quote_ascii(member)}: duplicate member name\n\n"
            "summary: 0 pass, 1 fail (1 fixtures)\n",
        )
        self.assertEqual(err, "")
        self.assertEqual(code, 1)

    def test_case_variant_and_shipped_fixture_keep_the_verdict(self) -> None:
        verdict = (
            "       expected: REJECT [NONCE_REPLAY]\n"
            "       observed: REJECT[NONCE_REPLAY: challenge.nonce was already seen by the verifier]\n\n"
            "summary: 1 pass, 0 fail (1 fixtures)\n"
        )
        with self.subTest("VerifierState after verifierState"):
            path, code, out, err = run_text(append_member(self.text, '"VerifierState": {"seenNonces": []}'))
            self.assertEqual(out, f"PASS  {path}\n" + verdict)
            self.assertEqual(err, "")
            self.assertEqual(code, 0)
        with self.subTest("the shipped fixture"):
            code, out, err = run_main(REPLAY)
            self.assertEqual(out, f"PASS  {REPLAY}\n" + verdict)
            self.assertEqual(err, "")
            self.assertEqual(code, 0)


def nested_arrays(depth: int, inner: list) -> list:
    """inner inside depth - 1 more arrays: depth nested arrays in all."""
    value = inner
    for _ in range(depth - 1):
        value = [value]
    return value


class RepeatedMemberWalkCostTest(unittest.TestCase):
    """The repeated-member walk joins a whole path only for the member it
    returns. Over 10,000 nested arrays its peak traced memory stays under
    1 KB per level, and over 9,999 nested arrays around 1,000,000 zeros it
    takes under 5 times the CPU time of the walk over one array of the same
    zeros. Each document is the replay fixture as load_fixture reads it, with
    one more top-level member holding the arrays. ../go/verify_test.go bounds
    what the Go walk allocates over 9,999 nested arrays, empty and around
    1,000,000 zeros."""

    def walk(self, extra: list) -> Callable[[], None]:
        """A call of the walk over the replay fixture with one more
        top-level member, "extra", holding extra."""
        fixture = json.loads(REPLAY.read_text(encoding="utf-8"), object_pairs_hook=verify._JSONObject.from_pairs)
        doc = verify._JSONObject.from_pairs([*fixture.pairs, ("extra", extra)])
        return lambda: self.assertIsNone(verify._repeated_member("", doc, verify._PROTOCOL_MESSAGES))

    def test_deep_document_peak_memory(self) -> None:
        depth = 10_000
        walk = self.walk(nested_arrays(depth, []))
        tracemalloc.start()
        try:
            walk()
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        # When this bound was set the walk peaked at about 320 bytes per level
        # (Python 3.14.3), and a walk that holds the path of every enclosing
        # array at over 15,000.
        self.assertLess(peak, 1024 * depth, f"peak {peak} bytes over {depth} nested arrays")

    def test_wide_document_cpu_time(self) -> None:
        # 9,999 nested arrays around 1,000,000 zeros against one array of the
        # same zeros. The fastest of three runs of each is compared, and the
        # runs alternate, so that one slow spell on a loaded machine does not
        # decide the result. When this bound was set the nested walk took about
        # 1.1 times the flat one (Python 3.14.3), and a walk that writes out
        # the path of every value over 30 times.
        zeros = [0] * 1_000_000
        walks = {"flat": self.walk(zeros), "deep": self.walk(nested_arrays(9_999, zeros))}
        fastest = {name: float("inf") for name in walks}
        for _ in range(3):
            for name, walk in walks.items():
                start = time.process_time()
                walk()
                fastest[name] = min(fastest[name], time.process_time() - start)
        self.assertLess(fastest["deep"], 5 * fastest["flat"], f"fastest CPU seconds {fastest}")


class UnreadableFixtureTest(unittest.TestCase):
    """A fixture the verifier cannot read prints one FAIL block, and the run
    goes on to the next fixture and prints the summary line. A
    challengeResponse fixture with no verifierState, or with a verifierState
    member that a check reads and cannot use, is a fixture error naming the
    member; a file whose top-level value is not a JSON object fails to load;
    another error raised while checking a fixture is reported with its type.
    The cases are built from the valid fixture, whose ACCEPT reads every
    verifierState member the checks use, and each case runs before the
    shipped valid fixture, whose PASS block follows unchanged."""

    def setUp(self) -> None:
        self.text = VALID.read_text(encoding="utf-8")
        code, out, err = run_main(VALID)
        summary = "\nsummary: 1 pass, 0 fail (1 fixtures)\n"
        self.assertTrue(out.startswith(f"PASS  {VALID}\n") and out.endswith(summary), out)
        self.assertEqual((code, err), (0, ""))
        self.valid_block = out[: -len(summary)]

    def assert_fails_then_valid_passes(self, text: str, line: str) -> None:
        """A file holding text, run before the valid fixture, prints a FAIL
        block whose one line is line, then the valid fixture's PASS block and
        a summary of one pass and one fail."""
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "fixture.json"
            path.write_text(text, encoding="utf-8")
            code, out, err = run_main(path, VALID)
        self.assertEqual(
            out,
            f"FAIL  {path}\n       {line}\n"
            + self.valid_block
            + "\nsummary: 1 pass, 1 fail (2 fixtures)\n",
        )
        self.assertEqual(err, "")
        self.assertEqual(code, 1)

    def test_unusable_verifier_state_is_a_fixture_error(self) -> None:
        state = member_text(self.text, "verifierState")
        with self.assertRaises(ValueError) as unread:
            verify._parse_rfc3339("tomorrow")

        def bindings(d: dict) -> list:
            return d["verifierState"]["agentBindings"]

        def second_entry_without_agent_did(d: dict) -> None:
            bindings(d).insert(0, dict(bindings(d)[0], agentDid="did:opena2a:agent:not_bound"))
            del bindings(d)[1]["agentDid"]

        cases = [
            (
                "VerifierState in place of verifierState",
                self.text.replace(state, '"VerifierState"' + state.removeprefix('"verifierState"')),
                "verifierState: missing",
            ),
            ("no verifierState", edited(self.text, lambda d: d.pop("verifierState")), "verifierState: missing"),
            (
                "verifierState null",
                edited(self.text, lambda d: d.update(verifierState=None)),
                "verifierState: null, not an object",
            ),
            (
                "verifierState an array",
                edited(self.text, lambda d: d.update(verifierState=[d["verifierState"]])),
                "verifierState: an array, not an object",
            ),
            (
                "agentBindings a string",
                edited(self.text, lambda d: d["verifierState"].update(agentBindings="did:opena2a:agent:not_bound")),
                "verifierState.agentBindings: a string, not an array",
            ),
            (
                "an agentBindings entry null",
                edited(self.text, lambda d: d["verifierState"].update(agentBindings=[None])),
                "verifierState.agentBindings[0]: null, not an object",
            ),
            (
                "an agentBindings entry with no agentDid",
                edited(self.text, lambda d: bindings(d)[0].pop("agentDid")),
                "verifierState.agentBindings[0].agentDid: missing",
            ),
            (
                "a second agentBindings entry with no agentDid",
                edited(self.text, second_entry_without_agent_did),
                "verifierState.agentBindings[1].agentDid: missing",
            ),
            (
                "the bound entry with no publicKeyHex",
                edited(self.text, lambda d: bindings(d)[0].pop("publicKeyHex")),
                "verifierState.agentBindings[0].publicKeyHex: missing",
            ),
            (
                "the bound entry's publicKeyHex a number",
                edited(self.text, lambda d: bindings(d)[0].update(publicKeyHex=7)),
                "verifierState.agentBindings[0].publicKeyHex: a number, not a string",
            ),
            (
                "no clockRfc3339",
                edited(self.text, lambda d: d["verifierState"].pop("clockRfc3339")),
                "verifierState.clockRfc3339: missing",
            ),
            (
                "clockRfc3339 a number",
                edited(self.text, lambda d: d["verifierState"].update(clockRfc3339=1780000000)),
                "verifierState.clockRfc3339: a number, not a string",
            ),
            (
                "clockRfc3339 not a date-time",
                edited(self.text, lambda d: d["verifierState"].update(clockRfc3339="tomorrow")),
                f"verifierState.clockRfc3339: cannot be read as a date-time ({unread.exception})",
            ),
            (
                "seenNonces a number",
                edited(self.text, lambda d: d["verifierState"].update(seenNonces=7)),
                "verifierState.seenNonces: a number, not an array",
            ),
        ]
        for name, text, member in cases:
            with self.subTest(name):
                self.assert_fails_then_valid_passes(text, "fixture error: " + member)

    def test_top_level_value_that_is_not_an_object_fails_to_load(self) -> None:
        for text, kind in (("[]\n", "an array"), ("null\n", "null"), ('"fixture"\n', "a string")):
            with self.subTest(text.strip()):
                self.assert_fails_then_valid_passes(
                    text, f"parse error: the top-level value is {kind}, not an object"
                )

    def test_other_error_is_reported_with_its_type(self) -> None:
        # The verdict is compared with the expected member, which the fixture
        # format requires and this copy does not write.
        self.assert_fails_then_valid_passes(
            edited(self.text, lambda d: d.pop("expected")), "error: KeyError: 'expected'"
        )

    def test_signature_reject_does_not_read_verifier_state(self) -> None:
        """The signature check runs before any check reads a verifierState
        member, so a clockRfc3339 the verifier does not read as a date-time
        under a signature that does not verify keeps the REJECT
        [SIGNATURE_INVALID] verdict. A verifierState the load rule refuses, a
        null clockRfc3339 included, fails the fixture before any check
        (VerifierStateObjectTest, AgentBindingMemberTest)."""

        def edit(d: dict) -> None:
            d["verifierState"]["clockRfc3339"] = "tomorrow"
            d["challengeResponse"]["challenge"]["issuedAt"] = "2026-05-27T23:59:00Z"
            d["challengeResponse"]["response"]["issuedAt"] = "2026-05-27T23:59:00Z"
            d["expected"] = {"verifyResult": "REJECT", "rejectCategory": "SIGNATURE_INVALID"}

        path, code, out, err = run_text(edited(self.text, edit))
        self.assertEqual(
            out,
            f"PASS  {path}\n"
            "       expected: REJECT [SIGNATURE_INVALID]\n"
            "       observed: REJECT[SIGNATURE_INVALID: Ed25519 signature did not verify against the canonical 5-field payload]\n\n"
            "summary: 1 pass, 0 fail (1 fixtures)\n",
        )
        self.assertEqual(err, "")
        self.assertEqual(code, 0)


class VerifierStateArrayOfAnotherTypeTest(unittest.TestCase):
    """A verifierState agentBindings or seenNonces that holds 0, false, ""
    or {} fails its fixture with a fixture error naming the member and the
    value's JSON type, before any check runs: under a signature that does
    not verify, and in a trustScoreComposition fixture, too. The cases are
    built from the replay fixture, whose REJECT [NONCE_REPLAY] rests on both
    members. ../go/verify_test.go builds the same cases and expects the
    same lines."""

    VALUES = ((0, "a number"), (False, "a boolean"), ("", "a string"), ({}, "an object"))

    def assert_fixture_error(self, text: str, line: str) -> None:
        path, code, out, err = run_text(text)
        self.assertEqual(out, f"FAIL  {path}\n       {line}\n\nsummary: 0 pass, 1 fail (1 fixtures)\n")
        self.assertEqual(err, "")
        self.assertEqual(code, 1)

    def test_value_that_is_not_an_array_or_null_is_a_fixture_error(self) -> None:
        replay = REPLAY.read_text(encoding="utf-8")

        def bad_signature(d: dict) -> None:
            d["challengeResponse"]["challenge"]["issuedAt"] = "2026-05-27T23:58:00Z"
            d["expected"]["rejectCategory"] = "SIGNATURE_INVALID"
            d["verifierState"]["seenNonces"] = 0

        def both(d: dict) -> None:
            d["verifierState"]["seenNonces"] = 0
            d["verifierState"]["agentBindings"] = 0

        cases = [
            (
                f"{member} {json.dumps(value)}",
                edited(replay, lambda d, m=member, v=value: d["verifierState"].update({m: v})),
                f"fixture error: verifierState.{member}: {kind}, not an array",
            )
            for member in ("agentBindings", "seenNonces")
            for value, kind in self.VALUES
        ] + [
            (
                "seenNonces 0 under a signature that does not verify",
                edited(replay, bad_signature),
                "fixture error: verifierState.seenNonces: a number, not an array",
            ),
            (
                "agentBindings and seenNonces both 0",
                edited(replay, both),
                "fixture error: verifierState.agentBindings: a number, not an array",
            ),
            (
                "seenNonces {} in a trustScoreComposition fixture",
                append_member(
                    (FIXTURES / "trust-score-measured-six-factors-capped.json").read_text(encoding="utf-8"),
                    '"verifierState": {"seenNonces": {}}',
                ),
                "fixture error: verifierState.seenNonces: an object, not an array",
            ),
        ]
        for name, text, line in cases:
            with self.subTest(name):
                self.assert_fixture_error(text, line)

    def test_checks_called_directly_raise_for_the_member(self) -> None:
        doc = json.loads(REPLAY.read_text(encoding="utf-8"))
        for member in ("agentBindings", "seenNonces"):
            for value, kind in self.VALUES:
                with self.subTest(f"{member} {json.dumps(value)}"):
                    vs = dict(doc["verifierState"], **{member: value})
                    with self.assertRaises(verify.FixtureError) as raised:
                        verify.verify_challenge_response(doc["challengeResponse"], vs)
                    self.assertEqual(str(raised.exception), f"verifierState.{member}: {kind}, not an array")


@unittest.skipUnless(hasattr(time, "tzset"), "time.tzset is not available on this platform")
class NoUtcOffsetTest(unittest.TestCase):
    """A date and time with no UTC offset, or a date alone, is not RFC 3339,
    and a fixture holding one prints the same lines under each of
    TIME_ZONES. As verifierState.clockRfc3339 it is a fixture error, as a
    clockRfc3339 the verifier cannot read is. A challenge issuedAt or
    expiresAt with no UTC offset, or one the verifier does not read, is
    rejected as PARSE_ERROR before check 1, under the shipped signature,
    which is over the same value with Z appended, and under a signature
    made over it as written: for each challenge case, the verdict, category
    and reason that ../go/verify.go gives the same file. The cases are built
    from the valid fixture, with the response echoing the challenge's edited
    member."""

    def setUp(self) -> None:
        self.text = VALID.read_text(encoding="utf-8")

    def assert_same_in_each_time_zone(self, text: str, gate: str, lines: str) -> None:
        """A file holding text prints gate and the file's path, then lines,
        then the summary line, under each of TIME_ZONES."""
        passed = gate == "PASS"
        summary = f"\nsummary: {int(passed)} pass, {int(not passed)} fail (1 fixtures)\n"
        for zone, hours in TIME_ZONES:
            with self.subTest(zone=zone), local_time_zone(zone):
                self.assertEqual(datetime(2026, 5, 28).astimezone().utcoffset(), timedelta(hours=hours))
                path, code, out, err = run_text(text)
                self.assertEqual(out, f"{gate}  {path}\n{lines}{summary}")
                self.assertEqual(err, "")
                self.assertEqual(code, 0 if passed else 1)

    def test_clock_with_no_utc_offset_is_a_fixture_error(self) -> None:
        for clock in ("2026-05-28T00:00:00", "2026-05-28"):
            with self.subTest(clock=clock):
                self.assert_same_in_each_time_zone(
                    edited(self.text, lambda d: d["verifierState"].update(clockRfc3339=clock)),
                    "FAIL",
                    "       fixture error: verifierState.clockRfc3339: "
                    f"cannot be read as a date-time (\"{clock}\" has no UTC offset)\n",
                )

    def test_challenge_timestamp_the_verifier_does_not_read_gets_the_go_verdict(self) -> None:
        no_offset = "has no UTC offset"
        # (member, value, signed as written, what keeps it from the form)
        cases = [
            ("expiresAt", "2026-05-28T00:03:00", False, no_offset),
            ("issuedAt", "2026-05-27T23:58:00", False, no_offset),
            ("expiresAt", "2026-05-28T00:03:00", True, no_offset),
            ("issuedAt", "2026-05-27T23:58:00", True, no_offset),
            ("expiresAt", "2026-05-28", True, no_offset),
            ("expiresAt", "tomorrow", True, FORM.format("").strip()),
        ]
        category = "PARSE_ERROR"
        for member, value, signed, problem in cases:
            reason = f'challenge.{member} is not an RFC 3339 date-time: "{value}" {problem}'

            def edit(d: dict) -> None:
                # The checks compare the response's echo of the member with
                # the challenge's, as written, before the signature check.
                for body in d["challengeResponse"].values():
                    body[member] = value
                if signed:
                    sign_as_written(d)
                d["expected"] = {"verifyResult": "REJECT", "rejectCategory": category}

            with self.subTest(member=member, value=value, signed=signed):
                self.assert_same_in_each_time_zone(
                    edited(self.text, edit),
                    "PASS",
                    f"       expected: REJECT [{category}]\n       observed: REJECT[{category}: {reason}]\n",
                )


# Timestamps both verifiers read: the value, the UTC form the verifier puts
# in the signed payload, and whether the time is after the valid fixture's
# verifier clock, 2026-05-28T00:00:00Z. ../go/verify_test.go holds the same
# table.
READ_TIMESTAMPS = (
    ("2026-05-28T00:03:00Z", "2026-05-28T00:03:00Z", True),
    ("2026-05-28T02:33:00+02:30", "2026-05-28T00:03:00Z", True),
    ("2026-05-27T23:03:00-01:00", "2026-05-28T00:03:00Z", True),
    ("2026-05-28T00:03:00-00:00", "2026-05-28T00:03:00Z", True),
    ("2026-05-28T00:03:00.999999999Z", "2026-05-28T00:03:00Z", True),
    ("2026-05-28T00:00:00.000000001Z", "2026-05-28T00:00:00Z", True),
    # A tenth digit of the fraction is cut, which leaves the clock itself.
    ("2026-05-28T00:00:00.0000000001Z", "2026-05-28T00:00:00Z", False),
    ("2024-02-29T23:30:00-01:00", "2024-03-01T00:30:00Z", False),
    ("0000-02-29T12:00:00Z", "0000-02-29T12:00:00Z", False),
    # A UTC time outside years 1 to 9999.
    ("0001-01-01T00:00:00+01:00", "0000-12-31T23:00:00Z", False),
    ("0000-01-01T00:00:00+23:59", "-0001-12-31T00:01:00Z", False),
    ("9999-12-31T23:59:59-01:00", "10000-01-01T00:59:59Z", True),
)

FORM = "{} is not of the form YYYY-MM-DDThh:mm:ss[.fraction] followed by Z, +hh:mm or -hh:mm"

# Timestamps neither verifier reads, which each puts in the signed payload
# as written, and the message each gives, with {} standing for the value as
# Go's strconv.QuoteToASCII writes it. ../go/verify_test.go holds the same
# table.
UNREAD_TIMESTAMPS = (
    ("2026-05-28T00:03Z", FORM),
    ("2026-05-28 00:03:00Z", FORM),
    ("20260528T000300Z", FORM),
    ("2026-W22-4T00:03:00Z", FORM),
    ("2026-05-28T00:03:00+0000", FORM),
    ("2026-05-28T00:03:00+00", FORM),
    ("2026-05-28T0:03:00Z", FORM),
    ("2026-05-28T00:03:00,5Z", FORM),
    ("2026-05-28t00:03:00z", FORM),
    ("2026-05-28T00:03:00.Z", FORM),
    ("2026-05-28T00:03:00Z\n", FORM),
    ("tomorrow", FORM),
    ("", FORM),
    # A year in fullwidth digits, characters outside ASCII that neither
    # verifier reads as digits.
    ("２０２６-05-28T00:03:00Z", FORM),
    ("2026-05-28T00:03:00", "{} has no UTC offset"),
    ("2026-05-28", "{} has no UTC offset"),
    ("2026-13-28T00:03:00Z", "the month of {} is out of range"),
    ("2026-02-29T00:03:00Z", "the day of {} is out of range"),
    ("2026-05-28T24:00:00Z", "the hour of {} is out of range"),
    ("2026-05-28T00:60:00Z", "the minute of {} is out of range"),
    ("2026-05-28T23:59:60Z", "the second of {} is out of range"),
    ("2026-05-28T00:03:00+24:00", "the UTC offset hour of {} is out of range"),
    ("2026-05-28T00:03:00+23:60", "the UTC offset minute of {} is out of range"),
)


class TimestampTest(unittest.TestCase):
    """A timestamp is read in the RFC 3339 form both verifiers read, as the
    same UTC time: each case in READ_TIMESTAMPS and UNREAD_TIMESTAMPS gets
    the verdict, category and reason that ../go/verify.go gives the same
    file, as a challenge issuedAt or expiresAt that the response echoes as
    written, under the shipped signature or under one made over the payload
    the verifier builds. A timestamp the verifier does not read, and one it
    reads as an instant outside the years 0000 to 9999 in UTC, is REJECT
    [PARSE_ERROR] before check 1, whatever the signature, with the value
    written as _quote_ascii writes it. The cases are built from the valid
    fixture."""

    def setUp(self) -> None:
        self.text = VALID.read_text(encoding="utf-8")

    def assert_verdict(self, edit: Callable[[dict], object], verdict: str, category: str = "", reason: str = "") -> None:
        """A copy of the valid fixture edited by edit, expecting verdict and
        category, passes with that verdict and the reason."""

        def expect(d: dict) -> None:
            edit(d)
            d["expected"] = {"verifyResult": verdict, **({"rejectCategory": category} if category else {})}

        path, code, out, err = run_text(edited(self.text, expect))
        if verdict == "ACCEPT":
            lines = (
                "       expected: ACCEPT\n       observed: ACCEPT\n"
                "       signature: ed25519=true (verified against agentDid \"did:opena2a:agent:agent_conformance_test_001\" bound key)\n"
            )
        else:
            lines = f"       expected: REJECT [{category}]\n       observed: REJECT[{category}: {reason}]\n"
        self.assertEqual(out, f"PASS  {path}\n{lines}\nsummary: 1 pass, 0 fail (1 fixtures)\n")
        self.assertEqual((code, err), (0, ""))

    def test_each_timestamp_is_read_as_in_go(self) -> None:
        for value, utc, _ in READ_TIMESTAMPS:
            with self.subTest(value=value):
                self.assertEqual(verify._normalize_rfc3339(value), utc)
        for value, problem in UNREAD_TIMESTAMPS:
            with self.subTest(value=value):
                self.assertEqual(verify._normalize_rfc3339(value), value)
                with self.assertRaises(ValueError) as unread:
                    verify._parse_rfc3339(value)
                self.assertEqual(str(unread.exception), problem.format(verify._quote_ascii(value)))

    def test_each_timestamp_gets_the_go_verdict(self) -> None:
        bad_signature = "Ed25519 signature did not verify against the canonical 5-field payload"
        shipped = "2026-05-28T00:03:00Z"
        # A UTC form with a sign or a fifth year digit is longer than shipped.
        outside = "{} names an instant outside the years 0000 to 9999 in UTC"
        cases = [(value, utc, after, "" if len(utc) == len(shipped) else outside) for value, utc, after in READ_TIMESTAMPS]
        cases += [(value, value, False, problem) for value, problem in UNREAD_TIMESTAMPS]
        for value, signed, after, problem in cases:

            def set_member(member: str, sign: bool = False) -> Callable[[dict], None]:
                def edit(d: dict) -> None:
                    d["challengeResponse"]["challenge"][member] = value
                    d["challengeResponse"]["response"][member] = value
                    if sign:
                        sign_as_written(d, **{member: signed})

                return edit

            def form_defect(member: str) -> str:
                return f"challenge.{member} is not an RFC 3339 date-time: " + problem.replace("{}", verify._quote_ascii(value), 1)

            with self.subTest(value=value, member="expiresAt", signature="shipped"):
                if problem:
                    self.assert_verdict(set_member("expiresAt"), "REJECT", "PARSE_ERROR", form_defect("expiresAt"))
                elif signed == shipped:
                    self.assert_verdict(set_member("expiresAt"), "ACCEPT")
                else:
                    self.assert_verdict(set_member("expiresAt"), "REJECT", "SIGNATURE_INVALID", bad_signature)
            with self.subTest(value=value, member="issuedAt", signature="over " + signed):
                if problem:
                    self.assert_verdict(set_member("issuedAt", sign=True), "REJECT", "PARSE_ERROR", form_defect("issuedAt"))
                else:
                    self.assert_verdict(set_member("issuedAt", sign=True), "ACCEPT")
            with self.subTest(value=value, member="expiresAt", signature="over " + signed):
                if problem:
                    self.assert_verdict(set_member("expiresAt", sign=True), "REJECT", "PARSE_ERROR", form_defect("expiresAt"))
                elif after:
                    self.assert_verdict(set_member("expiresAt", sign=True), "ACCEPT")
                else:
                    reason = f"verifier clock 2026-05-28T00:00:00Z is not before challenge.expiresAt {signed}"
                    self.assert_verdict(set_member("expiresAt", sign=True), "REJECT", "CHALLENGE_EXPIRED", reason)

    def test_unreadable_expires_at_reason_quotes_the_value(self) -> None:
        """The reason for a signed expiresAt the verifier does not read
        shows the value as Go's strconv.QuoteToASCII writes it, whatever
        quotes, control characters or characters outside ASCII it holds: the
        PARSE_ERROR reason the fixture gets before check 1, and the
        CHALLENGE_EXPIRED reason the expiry check gives the same transcript.
        ../go/verify_test.go holds the same cases and expects the same
        lines."""
        form = " is not of the form YYYY-MM-DDThh:mm:ss[.fraction] followed by Z, +hh:mm or -hh:mm"
        for value, problem in (
            ("tomorrow", '"tomorrow"' + form),
            ("it's \"soon\" \\", r'''"it's \"soon\" \\"''' + form),
            ("2026-05-28T00:03:00Z\n", r'"2026-05-28T00:03:00Z\n"' + form),
            ("nul\x00esc\x1bdel\x7f", r'"nul\x00esc\x1bdel\x7f"' + form),
            ("nel\u0085rtl\u202e", r'"nel\u0085rtl\u202e"' + form),
            ("demain à midi", r'"demain \u00e0 midi"' + form),
            ("２０２６-05-28T00:03:00Z", r'"\uff12\uff10\uff12\uff16-05-28T00:03:00Z"' + form),
            ("astral\U0001d400", r'"astral\U0001d400"' + form),
            ("2026-05-28", '"2026-05-28" has no UTC offset'),
            ("2026-05-28T24:00:00Z", 'the hour of "2026-05-28T24:00:00Z" is out of range'),
        ):

            def edit(d: dict) -> None:
                for body in d["challengeResponse"].values():
                    body["expiresAt"] = value
                sign_as_written(d)

            with self.subTest(value=value):
                self.assert_verdict(edit, "REJECT", "PARSE_ERROR", f"challenge.expiresAt is not an RFC 3339 date-time: {problem}")
                doc = json.loads(self.text)
                edit(doc)
                self.assertEqual(
                    verify.verify_challenge_response(doc["challengeResponse"], doc["verifierState"]),
                    verify.Result("REJECT", "CHALLENGE_EXPIRED", f"challenge.expiresAt is not RFC 3339: {problem}"),
                )

    def test_clock_outside_years_1_to_9999_is_read(self) -> None:
        def clock(value: str) -> Callable[[dict], None]:
            return lambda d: d["verifierState"].update(clockRfc3339=value)

        self.assert_verdict(clock("0001-01-01T00:00:00+01:00"), "ACCEPT")
        self.assert_verdict(
            clock("9999-12-31T23:59:59-01:00"),
            "REJECT",
            "CHALLENGE_EXPIRED",
            "verifier clock 10000-01-01T00:59:59Z is not before challenge.expiresAt 2026-05-28T00:03:00Z",
        )


# The issuer of every transcript the tests build at run time.
PROBE_ISSUER = "did:opena2a:authority:issuer.example"


def b64(raw: bytes) -> str:
    """raw as unpadded base64."""
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def probe_bytes(b: int, n: int) -> str:
    """n bytes, each b, as unpadded base64."""
    return b64(bytes([b]) * n)


class ProbeAgent:
    """An agent DID with an Ed25519 key generated for the test run."""

    def __init__(self, did: str) -> None:
        self.did = did
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    def binding(self) -> dict:
        return {"agentDid": self.did, "algorithm": "Ed25519", "publicKeyHex": self.public.hex()}


def probe_challenge(agent: ProbeAgent, nonce: str) -> dict:
    """A challenge body minted for agent by PROBE_ISSUER that carries nonce
    and expires at 2026-05-28T00:03:00Z."""
    return {
        "challenge": probe_bytes(7, 32),
        "agentDid": agent.did,
        "nonce": nonce,
        "issuedAt": "2026-05-27T23:58:00Z",
        "expiresAt": "2026-05-28T00:03:00Z",
        "issuerDid": PROBE_ISSUER,
    }


def probe_answer(cb: dict, signer: ProbeAgent, echoed_agent_did: str, **edits: str) -> dict:
    """signer's response to cb: the five challenge fields echoed with
    echoed_agent_did as the agentDid, then edits applied, and a signature
    over cb's canonical payload under signer's key."""
    response = {
        "agentDid": echoed_agent_did,
        "challenge": cb["challenge"],
        "nonce": cb["nonce"],
        "issuedAt": cb["issuedAt"],
        "expiresAt": cb["expiresAt"],
        "signature": b64(signer.key.sign(verify.canonical_challenge_response_payload(cb))),
        "publicKey": b64(signer.public),
        "keyId": signer.did + "#key-1",
        "signedAt": "2026-05-27T23:58:30Z",
        "algorithm": "Ed25519",
    }
    response.update(edits)
    return response


def pass_block(path: Path, category: str, line: str) -> str:
    """The output of a run over one fixture that passes with the verdict
    category (empty for ACCEPT) and line: the reject reason, or the note an
    ACCEPT prints."""
    if not category:
        return (
            f"PASS  {path}\n       expected: ACCEPT\n       observed: ACCEPT\n       {line}\n\n"
            "summary: 1 pass, 0 fail (1 fixtures)\n"
        )
    return (
        f"PASS  {path}\n       expected: REJECT [{category}]\n       observed: REJECT[{category}: {line}]\n\n"
        "summary: 1 pass, 0 fail (1 fixtures)\n"
    )


def fail_block(path: Path, line: str) -> str:
    """The output of a run over one fixture that fails with line."""
    return f"FAIL  {path}\n       {line}\n\nsummary: 0 pass, 1 fail (1 fixtures)\n"


def echo_mismatch(field: str, echoed: str, signed: str) -> str:
    """The reason for a response echo of field that differs from the
    challenge body's, for values of printable ASCII with no " or \\, which
    the reason writes between double quotes as they are."""
    return f'response.{field} "{echoed}" does not match challenge.{field} "{signed}"'


class ChallengeBodyChecksTest(unittest.TestCase):
    """Each of the five fields a response echoes must equal the challenge
    body's, which the signature covers, or the transcript is REJECT
    [SIGNATURE_INVALID] naming the field; the fields are compared as written.
    The bound-key check reads the challenge body's agentDid and the nonce
    check its nonce, and the trusted-issuer check runs fifth, REJECT
    [UNTRUSTED_ISSUER]. Each transcript is signed at run time under keys
    generated for the test. ../go/verify_test.go builds the same cases and
    expects the same lines."""

    def test_checks_read_the_challenge_body(self) -> None:
        a = ProbeAgent("did:opena2a:agent:probe_a")
        b = ProbeAgent("did:opena2a:agent:probe_b")
        seen, fresh = probe_bytes(1, 16), probe_bytes(2, 16)
        cb = probe_challenge(a, fresh)
        replayed = probe_challenge(a, seen)

        def state(issuers: object, *bound: ProbeAgent, clock: str = "2026-05-28T00:00:00Z") -> dict:
            return {
                "clockRfc3339": clock,
                "trustedIssuers": issuers,
                "agentBindings": [p.binding() for p in bound],
                "seenNonces": [seen],
            }

        trusted = [PROBE_ISSUER]
        other_issuer = ["did:opena2a:authority:other.example"]
        not_trusted = f"challenge.issuerDid \"{PROBE_ISSUER}\" is not in verifierState.trustedIssuers"
        cases = [
            (
                "the challenged agent answers",
                cb, probe_answer(cb, a, a.did), state(trusted, a),
                "", f"signature: ed25519=true (verified against agentDid \"{a.did}\" bound key)",
            ),
            (
                "the response echoes a nonce the challenge body does not carry",
                replayed, probe_answer(replayed, a, a.did, nonce=fresh), state(trusted, a),
                "SIGNATURE_INVALID", echo_mismatch("nonce", fresh, seen),
            ),
            (
                "the challenge body's nonce was already seen",
                replayed, probe_answer(replayed, a, a.did), state(trusted, a),
                "NONCE_REPLAY", "challenge.nonce was already seen by the verifier",
            ),
            (
                "another agent answers under its own key and DID",
                cb, probe_answer(cb, b, b.did), state(trusted, a, b),
                "SIGNATURE_INVALID", echo_mismatch("agentDid", b.did, a.did),
            ),
            (
                "another agent's key echoes the challenged agent's DID",
                cb, probe_answer(cb, b, a.did), state(trusted, a, b),
                "UNTRUSTED_KEY",
                f"response.publicKey does not match bound key for agentDid \"{a.did}\" "
                f"(got \"{b.public.hex()[:16]}\"..., bound is \"{a.public.hex()[:16]}\"...)",
            ),
            (
                "the challenged agent has no binding",
                cb, probe_answer(cb, a, a.did), state(trusted, b),
                "UNTRUSTED_KEY", f"challenge.agentDid \"{a.did}\" has no agentBinding in verifierState",
            ),
            (
                "the response echoes another challenge",
                cb, probe_answer(cb, a, a.did, challenge=probe_bytes(8, 32)), state(trusted, a),
                "SIGNATURE_INVALID", echo_mismatch("challenge", probe_bytes(8, 32), cb["challenge"]),
            ),
            (
                "the response echoes issuedAt in another spelling of the same instant",
                cb, probe_answer(cb, a, a.did, issuedAt="2026-05-27T23:58:00+00:00"), state(trusted, a),
                "SIGNATURE_INVALID", echo_mismatch("issuedAt", "2026-05-27T23:58:00+00:00", cb["issuedAt"]),
            ),
            (
                "the response echoes another expiresAt",
                cb, probe_answer(cb, a, a.did, expiresAt="2026-05-28T00:13:00Z"), state(trusted, a),
                "SIGNATURE_INVALID", echo_mismatch("expiresAt", "2026-05-28T00:13:00Z", cb["expiresAt"]),
            ),
            (
                "an echo that differs under an unbound key",
                replayed, probe_answer(replayed, b, a.did, nonce=fresh), state(trusted, a),
                "SIGNATURE_INVALID", echo_mismatch("nonce", fresh, seen),
            ),
            (
                "the issuer is not trusted",
                cb, probe_answer(cb, a, a.did), state(other_issuer, a),
                "UNTRUSTED_ISSUER", not_trusted,
            ),
            (
                "no issuer is trusted",
                cb, probe_answer(cb, a, a.did), state(None, a),
                "UNTRUSTED_ISSUER", not_trusted,
            ),
            (
                "an expired challenge from an untrusted issuer",
                cb, probe_answer(cb, a, a.did), state(other_issuer, a, clock="2026-05-28T00:05:00Z"),
                "CHALLENGE_EXPIRED",
                "verifier clock 2026-05-28T00:05:00Z is not before challenge.expiresAt 2026-05-28T00:03:00Z",
            ),
            (
                "a seen nonce from an untrusted issuer",
                replayed, probe_answer(replayed, a, a.did), state(other_issuer, a),
                "NONCE_REPLAY", "challenge.nonce was already seen by the verifier",
            ),
        ]
        for name, challenge, response, vs, category, line in cases:
            with self.subTest(name):
                expected = {"verifyResult": "REJECT", "rejectCategory": category} if category else {"verifyResult": "ACCEPT"}
                fixture = {
                    "name": "probe",
                    "fixtureType": "challengeResponse",
                    "verifierState": vs,
                    "expected": expected,
                    "challengeResponse": {"challenge": challenge, "response": response},
                }
                path, code, out, err = run_text(json.dumps(fixture, indent=2) + "\n")
                self.assertEqual(out, pass_block(path, category, line))
                self.assertEqual(err, "")
                self.assertEqual(code, 0)


# Values written as JSON string text, each with the text a reason or note
# line writes for it, Go's strconv.QuoteToASCII's.
# ../go/verify_test.go holds the same table as quoteProbes.
QUOTE_PROBES = (
    ('"public\\u212aey"', '"public\\u212aey"'),
    ('"\\u0131ssuedAt"', '"\\u0131ssuedAt"'),
    ('"\\u0130d"', '"\\u0130d"'),
    ('"i\\u017f\\u017fuedAt"', '"i\\u017f\\u017fuedAt"'),
    ('"issued_at"', '"issued_at"'),
    ('"TRUSTLEVEL"', '"TRUSTLEVEL"'),
    ('""', '""'),
    ('"did:opena2a:authority:opena2a.org "', '"did:opena2a:authority:opena2a.org "'),
    ('"a\\nb"', '"a\\nb"'),
    ('"nul\\u0000"', '"nul\\x00"'),
    ('"del\\u007f"', '"del\\x7f"'),
    ('"rtl\\u202eabc"', '"rtl\\u202eabc"'),
    ('"zw\\u200bsp"', '"zw\\u200bsp"'),
    ('"astral\\ud835\\udc00"', '"astral\\U0001d400"'),
    ('"lone\\ud800"', '"lone\\ufffd"'),
    ('"q\\"b\\\\s"', '"q\\"b\\\\s"'),
    ('"2026-05-27T23:58:00+00:00"', '"2026-05-27T23:58:00+00:00"'),
)


class QuotedValueTest(unittest.TestCase):
    """A response echo that differs from the challenge body shows both
    values, and the UNTRUSTED_ISSUER reason shows the issuerDid, each as Go's
    strconv.QuoteToASCII writes it, so a line feed in a value is written as
    \\n on the reason's line. The cases are built from the valid fixture.
    Each value of QUOTE_PROBES, read from its JSON string text as the
    verifier reads a fixture's strings, is written as its quoted text.
    ../go/verify_test.go builds the same cases, holds the same table and
    expects the same lines."""

    def setUp(self) -> None:
        self.text = VALID.read_text(encoding="utf-8")

    def test_echo_and_issuer_reasons_quote_the_values(self) -> None:
        for name, body, member, value, category, reason in (
            (
                "issuedAt echoed in another spelling of the same instant", "response", "issuedAt",
                "2026-05-27T23:58:00+00:00", "SIGNATURE_INVALID",
                'response.issuedAt "2026-05-27T23:58:00+00:00" does not match challenge.issuedAt "2026-05-27T23:58:00Z"',
            ),
            (
                "an issuerDid holding a line feed", "challenge", "issuerDid",
                "did:opena2a:authority:opena2a.org\n", "UNTRUSTED_ISSUER",
                'challenge.issuerDid "did:opena2a:authority:opena2a.org\\n" is not in verifierState.trustedIssuers',
            ),
        ):
            with self.subTest(name):
                d = json.loads(self.text)
                d["challengeResponse"][body][member] = value
                d["expected"] = {"verifyResult": "REJECT", "rejectCategory": category}
                path, code, out, err = run_text(json.dumps(d, indent=2) + "\n")
                self.assertEqual(out, pass_block(path, category, reason))
                self.assertEqual((code, err), (0, ""))

    def test_each_probe_is_written_as_go_writes_it(self) -> None:
        for text, quoted in QUOTE_PROBES:
            with self.subTest(text):
                self.assertEqual(verify._quote_ascii(json.loads(text)), quoted)


# A value outside ASCII for each signed field that holds no timestamp,
# whose characters outside ASCII are of two, three and four UTF-8 bytes in
# turn; a \u escape writes the four-byte one as a surrogate pair.
# UNREAD_TIMESTAMPS holds one for issuedAt and expiresAt.
# ../go/verify_test.go holds the same table.
NON_ASCII_FIELDS = (
    ("agentDid", "did:web:example.org:agents:café"),
    ("challenge", "挑戦"),
    ("nonce", "nonce-\U00010348"),
)

# The agentDid of the valid fixture.
VALID_AGENT_DID = "did:opena2a:agent:agent_conformance_test_001"


class NonAsciiFieldTest(unittest.TestCase):
    """The signed payload is the canonical form encoded as UTF-8, as the Go
    verifier encodes it. Each field of NON_ASCII_FIELDS, set in the
    challenge body, echoed by the response and, for agentDid, bound in
    verifierState, is ACCEPT under a signature made over the UTF-8 payload
    with the agent's bound key, and REJECT [SIGNATURE_INVALID] under the
    shipped signature, whether the file writes the value as UTF-8 or with
    \\u escapes. A file written as UTF-8 is read as UTF-8 under the C
    locale. The cases are built from the valid fixture. ../go/verify_test.go
    builds the same cases, all but the one under the C locale, and expects
    the same lines."""

    def setUp(self) -> None:
        self.text = VALID.read_text(encoding="utf-8")

    def fixture(self, member: str, value: str, signed: bool) -> dict:
        """The valid fixture with member set to value in both bodies and, for
        agentDid, in the agentBindings entry: signed over the UTF-8 payload
        and expecting ACCEPT when signed is true, else under the shipped
        signature and expecting REJECT [SIGNATURE_INVALID]."""
        d = json.loads(self.text)
        for body in d["challengeResponse"].values():
            body[member] = value
        if member == "agentDid":
            d["verifierState"]["agentBindings"][0]["agentDid"] = value
        if signed:
            sign_as_written(d)
            d["expected"] = {"verifyResult": "ACCEPT"}
        else:
            d["expected"] = {"verifyResult": "REJECT", "rejectCategory": "SIGNATURE_INVALID"}
        return d

    def test_each_field_gets_the_go_verdict(self) -> None:
        for member, value in NON_ASCII_FIELDS:
            # The agentDid the note shows, as Go's strconv.QuoteToASCII writes it.
            quoted_did = '"did:web:example.org:agents:caf\\u00e9"' if member == "agentDid" else f'"{VALID_AGENT_DID}"'
            for signed, category, line in (
                (True, "", f"signature: ed25519=true (verified against agentDid {quoted_did} bound key)"),
                (False, "SIGNATURE_INVALID", "Ed25519 signature did not verify against the canonical 5-field payload"),
            ):
                for escaped in (False, True):
                    with self.subTest(member=member, signed=signed, escaped=escaped):
                        text = json.dumps(self.fixture(member, value, signed), indent=2, ensure_ascii=escaped) + "\n"
                        self.assertIn(json.dumps(value, ensure_ascii=escaped), text)
                        self.assertEqual(text.isascii(), escaped)
                        path, code, out, err = run_text(text)
                        self.assertEqual(out, pass_block(path, category, line))
                        self.assertEqual((code, err), (0, ""))

    def test_file_is_read_as_utf8_under_the_c_locale(self) -> None:
        # The C locale with UTF-8 mode and locale coercion turned off, under
        # which the locale's encoding was US-ASCII on macOS when this test
        # was written. Standard output is UTF-8.
        env = dict(os.environ, LC_ALL="C", PYTHONUTF8="0", PYTHONCOERCECLOCALE="0", PYTHONIOENCODING="utf-8")
        encoding = subprocess.run(
            [sys.executable, "-c", "import locale; print(locale.getpreferredencoding(False))"],
            env=env, capture_output=True, text=True, check=True,
        ).stdout.strip()
        if codecs.lookup(encoding).name == "utf-8":
            self.skipTest(f"the locale's encoding is {encoding} under LC_ALL=C here")
        member, value = NON_ASCII_FIELDS[0]
        text = json.dumps(self.fixture(member, value, True), indent=2, ensure_ascii=False) + "\n"
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "fixture.json"
            path.write_text(text, encoding="utf-8")
            run = subprocess.run(
                [sys.executable, str(Path(verify.__file__).resolve()), str(path)],
                env=env, capture_output=True, encoding="utf-8",
            )
        line = 'signature: ed25519=true (verified against agentDid "did:web:example.org:agents:caf\\u00e9" bound key)'
        self.assertEqual(run.stdout, pass_block(path, "", line))
        self.assertEqual((run.returncode, run.stderr), (0, ""))


class FixtureThatIsNotUnicodeTest(unittest.TestCase):
    """A fixture file holding bytes that are not UTF-8, or a string value
    holding an unpaired surrogate escape, fails to load with a line giving
    the byte offset of the first one. A surrogate pair and an escaped
    backslash before ud800 load. The cases are built from the valid fixture
    at run time, so no file in the repository holds bytes that are not UTF-8.
    ../go/verify_test.go builds the same cases and expects the same lines."""

    def setUp(self) -> None:
        self.raw = VALID.read_bytes()

    def set(self, raw: bytes, name: str, n: int, value: bytes) -> bytes:
        """raw with the string value of the nth member name, counted from 0,
        written as value between its quotes."""
        key = json.dumps(name).encode("utf-8") + b': "'
        parts = raw.split(key, n + 1)
        self.assertEqual(len(parts), n + 2, f"the fixture writes {key!r} fewer than {n + 1} times")
        rest = parts[n + 1].split(b'"', 1)[1]
        return key.join(parts[: n + 1]) + key + value + b'"' + rest

    def both(self, name: str, challenge: bytes, response: bytes) -> bytes:
        """The valid fixture with the member name set in the challenge body
        and in the response body."""
        return self.set(self.set(self.raw, name, 0, challenge), name, 1, response)

    def append(self, member: bytes) -> bytes:
        """The valid fixture with member as the last of its top-level object."""
        return append_member(self.raw.decode("utf-8"), "MEMBER").encode("utf-8").replace(b"MEMBER", member)

    def run_bytes(self, raw: bytes) -> tuple[Path, int, str, str]:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "fixture.json"
            path.write_bytes(raw)
            return (path, *run_main(path))

    def test_text_that_is_not_unicode_is_a_load_error(self) -> None:
        surrogate, not_utf8 = "unpaired surrogate escape ", "invalid UTF-8"
        for name, raw, problem, at in (
            (
                "an unpaired surrogate in a signed field",
                self.both("nonce", rb"a\ud800", rb"a\ud800"), surrogate + r"\ud800", rb"\ud800",
            ),
            (
                "two different unpaired surrogates in the two challenge members",
                self.both("challenge", rb"\ud800", rb"\udbff"), surrogate + r"\ud800", rb"\ud800",
            ),
            (
                "bytes that are not UTF-8 in a signed field",
                self.both("nonce", b"a\xff", b"a\xff"), not_utf8, b"\xff",
            ),
            (
                "an unpaired surrogate in response.challenge alone",
                self.set(self.raw, "challenge", 1, rb"\uDFFF"), surrogate + r"\uDFFF", rb"\uDFFF",
            ),
            (
                "a high surrogate before a pair",
                self.set(self.raw, "nonce", 0, rb"\udbff\ud800\udf48"), surrogate + r"\udbff", rb"\udbff",
            ),
            (
                "a low surrogate after a pair",
                self.set(self.raw, "nonce", 0, rb"\ud800\udf48\udf49"), surrogate + r"\udf49", rb"\udf49",
            ),
            (
                "a high surrogate before another escape",
                self.set(self.raw, "nonce", 0, rb"\ud801\u0041"), surrogate + r"\ud801", rb"\ud801",
            ),
            (
                "an unpaired surrogate after characters outside ASCII",
                self.set(self.raw, "description", 0, r"挑戦\ud800".encode("utf-8")), surrogate + r"\ud800", rb"\ud800",
            ),
            (
                "an unpaired surrogate after carriage returns",
                self.set(self.raw, "nonce", 0, rb"\ud800").replace(b"\n", b"\r\n"), surrogate + r"\ud800", rb"\ud800",
            ),
            (
                "an unpaired surrogate in a member no check reads",
                self.append(rb'"note": [{"a": "\ud800"}]'), surrogate + r"\ud800", rb"\ud800",
            ),
            (
                "an unpaired surrogate in a name before one in a value",
                self.append(rb'"\ud800" : "\udbff"'), surrogate + r"\udbff", rb"\udbff",
            ),
            (
                "an unpaired surrogate and a repeated member name",
                self.append(rb'"a": 1, "a": "\ud800"'), surrogate + r"\ud800", rb"\ud800",
            ),
            (
                "a surrogate encoded as three bytes",
                self.set(self.raw, "nonce", 0, b"\xed\xa0\x80"), not_utf8, b"\xed",
            ),
            (
                "a UTF-8 sequence cut short",
                self.set(self.raw, "nonce", 0, "挑".encode("utf-8") + b"\xe6\x88"), not_utf8, b'\xe6\x88"',
            ),
            (
                "bytes that are not UTF-8 in a member name",
                self.append(b'"\xff": 1'), not_utf8, b"\xff",
            ),
            (
                "bytes that are not UTF-8 after an unpaired surrogate",
                self.both("nonce", rb"\ud800", b"\xff"), not_utf8, b"\xff",
            ),
        ):
            with self.subTest(name):
                path, code, out, err = self.run_bytes(raw)
                self.assertEqual(out, fail_block(path, f"parse error: {problem} at byte offset {raw.index(at)}"))
                self.assertEqual((code, err), (1, ""))

    def test_unicode_text_loads(self) -> None:
        line = f'signature: ed25519=true (verified against agentDid "{VALID_AGENT_DID}" bound key)'
        for name, raw in (
            ("a surrogate pair", self.set(self.raw, "description", 0, rb"\ud800\udf48")),
            ("an escaped backslash before ud800", self.set(self.raw, "description", 0, rb"\\ud800")),
            (
                "U+FFFD as written and as an escape",
                self.set(self.raw, "description", 0, chr(0xFFFD).encode("utf-8") + rb"\ufffd"),
            ),
            ("an unpaired surrogate in a member name", self.append(rb'"\ud800" : "a"')),
        ):
            with self.subTest(name):
                path, code, out, err = self.run_bytes(raw)
                self.assertEqual(out, pass_block(path, "", line))
                self.assertEqual((code, err), (0, ""))


class RepeatedChallengeResponseMemberTest(unittest.TestCase):
    """challengeResponse is fixture format around the two §5.1 bodies, so a
    member it writes twice fails the fixture to load with the line of the
    other repeated members, and a member spelled in another case is not read
    as challenge or response. A member repeated inside a body is not a load
    error: the fixture loads, and the member-name rule rejects the transcript
    before check 1. A body is the member challenge or response of the top-level
    challengeResponse, so a repeat in a top-level member named
    challengeResponse.challenge or challengeResponse.response, or in
    challengeResponse.challenge under a member with the empty name, is a load
    error. The cases are built from the valid fixture. ../go/verify_test.go
    builds the same cases and expects the same lines."""

    def setUp(self) -> None:
        self.text = VALID.read_text(encoding="utf-8")
        self.container = member_text(self.text, "challengeResponse")
        bodies = json.loads(self.container.removeprefix('"challengeResponse": '))
        self.challenge, self.response = bodies["challenge"], bodies["response"]

    def with_container(self, *members: str) -> str:
        """The valid fixture with challengeResponse written as members."""
        return self.text.replace(self.container, '"challengeResponse": {' + ", ".join(members) + "}", 1)

    def test_repeated_member_is_a_load_error(self) -> None:
        def m(name: str, value: object) -> str:
            return json.dumps(name) + ": " + json.dumps(value)

        without_nonce = {k: v for k, v in self.response.items() if k != "nonce"}
        repeats = [
            (
                "response twice, the later copy without nonce",
                self.with_container(m("challenge", self.challenge), m("response", self.response), m("response", without_nonce)),
                "challengeResponse.response",
            ),
            (
                "response twice, both copies the same",
                self.with_container(m("challenge", self.challenge), m("response", self.response), m("response", self.response)),
                "challengeResponse.response",
            ),
            (
                "challenge twice, the later copy with another nonce",
                self.with_container(
                    m("challenge", self.challenge),
                    m("challenge", dict(self.challenge, nonce=probe_bytes(3, 16))),
                    m("response", self.response),
                ),
                "challengeResponse.challenge",
            ),
            (
                "another member twice",
                self.with_container(m("challenge", self.challenge), m("response", self.response), m("note", 1), m("note", 2)),
                "challengeResponse.note",
            ),
            (
                "a top-level member named challengeResponse.challenge",
                append_member(self.text, '"challengeResponse.challenge": {"a": 1, "a": 2}'),
                "challengeResponse.challenge.a",
            ),
            (
                "a top-level member named challengeResponse.response",
                append_member(self.text, '"challengeResponse.response": {"a": 1, "a": 2}'),
                "challengeResponse.response.a",
            ),
            (
                "challengeResponse.challenge inside a member with the empty name",
                append_member(self.text, '"": {"challengeResponse": {"challenge": {"a": 1, "a": 2}}}'),
                "challengeResponse.challenge.a",
            ),
        ]
        for name, text, member in repeats:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, fail_block(path, f"parse error: {verify._quote_ascii(member)}: duplicate member name"))
                self.assertEqual(err, "")
                self.assertEqual(code, 1)

    def test_case_variant_keeps_the_verdict_and_repeat_inside_a_body_is_rejected(self) -> None:
        def m(name: str, value: object) -> str:
            return json.dumps(name) + ": " + json.dumps(value)

        response = json.dumps(self.response)
        key_id = m("keyId", self.response["keyId"])
        accepts = [
            (
                "Response beside response, with another signature",
                self.with_container(
                    m("challenge", self.challenge),
                    m("response", self.response),
                    m("Response", dict(self.response, signature=probe_bytes(0, 64))),
                ),
            ),
            (
                "Challenge beside challenge, with another nonce",
                self.with_container(
                    m("challenge", self.challenge),
                    m("Challenge", dict(self.challenge, nonce=probe_bytes(3, 16))),
                    m("response", self.response),
                ),
            ),
        ]
        note = "signature: ed25519=true (verified against agentDid \"did:opena2a:agent:agent_conformance_test_001\" bound key)"
        for name, text in accepts:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, pass_block(path, "", note))
                self.assertEqual(err, "")
                self.assertEqual(code, 0)

        with self.subTest("keyId twice inside the response body, both copies the same"):
            path, code, out, err = run_text(
                self.with_container(
                    m("challenge", self.challenge),
                    '"response": ' + response.replace(key_id, key_id + ", " + key_id, 1),
                )
            )
            reason = member_name_reason("response", "duplicate", '"keyId"')
            self.assertEqual(
                out,
                f"FAIL  {path}\n       expected: ACCEPT\n       observed: REJECT[PARSE_ERROR: {reason}]\n\n"
                "summary: 0 pass, 1 fail (1 fixtures)\n",
            )
            self.assertEqual(err, "")
            self.assertEqual(code, 1)


def member_name_reason(body: str, defect: str, quoted: str) -> str:
    """The PARSE_ERROR reason for a member name of body, written as quoted,
    that the member-name rule refuses as defect."""
    return f"{body} contains {defect} member {quoted} (member names are compared exactly, after JSON escapes are resolved)"


class BodyMemberNameRuleTest(unittest.TestCase):
    """Before check 1, an object in either §5.1 body that writes one member
    name twice, or a body member whose name §5.1.1 or §5.1.2 does not give
    that body, is REJECT [PARSE_ERROR]. Names are compared code point for
    code point after JSON escapes are resolved, never folded, and the reason
    writes the name as _quote_ascii writes it. The duplicate test runs over
    the challenge body, then the response body, and before the defined-name
    test over the two in the same order. In a body the duplicate test names
    the object that opens first, and in it the name whose second occurrence
    comes first; the defined-name test names the first undefined member in
    document order. The rule holds whatever the JSON type of the values. The
    cases are built from the valid fixture. ../go/verify_test.go builds the
    same cases and expects the same lines."""

    def setUp(self) -> None:
        self.text = VALID.read_text(encoding="utf-8")
        self.container = member_text(self.text, "challengeResponse")
        bodies = json.loads(self.container.removeprefix('"challengeResponse": '))
        self.challenge, self.response = json.dumps(bodies["challenge"]), json.dumps(bodies["response"])

    def fixture(self, challenge: str, response: str) -> str:
        """The valid fixture with the two bodies written as given and the
        expected outcome REJECT [PARSE_ERROR]."""
        text = self.text.replace(
            self.container, '"challengeResponse": {"challenge": ' + challenge + ', "response": ' + response + "}", 1
        )
        return text.replace(
            member_text(self.text, "expected"), '"expected": {"verifyResult": "REJECT", "rejectCategory": "PARSE_ERROR"}', 1
        )

    @staticmethod
    def value(body: str, name: str) -> str:
        """The value of the member name of body, as written."""
        return member_text(body, name).removeprefix(json.dumps(name) + ": ")

    @staticmethod
    def after(body: str, name: str, *members: str) -> str:
        """body with members, each written as text, added after its member
        name."""
        member = member_text(body, name)
        return body.replace(member, member + ", " + ", ".join(members), 1)

    def test_rule_rejects_before_check_1(self) -> None:
        challenge, response, value, after = self.challenge, self.response, self.value, self.after
        agent_twice = after(response, "agentDid", '"agentDid": "did:opena2a:agent:agent_conformance_test_002"')
        nonce_escaped = after(challenge, "nonce", '"n\\u006fnce": ' + value(challenge, "nonce"))
        key_id_twice = after(response, "keyId", '"keyId": ' + value(response, "keyId"))
        nonce_case = after(challenge, "nonce", '"Nonce": ' + value(challenge, "nonce"))
        clock = member_text(self.text, "clockRfc3339")
        nonce, signed_at = member_text(challenge, "nonce"), member_text(response, "signedAt")
        cases = [
            (
                "a response member written twice, the second time with another DID",
                self.fixture(challenge, agent_twice),
                member_name_reason("response", "duplicate", '"agentDid"'),
            ),
            (
                "a challenge member written twice with one value, the second name with an escape",
                self.fixture(nonce_escaped, response),
                member_name_reason("challenge", "duplicate", '"nonce"'),
            ),
            (
                "a response member written twice with one value",
                self.fixture(challenge, key_id_twice),
                member_name_reason("response", "duplicate", '"keyId"'),
            ),
            (
                "publicKey with U+212A KELVIN SIGN in place of the K",
                self.fixture(challenge, after(response, "publicKey", '"public\\u212aey": ' + value(response, "publicKey"))),
                member_name_reason("response", "undefined", '"public\\u212aey"'),
            ),
            (
                "issuedAt with U+0131 LATIN SMALL LETTER DOTLESS I in place of the i",
                self.fixture(challenge, after(response, "issuedAt", '"\\u0131ssuedAt": ' + value(response, "issuedAt"))),
                member_name_reason("response", "undefined", '"\\u0131ssuedAt"'),
            ),
            (
                "issued_at",
                self.fixture(challenge, after(response, "issuedAt", '"issued_at": ' + value(response, "issuedAt"))),
                member_name_reason("response", "undefined", '"issued_at"'),
            ),
            (
                "PublicKey holding a number",
                self.fixture(challenge, after(response, "publicKey", '"PublicKey": 7')),
                member_name_reason("response", "undefined", '"PublicKey"'),
            ),
            (
                "a challenge member named Nonce",
                self.fixture(nonce_case, response),
                member_name_reason("challenge", "undefined", '"Nonce"'),
            ),
            (
                "a member written twice in each body: the challenge body is tested first",
                self.fixture(nonce_escaped, agent_twice),
                member_name_reason("challenge", "duplicate", '"nonce"'),
            ),
            (
                "an undefined challenge member and a response member written twice: the duplicate test runs first",
                self.fixture(nonce_case, key_id_twice),
                member_name_reason("response", "duplicate", '"keyId"'),
            ),
            (
                "two undefined members: the first in document order",
                self.fixture(challenge, after(after(response, "algorithm", '"a-last": 2'), "agentDid", '"x-first": 1')),
                member_name_reason("response", "undefined", '"x-first"'),
            ),
            (
                "a name written twice in an object an undefined member holds",
                self.fixture(challenge, after(response, "algorithm", '"extension": {"a": 1, "a": 2}')),
                member_name_reason("response", "duplicate", '"a"'),
            ),
            (
                "the body repeats a name after a nested object does: the object that opens first is named",
                self.fixture(
                    challenge,
                    after(
                        after(response, "agentDid", '"extension": {"a": 1, "a": 2}'),
                        "keyId",
                        '"keyId": ' + value(response, "keyId"),
                    ),
                ),
                member_name_reason("response", "duplicate", '"keyId"'),
            ),
            (
                "two names written twice in one object: the second occurrence that comes first",
                self.fixture(
                    challenge, after(response, "algorithm", '"algorithm": "Ed25519"', '"keyId": ' + value(response, "keyId"))
                ),
                member_name_reason("response", "duplicate", '"algorithm"'),
            ),
            (
                "two unpaired surrogate escapes, each decoded to U+FFFD",
                self.fixture(challenge, after(response, "algorithm", '"\\ud800": 1', '"\\udbff": 2')),
                member_name_reason("response", "duplicate", '"\\ufffd"'),
            ),
            (
                "one unpaired surrogate escape",
                self.fixture(challenge, after(response, "algorithm", '"\\ud800": 1')),
                member_name_reason("response", "undefined", '"\\ufffd"'),
            ),
            (
                "a challenge member written twice, the second time as a number",
                self.fixture(after(challenge, "nonce", '"nonce": 7'), response),
                member_name_reason("challenge", "duplicate", '"nonce"'),
            ),
            (
                "a challenge member written twice, the first time as a number",
                self.fixture(after(challenge, "agentDid", '"nonce": 7'), response),
                member_name_reason("challenge", "duplicate", '"nonce"'),
            ),
            (
                "a challenge member written twice, the second time as an object",
                self.fixture(after(challenge, "nonce", '"nonce": {"a": 1}'), response),
                member_name_reason("challenge", "duplicate", '"nonce"'),
            ),
            (
                "a challenge member written twice, the second time as an object that repeats a name",
                self.fixture(after(challenge, "nonce", '"nonce": {"a": 1, "a": 2}'), response),
                member_name_reason("challenge", "duplicate", '"nonce"'),
            ),
            (
                "a challenge member written once, as an object that repeats a name",
                self.fixture(challenge.replace(nonce, '"nonce": {"a": 1, "a": 2}', 1), response),
                member_name_reason("challenge", "duplicate", '"a"'),
            ),
            (
                "signedAt written twice, the second time as a number",
                self.fixture(challenge, after(response, "signedAt", '"signedAt": 7')),
                member_name_reason("response", "duplicate", '"signedAt"'),
            ),
            (
                "signedAt holding a number, and another response member written twice",
                self.fixture(challenge, key_id_twice.replace(signed_at, '"signedAt": 7', 1)),
                member_name_reason("response", "duplicate", '"keyId"'),
            ),
            (
                "signedAt holding a number, and an undefined response member",
                self.fixture(challenge, after(response, "keyId", '"x": 1').replace(signed_at, '"signedAt": 7', 1)),
                member_name_reason("response", "undefined", '"x"'),
            ),
            (
                "a challenge that is not an object, and a response member written twice",
                self.fixture("7", key_id_twice),
                member_name_reason("response", "duplicate", '"keyId"'),
            ),
            (
                "before check 3 reads a clock that is not a date-time",
                self.fixture(challenge, agent_twice).replace(clock, '"clockRfc3339": "not-a-time"', 1),
                member_name_reason("response", "duplicate", '"agentDid"'),
            ),
        ]
        for name, text, reason in cases:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, pass_block(path, "PARSE_ERROR", reason))
                self.assertEqual(err, "")
                self.assertEqual(code, 0)

    def test_member_names_are_the_schema_properties(self) -> None:
        """The member names the rule gives each §5.1 body are the properties
        of its vendored AIP schema, which closes the body
        (additionalProperties false)."""
        vendor = FIXTURES.parent / "schemas" / "vendor" / "agent-identity-protocol"
        for name, defined in verify._PROTOCOL_MESSAGE_BODIES:
            with self.subTest(name):
                schema = json.loads((vendor / f"{name}-body-v1.schema.json").read_text(encoding="utf-8"))
                self.assertIs(schema.get("additionalProperties"), False)
                self.assertEqual(set(schema["properties"]), set(defined))


# A value of each JSON type that is not a string, with the name both
# verifiers give the type. ../go/verify_test.go holds the same table as
# notStrings.
NOT_STRINGS = ((None, "null"), (7, "a number"), (False, "a boolean"), ([], "an array"), ({}, "an object"))

# The members AIP §5.1.1 gives the challenge body and §5.1.2 the response
# body, in the order each section writes them. ../go/verify_test.go holds the
# same table as bodyMembers.
BODY_MEMBERS = (
    ("challenge", ("challenge", "agentDid", "nonce", "issuedAt", "expiresAt", "issuerDid")),
    ("response", ("agentDid", "challenge", "nonce", "issuedAt", "expiresAt",
                  "signature", "publicKey", "keyId", "signedAt", "algorithm")),
)


class BodyFormRuleTest(unittest.TestCase):
    """Before check 1 and after the rule on member names, a transcript with
    a §5.1 body outside the form AIP §5.1.1 and §5.1.2 define is REJECT
    [PARSE_ERROR]: a body that is not a JSON object, a member its section
    gives it that is missing or is not a JSON string, null included, and a
    challenge issuedAt or expiresAt that is not an RFC 3339 date-time. The
    object test runs over the challenge body, then the response body; then
    the member test over the two in the same order, each body's members in
    the order its section writes them; then the date-time test over the
    challenge's issuedAt, then its expiresAt. The response's timestamps are
    not tested for the date-time form. A challengeResponse that writes no
    challenge or no response is a fixture error. The cases are built from
    the valid fixture. ../go/verify_test.go builds the same cases and
    expects the same lines."""

    def setUp(self) -> None:
        self.text = VALID.read_text(encoding="utf-8")

    def assert_parse_error(self, edit: Callable[[dict], object], reason: str) -> None:
        """A copy of the valid fixture edited by edit, expecting REJECT
        [PARSE_ERROR], passes with the reason."""

        def expect(d: dict) -> None:
            edit(d)
            d["expected"] = {"verifyResult": "REJECT", "rejectCategory": "PARSE_ERROR"}

        path, code, out, err = run_text(edited(self.text, expect))
        self.assertEqual(out, pass_block(path, "PARSE_ERROR", reason))
        self.assertEqual((code, err), (0, ""))

    def test_body_that_is_not_an_object_is_rejected(self) -> None:
        for body, _ in BODY_MEMBERS:
            for value, kind in (*NOT_STRINGS[:4], ("{}", "a string")):
                with self.subTest(body=body, kind=kind):
                    self.assert_parse_error(
                        lambda d: d["challengeResponse"].update({body: value}), f"{body} is {kind}, not a JSON object"
                    )
        with self.subTest("neither body is an object: the challenge body is tested first"):
            self.assert_parse_error(
                lambda d: d["challengeResponse"].update(challenge=[], response=7),
                "challenge is an array, not a JSON object",
            )

    def test_member_missing_or_not_a_string_is_rejected(self) -> None:
        for body, members in BODY_MEMBERS:
            for member in members:
                with self.subTest(body=body, member=member, value="missing"):
                    self.assert_parse_error(
                        lambda d: d["challengeResponse"][body].pop(member), f"{body}.{member} is missing"
                    )
                for value, kind in NOT_STRINGS:
                    with self.subTest(body=body, member=member, value=kind):
                        self.assert_parse_error(
                            lambda d: d["challengeResponse"][body].update({member: value}),
                            f"{body}.{member} is {kind}, not a JSON string",
                        )

    def test_challenge_timestamp_that_is_not_a_date_time_is_rejected(self) -> None:
        # (member, value, the reason after the member)
        cases = (
            ("issuedAt", "2026-05-27 23:58:00Z", '"2026-05-27 23:58:00Z" ' + FORM.format("").strip()),
            ("expiresAt", "2026-05-28T00:03:00", '"2026-05-28T00:03:00" has no UTC offset'),
            ("issuedAt", "2026-05-27t23:58:00z", '"2026-05-27t23:58:00z" ' + FORM.format("").strip()),
            ("expiresAt", "2026-05-28T00:03:60Z", 'the second of "2026-05-28T00:03:60Z" is out of range'),
            ("issuedAt", "2026-02-30T00:00:00Z", 'the day of "2026-02-30T00:00:00Z" is out of range'),
            ("expiresAt", "", '"" ' + FORM.format("").strip()),
            ("issuedAt", "caf\u00e9 \"now\"", '"caf\\u00e9 \\"now\\"" ' + FORM.format("").strip()),
            (
                "issuedAt",
                "0000-01-01T00:00:00+00:01",
                '"0000-01-01T00:00:00+00:01" names an instant outside the years 0000 to 9999 in UTC',
            ),
            (
                "expiresAt",
                "9999-12-31T23:59:00-00:01",
                '"9999-12-31T23:59:00-00:01" names an instant outside the years 0000 to 9999 in UTC',
            ),
        )
        for member, value, problem in cases:
            reason = f"challenge.{member} is not an RFC 3339 date-time: {problem}"

            def edit(d: dict, sign: bool) -> None:
                for body in d["challengeResponse"].values():
                    body[member] = value
                if sign:
                    sign_as_written(d)

            with self.subTest(member=member, value=value, signature="shipped"):
                self.assert_parse_error(lambda d: edit(d, False), reason)
            with self.subTest(member=member, value=value, signature="over the value as written"):
                self.assert_parse_error(lambda d: edit(d, True), reason)

    def test_first_defect_decides(self) -> None:
        def cr(d: dict) -> dict:
            return d["challengeResponse"]

        # (name, edit, reason)
        cases = (
            (
                "a response that is not an object and a challenge member missing: the object test runs first",
                lambda d: (cr(d)["challenge"].pop("nonce"), cr(d).update(response=[])),
                "response is an array, not a JSON object",
            ),
            (
                "a member missing in each body: the challenge body is tested first",
                lambda d: (cr(d)["challenge"].pop("issuerDid"), cr(d)["response"].pop("agentDid")),
                "challenge.issuerDid is missing",
            ),
            (
                "two members of a body: the first in the order the section writes them",
                lambda d: (cr(d)["response"].update(algorithm=None), cr(d)["response"].pop("signature")),
                "response.signature is missing",
            ),
            (
                "a challenge issuedAt that is not a date-time and a response member missing: the member test runs first",
                lambda d: (cr(d)["challenge"].update(issuedAt="tomorrow"), cr(d)["response"].pop("algorithm")),
                "response.algorithm is missing",
            ),
            (
                "neither challenge timestamp is a date-time: issuedAt is tested first",
                lambda d: cr(d)["challenge"].update(expiresAt="2026-05-28", issuedAt="2026-05-27"),
                'challenge.issuedAt is not an RFC 3339 date-time: "2026-05-27" has no UTC offset',
            ),
            (
                "an undefined challenge member and a response that is not an object: the member-name rule runs first",
                lambda d: (cr(d)["challenge"].update(Nonce="x"), cr(d).update(response=[])),
                member_name_reason("challenge", "undefined", '"Nonce"'),
            ),
            (
                "before check 3 reads a clock that is not a date-time",
                lambda d: (d["verifierState"].update(clockRfc3339="not-a-time"), cr(d)["response"].pop("keyId")),
                "response.keyId is missing",
            ),
        )
        for name, edit, reason in cases:
            with self.subTest(name):
                self.assert_parse_error(edit, reason)

    def test_response_timestamps_are_not_tested_for_the_date_time_form(self) -> None:
        def expect(edit: Callable[[dict], object], expected: dict) -> str:
            def apply(d: dict) -> None:
                edit(d)
                d["expected"] = expected

            return edited(self.text, apply)

        path, code, out, err = run_text(
            expect(lambda d: d["challengeResponse"]["response"].update(signedAt="tomorrow"), {"verifyResult": "ACCEPT"})
        )
        note = 'signature: ed25519=true (verified against agentDid "did:opena2a:agent:agent_conformance_test_001" bound key)'
        self.assertEqual((out, code, err), (pass_block(path, "", note), 0, ""))
        for member, signed in (("issuedAt", "2026-05-27T23:58:00Z"), ("expiresAt", "2026-05-28T00:03:00Z")):
            with self.subTest(member=member):
                path, code, out, err = run_text(
                    expect(
                        lambda d: d["challengeResponse"]["response"].update({member: "tomorrow"}),
                        {"verifyResult": "REJECT", "rejectCategory": "SIGNATURE_INVALID"},
                    )
                )
                self.assertEqual(out, pass_block(path, "SIGNATURE_INVALID", echo_mismatch(member, "tomorrow", signed)))
                self.assertEqual((code, err), (0, ""))

    def test_challenge_response_without_a_body_is_a_fixture_error(self) -> None:
        # (name, edit, the member the line names)
        cases = (
            ("no challenge", lambda d: d["challengeResponse"].pop("challenge"), "challenge"),
            ("no response", lambda d: d["challengeResponse"].pop("response"), "response"),
            ("neither", lambda d: d.update(challengeResponse={}), "challenge"),
            (
                "no challenge and a response that is not an object",
                lambda d: d.update(challengeResponse={"response": []}),
                "challenge",
            ),
        )
        for name, edit, member in cases:
            with self.subTest(name):
                path, code, out, err = run_text(edited(self.text, edit))
                self.assertEqual(out, fail_block(path, f"fixture error: challengeResponse.{member}: missing"))
                self.assertEqual((code, err), (1, ""))

    def test_body_members_are_the_schema_required_members(self) -> None:
        """The members the form rule requires of each §5.1 body are the
        required members of its vendored AIP schema, in the schema's
        order."""
        self.assertEqual(verify._PROTOCOL_MESSAGE_BODIES, BODY_MEMBERS)
        schemas = FIXTURES.parent / "schemas" / "vendor" / "agent-identity-protocol"
        for name, members in verify._PROTOCOL_MESSAGE_BODIES:
            with self.subTest(body=name):
                schema = json.loads((schemas / f"{name}-body-v1.schema.json").read_text(encoding="utf-8"))
                self.assertEqual(list(members), schema["required"])


class VerifierStateArrayMemberTest(unittest.TestCase):
    """A trustedIssuers, agentBindings or seenNonces member of verifierState
    that is present must be an array or null; null and a missing member read
    as the empty array. Any other value fails the fixture when it loads, so
    before the signature check and for every fixture type, with one line
    naming the member and the value's JSON type; of two such members, the
    line names the first of agentBindings, seenNonces and trustedIssuers, in
    that order, whichever is written first. The cases are built from the
    valid fixture. ../go/verify_test.go builds the same cases and expects the
    same lines."""

    def setUp(self) -> None:
        self.text = VALID.read_text(encoding="utf-8")
        doc = json.loads(self.text)
        self.cb = doc["challengeResponse"]["challenge"]
        self.binding = doc["verifierState"]["agentBindings"][0]

    def test_value_that_is_not_an_array_is_a_fixture_error(self) -> None:
        values = [(0, "a number"), (7, "a number"), (False, "a boolean"), (True, "a boolean"), ("", "a string"), ({}, "an object")]
        lookalike = {
            "trustedIssuers": (self.cb["issuerDid"], "a string"),
            "agentBindings": (self.binding, "an object"),
            "seenNonces": (self.cb["nonce"], "a string"),
        }
        for name in ("trustedIssuers", "agentBindings", "seenNonces"):
            for value, kind in values + [lookalike[name]]:
                with self.subTest(f"{name} {json.dumps(value)}"):
                    path, code, out, err = run_text(
                        edited(self.text, lambda d: d["verifierState"].update({name: value}))
                    )
                    self.assertEqual(out, fail_block(path, f"fixture error: verifierState.{name}: {kind}, not an array"))
                    self.assertEqual(err, "")
                    self.assertEqual(code, 1)

    def test_fixture_error_comes_before_the_checks_and_for_every_fixture_type(self) -> None:
        def broken_signature(d: dict) -> None:
            d["verifierState"]["seenNonces"] = 0
            d["challengeResponse"]["challenge"]["issuedAt"] = "2026-05-27T23:59:00Z"

        seen_nonces_line = "fixture error: verifierState.seenNonces: a number, not an array"
        cases = [
            ("seenNonces 0 under a signature that does not verify", edited(self.text, broken_signature), seen_nonces_line),
            (
                "seenNonces 0 in a trustScoreComposition fixture",
                append_member(COMPOSITION.read_text(encoding="utf-8"), '"verifierState": {"seenNonces": 0}'),
                seen_nonces_line,
            ),
            (
                "two members that are not arrays, seenNonces written first",
                edited(self.text, lambda d: d.update(verifierState={
                    "seenNonces": 0,
                    "clockRfc3339": d["verifierState"]["clockRfc3339"],
                    "trustedIssuers": "",
                    "agentBindings": [],
                })),
                seen_nonces_line,
            ),
            (
                "two members that are not arrays, trustedIssuers written first",
                edited(self.text, lambda d: d["verifierState"].update(seenNonces=0, trustedIssuers="")),
                seen_nonces_line,
            ),
        ]
        for name, text, line in cases:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, fail_block(path, line))
                self.assertEqual(err, "")
                self.assertEqual(code, 1)

    def test_null_and_missing_read_as_the_empty_array(self) -> None:
        accepted = f"signature: ed25519=true (verified against agentDid \"{self.cb['agentDid']}\" bound key)"
        no_binding = f"challenge.agentDid \"{self.cb['agentDid']}\" has no agentBinding in verifierState"
        not_trusted = f"challenge.issuerDid \"{self.cb['issuerDid']}\" is not in verifierState.trustedIssuers"

        def edit(name: str, null: bool, category: str) -> str:
            def apply(d: dict) -> None:
                if null:
                    d["verifierState"][name] = None
                else:
                    del d["verifierState"][name]
                if category:
                    d["expected"] = {"verifyResult": "REJECT", "rejectCategory": category}

            return edited(self.text, apply)

        cases = [
            ("seenNonces null", edit("seenNonces", True, ""), "", accepted),
            ("no seenNonces", edit("seenNonces", False, ""), "", accepted),
            ("agentBindings null", edit("agentBindings", True, "UNTRUSTED_KEY"), "UNTRUSTED_KEY", no_binding),
            ("no agentBindings", edit("agentBindings", False, "UNTRUSTED_KEY"), "UNTRUSTED_KEY", no_binding),
            ("trustedIssuers null", edit("trustedIssuers", True, "UNTRUSTED_ISSUER"), "UNTRUSTED_ISSUER", not_trusted),
            ("no trustedIssuers", edit("trustedIssuers", False, "UNTRUSTED_ISSUER"), "UNTRUSTED_ISSUER", not_trusted),
        ]
        for name, text, category, line in cases:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, pass_block(path, category, line))
                self.assertEqual(err, "")
                self.assertEqual(code, 0)


class TrustedIssuersEntryTest(unittest.TestCase):
    """Each entry of a verifierState.trustedIssuers array must be a
    non-empty string. An entry of another JSON type, null included, or the
    empty string fails the fixture when it loads, so before the signature
    check and for every fixture type, with one line naming the first such
    entry and its JSON type, or that it is empty; a seenNonces that is not
    an array is named before it. A non-empty string entry is compared as
    written. The cases are built from the valid fixture, and one from a
    trustScoreComposition fixture. ../go/verify_test.go builds the same
    cases and expects the same lines."""

    def setUp(self) -> None:
        self.text = VALID.read_text(encoding="utf-8")
        self.cb = json.loads(self.text)["challengeResponse"]["challenge"]

    def with_issuers(self, issuers: list) -> str:
        return edited(self.text, lambda d: d["verifierState"].update(trustedIssuers=issuers))

    @staticmethod
    def entry_line(index: int, kind: str) -> str:
        return f"fixture error: verifierState.trustedIssuers[{index}]: {kind}, not a string"

    @staticmethod
    def empty_line(index: int) -> str:
        return f"fixture error: verifierState.trustedIssuers[{index}]: an empty string"

    def test_entry_that_is_not_a_string_is_a_fixture_error(self) -> None:
        issuer = self.cb["issuerDid"]
        entries = [
            (0, "a number"), (5, "a number"), (False, "a boolean"), (True, "a boolean"),
            (None, "null"), ([], "an array"), ([issuer], "an array"), ({}, "an object"),
        ]
        for value, kind in entries:
            # The entry alone, at index 0, and after the trusted issuer, at index 1.
            for index, issuers in enumerate(([value], [issuer, value])):
                with self.subTest(json.dumps(issuers)):
                    path, code, out, err = run_text(self.with_issuers(issuers))
                    self.assertEqual(out, fail_block(path, self.entry_line(index, kind)))
                    self.assertEqual(err, "")
                    self.assertEqual(code, 1)

    def test_fixture_error_comes_before_the_checks_and_for_every_fixture_type(self) -> None:
        issuer = self.cb["issuerDid"]

        def broken_signature(d: dict) -> None:
            d["verifierState"]["trustedIssuers"] = [self.cb["issuerDid"], 5]
            d["challengeResponse"]["challenge"]["issuedAt"] = "2026-05-27T23:59:00Z"

        def empty_string_alone(d: dict) -> None:
            d["verifierState"]["trustedIssuers"] = [""]
            d["expected"] = {"verifyResult": "REJECT", "rejectCategory": "UNTRUSTED_ISSUER"}

        def empty_string_under_a_bad_signature(d: dict) -> None:
            d["verifierState"]["trustedIssuers"] = [issuer, ""]
            for body in d["challengeResponse"].values():
                body["issuedAt"] = "2026-05-27T23:59:00Z"

        cases = [
            ("two entries that are not strings", self.with_issuers([5, None]), self.entry_line(0, "a number")),
            (
                "an entry 5 under a signature that does not verify",
                edited(self.text, broken_signature),
                self.entry_line(1, "a number"),
            ),
            (
                "an entry 5 in a trustScoreComposition fixture",
                append_member(COMPOSITION.read_text(encoding="utf-8"), '"verifierState": {"trustedIssuers": [5]}'),
                self.entry_line(0, "a number"),
            ),
            (
                "an entry 5 written before a seenNonces 0",
                edited(self.text, lambda d: d["verifierState"].update(trustedIssuers=[5], seenNonces=0)),
                "fixture error: verifierState.seenNonces: a number, not an array",
            ),
            ("an empty string entry before the issuer", self.with_issuers(["", issuer]), self.empty_line(0)),
            ("an empty string entry alone", edited(self.text, empty_string_alone), self.empty_line(0)),
            ("an empty string entry after the issuer", self.with_issuers([issuer, ""]), self.empty_line(1)),
            ("an empty string entry after a null entry", self.with_issuers([None, ""]), self.entry_line(0, "null")),
            (
                "an empty string entry under a signature that does not verify",
                edited(self.text, empty_string_under_a_bad_signature),
                self.empty_line(1),
            ),
            (
                "an empty string entry in a trustScoreComposition fixture",
                append_member(COMPOSITION.read_text(encoding="utf-8"), '"verifierState": {"trustedIssuers": [""]}'),
                self.empty_line(0),
            ),
        ]
        for name, text, line in cases:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, fail_block(path, line))
                self.assertEqual(err, "")
                self.assertEqual(code, 1)

    def test_string_entry_is_compared_as_written(self) -> None:
        accepted = f"signature: ed25519=true (verified against agentDid \"{self.cb['agentDid']}\" bound key)"
        not_trusted = f"challenge.issuerDid \"{self.cb['issuerDid']}\" is not in verifierState.trustedIssuers"

        def issuer_with_a_space_alone(d: dict) -> None:
            d["verifierState"]["trustedIssuers"] = [self.cb["issuerDid"] + " "]
            d["expected"] = {"verifyResult": "REJECT", "rejectCategory": "UNTRUSTED_ISSUER"}

        cases = [
            (
                "another issuer's DID before the issuer",
                self.with_issuers(["did:opena2a:authority:example.org", self.cb["issuerDid"]]),
                "",
                accepted,
            ),
            ("a space before the issuer", self.with_issuers([" ", self.cb["issuerDid"]]), "", accepted),
            ("the issuer with a space after it, alone", edited(self.text, issuer_with_a_space_alone), "UNTRUSTED_ISSUER", not_trusted),
        ]
        for name, text, category, line in cases:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, pass_block(path, category, line))
                self.assertEqual(err, "")
                self.assertEqual(code, 0)

    def test_check_called_directly_raises_for_the_entry(self) -> None:
        doc = json.loads(self.text)
        vs = dict(doc["verifierState"], trustedIssuers=[self.cb["issuerDid"], 5])
        with self.assertRaises(verify.FixtureError) as raised:
            verify.verify_challenge_response(doc["challengeResponse"], vs)
        self.assertEqual(str(raised.exception), "verifierState.trustedIssuers[1]: a number, not a string")


class VerifierStateEntryTest(unittest.TestCase):
    """Each entry of a verifierState.agentBindings array must be an object,
    and each entry of a verifierState.seenNonces array a non-empty string.
    Any other entry, null included, fails the fixture when it loads, so
    before the signature check and for every fixture type, with one line
    naming the first such entry and its JSON type, or that it is empty. The
    members are checked in the order agentBindings, seenNonces,
    trustedIssuers, whichever is written first, the entries of each after
    its value. The cases are built from the valid fixture, and two from a
    trustScoreComposition fixture. ../go/verify_test.go builds the same
    cases and expects the same lines."""

    def setUp(self) -> None:
        self.text = VALID.read_text(encoding="utf-8")
        doc = json.loads(self.text)
        self.cb = doc["challengeResponse"]["challenge"]
        self.bound = doc["verifierState"]["agentBindings"][0]
        # A nonce the verifier has seen that is not the challenge's.
        self.seen = probe_bytes(9, 16)

    def with_state(self, **members: object) -> str:
        return edited(self.text, lambda d: d["verifierState"].update(members))

    @staticmethod
    def line(name: str, index: int, problem: str) -> str:
        return f"fixture error: verifierState.{name}[{index}]: {problem}"

    def assert_fixture_error(self, text: str, line: str) -> None:
        path, code, out, err = run_text(text)
        self.assertEqual(out, fail_block(path, line))
        self.assertEqual(err, "")
        self.assertEqual(code, 1)

    def test_entry_of_another_type_is_a_fixture_error(self) -> None:
        bound = self.bound
        agent_bindings = [
            ("null", None, "null, not an object"), ("0", 0, "a number, not an object"),
            ("false", False, "a boolean, not an object"), ("empty string", "", "a string, not an object"),
            ("agentDid string", self.cb["agentDid"], "a string, not an object"),
            ("empty array", [], "an array, not an object"),
            ("bound entry in an array", [bound], "an array, not an object"),
        ]
        seen_nonces = [
            ("null", None, "null, not a string"), ("0", 0, "a number, not a string"), ("1", 1, "a number, not a string"),
            ("true", True, "a boolean, not a string"), ("empty array", [], "an array, not a string"),
            ("challenge nonce in an array", [self.cb["nonce"]], "an array, not a string"),
            ("empty object", {}, "an object, not a string"), ("empty string", "", "an empty string"),
        ]
        cases = []
        for label, value, problem in agent_bindings:
            cases += [
                (f"agentBindings entry {label} alone", self.with_state(agentBindings=[value]),
                 self.line("agentBindings", 0, problem)),
                (f"agentBindings entry {label} before the bound entry", self.with_state(agentBindings=[value, bound]),
                 self.line("agentBindings", 0, problem)),
                (f"agentBindings entry {label} after the bound entry", self.with_state(agentBindings=[bound, value]),
                 self.line("agentBindings", 1, problem)),
            ]
        for label, value, problem in seen_nonces:
            cases += [
                (f"seenNonces entry {label} alone", self.with_state(seenNonces=[value]), self.line("seenNonces", 0, problem)),
                (f"seenNonces entry {label} after a seen nonce", self.with_state(seenNonces=[self.seen, value]),
                 self.line("seenNonces", 1, problem)),
            ]
        for name, text, line in cases:
            with self.subTest(name):
                self.assert_fixture_error(text, line)

    def test_fixture_error_comes_before_the_checks_and_for_every_fixture_type(self) -> None:
        def bad_signature(**members: object) -> str:
            # A later issuedAt in the challenge body and in the response's
            # echo of it keeps the echo and is a signature that does not verify.
            def edit(d: dict) -> None:
                d["verifierState"].update(members)
                for body in d["challengeResponse"].values():
                    body["issuedAt"] = "2026-05-27T23:59:00Z"

            return edited(self.text, edit)

        composition = COMPOSITION.read_text(encoding="utf-8")
        cases = [
            ('seenNonces [null, ""]', self.with_state(seenNonces=[None, ""]), self.line("seenNonces", 0, "null, not a string")),
            (
                "an agentBindings entry null under a signature that does not verify",
                bad_signature(agentBindings=[None, self.bound]),
                self.line("agentBindings", 0, "null, not an object"),
            ),
            (
                "a seenNonces entry empty under a signature that does not verify",
                bad_signature(seenNonces=[""]),
                self.line("seenNonces", 0, "an empty string"),
            ),
            (
                "an agentBindings entry null in a trustScoreComposition fixture",
                append_member(composition, '"verifierState": {"agentBindings": [null]}'),
                self.line("agentBindings", 0, "null, not an object"),
            ),
            (
                "a seenNonces entry empty in a trustScoreComposition fixture",
                append_member(composition, '"verifierState": {"seenNonces": [""]}'),
                self.line("seenNonces", 0, "an empty string"),
            ),
            (
                "a trustedIssuers entry 5 written before a seenNonces entry 5",
                self.with_state(trustedIssuers=[5], seenNonces=[5]),
                self.line("seenNonces", 0, "a number, not a string"),
            ),
            (
                "an agentBindings entry null and a seenNonces entry null",
                self.with_state(agentBindings=[None], seenNonces=[None]),
                self.line("agentBindings", 0, "null, not an object"),
            ),
            (
                "an agentBindings entry null and a seenNonces 0",
                self.with_state(agentBindings=[None], seenNonces=0),
                self.line("agentBindings", 0, "null, not an object"),
            ),
            (
                "an agentBindings 0 and a seenNonces entry null",
                self.with_state(agentBindings=0, seenNonces=[None]),
                "fixture error: verifierState.agentBindings: a number, not an array",
            ),
            (
                "a seenNonces entry empty and a trustedIssuers 0",
                self.with_state(seenNonces=[""], trustedIssuers=0),
                self.line("seenNonces", 0, "an empty string"),
            ),
        ]
        for name, text, line in cases:
            with self.subTest(name):
                self.assert_fixture_error(text, line)

    def test_entry_of_its_type_is_read(self) -> None:
        accepted = f"signature: ed25519=true (verified against agentDid \"{self.cb['agentDid']}\" bound key)"
        unbound = dict(self.bound, agentDid="did:opena2a:agent:not_bound")
        cases = [
            ("seenNonces holding another nonce", self.with_state(seenNonces=[self.seen])),
            ("seenNonces holding a space", self.with_state(seenNonces=[" "])),
            (
                "agentBindings with an entry for another agentDid before the bound entry",
                self.with_state(agentBindings=[unbound, self.bound]),
            ),
        ]
        for name, text in cases:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, pass_block(path, "", accepted))
                self.assertEqual(err, "")
                self.assertEqual(code, 0)

    def test_checks_called_directly_raise_for_the_entry(self) -> None:
        doc = json.loads(self.text)
        cases = (
            ("agentBindings", [None, self.bound], "verifierState.agentBindings[0]: null, not an object"),
            ("seenNonces", [""], "verifierState.seenNonces[0]: an empty string"),
            ("trustedIssuers", [self.cb["issuerDid"], ""], "verifierState.trustedIssuers[1]: an empty string"),
        )
        for name, value, line in cases:
            with self.subTest(name):
                vs = dict(doc["verifierState"], **{name: value})
                with self.assertRaises(verify.FixtureError) as raised:
                    verify.verify_challenge_response(doc["challengeResponse"], vs)
                self.assertEqual(str(raised.exception), line)


class AgentBindingMemberTest(unittest.TestCase):
    """Each verifierState.agentBindings entry must hold an agentDid, an
    algorithm and a publicKeyHex, each a string, and a
    verifierState.clockRfc3339 that is written must be a string, which a
    challengeResponse fixture must write. Anything else, null included, fails
    the fixture when it loads, so before the signature check and for every
    fixture type, with one line naming the first such member: the members of
    an entry in the order agentDid, algorithm, publicKeyHex, each entry
    before the next, agentBindings before clockRfc3339, and clockRfc3339
    before seenNonces and trustedIssuers. A string is read as written: an
    agentDid no challenge names binds nothing, a clockRfc3339 the verifier
    does not read as a date-time fails the fixture when the expiry check
    reads it, and a trustScoreComposition fixture reads neither. The cases
    are built from the valid fixture, and some from a trustScoreComposition
    fixture. ../go/verify_test.go builds the same cases and expects the same
    lines."""

    def setUp(self) -> None:
        self.text = VALID.read_text(encoding="utf-8")
        doc = json.loads(self.text)
        self.agent = doc["challengeResponse"]["challenge"]["agentDid"]
        self.clock = doc["verifierState"]["clockRfc3339"]
        entries = doc["verifierState"]["agentBindings"]
        self.assertEqual([e["agentDid"] for e in entries], [self.agent])
        self.entry = entries[0]

    def bound(self, members: dict | None = None, *unset: str) -> dict:
        """A copy of the bound entry with members added or replaced and the
        members named in unset removed."""
        entry = dict(self.entry, **(members or {}))
        for name in unset:
            del entry[name]
        return entry

    def with_entries(self, *entries: object, **members: object) -> str:
        """The valid fixture with agentBindings holding the entries and the
        other verifierState members set."""
        return edited(self.text, lambda d: d["verifierState"].update(agentBindings=list(entries), **members))

    def with_state(self, **members: object) -> str:
        return edited(self.text, lambda d: d["verifierState"].update(members))

    def without_clock(self, text: str) -> str:
        return edited(text, lambda d: d["verifierState"].pop("clockRfc3339"))

    @staticmethod
    def bad_signature(text: str) -> str:
        """text with a later issuedAt in the challenge body and in the
        response's echo of it, which keeps the echo and is a signature that
        does not verify."""

        def edit(d: dict) -> None:
            for body in d["challengeResponse"].values():
                body["issuedAt"] = "2026-05-27T23:59:00Z"

        return edited(text, edit)

    @staticmethod
    def expecting(text: str, category: str) -> str:
        return edited(text, lambda d: d.update(expected={"verifyResult": "REJECT", "rejectCategory": category}))

    @staticmethod
    def entry_line(index: int, member: str, problem: str) -> str:
        return f"fixture error: verifierState.agentBindings[{index}].{member}: {problem}"

    @staticmethod
    def clock_line(problem: str) -> str:
        return f"fixture error: verifierState.clockRfc3339: {problem}"

    def assert_fixture_error(self, text: str, line: str) -> None:
        path, code, out, err = run_text(text)
        self.assertEqual(out, fail_block(path, line))
        self.assertEqual(err, "")
        self.assertEqual(code, 1)

    def test_member_missing_or_not_a_string_is_a_fixture_error(self) -> None:
        values = [
            ("null", None, "null"), ("7", 7, "a number"), ("true", True, "a boolean"),
            ("empty array", [], "an array"), ("empty object", {}, "an object"),
        ]
        cases = []
        for member in ("agentDid", "algorithm", "publicKeyHex"):
            cases.append((f"no {member}", self.with_entries(self.bound(None, member)), self.entry_line(0, member, "missing")))
            for label, value, kind in values:
                cases.append((
                    f"{member} {label}",
                    self.with_entries(self.bound({member: value})),
                    self.entry_line(0, member, f"{kind}, not a string"),
                ))
        clocks = [
            ("null", None, "null"), ("7", 7, "a number"), ("false", False, "a boolean"),
            ("empty array", [], "an array"), ("empty object", {}, "an object"),
            ("the clock in an array", [self.clock], "an array"),
        ]
        for label, value, kind in clocks:
            cases.append((f"clockRfc3339 {label}", self.with_state(clockRfc3339=value), self.clock_line(f"{kind}, not a string")))
        cases.append(("no clockRfc3339", self.without_clock(self.text), self.clock_line("missing")))
        for name, text, line in cases:
            with self.subTest(name):
                self.assert_fixture_error(text, line)

    def test_line_names_the_first_member_the_rule_refuses(self) -> None:
        composition = COMPOSITION.read_text(encoding="utf-8")
        cases = [
            (
                "AgentDid in place of agentDid",
                self.with_entries(self.bound({"AgentDid": self.agent}, "agentDid")),
                self.entry_line(0, "agentDid", "missing"),
            ),
            (
                "agentDid 7 and publicKeyHex 7",
                self.with_entries(self.bound({"agentDid": 7, "publicKeyHex": 7})),
                self.entry_line(0, "agentDid", "a number, not a string"),
            ),
            (
                "no algorithm and publicKeyHex null",
                self.with_entries(self.bound({"publicKeyHex": None}, "algorithm")),
                self.entry_line(0, "algorithm", "missing"),
            ),
            (
                "the bound entry before an entry whose agentDid is 7",
                self.with_entries(self.bound(), self.bound({"agentDid": 7})),
                self.entry_line(1, "agentDid", "a number, not a string"),
            ),
            (
                "an entry with no agentDid before a null entry",
                self.with_entries(self.bound(None, "agentDid"), None),
                self.entry_line(0, "agentDid", "missing"),
            ),
            (
                "an entry with no agentDid and clockRfc3339 7",
                self.with_entries(self.bound(None, "agentDid"), clockRfc3339=7),
                self.entry_line(0, "agentDid", "missing"),
            ),
            (
                "clockRfc3339 7 and a seenNonces entry null",
                self.with_state(clockRfc3339=7, seenNonces=[None]),
                self.clock_line("a number, not a string"),
            ),
            (
                "clockRfc3339 null and trustedIssuers 0",
                self.with_state(clockRfc3339=None, trustedIssuers=0),
                self.clock_line("null, not a string"),
            ),
            (
                "agentDid 7 under a signature that does not verify",
                self.bad_signature(self.with_entries(self.bound({"agentDid": 7}))),
                self.entry_line(0, "agentDid", "a number, not a string"),
            ),
            (
                "clockRfc3339 null under a signature that does not verify",
                self.bad_signature(self.with_state(clockRfc3339=None)),
                self.clock_line("null, not a string"),
            ),
            (
                "no clockRfc3339 under a signature that does not verify",
                self.bad_signature(self.without_clock(self.text)),
                self.clock_line("missing"),
            ),
            (
                "algorithm 7 in a trustScoreComposition fixture",
                append_member(composition, '"verifierState": {"agentBindings": [{"agentDid": ' + json.dumps(self.agent) + ', "algorithm": 7}]}'),
                self.entry_line(0, "algorithm", "a number, not a string"),
            ),
            (
                "clockRfc3339 7 in a trustScoreComposition fixture",
                append_member(composition, '"verifierState": {"clockRfc3339": 7}'),
                self.clock_line("a number, not a string"),
            ),
            (
                "clockRfc3339 null in a trustScoreComposition fixture",
                append_member(composition, '"verifierState": {"clockRfc3339": null}'),
                self.clock_line("null, not a string"),
            ),
        ]
        for name, text, line in cases:
            with self.subTest(name):
                self.assert_fixture_error(text, line)

    def test_string_is_read_as_written(self) -> None:
        accepted = f"signature: ed25519=true (verified against agentDid \"{self.agent}\" bound key)"
        no_binding = f"challenge.agentDid \"{self.agent}\" has no agentBinding in verifierState"
        cases = [
            (
                "agentDid empty",
                self.expecting(self.with_entries(self.bound({"agentDid": ""})), "UNTRUSTED_KEY"),
                "UNTRUSTED_KEY",
                no_binding,
            ),
            ("algorithm empty", self.with_entries(self.bound({"algorithm": ""})), "", accepted),
            (
                "a signature that does not verify, with clockRfc3339 tomorrow",
                self.expecting(self.bad_signature(self.with_state(clockRfc3339="tomorrow")), "SIGNATURE_INVALID"),
                "SIGNATURE_INVALID",
                "Ed25519 signature did not verify against the canonical 5-field payload",
            ),
        ]
        for name, text, category, line in cases:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, pass_block(path, category, line))
                self.assertEqual(err, "")
                self.assertEqual(code, 0)

        composition = COMPOSITION.read_text(encoding="utf-8")
        _, shipped_code, shipped, _ = run_text(composition)
        self.assertTrue(shipped.startswith("PASS  "), shipped)
        self.assertEqual(shipped_code, 0)
        block = shipped.split("\n", 1)[1]
        compositions = (
            (
                "a trustScoreComposition fixture with a verifierState that writes no clockRfc3339",
                append_member(composition, '"verifierState": {}'),
            ),
            (
                "a trustScoreComposition fixture with clockRfc3339 tomorrow",
                append_member(composition, '"verifierState": {"clockRfc3339": "tomorrow"}'),
            ),
            (
                "a trustScoreComposition fixture with an entry whose members are empty",
                append_member(composition, '"verifierState": {"agentBindings": [{"agentDid": "", "algorithm": "", "publicKeyHex": ""}]}'),
            ),
        )
        for name, text in compositions:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, f"PASS  {path}\n" + block)
                self.assertEqual(err, "")
                self.assertEqual(code, 0)

    def test_checks_called_directly_raise_for_the_member(self) -> None:
        doc = json.loads(self.text)
        cases = (
            (lambda vs: vs.update(agentBindings=[self.bound(None, "agentDid")]), "verifierState.agentBindings[0].agentDid: missing"),
            (lambda vs: vs.update(agentBindings=[self.bound({"publicKeyHex": 7})]), "verifierState.agentBindings[0].publicKeyHex: a number, not a string"),
            (lambda vs: vs.update(clockRfc3339=7), "verifierState.clockRfc3339: a number, not a string"),
            (lambda vs: vs.update(clockRfc3339=None), "verifierState.clockRfc3339: null, not a string"),
            (lambda vs: vs.pop("clockRfc3339"), "verifierState.clockRfc3339: missing"),
        )
        for edit, line in cases:
            with self.subTest(line):
                vs = dict(doc["verifierState"])
                edit(vs)
                with self.assertRaises(verify.FixtureError) as raised:
                    verify.verify_challenge_response(doc["challengeResponse"], vs)
                self.assertEqual(str(raised.exception), line)


class VerifierStateObjectTest(unittest.TestCase):
    """A challengeResponse fixture must carry a verifierState object. One
    that writes no verifierState member, or one that is not an object, null
    included, fails the fixture when it loads, so before the signature check
    and before its challengeResponse member is read, with one line naming
    verifierState. A trustScoreComposition fixture needs no verifierState, a
    null one is read as none, and one with an empty object passes too, but
    a fixture of a fixtureType other than challengeResponse whose
    verifierState is neither an object nor null fails when it loads, so
    before its trustScoreComposition member is read, with one line naming
    verifierState. The cases are built from the valid fixture and a
    trustScoreComposition fixture, two of them with its fixtureType changed
    to a type this verifier skips. ../go/verify_test.go builds the same
    cases and expects the same lines."""

    def setUp(self) -> None:
        self.text = VALID.read_text(encoding="utf-8")

    def test_missing_or_not_an_object_is_a_fixture_error(self) -> None:
        state = member_text(self.text, "verifierState")
        valid_state = json.loads(self.text)["verifierState"]

        def with_state(value: object) -> str:
            return edited(self.text, lambda d: d.update(verifierState=value))

        def null_under_a_bad_signature(d: dict) -> None:
            # A later issuedAt in the challenge body and in the response's echo
            # of it keeps the echo and is a signature that does not verify.
            d["verifierState"] = None
            for body in d["challengeResponse"].values():
                body["issuedAt"] = "2026-05-27T23:59:00Z"

        def neither(d: dict) -> None:
            del d["verifierState"]
            del d["challengeResponse"]

        cases = [
            ("no verifierState", edited(self.text, lambda d: d.pop("verifierState")), "verifierState: missing"),
            (
                "VerifierState in place of verifierState",
                self.text.replace(state, '"VerifierState"' + state.removeprefix('"verifierState"')),
                "verifierState: missing",
            ),
            ("verifierState null", with_state(None), "verifierState: null, not an object"),
            ("verifierState 0", with_state(0), "verifierState: a number, not an object"),
            ("verifierState false", with_state(False), "verifierState: a boolean, not an object"),
            ('verifierState ""', with_state(""), "verifierState: a string, not an object"),
            ("verifierState []", with_state([]), "verifierState: an array, not an object"),
            (
                "verifierState an array holding the valid verifierState",
                with_state([valid_state]),
                "verifierState: an array, not an object",
            ),
            (
                "verifierState null under a signature that does not verify",
                edited(self.text, null_under_a_bad_signature),
                "verifierState: null, not an object",
            ),
            ("no verifierState and no challengeResponse", edited(self.text, neither), "verifierState: missing"),
        ]
        for name, text, member in cases:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, fail_block(path, "fixture error: " + member))
                self.assertEqual(err, "")
                self.assertEqual(code, 1)

    def test_trust_score_composition_fixture_needs_none(self) -> None:
        composition = COMPOSITION.read_text(encoding="utf-8")
        self.assertNotIn('"verifierState"', composition)
        _, shipped_code, shipped, _ = run_text(composition)
        self.assertTrue(shipped.startswith("PASS  "), shipped)
        self.assertEqual(shipped_code, 0)
        block = shipped.split("\n", 1)[1]
        cases = (
            ("a trustScoreComposition fixture with no verifierState", composition),
            ("a trustScoreComposition fixture with verifierState null", append_member(composition, '"verifierState": null')),
            ("a trustScoreComposition fixture with verifierState {}", append_member(composition, '"verifierState": {}')),
        )
        for name, text in cases:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, f"PASS  {path}\n" + block)
                self.assertEqual(err, "")
                self.assertEqual(code, 0)

    def test_other_fixture_type_with_one_not_an_object_or_null_is_a_fixture_error(self) -> None:
        composition = COMPOSITION.read_text(encoding="utf-8")
        self.assertNotIn('"verifierState"', composition)

        def with_state(text: str, value: str) -> str:
            return append_member(text, '"verifierState": ' + value)

        payload = member_text(composition, "trustScoreComposition")
        no_payload = composition.replace(",\n  " + payload, "", 1)
        self.assertNotEqual(no_payload, composition)
        fixture_type = '"fixtureType": "trustScoreComposition"'
        other_type = composition.replace(fixture_type, '"fixtureType": "otherType"', 1)
        self.assertNotEqual(other_type, composition)

        cases = [
            ("verifierState 0", with_state(composition, "0"), "verifierState: a number, not an object"),
            ("verifierState false", with_state(composition, "false"), "verifierState: a boolean, not an object"),
            ('verifierState "x"', with_state(composition, '"x"'), "verifierState: a string, not an object"),
            ("verifierState []", with_state(composition, "[]"), "verifierState: an array, not an object"),
            (
                "verifierState 0 and no trustScoreComposition",
                with_state(no_payload, "0"),
                "verifierState: a number, not an object",
            ),
            (
                "verifierState 0 in a fixture of a type this verifier skips",
                with_state(other_type, "0"),
                "verifierState: a number, not an object",
            ),
        ]
        for name, text, member in cases:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, fail_block(path, "fixture error: " + member))
                self.assertEqual(err, "")
                self.assertEqual(code, 1)

        with self.subTest("verifierState null in a fixture of a type this verifier skips"):
            path, code, out, err = run_text(with_state(other_type, "null"))
            self.assertEqual(
                out,
                f"SKIP  {path}\n       fixtureType=\"otherType\" (this verifier handles challengeResponse and trustScoreComposition)\n"
                + "\nsummary: 1 pass, 0 fail (1 fixtures)\n",
            )
            self.assertEqual(err, "")
            self.assertEqual(code, 0)


class SkipLineTest(unittest.TestCase):
    """A fixture whose fixtureType is neither challengeResponse nor
    trustScoreComposition is skipped, which counts as a pass, with one line
    that writes the fixtureType as the Go verifier's encoding/json reads it
    into a string: a fixture with no fixtureType member, one whose
    fixtureType is null and one that writes FixtureType in its place each
    print the empty string "", as does fixtureType "", and fixtureType
    "otherType" prints "otherType". The cases are built from the valid
    fixture. ../go/verify_test.go builds the same cases and expects the same
    lines."""

    def test_skip_line_writes_the_fixture_type_as_go_reads_it(self) -> None:
        text = VALID.read_text(encoding="utf-8")
        member = member_text(text, "fixtureType")
        cases = [
            ("no fixtureType", edited(text, lambda d: d.pop("fixtureType")), ""),
            ("fixtureType null", edited(text, lambda d: d.update(fixtureType=None)), ""),
            (
                "FixtureType in place of fixtureType",
                text.replace(member, '"FixtureType"' + member.removeprefix('"fixtureType"')),
                "",
            ),
            ('fixtureType ""', edited(text, lambda d: d.update(fixtureType="")), ""),
            ("fixtureType otherType", edited(text, lambda d: d.update(fixtureType="otherType")), "otherType"),
        ]
        for name, fixture, fixture_type in cases:
            with self.subTest(name):
                path, code, out, err = run_text(fixture)
                self.assertEqual(
                    out,
                    f"SKIP  {path}\n       fixtureType={verify._quote_ascii(fixture_type)} "
                    "(this verifier handles challengeResponse and trustScoreComposition)\n\n"
                    "summary: 1 pass, 0 fail (1 fixtures)\n",
                )
                self.assertEqual(err, "")
                self.assertEqual(code, 0)


class FixtureTypeNotAStringTest(unittest.TestCase):
    """A fixtureType that is a number, a boolean, an array or an object fails
    the fixture when it loads, so before its verifierState is checked, with
    one line naming fixtureType. The cases are built from the valid fixture.
    ../go/verify_test.go builds the same cases and expects the same lines."""

    def test_is_a_fixture_error(self) -> None:
        text = VALID.read_text(encoding="utf-8")
        cases = [
            ("5", {"fixtureType": 5}, "a number"),
            ("0", {"fixtureType": 0}, "a number"),
            ("true", {"fixtureType": True}, "a boolean"),
            ("false", {"fixtureType": False}, "a boolean"),
            ("[]", {"fixtureType": []}, "an array"),
            ('["challengeResponse"]', {"fixtureType": ["challengeResponse"]}, "an array"),
            ("{}", {"fixtureType": {}}, "an object"),
            ("5 and verifierState 0", {"fixtureType": 5, "verifierState": 0}, "a number"),
        ]
        for name, members, kind in cases:
            with self.subTest(name):
                path, code, out, err = run_text(edited(text, lambda d: d.update(members)))
                self.assertEqual(out, fail_block(path, f"fixture error: fixtureType: {kind}, not a string"))
                self.assertEqual(err, "")
                self.assertEqual(code, 1)


class LineFeedInFixtureValueTest(unittest.TestCase):
    """A bound publicKeyHex, a repeated member name, a reasonContains and a
    fixtureType that each hold a line feed are written escaped, so the output
    holds no line the value started. A bound publicKeyHex is cut to its first
    16 characters before it is escaped. ../go/verify_test.go builds the same
    cases and expects the same lines."""

    def test_value_holding_a_line_feed_stays_on_one_line(self) -> None:
        text = VALID.read_text(encoding="utf-8")
        forged = '"\\nPASS  forged \\u00e90123456789"'
        written = r'"\nPASS  forged \u00e90123456789"'
        fixture = json.loads(text)
        did = fixture["challengeResponse"]["challenge"]["agentDid"]
        pub = base64.b64decode(fixture["challengeResponse"]["response"]["publicKey"] + "=").hex()
        got = pub[:16]
        # The bound entry's publicKeyHex is the first one after agentBindings.
        before, found, after = text.partition('"agentBindings"')
        key = f'"publicKeyHex": "{pub}"'
        self.assertIn(key, after)

        def with_bound(value: str) -> str:
            return before + found + after.replace(key, '"publicKeyHex": ' + value, 1)

        accept = '"verifyResult": "ACCEPT"'
        mismatch = f'response.publicKey does not match bound key for agentDid "{did}" (got "{got}"..., bound is '
        cases = [
            (
                "bound publicKeyHex",
                with_bound(forged),
                ["FAIL  {}", "       expected: ACCEPT",
                 "       observed: REJECT[UNTRUSTED_KEY: " + mismatch + r'"\nPASS  forged \u00e90"...)]'],
            ),
            (
                "repeated member name",
                append_member(append_member(text, forged + ": 1"), forged + ": 2"),
                ["FAIL  {}", f"       parse error: {written}: duplicate member name"],
            ),
            (
                "reasonContains",
                with_bound('"abc"').replace(
                    accept, '"verifyResult": "REJECT", "reasonContains": ' + forged, 1),
                ["FAIL  {}", f"       expected reason to contain: {written}",
                 "       observed reason: " + mismatch + '"abc"...)'],
            ),
            (
                "fixtureType",
                text.replace(member_text(text, "fixtureType"), '"fixtureType": ' + forged, 1),
                ["SKIP  {}", f"       fixtureType={written} (this verifier handles challengeResponse and trustScoreComposition)"],
            ),
        ]
        for name, doc, lines in cases:
            with self.subTest(name):
                path, _, out, _ = run_text(doc)
                self.assertEqual(out.partition("\n\nsummary: ")[0], "\n".join(lines).replace("{}", str(path), 1))


class ExpectedCompositionTest(unittest.TestCase):
    """A trustScoreComposition fixture whose expected.composition contradicts
    the verdict fails, although its verifyResult, score and includedWeight
    match: a scoreStatus other than measured for MEASURED or unscored for
    UNSCORED, a missing or null one included, and an unscoredReason on a
    MEASURED fixture. The cases are built from the measured fixture at the
    threshold and the unscored fixture. ../go/verify_test.go builds the same
    cases and expects the same lines."""

    def test_expected_composition_that_contradicts_the_verdict_fails(self) -> None:
        measured = COMPOSITION.read_text(encoding="utf-8")
        unscored = UNSCORED.read_text(encoding="utf-8")
        measured_status, unscored_status = '"scoreStatus": "measured"', '"scoreStatus": "unscored"'
        self.assertEqual(measured.count(measured_status), 1)
        self.assertEqual(unscored.count(unscored_status), 1)
        measured_observed = "MEASURED[score=0.6600 includedWeight=0.5000]"
        unscored_observed = "UNSCORED[score=null unscoredReason=insufficient_data includedWeight=0.3000]"
        cases = [
            ("measured fixture with scoreStatus unscored", measured.replace(measured_status, unscored_status),
             "MEASURED [scoreStatus=unscored score=0.6600 includedWeight=0.5000]", measured_observed),
            ("measured fixture with scoreStatus MEASURED", measured.replace(measured_status, '"scoreStatus": "MEASURED"'),
             "MEASURED [scoreStatus=MEASURED score=0.6600 includedWeight=0.5000]", measured_observed),
            ("measured fixture with scoreStatus null", measured.replace(measured_status, '"scoreStatus": null'),
             "MEASURED [scoreStatus= score=0.6600 includedWeight=0.5000]", measured_observed),
            ("measured fixture with no scoreStatus", measured.replace(measured_status + ",", ""),
             "MEASURED [scoreStatus= score=0.6600 includedWeight=0.5000]", measured_observed),
            ("measured fixture with an unscoredReason",
             measured.replace(measured_status, measured_status + ', "unscoredReason": "insufficient_data"'),
             "MEASURED [scoreStatus=measured score=0.6600 includedWeight=0.5000 unscoredReason=insufficient_data]", measured_observed),
            ("unscored fixture with scoreStatus measured", unscored.replace(unscored_status, measured_status),
             "UNSCORED [scoreStatus=measured score=null includedWeight=0.3000 unscoredReason=insufficient_data]", unscored_observed),
        ]
        for name, text, expected, observed in cases:
            with self.subTest(name):
                path, code, out, err = run_text(text)
                self.assertEqual(out, fail_block(path, f"expected: {expected}\n       observed: {observed}"))
                self.assertEqual(err, "")
                self.assertEqual(code, 1)


# The line both verifiers print for each fixture under fixtures/load-errors/;
# ../go/verify_test.go holds the same lines.
LOAD_ERROR_LINES = {
    "challenge-response-repeated-challenge.json": 'parse error: "challengeResponse.challenge": duplicate member name',
    "challenge-response-repeated-response.json": 'parse error: "challengeResponse.response": duplicate member name',
    "verifier-state-agent-bindings-not-an-array.json": "fixture error: verifierState.agentBindings: an object, not an array",
    "verifier-state-seen-nonces-not-an-array.json": "fixture error: verifierState.seenNonces: a number, not an array",
    "verifier-state-trusted-issuers-not-an-array.json": "fixture error: verifierState.trustedIssuers: a string, not an array",
}


class LoadErrorFixturesTest(unittest.TestCase):
    """fixtures/load-errors/ holds the fixtures MANIFEST.sha256 pins that no
    conforming verifier loads: a run over it prints each one's line in
    LOAD_ERROR_LINES and exits 1."""

    def test_each_fails_to_load_with_its_line(self) -> None:
        names = sorted(p.name for p in LOAD_ERRORS.glob("*.json"))
        self.assertEqual(names, sorted(LOAD_ERROR_LINES))
        code, out, err = run_main(LOAD_ERRORS)
        self.assertEqual(
            out,
            "".join(f"FAIL  {LOAD_ERRORS / name}\n       {LOAD_ERROR_LINES[name]}\n" for name in names)
            + f"\nsummary: 0 pass, {len(names)} fail ({len(names)} fixtures)\n",
        )
        self.assertEqual(err, "")
        self.assertEqual(code, 1)



class ScoreRoundingTest(unittest.TestCase):
    """A composite on a rounding tie is rounded once, to four decimals, the
    tie going away from zero, in exact decimal arithmetic, so both verifiers
    publish the same score for the same factor values. Before the rule was
    written down, the Go verifier rounded a binary floating-point composite
    half away from zero and this one half to even, and the two disagreed on
    the 0.49985 and 0.66765 cases of the shared table."""

    def test_table(self) -> None:
        """Each case of the shared table is run as a fixture twice: with its
        pinned expectation, which passes with the pinned observed text, and
        with rejectedScore as the expected score, which fails with the same
        observed text."""
        cases = json.loads(SCORE_ROUNDING_TABLE.read_text(encoding="utf-8"))["cases"]
        self.assertTrue(cases)

        def fixture(expected: dict, payload: dict) -> str:
            return json.dumps({
                "name": "score-rounding",
                "fixtureType": "trustScoreComposition",
                "expected": expected,
                "trustScoreComposition": payload,
            }) + "\n"

        for case in cases:
            with self.subTest(case["name"]):
                observed = f"\n       observed: {case['observed']}\n\nsummary: "
                path, code, out, err = run_text(fixture(case["expected"], case["trustScoreComposition"]))
                self.assertTrue(out.startswith(f"PASS  {path}\n"), out)
                self.assertTrue(out.endswith(observed + "1 pass, 0 fail (1 fixtures)\n"), out)
                self.assertEqual(err, "")
                self.assertEqual(code, 0)

                rejected = json.loads(json.dumps(case["expected"]))
                self.assertNotEqual(rejected["composition"]["score"], case["rejectedScore"])
                rejected["composition"]["score"] = case["rejectedScore"]
                path, code, out, err = run_text(fixture(rejected, case["trustScoreComposition"]))
                self.assertTrue(out.startswith(f"FAIL  {path}\n"), out)
                self.assertTrue(out.endswith(observed + "0 pass, 1 fail (1 fixtures)\n"), out)
                self.assertEqual(err, "")
                self.assertEqual(code, 1)

    def test_round4(self) -> None:
        """_round4 gives a value in ten-thousandths to the nearest whole one,
        a tie going away from zero, and _fixed4 writes that with four
        decimals. ../go/verify_test.go pins the same values."""
        for value, want in (
            ("0.49985", "0.4999"),
            ("0.49975", "0.4998"),
            ("0.499849999999999999999", "0.4998"),
            ("0.49995", "0.5000"),
            ("0.99995", "1.0000"),
            ("0.00005", "0.0001"),
            ("0.00004", "0.0000"),
            ("0", "0.0000"),
            ("-0.00004", "0.0000"),
            ("-0.49985", "-0.4999"),
            ("12.34565", "12.3457"),
            ("1/3", "0.3333"),
            ("2/3", "0.6667"),
        ):
            with self.subTest(value):
                self.assertEqual(verify._fixed4(verify._round4(Fraction(value))), want)
        # A JSON number is read as the decimal it writes, not as the binary
        # fraction nearest it, which for 0.30005 lies below the tie.
        self.assertEqual(verify._fixed4(verify._round4(verify._decimal_value(0.30005))), "0.3001")


if __name__ == "__main__":
    unittest.main()
