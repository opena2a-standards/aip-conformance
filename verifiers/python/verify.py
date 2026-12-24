"""Reference verifier for the AIP v1.2.0-draft §5.1 challenge-response
conformance fixtures.

Walks every *.json file in a directory (or individual fixture files),
reconstructs the canonical signing payload, verifies the Ed25519
signature, and applies the AIP §5.1 step-5 checks against the fixture's
pinned verifierState.

Exit code is 0 if every fixture's observed result matches the expected
result AND the rejection category matches (when declared).

A fixture's members are read under their exact names (VerifierState is not
verifierState). Outside the two §5.1 bodies (challengeResponse.challenge
and challengeResponse.response) a fixture that writes one member name twice
in the same JSON object fails to load on both verifiers, which counts as a
fail (exit code 1). Inside them, before check 1, a JSON object that writes
one member name twice, or a body member whose name AIP §5.1.1 or §5.1.2
does not give that body, is REJECT [PARSE_ERROR] (_member_name_defect). So,
next and still before check 1, is a body outside the form those sections
define (_body_form_defect): a body that is not a JSON object, a member they
give the body that is missing or is not a JSON string, null included, and a
challenge issuedAt or expiresAt that is not an RFC 3339 date-time, as in

    REJECT[PARSE_ERROR: response is an array, not a JSON object]
    REJECT[PARSE_ERROR: response.keyId is missing]
    REJECT[PARSE_ERROR: challenge.nonce is null, not a JSON string]
    REJECT[PARSE_ERROR: challenge.issuedAt is not an RFC 3339 date-time: "2026-05-27 23:58:00Z" is not of the form YYYY-MM-DDThh:mm:ss[.fraction] followed by Z, +hh:mm or -hh:mm]

A challengeResponse that writes no challenge or no response holds no
transcript, and fails its fixture with

    fixture error: challengeResponse.challenge: missing

A fixture file holding bytes that are not UTF-8, or a string value holding
an unpaired surrogate escape such as \\ud800, is not Unicode text and fails
to load, whatever the member. The line names the first one by its byte
offset in the file, counted from 0, as the Go verifier prints it:

    parse error: invalid UTF-8 at byte offset 1923
    parse error: unpaired surrogate escape \\ud800 at byte offset 1923

A file holding NaN, Infinity or -Infinity as a value, in any member, is not
RFC 8259 JSON and fails to load, with the line the Go verifier prints:

    parse error: invalid character 'N' looking for beginning of value

A file whose top-level value is not a JSON object fails to load. A fixture
whose fixtureType is a number, a boolean, an array or an object prints a
FAIL block before its verifierState is checked, with the line the Go verifier
prints for it:

           fixture error: fixtureType: a number, not a string

A challengeResponse fixture whose verifierState is missing or is not an
object, a fixture of another fixtureType whose verifierState is neither an
object nor null, and a fixture of any fixtureType whose verifierState is an
object holding an agentBindings, seenNonces or trustedIssuers that is not an
array or null, an agentBindings entry that is not an object, an
agentBindings entry whose agentDid, algorithm or publicKeyHex is missing or
is not a string, a clockRfc3339 that is not a string, or a seenNonces or
trustedIssuers entry that is not a non-empty string, null included, prints
a FAIL block before any check runs, with the line the Go verifier prints
for it:

    FAIL  <path>
           fixture error: verifierState.seenNonces: a number, not an array

So does a challengeResponse fixture whose verifierState writes no
clockRfc3339. The line names the first member or entry the rule refuses,
as in

           fixture error: verifierState.agentBindings[0].agentDid: missing
           fixture error: verifierState.clockRfc3339: a number, not a string
           fixture error: verifierState.trustedIssuers[1]: a number, not a string
           fixture error: verifierState.seenNonces[0]: an empty string

A challengeResponse fixture whose verifierState.clockRfc3339 is a string
_parse_rfc3339 does not read prints that FAIL block when the expiry check
reads it, after the signature and bound-key checks pass (FixtureError).
Any other error raised while checking a fixture prints a FAIL block with
the error's type and message. Each of these counts as a fail, and the run
goes on to the next fixture and prints the summary line.

Any other fixture whose fixtureType is neither challengeResponse nor
trustScoreComposition prints a SKIP block, which counts as a pass. Its line
writes a missing or null fixtureType as the empty string, as the Go
verifier's encoding/json reads it into a string, so both verifiers print

    SKIP  <path>
           fixtureType="" (this verifier handles challengeResponse and trustScoreComposition)

Canonical signing form (5 fields, pipe-delimited) -- MUST mirror
scripts/generate-fixtures/main.go canonicalChallengeResponsePayload
VERBATIM:

    challenge | agentDid | nonce | issuedAt | expiresAt

The signed bytes are that string encoded as UTF-8, as the Go verifier
encodes it, and a fixture file is read as UTF-8, not in the locale's
encoding, as the Go verifier reads it.

A timestamp is read as a date-time in the RFC 3339 form _RFC3339_DATE_TIME
matches, the form the Go verifier reads: issuedAt and expiresAt go into the
payload as that time in UTC, written YYYY-MM-DDThh:mm:ssZ (_emit_rfc3339).
_body_form_defect rejects a transcript whose challenge issuedAt or expiresAt
is not in that form before the payload is built.
"""

from __future__ import annotations

import base64
import json
import math
import re
import sys
from dataclasses import dataclass
from datetime import date
from fractions import Fraction
from pathlib import Path
from typing import Any, Iterator, List, NamedTuple, Optional, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


# ---------------------------------------------------------------------------
# canonicalization (MUST match generator)
# ---------------------------------------------------------------------------

def canonical_challenge_response_payload(cb: dict) -> bytes:
    """The bytes the signature covers: the five fields of the challenge body
    cb joined by "|" and encoded as UTF-8, as the Go verifier encodes them,
    so a field holding a character outside ASCII goes in as its UTF-8
    bytes."""
    return "{}|{}|{}|{}|{}".format(
        cb["challenge"],
        cb["agentDid"],
        cb["nonce"],
        _normalize_rfc3339(cb["issuedAt"]),
        _normalize_rfc3339(cb["expiresAt"]),
    ).encode("utf-8")


def _normalize_rfc3339(s: str) -> str:
    try:
        t = _parse_rfc3339(s)
    except ValueError:
        # A value _parse_rfc3339 does not read, such as a date-time with no
        # UTC offset, goes into the payload as written, as the Go verifier's
        # normalizeRFC3339 returns a value its parseRFC3339 does not read.
        return s
    return _emit_rfc3339(t)


def _b64_no_pad_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s + pad)


# ---------------------------------------------------------------------------
# verification
# ---------------------------------------------------------------------------

@dataclass
class Result:
    verdict: str               # "ACCEPT" or "REJECT"
    reject_category: str = ""  # populated on REJECT
    reason: str = ""
    signatures_note: str = ""


class FixtureError(ValueError):
    """A fixture member the verifier reads is missing or holds a value that
    the check reading it cannot use. str() is "<member>: <problem>", with the
    member named as _repeated_member names it, for example
    "verifierState.agentBindings[0].agentDid: missing". _check_fixture_type
    raises it for a fixtureType that is neither a string nor null.
    _check_verifier_state raises it before any check runs, for a challengeResponse fixture whose
    verifierState is missing or is not an object or writes no clockRfc3339,
    for a fixture of another fixtureType whose verifierState is neither an
    object nor null, and for a fixture of any fixtureType whose verifierState
    holds an agentBindings, seenNonces or trustedIssuers that is not an array
    or null, an agentBindings entry that is not an object or whose agentDid,
    algorithm or publicKeyHex is missing or is not a string, a clockRfc3339
    that is not a string, or a seenNonces or trustedIssuers entry that is not
    a non-empty string. The §5.1 checks, which read verifierState only after
    the signature check passes, raise it for a clockRfc3339 string that is
    not a date-time, and for the same members as _check_verifier_state when
    they are called with a verifierState it has not checked."""

    def __init__(self, member: str, problem: str) -> None:
        super().__init__(f"{member}: {problem}")


def _json_type(value: Any) -> str:
    """The JSON type of a value json.loads returned, as a FAIL line names it."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, (int, float)):
        return "a number"
    if isinstance(value, str):
        return "a string"
    if isinstance(value, list):
        return "an array"
    return "an object"


def _member(obj: dict, label: str, name: str) -> Any:
    """The value of the member name in obj, the JSON object named label (the
    empty label for the top level), or FixtureError naming the member when
    obj has no member of that name."""
    if name not in obj:
        raise FixtureError(f"{label}.{name}" if label else name, "missing")
    return obj[name]


def _member_string(obj: dict, label: str, name: str) -> str:
    """The string member name of obj, the JSON object named label, or
    FixtureError naming the member when obj has no member of that name or
    holds a value there that is not a string, null included."""
    value = _member(obj, label, name)
    if not isinstance(value, str):
        raise FixtureError(f"{label}.{name}", f"{_json_type(value)}, not a string")
    return value


# The five challenge fields a response echoes, in the order of the canonical
# signing form, whose challenge-body values the signature covers.
_ECHOED_FIELDS = ("challenge", "agentDid", "nonce", "issuedAt", "expiresAt")


def _string_member(body: Any, name: str) -> Any:
    """The member name of a §5.1 body, or of the fixture's top-level object,
    as the Go verifier's encoding/json reads it into a string field: a
    missing member and null read as the empty string."""
    value = body.get(name)
    return "" if value is None else value


_QUOTE_ESCAPES = {'"': '\\"', "\\": "\\\\", "\a": "\\a", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\v": "\\v"}


def _quote_ascii(value: Any) -> str:
    """value as Go's strconv.QuoteToASCII writes it."""
    if not isinstance(value, str):
        value = json.dumps(value)
    out = ['"']
    for ch in _UNPAIRED_SURROGATE.sub(chr(0xFFFD), value):
        o = ord(ch)
        if ch in _QUOTE_ESCAPES:
            out.append(_QUOTE_ESCAPES[ch])
        elif 0x20 <= o < 0x7F:
            out.append(ch)
        elif o < 0x20 or o == 0x7F:
            out.append(f"\\x{o:02x}")
        elif o < 0x10000:
            out.append(f"\\u{o:04x}")
        else:
            out.append(f"\\U{o:08x}")
    out.append('"')
    return "".join(out)


def verify_challenge_response(cr: dict, vs: Any) -> Result:
    """Apply the AIP §5.1 step-5 checks in order. First failing check wins.
    vs is the fixture's verifierState; a member of it that a check reads and
    cannot use raises FixtureError.

      1. Each of the five fields the response echoes (challenge, agentDid,
         nonce, issuedAt, expiresAt) equals the challenge body's, compared as
         written, and the signature is valid for the challenge body's
         canonical payload under publicKey
      2. publicKey matches the key bound to the challenge body's agentDid
      3. Challenge not expired (verifier clock < challenge.expiresAt)
      4. The challenge body's nonce is not in verifierState.seenNonces
      5. The challenge body's issuerDid is in verifierState.trustedIssuers"""

    response = cr["response"]
    challenge = cr["challenge"]

    # (1) The response echoes the challenge body, whose canonical payload the
    # signature covers, and the signature verifies
    for name in _ECHOED_FIELDS:
        echoed, signed = _string_member(response, name), _string_member(challenge, name)
        if echoed != signed:
            return Result("REJECT", "SIGNATURE_INVALID",
                          f"response.{name} {_quote_ascii(echoed)} does not match challenge.{name} {_quote_ascii(signed)}")
    try:
        pub_bytes = _b64_no_pad_decode(response["publicKey"])
    except Exception as e:
        return Result("REJECT", "SIGNATURE_INVALID",
                      f"response.publicKey is not valid base64-no-padding: {e}")
    if len(pub_bytes) != 32:
        return Result("REJECT", "SIGNATURE_INVALID",
                      f"response.publicKey decoded to {len(pub_bytes)} bytes, expected 32")

    try:
        sig_bytes = _b64_no_pad_decode(response["signature"])
    except Exception as e:
        return Result("REJECT", "SIGNATURE_INVALID",
                      f"response.signature is not valid base64-no-padding: {e}")
    if len(sig_bytes) != 64:
        return Result("REJECT", "SIGNATURE_INVALID",
                      f"response.signature decoded to {len(sig_bytes)} bytes, expected 64")

    canonical = canonical_challenge_response_payload(challenge)
    try:
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, canonical)
    except InvalidSignature:
        return Result("REJECT", "SIGNATURE_INVALID",
                      "Ed25519 signature did not verify against the canonical 5-field payload")

    # (2) publicKey matches the key bound to challenge.agentDid
    agent_did = _string_member(challenge, "agentDid")
    found = _lookup_agent_binding(vs, agent_did)
    if found is None:
        return Result("REJECT", "UNTRUSTED_KEY",
                      f"challenge.agentDid {_quote_ascii(agent_did)} has no agentBinding in verifierState")
    bound_key = found["publicKeyHex"]
    bound_pub_hex = pub_bytes.hex()
    if bound_pub_hex != bound_key:
        return Result(
            "REJECT", "UNTRUSTED_KEY",
            f"response.publicKey does not match bound key for agentDid {_quote_ascii(agent_did)} "
            f"(got {_quote_ascii(bound_pub_hex[:16])}..., bound is {_quote_ascii(bound_key[:16])}...)",
        )

    # (3) Challenge not expired
    clock = _verifier_clock(vs)
    try:
        expires_at = _parse_rfc3339(challenge["expiresAt"])
    except ValueError as e:
        return Result("REJECT", "CHALLENGE_EXPIRED", f"challenge.expiresAt is not RFC 3339: {e}")
    if not (clock < expires_at):
        return Result(
            "REJECT", "CHALLENGE_EXPIRED",
            f"verifier clock {_emit_rfc3339(clock)} is not before challenge.expiresAt {_emit_rfc3339(expires_at)}",
        )

    # (4) challenge.nonce not in seenNonces
    if _string_member(challenge, "nonce") in _array_member(vs, "seenNonces"):
        return Result("REJECT", "NONCE_REPLAY",
                      "challenge.nonce was already seen by the verifier")

    # (5) challenge.issuerDid is a trusted issuer
    issuer_did = _string_member(challenge, "issuerDid")
    if issuer_did not in _array_member(vs, "trustedIssuers"):
        return Result("REJECT", "UNTRUSTED_ISSUER",
                      f"challenge.issuerDid {_quote_ascii(issuer_did)} is not in verifierState.trustedIssuers")

    return Result(
        verdict="ACCEPT",
        signatures_note=f"signature: ed25519=true (verified against agentDid {_quote_ascii(agent_did)} bound key)",
    )


def _lookup_agent_binding(vs: Any, agent_did: Any) -> Optional[dict]:
    """The first verifierState.agentBindings entry whose agentDid is
    agent_did, or None when no entry is. A missing or null agentBindings
    holds no entry. FixtureError names the member when verifierState is not
    an object, or when agentBindings holds a value or an entry _array_member
    refuses."""
    if not isinstance(vs, dict):
        raise FixtureError("verifierState", f"{_json_type(vs)}, not an object")
    for b in _array_member(vs, "agentBindings"):
        if b["agentDid"] == agent_did:
            return b
    return None


def _array_member(vs: dict, name: str) -> list:
    """The array verifierState.name, the empty array when vs has no member
    of that name or holds null there, or FixtureError naming the member when
    it holds any other value, such as 0, false, an empty string or an empty
    object. The Go verifier's encoding/json decodes a missing or null member
    into an empty slice and fails to decode the others. FixtureError names
    the first entry of the array that is not of the JSON type
    _VERIFIER_STATE_ARRAYS gives the member, null included, as in
    verifierState.trustedIssuers[1], or that is the empty string, or the
    first _AGENT_BINDING_MEMBERS member of an agentBindings entry that is
    missing or is not a string, as in verifierState.agentBindings[0].agentDid,
    the members of each entry checked before the next entry."""
    value = vs.get(name)
    if value is None:
        return []
    if not isinstance(value, list):
        raise FixtureError(f"verifierState.{name}", f"{_json_type(value)}, not an array")
    entry_type = _VERIFIER_STATE_ARRAYS[name]
    for i, entry in enumerate(value):
        label = f"verifierState.{name}[{i}]"
        if _json_type(entry) != entry_type:
            raise FixtureError(label, f"{_json_type(entry)}, not {entry_type}")
        if entry == "":
            raise FixtureError(label, "an empty string")
        if name == "agentBindings":
            for member in _AGENT_BINDING_MEMBERS:
                _member_string(entry, label, member)
    return value


def _check_fixture_type(f: dict) -> None:
    """FixtureError naming fixtureType when f holds one that is neither a
    string nor null, such as 5, true or []. A missing or null fixtureType is
    read as the empty string. It is checked before verifierState, whose rule
    depends on the fixtureType, as the Go verifier's parseFixture checks it
    (checkFixtureType)."""
    value = f.get("fixtureType")
    if value is not None and not isinstance(value, str):
        raise FixtureError("fixtureType", f"{_json_type(value)}, not a string")


def _check_verifier_state(f: dict) -> None:
    """FixtureError naming verifierState when f is a challengeResponse
    fixture that has no verifierState member or one that is not an object,
    such as null or [], or a fixture of another fixtureType whose
    verifierState is neither an object nor null, such as 0 or [], which the
    Go verifier's encoding/json would fail to decode. Otherwise, when
    verifierState is an object, FixtureError naming the first member or
    entry of it that the load rule refuses, the members checked in the order
    of their names: agentBindings (_array_member), then clockRfc3339, which
    must be a string when it is written, and written in a challengeResponse
    fixture (_member_string), then seenNonces and trustedIssuers
    (_array_member). It is checked after _check_fixture_type and before any
    other fixture check, for every fixtureType, as the Go verifier's parseFixture checks it
    (checkVerifierState)."""
    vs = f.get("verifierState")
    challenge_response = f.get("fixtureType") == "challengeResponse"
    if challenge_response and "verifierState" not in f:
        raise FixtureError("verifierState", "missing")
    if not isinstance(vs, dict) and (challenge_response or vs is not None):
        raise FixtureError("verifierState", f"{_json_type(vs)}, not an object")
    if isinstance(vs, dict):
        _array_member(vs, "agentBindings")
        if challenge_response or "clockRfc3339" in vs:
            _member_string(vs, "verifierState", "clockRfc3339")
        _array_member(vs, "seenNonces")
        _array_member(vs, "trustedIssuers")


def _verifier_clock(vs: dict) -> _Instant:
    """verifierState.clockRfc3339 as a UTC time, or FixtureError naming the
    member when it is missing, is not a string, or is a string that
    _parse_rfc3339 cannot read."""
    clock = _member_string(vs, "verifierState", "clockRfc3339")
    try:
        return _parse_rfc3339(clock)
    except ValueError as e:
        raise FixtureError("verifierState.clockRfc3339", f"cannot be read as a date-time ({e})") from None


# The RFC 3339 date-time form both verifiers read; the Go verifier's
# rfc3339DateTime holds the same pattern. A four-digit year and two-digit
# month, day, hour, minute and second, an optional fraction of a second
# after a period, and Z or a UTC offset of the form +hh:mm or -hh:mm, with T
# and Z in upper case. Matched with fullmatch, so no trailing newline.
_RFC3339_DATE_TIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]+))?(?:Z|([+-])([0-9]{2}):([0-9]{2}))"
)

# A date alone, or a date and time with no UTC offset (the Go verifier's
# noUTCOffset).
_NO_UTC_OFFSET = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?)?")

# The proleptic Gregorian calendar repeats every 400 years, which hold this
# many days. date covers years 1 to 9999; _parse_rfc3339 reads year 0, and
# its UTC offset can move a time into year -1 or 10000.
_DAYS_IN_400_YEARS = 146097
_UNIX_EPOCH_ORDINAL = date(1970, 1, 1).toordinal()


class _Instant(NamedTuple):
    """A UTC time as seconds since 1970-01-01T00:00:00Z and nanoseconds
    into the second, the parts a Go time.Time compares by; instants compare
    as tuples. A datetime cannot hold a time in year 0 or 10000."""

    seconds: int
    nanos: int


def _days_in_month(year: int, month: int) -> int:
    """The days in month (1 to 12) of year in the proleptic Gregorian
    calendar."""
    if month == 2:
        return 29 if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0) else 28
    return 30 if month in (4, 6, 9, 11) else 31


def _parse_rfc3339(s: str) -> _Instant:
    """s as a UTC time, or ValueError when s is not an RFC 3339 date-time
    in the form _RFC3339_DATE_TIME matches. The month, day (by the month
    and year), hour, minute, second and offset must be in range, which
    leaves out a second of 60, an hour of 24 and an offset hour of 24.
    The fraction is cut to nanoseconds. The Go verifier's parseRFC3339
    reads the same values as the same times, with the same messages, each
    writing the value as Go's strconv.QuoteToASCII writes it."""
    t, problem = _read_rfc3339(s)
    if t is None:
        raise ValueError(problem.replace("{}", _quote_ascii(s), 1))
    return t


def _read_rfc3339(s: str) -> Tuple[Optional[_Instant], str]:
    """s as _parse_rfc3339 reads it, with an empty message. For a value it
    does not read, None and the message with {} where the quoted value
    goes, which _parse_rfc3339 and _date_time_defect write as _quote_ascii
    does. The Go verifier's readRFC3339 returns the same messages."""
    m = _RFC3339_DATE_TIME.fullmatch(s)
    if m is None:
        if _NO_UTC_OFFSET.fullmatch(s):
            return None, "{} has no UTC offset"
        return None, "{} is not of the form YYYY-MM-DDThh:mm:ss[.fraction] followed by Z, +hh:mm or -hh:mm"
    year, month, day, hour, minute, second = (int(g) for g in m.group(1, 2, 3, 4, 5, 6))
    sign, offset_hour, offset_minute = m.group(8), int(m.group(9) or 0), int(m.group(10) or 0)
    for field, value, low, high in (
        ("month", month, 1, 12),
        ("day", day, 1, _days_in_month(year, month)),
        ("hour", hour, 0, 23),
        ("minute", minute, 0, 59),
        ("second", second, 0, 59),
        ("UTC offset hour", offset_hour, 0, 23),
        ("UTC offset minute", offset_minute, 0, 59),
    ):
        if not low <= value <= high:
            return None, f"the {field} of {{}} is out of range"
    # Year 0 has the calendar of year 400.
    days = date(year or 400, month, day).toordinal() - (_DAYS_IN_400_YEARS if year == 0 else 0) - _UNIX_EPOCH_ORDINAL
    offset = (offset_hour * 60 + offset_minute) * 60 * (-1 if sign == "-" else 1)
    nanos = int((m.group(7) or "").ljust(9, "0")[:9])
    return _Instant(days * 86400 + hour * 3600 + minute * 60 + second - offset, nanos), ""


# The first second of year 0000 and of year 10000 in UTC, as _Instant
# seconds: the instants a date-time in the form AIP §5.1.4 gives the
# challenge body's issuedAt and expiresAt names fall from the first up to,
# not including, the second.
_YEAR_0000 = (date(400, 1, 1).toordinal() - _DAYS_IN_400_YEARS - _UNIX_EPOCH_ORDINAL) * 86400
_YEAR_10000 = (date.max.toordinal() + 1 - _UNIX_EPOCH_ORDINAL) * 86400


def _date_time_defect(s: str) -> str:
    """What keeps s from being a date-time in the form AIP §5.1.4 gives the
    challenge body's issuedAt and expiresAt, or the empty string when s is
    in that form: the form _parse_rfc3339 reads, naming an instant that
    falls in a year from 0000 to 9999 in UTC, the years the §5.1.3
    normalized form can write. The value is written as _quote_ascii writes
    it, as the Go verifier's dateTimeDefect writes it."""
    t, problem = _read_rfc3339(s)
    if t is not None:
        if _YEAR_0000 <= t.seconds < _YEAR_10000:
            return ""
        problem = "{} names an instant outside the years 0000 to 9999 in UTC"
    return problem.replace("{}", _quote_ascii(s), 1)


def _emit_rfc3339(t: _Instant) -> str:
    """t in UTC as YYYY-MM-DDThh:mm:ssZ, without its fraction of a second:
    the Go verifier's t.UTC().Format(time.RFC3339), which writes year -1 as
    -0001 and year 10000 as 10000."""
    days, second = divmod(t.seconds, 86400)
    ordinal, years = days + _UNIX_EPOCH_ORDINAL, 0
    if ordinal < 1:
        ordinal, years = ordinal + _DAYS_IN_400_YEARS, -400
    elif ordinal > date.max.toordinal():
        ordinal, years = ordinal - _DAYS_IN_400_YEARS, 400
    d = date.fromordinal(ordinal)
    year = d.year + years
    year_text = f"-{-year:04d}" if year < 0 else f"{year:04d}"
    return f"{year_text}-{d.month:02d}-{d.day:02d}T{second // 3600:02d}:{second // 60 % 60:02d}:{second % 60:02d}Z"


# ---------------------------------------------------------------------------
# fixture loading (MUST match the Go verifier's parseFixture)
# ---------------------------------------------------------------------------

# The fixture members that hold the protocol messages under test: the two §5.1
# bodies inside challengeResponse, each by the member names on its path from
# the top-level object. load_fixture does not walk their values for repeated
# member names: inside a body a name written twice is a verdict, which
# _member_name_defect gives before check 1, not a load error.
# challengeResponse itself is fixture format, walked like the rest of the
# fixture. The Go verifier's protocolMessages holds the same paths.
_PROTOCOL_MESSAGES = (("challengeResponse", "challenge"), ("challengeResponse", "response"))

# The verifierState members that hold an array, each with the JSON type of
# its entries, as _json_type names it; a string entry must also not be
# empty, and an object entry's _AGENT_BINDING_MEMBERS are strings. The Go
# verifier's verifierStateArrays holds the same names with the same entry
# types.
_VERIFIER_STATE_ARRAYS = {"agentBindings": "an object", "seenNonces": "a string", "trustedIssuers": "a string"}

# The members of a verifierState.agentBindings entry, each a string, in the
# order _array_member checks them. The Go verifier's agentBindingMembers
# holds the same names in the same order.
_AGENT_BINDING_MEMBERS = ("agentDid", "algorithm", "publicKeyHex")

# An unpaired UTF-16 surrogate, which json.loads keeps when a JSON string
# escapes one with no partner beside it ("\ud800"). The Go verifier's
# encoding/json decodes each to U+FFFD, so names that differ only there are
# one name to it; _repeated_member compares and names members the same way.
_UNPAIRED_SURROGATE = re.compile("[\ud800-\udfff]")

# What _unpaired_surrogate reads in a JSON text: a double quote, with the
# colon after it (group 1) when it closes a member name, or an escape. A high
# surrogate escape directly followed by a low one is matched as one pair;
# group 2 is a surrogate escape that is not part of a pair.
_QUOTE_OR_ESCAPE = re.compile(
    r'"([ \t\r\n]*:)?'
    r"|\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}"
    r"|(\\u[dD][89a-fA-F][0-9a-fA-F]{2})"
    r"|\\."
)


class _JSONObject(dict):
    """A JSON object as load_fixture reads it: the dict json.loads builds, in
    which the last occurrence of a repeated member name wins, with pairs
    holding every member in document order, repeats included."""

    pairs: List[Tuple[str, Any]]

    @classmethod
    def from_pairs(cls, pairs: List[Tuple[str, Any]]) -> _JSONObject:
        obj = cls(pairs)
        obj.pairs = pairs
        return obj


def _repeated_member(label: str, value: Any, skip: Tuple[Tuple[str, ...], ...] = ()) -> Optional[str]:
    """The first member name, in document order, that a JSON object in value
    writes twice, or None when no object repeats a name. The member is named
    object.member and array[index], and a top-level member with an empty
    label by its bare name, as the Go verifier's repeatedMember names it.
    Names are compared as encoding/json unescapes them (_UNPAIRED_SURROGATE)
    and never folded, so VerifierState does not repeat verifierState. The
    value at a path in skip, the member names that lead to it from value, is
    not walked. A skip path is compared name by name, not as the joined path,
    so a top-level member named challengeResponse.challenge is walked. Each
    path in skip holds at least one name."""
    # An explicit stack rather than recursion, so a deeply nested document
    # cannot raise RecursionError here. Each entry walks one array or object:
    # an iterator over its (index or name, value) pairs, the member names seen
    # so far (None for an array), its index or member name in the array or
    # object that holds it (None for the first entry), and the rest of each
    # skip path that begins with the member names leading to it. A path grows
    # with its nesting depth, so the walk writes out a whole path only for the
    # member it returns.
    stack: List[Tuple[Iterator[Tuple[Any, Any]], Optional[Set[str]], Any, Tuple[Tuple[str, ...], ...]]] = []

    def enter(item: Any, key: Any, rest: Tuple[Tuple[str, ...], ...]) -> None:
        if isinstance(item, list):
            stack.append((iter(enumerate(item)), None, key, rest))
        elif isinstance(item, dict):
            pairs = item.pairs if isinstance(item, _JSONObject) else item.items()
            stack.append((iter(pairs), set(), key, rest))

    enter(value, None, skip)
    while stack:
        members, seen, _, rest = stack[-1]
        step = next(members, None)
        if step is None:
            stack.pop()
            continue
        key, item = step
        if seen is None:
            if not isinstance(item, (list, dict)):
                continue  # an element that is not an array or object has no members
            enter(item, key, ())  # a skip path names members only, so it leads to no element
            continue
        name = _UNPAIRED_SURROGATE.sub(chr(0xFFFD), key)
        if name in seen:
            return _member_path(label, [entry[2] for entry in stack[1:]] + [name])
        seen.add(name)
        item_rest = tuple(path[1:] for path in rest if path[0] == name) if rest else ()
        if () not in item_rest:
            enter(item, name, item_rest)
    return None


def _member_path(label: str, keys: List[Any]) -> str:
    """label followed by each key: [index] for an array index, .name for a
    member name, or the bare name after an empty path, as the Go verifier's
    pathSegment.appendTo writes them."""
    path = label
    for key in keys:
        if isinstance(key, int):
            path += f"[{key}]"
        elif path:
            path += "." + key
        else:
            path = key
    return path


def _unpaired_surrogate(text: str) -> Optional[Tuple[str, int]]:
    """The first unpaired surrogate escape in a string value of the valid
    JSON text, as written, and its byte offset in the text encoded as UTF-8,
    or None. An escape in a member name is not returned: the member-name
    rules read it as U+FFFD in both verifiers (_UNPAIRED_SURROGATE). The Go
    verifier's unpairedSurrogate returns the same escape."""
    in_string = False
    first = None  # the first unpaired escape of the string being read
    for m in _QUOTE_OR_ESCAPE.finditer(text):
        if m[2]:
            first = first or m
        elif m[0][0] == '"':
            if in_string and first and not m[1]:
                return first[0], len(text[: first.start()].encode("utf-8"))
            in_string, first = not in_string, None
    return None


# The numbers RFC 8259 does not define that json.loads reads all the same, each
# with the error the Go verifier's encoding/json gives for it.
_NON_JSON_NUMBERS = {
    "NaN": "invalid character 'N' looking for beginning of value",
    "Infinity": "invalid character 'I' looking for beginning of value",
    "-Infinity": "invalid character 'I' in numeric literal",
}


def _refuse_non_json_number(literal: str) -> None:
    """The parse_constant hook of load_fixture: json.loads calls it with each
    NaN, Infinity or -Infinity it reads as a value."""
    raise ValueError(_NON_JSON_NUMBERS[literal])


def load_fixture(path: Path) -> dict:
    """Reads a fixture file as UTF-8, as the Go verifier reads it, not in
    the locale's encoding. A file that is not UTF-8, and a string value that
    holds an unpaired surrogate escape, raises ValueError naming its byte
    offset: the Go verifier's encoding/json would decode each to U+FFFD, and
    json.loads would keep the surrogate. A NaN, Infinity or -Infinity, which
    json.loads would read as a number, is not RFC 8259 JSON and raises
    ValueError with the Go verifier's error for it. A JSON object outside the two §5.1
    bodies that writes one member name twice raises ValueError naming the member: the
    verifier state, expected outcome or body it carries has no single
    reading, and json.loads would keep the later copy alone where the Go
    verifier's encoding/json keeps a member the later copy omits. Members are
    read under their exact names, as the Go verifier reads them. A file whose
    top-level value is not a JSON object raises ValueError naming the value's
    JSON type."""
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError(f"invalid UTF-8 at byte offset {e.start}") from None
    f = json.loads(text, object_pairs_hook=_JSONObject.from_pairs, parse_constant=_refuse_non_json_number)
    unpaired = _unpaired_surrogate(text)
    if unpaired is not None:
        raise ValueError(f"unpaired surrogate escape {unpaired[0]} at byte offset {unpaired[1]}")
    repeated = _repeated_member("", f, _PROTOCOL_MESSAGES)
    if repeated is not None:
        raise ValueError(f"{_quote_ascii(repeated)}: duplicate member name")
    if not isinstance(f, dict):
        raise ValueError(f"the top-level value is {_json_type(f)}, not an object")
    return f


# ---------------------------------------------------------------------------
# member names of the two §5.1 bodies (MUST match the Go verifier)
# ---------------------------------------------------------------------------

# The two §5.1 bodies in the order the member-name rule reads them, each with
# the name a reason gives it, which is also its member name in
# challengeResponse, and the member names its section gives it: AIP §5.1.1
# for the challenge body and §5.1.2 for the response body, in the order the
# section writes them, in which _body_form_defect reads them. The Go
# verifier's protocolMessageBodies holds the same bodies in the same order,
# with the same names in the same order.
_PROTOCOL_MESSAGE_BODIES = (
    ("challenge", ("challenge", "agentDid", "nonce", "issuedAt", "expiresAt", "issuerDid")),
    ("response", ("agentDid", "challenge", "nonce", "issuedAt", "expiresAt",
                  "signature", "publicKey", "keyId", "signedAt", "algorithm")),
)

# The challenge body members that _body_form_defect reads as a date-time, in
# the order it reads them. The response's issuedAt, expiresAt and signedAt
# are not tested for the form: check 1 compares the first two with the
# challenge body's, and no check reads signedAt. The Go verifier's
# challengeDateTimes holds the same names.
_CHALLENGE_DATE_TIMES = ("issuedAt", "expiresAt")


def _object_pairs(obj: dict) -> List[Tuple[str, Any]]:
    """The members of a JSON object, in document order, repeats included
    when load_fixture read it."""
    return obj.pairs if isinstance(obj, _JSONObject) else list(obj.items())


def _repeated_body_member(body: Any) -> Optional[str]:
    """The member name the duplicate test names in a §5.1 body, or None: of
    the JSON objects in body that write a member name twice, the one that
    opens first in the text, and in it the name whose second occurrence
    comes first, as the Go verifier's repeatedBodyMember names it. Names are
    compared as encoding/json unescapes them (_UNPAIRED_SURROGATE) and never
    folded."""
    # A depth-first walk that takes each object before the values of its
    # members reaches the objects in the order they open in the text. An
    # explicit stack rather than recursion, as in _repeated_member.
    stack: List[Any] = [body]
    while stack:
        item = stack.pop()
        if isinstance(item, list):
            stack.extend(reversed(item))
        elif isinstance(item, dict):
            pairs = _object_pairs(item)
            seen: Set[str] = set()
            for key, _ in pairs:
                name = _UNPAIRED_SURROGATE.sub(chr(0xFFFD), key)
                if name in seen:
                    return name
                seen.add(name)
            stack.extend(value for _, value in reversed(pairs))
    return None


def _member_name_defect(cr: Any) -> Optional[Result]:
    """The AIP §5.1.4 rule on the member names of the two §5.1 bodies in
    challengeResponse cr, which runs before check 1. First the duplicate
    test: no JSON object in the challenge body, then in the response body,
    writes one member name twice (_repeated_body_member). Then the
    defined-name test: each member of the challenge body, then of the
    response body, read in document order, has a name that the body's
    section gives it (_PROTOCOL_MESSAGE_BODIES). Names are compared code
    point for code point after JSON escapes are resolved, never folded. The
    first defect decides: the REJECT [PARSE_ERROR] result naming it, or None
    when there is none. A body that is missing or is not a JSON object holds
    no member name to test. The Go verifier's memberNameDefect returns the
    same result."""
    if not isinstance(cr, dict):
        return None
    bodies = [(name, defined, cr.get(name)) for name, defined in _PROTOCOL_MESSAGE_BODIES]
    bodies = [(name, defined, body) for name, defined, body in bodies if isinstance(body, dict)]
    for name, _, body in bodies:
        repeated = _repeated_body_member(body)
        if repeated is not None:
            return _member_name_result(name, "duplicate", repeated)
    for name, defined, body in bodies:
        for key, _ in _object_pairs(body):
            member = _UNPAIRED_SURROGATE.sub(chr(0xFFFD), key)
            if member not in defined:
                return _member_name_result(name, "undefined", member)
    return None


def _member_name_result(body: str, defect: str, name: str) -> Result:
    """The REJECT [PARSE_ERROR] result for the member name of body that the
    member-name rule refuses as defect, "duplicate" or "undefined". The
    reason writes the name as _quote_ascii writes it."""
    return Result(
        "REJECT", "PARSE_ERROR",
        f"{body} contains {defect} member {_quote_ascii(name)} "
        "(member names are compared exactly, after JSON escapes are resolved)",
    )


def _body_form_defect(cr: Any) -> Optional[Result]:
    """The AIP §5.1.4 rule on the form of the two §5.1 bodies in
    challengeResponse cr, which runs after the rule on their member names
    (_member_name_defect) and before check 1. Three tests, in this order.
    The object test: the challenge body, then the response body, is a JSON
    object. The member test: each member that §5.1.1 gives the challenge
    body, then each that §5.1.2 gives the response body, read in the order
    the section writes them (_PROTOCOL_MESSAGE_BODIES), is written and holds
    a JSON string; null is not a string. The date-time test: the challenge
    body's issuedAt, then its expiresAt, read after JSON escapes are
    resolved, is an RFC 3339 date-time (_date_time_defect). The first defect
    decides: the REJECT [PARSE_ERROR] result naming the body or the member,
    or None when there is none. A body that cr does not write is not tested;
    _check_fixture fails a fixture that writes none before it calls this.
    The Go verifier's bodyFormDefect returns the same result."""
    if not isinstance(cr, dict):
        return None
    bodies = [(name, members, cr[name]) for name, members in _PROTOCOL_MESSAGE_BODIES if name in cr]
    for name, _, body in bodies:
        if not isinstance(body, dict):
            return Result("REJECT", "PARSE_ERROR", f"{name} is {_json_type(body)}, not a JSON object")
    for name, members, body in bodies:
        for member in members:
            if member not in body:
                return Result("REJECT", "PARSE_ERROR", f"{name}.{member} is missing")
            if not isinstance(body[member], str):
                return Result("REJECT", "PARSE_ERROR",
                              f"{name}.{member} is {_json_type(body[member])}, not a JSON string")
    name = _PROTOCOL_MESSAGE_BODIES[0][0]
    if name in cr:
        for member in _CHALLENGE_DATE_TIMES:
            defect = _date_time_defect(cr[name][member])
            if defect:
                return Result("REJECT", "PARSE_ERROR", f"{name}.{member} is not an RFC 3339 date-time: {defect}")
    return None


# ---------------------------------------------------------------------------
# fixture walking + reporting
# ---------------------------------------------------------------------------

def collect_fixture_paths(args: List[str]) -> List[Path]:
    out: List[Path] = []
    for a in args:
        p = Path(a)
        if not p.exists():
            print(f"cannot stat {a}: no such path", file=sys.stderr)
            continue
        if p.is_dir():
            out.extend(sorted(p.glob("*.json")))
        else:
            out.append(p)
    return out


# ---------------------------------------------------------------------------
# AIP §6.1 trust-score composition (MUST match the Go verifier)
# ---------------------------------------------------------------------------

# The arithmetic of this section is the same in both verifiers and is exact:
#
#   - A factor's weight is a whole number of points of 100. A score, a
#     confidence and an expected value are read as _decimal_value reads them.
#   - Sums, products, the division by the included weight and the comparison
#     with the threshold are done on exact fractions, with no intermediate
#     rounding and no binary floating point.
#   - The composite is rounded once, by _round4, to four decimals, a tie going
#     away from zero: exactly 0.49985 is 0.4999.
#
# So equal factor values give equal scores whatever the language, the
# processor or the order of the factors.

def _decimal_value(v: object) -> Fraction:
    """The decimal number a fixture writes as a JSON number, exactly: the
    shortest decimal that reads back as the float the number decoded to,
    which is the number as written when it has 15 significant digits or
    fewer. 0.49985 is 9997/20000, not the binary fraction nearest it. The Go
    verifier's decimalValue reads the same value. A value that is not a
    finite number raises ValueError."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or (isinstance(v, float) and not math.isfinite(v)):
        raise ValueError(f"{_quote_ascii(v)} is not a finite JSON number")
    return Fraction(repr(v))


def _round4(v: Fraction) -> int:
    """The one rounding of this section: v in ten-thousandths, to the
    nearest whole one, a tie going away from zero (4998.5 is 4999, -4998.5
    is -4999). Not round(), which sends a tie to the even neighbour. The Go
    verifier's round4 returns the same integer."""
    n = math.floor(abs(v) * 10000 + Fraction(1, 2))
    return -n if v < 0 else n


def _fixed4(n: int) -> str:
    """n ten-thousandths written with four decimals: 4999 is 0.4999."""
    whole, part = divmod(abs(n), 10000)
    return f"{'-' if n < 0 else ''}{whole}.{part:04d}"


@dataclass
class Composition:
    verdict: str               # "MEASURED" or "UNSCORED"
    score: Optional[int] = None  # in ten-thousandths, as _round4 returns it; None when UNSCORED
    included_weight: int = 0     # in ten-thousandths
    unscored_reason: str = ""


# AIP §6.1 included-weight threshold, 0.50: below it the agent is unscored. The
# section is the one home of this number.
UNSCORED_THRESHOLD = Fraction(50, 100)


def compose_trust_score(payload: dict) -> Composition:
    """Apply AIP §6.1 to the fixture's factor inputs: a factor with confidence 0 or
    no score is excluded and its weight redistributed proportionally (renormalised
    over the included weight); the published value is capped at the neutral-imputed
    composite (every excluded factor scored 0.5). When the included weight is below
    the threshold the agent is unscored: no composite is published (score null),
    the reason is insufficient_data."""
    weighted_sum = Fraction(0)
    included_weight = Fraction(0)
    excluded_weight = Fraction(0)
    for f in payload["factors"]:
        w = _decimal_value(f["weight"]) / 100
        confidence = _decimal_value(f.get("confidence", 0))
        if confidence <= 0 or f.get("score") is None:
            excluded_weight += w
            continue
        included_weight += w
        weighted_sum += w * _decimal_value(f["score"]) * confidence
    if included_weight < UNSCORED_THRESHOLD:
        return Composition(
            verdict="UNSCORED",
            included_weight=_round4(included_weight),
            unscored_reason="insufficient_data",
        )
    renormalised = weighted_sum / included_weight
    imputed = weighted_sum + excluded_weight / 2
    return Composition(
        verdict="MEASURED",
        score=_round4(min(renormalised, imputed)),
        included_weight=_round4(included_weight),
    )


def run_composition(path: Path, f: dict) -> bool:
    payload = f.get("trustScoreComposition")
    exp = (f.get("expected") or {}).get("composition")
    if not payload or not exp:
        print(f"FAIL  {path}\n       trustScoreComposition payload or expected.composition missing")
        return False
    r = compose_trust_score(payload)
    expected_verdict = f["expected"]["verifyResult"]

    expected_status = _string_member(exp, "scoreStatus")

    # The expected values are written at four decimals; _round4 leaves such a
    # value as it is.
    expected_score = None if exp.get("score") is None else _round4(_decimal_value(exp["score"]))
    expected_weight = _round4(_decimal_value(exp["includedWeight"]))

    expected_detail = f"{expected_verdict} [scoreStatus={expected_status}"
    expected_detail += " score=null" if expected_score is None else f" score={_fixed4(expected_score)}"
    expected_detail += f" includedWeight={_fixed4(expected_weight)}"
    if exp.get("unscoredReason"):
        expected_detail += f" unscoredReason={exp['unscoredReason']}"
    expected_detail += "]"

    if r.verdict == "UNSCORED":
        observed_detail = f"UNSCORED[score=null unscoredReason={r.unscored_reason} includedWeight={_fixed4(r.included_weight)}]"
    else:
        observed_detail = f"MEASURED[score={_fixed4(r.score)} includedWeight={_fixed4(r.included_weight)}]"

    # scoreStatus is the verdict in lower case, and only an unscored agent has
    # an unscoredReason: an expected block that says otherwise fails.
    ok = (r.verdict == expected_verdict and expected_status == r.verdict.lower()
          and r.included_weight == expected_weight)
    if ok and r.verdict == "MEASURED":
        ok = expected_score is not None and r.score == expected_score and not exp.get("unscoredReason")
    if ok and r.verdict == "UNSCORED":
        ok = expected_score is None and (not exp.get("unscoredReason") or exp["unscoredReason"] == r.unscored_reason)
    gate = "PASS" if ok else "FAIL"
    print(f"{gate}  {path}\n       expected: {expected_detail}\n       observed: {observed_detail}")
    return ok


def run_fixture(path: Path) -> bool:
    """Checks one fixture file and prints its PASS, FAIL or SKIP block;
    returns False for FAIL. A file that fails to load, a FixtureError and any
    other error raised while checking the fixture each print a FAIL block, so
    that main goes on to the next fixture."""
    try:
        f = load_fixture(path)
    except Exception as e:
        print(f"FAIL  {path}\n       parse error: {e}")
        return False
    try:
        return _check_fixture(path, f)
    except FixtureError as e:
        print(f"FAIL  {path}\n       fixture error: {e}")
    except Exception as e:
        print(f"FAIL  {path}\n       error: {type(e).__name__}: {e}")
    return False


def _check_fixture(path: Path, f: dict) -> bool:
    """run_fixture's checks of the loaded fixture f."""
    _check_fixture_type(f)
    _check_verifier_state(f)
    if f.get("fixtureType") == "trustScoreComposition":
        return run_composition(path, f)
    if f.get("fixtureType") != "challengeResponse":
        print(f"SKIP  {path}\n       fixtureType={_quote_ascii(_string_member(f, 'fixtureType'))} (this verifier handles challengeResponse and trustScoreComposition)")
        return True

    cr = f.get("challengeResponse")
    if not cr and not isinstance(cr, dict):
        print(f"FAIL  {path}\n       challengeResponse payload missing")
        return False
    if isinstance(cr, dict):
        for name, _ in _PROTOCOL_MESSAGE_BODIES:
            _member(cr, "challengeResponse", name)

    r = _member_name_defect(cr)
    if r is None:
        r = _body_form_defect(cr)
    if r is None:
        r = verify_challenge_response(cr, _member(f, "", "verifierState"))
    expected = f["expected"]["verifyResult"]
    observed_detail = r.verdict
    if r.verdict == "REJECT":
        observed_detail = f"REJECT[{r.reject_category}: {r.reason}]"

    expected_reject_suffix = ""
    if expected == "REJECT" and f["expected"].get("rejectCategory"):
        expected_reject_suffix = f" [{f['expected']['rejectCategory']}]"

    if r.verdict != expected:
        print(f"FAIL  {path}\n       expected: {expected}{expected_reject_suffix}\n       observed: {observed_detail}")
        return False

    if expected == "REJECT":
        want_cat = f["expected"].get("rejectCategory") or ""
        if want_cat and r.reject_category != want_cat:
            print(f"FAIL  {path}\n       expected: REJECT [{want_cat}]\n       observed: REJECT [{r.reject_category}: {r.reason}]")
            return False
        want_reason = f["expected"].get("reasonContains") or ""
        if want_reason and want_reason.lower() not in r.reason.lower():
            print(f"FAIL  {path}\n       expected reason to contain: {_quote_ascii(want_reason)}\n       observed reason: {r.reason}")
            return False

    print(f"PASS  {path}\n       expected: {expected}{expected_reject_suffix}\n       observed: {observed_detail}")
    if r.signatures_note:
        print(f"       {r.signatures_note}")
    return True


def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print("usage: verify.py <fixture-dir-or-file> [...]", file=sys.stderr)
        return 2

    paths = collect_fixture_paths(argv[1:])
    if not paths:
        print("no fixtures found", file=sys.stderr)
        return 2

    pass_count = fail_count = 0
    for p in paths:
        if run_fixture(p):
            pass_count += 1
        else:
            fail_count += 1

    print(f"\nsummary: {pass_count} pass, {fail_count} fail ({len(paths)} fixtures)")
    return 0 if fail_count == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
