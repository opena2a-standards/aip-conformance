# Fixture catalogue

Every fixture in [`fixtures/`](../fixtures), with its inputs and what it
exercises. The [README](../README.md) lists them in short.

## §5.1 challenge-response fixtures

Before check 1, both verifiers reject a transcript in which an object in either
body writes one member name twice, or in which either body has a member whose
name §5.1.1 or §5.1.2 does not give that body (`PARSE_ERROR`). Names are
compared code point for code point after JSON escapes are resolved. Inside the
two bodies this is a verdict; a name written twice outside them is a load
error, as the load-error fixtures below show.

Next, and still before check 1, both verifiers reject a transcript with a
body outside the form §5.1.1 and §5.1.2 define, with the category AIP §5.1.4
gives it (`PARSE_ERROR`). Three tests run in this order, and the first
defect decides the reason line, which is the same in both verifiers:

1. The challenge body, then the response body, is a JSON object:
   `response is an array, not a JSON object`.
2. Each member §5.1.1 gives the challenge body, then each §5.1.2 gives the
   response body, in the order the section writes them, is present and is a
   JSON string; `null` is not a string: `response.keyId is missing`,
   `challenge.nonce is null, not a JSON string`.
3. The challenge body's `issuedAt`, then its `expiresAt`, is an RFC 3339
   date-time in the form [how it works](how-it-works.md) gives:
   `challenge.expiresAt is not an RFC 3339 date-time: "2026-05-28T00:03:00" has no UTC offset`.
   The response's timestamps are not tested for the form.

A `challengeResponse` that writes no `challenge` or no `response` holds no
transcript: it fails its fixture with
`fixture error: challengeResponse.challenge: missing`, as a load error does.

Both verifiers apply the AIP §5.1 checks in this order; the first that
fails decides the reject category:

1. Each of the five fields the response echoes (`challenge`, `agentDid`,
   `nonce`, `issuedAt`, `expiresAt`) equals the challenge body's, compared
   as written, and the Ed25519 signature verifies over the challenge body's
   canonical form under `response.publicKey` (`SIGNATURE_INVALID`).
2. `response.publicKey` is the key bound to `challenge.agentDid` in
   `verifierState.agentBindings` (`UNTRUSTED_KEY`).
3. The verifier clock is before `challenge.expiresAt` (`CHALLENGE_EXPIRED`).
4. `challenge.nonce` is not in `verifierState.seenNonces` (`NONCE_REPLAY`).
5. `challenge.issuerDid` is in `verifierState.trustedIssuers`
   (`UNTRUSTED_ISSUER`). A `trustedIssuers` that is missing, null or empty
   holds no issuer, so this check refuses every `issuerDid`.

When an echoed field differs, the reason shows both values; the
`UNTRUSTED_KEY` and `UNTRUSTED_ISSUER` reasons and the ACCEPT note show the
DID they name; and a `PARSE_ERROR` reason shows the duplicate or undefined
member name, or the challenge timestamp that is not a date-time. Each is
written in double quotes, escaped as Go's `strconv.QuoteToASCII` escapes it,
so both verifiers print the same bytes.

All fixtures use:

- Trusted issuer DID: `did:opena2a:authority:opena2a.org` (the IdP that issued the challenge)
- Test agent DID: `did:opena2a:agent:agent_conformance_test_001`
- Pinned verifier clock: `2026-05-28T00:00:00Z`
- Agent-bound Ed25519 keypair source: [RFC 8032 §7.1 Test 2](https://datatracker.ietf.org/doc/html/rfc8032#section-7.1)
- Agent-unbound Ed25519 keypair source (wrong-key and case-variant-member fixtures): [RFC 8032 §7.1 Test 3](https://datatracker.ietf.org/doc/html/rfc8032#section-7.1)
- Second agent (echoed-agent-differs and other-agent-key fixtures): `did:opena2a:agent:agent_conformance_test_002`, bound keypair source [RFC 8032 §7.1 TEST 1024](https://datatracker.ietf.org/doc/html/rfc8032#section-7.1)

| Fixture | Expected | Exercises |
|---|---|---|
| `fixtures/challenge-response-valid.json` | ACCEPT | Agent signs the canonical 5-field payload with its bound key; the response `publicKey` matches the agentDid's bound key in `verifierState.agentBindings`; the nonce is unseen; the challenge has not expired against the pinned verifier clock. The MUST-implement baseline. |
| `fixtures/challenge-response-wrong-key.json` | REJECT (UNTRUSTED_KEY) | Agent signs with the unbound key (`agent-unbound-key`). Signature is mathematically valid Ed25519, but the `publicKey` returned in the response does not match the bound key declared for `testAgentDid` in `verifierState.agentBindings`. |
| `fixtures/challenge-response-stale-challenge.json` | REJECT (CHALLENGE_EXPIRED) | `challenge.expiresAt` is 25 minutes earlier than `verifierState.clockRfc3339`. The signature is otherwise mathematically valid and made by the agent's bound key. |
| `fixtures/challenge-response-replay.json` | REJECT (NONCE_REPLAY) | Different challenge bytes from the valid fixture, but reuses its nonce. The signature is mathematically valid, the `publicKey` matches the bound key, the challenge is not expired — but the nonce appears in `verifierState.seenNonces`, modelling "a prior verification already consumed this nonce." |
| `fixtures/challenge-response-echoed-nonce-differs.json` | REJECT (SIGNATURE_INVALID) | The replay transcript with one edit: the response echoes a nonce the verifier has not seen, while the signed challenge body carries the nonce listed in `verifierState.seenNonces`. Check 1 refuses the echo, naming `response.nonce`. |
| `fixtures/challenge-response-echoed-agent-differs.json` | REJECT (SIGNATURE_INVALID) | A challenge minted for `agent_conformance_test_001`, answered under the key bound to `agent_conformance_test_002` with that agent's DID echoed; `verifierState` binds both agents' keys. The signature verifies over the challenge body; check 1 refuses the echo, naming `response.agentDid`. |
| `fixtures/challenge-response-other-agent-key.json` | REJECT (UNTRUSTED_KEY) | The same challenge and key, with every challenge field echoed as written. The presented key is bound, but to another agent than `challenge.agentDid`. |
| `fixtures/challenge-response-untrusted-issuer.json` | REJECT (UNTRUSTED_ISSUER) | The valid transcript under a `verifierState` whose `trustedIssuers` does not hold the challenge's `issuerDid`. Checks 1-4 pass; check 5 refuses. |
| `fixtures/challenge-response-no-trusted-issuers.json` | REJECT (UNTRUSTED_ISSUER) | The valid transcript under a `verifierState` that writes no `trustedIssuers` member. An absent `trustedIssuers`, like a null or empty one, is the empty trusted-issuer set: the verifier trusts no issuer. Checks 1-4 pass; check 5 refuses. |
| `fixtures/challenge-response-duplicate-member-response.json` | REJECT (PARSE_ERROR) | The valid transcript with the response's `agentDid` written twice: first the test agent's DID, then the DID of an agent with no binding in `verifierState.agentBindings`. Refused before check 1, whichever copy a decoder keeps. The reason names `agentDid` as a `duplicate` member of the response. |
| `fixtures/challenge-response-duplicate-member-challenge.json` | REJECT (PARSE_ERROR) | The valid transcript with the challenge's `nonce` written twice with the same value, the second time as `n\u006fnce`, which resolves to `nonce`. Refused before check 1: names are compared after JSON escapes are resolved, whatever the values. The reason names `nonce` as a `duplicate` member of the challenge. |
| `fixtures/challenge-response-case-variant-member.json` | REJECT (PARSE_ERROR) | The valid transcript with a member added after the response's `publicKey`: its name is `publicKey` with U+212A KELVIN SIGN in place of the `K`, and it holds the unbound test key. Refused before check 1: compared code point for code point, the name is not one the response body defines. The reason names it as an `undefined` member of the response. |
| `fixtures/challenge-response-undefined-member-non-ascii.json` | REJECT (PARSE_ERROR) | The valid transcript with an added response member whose name is `issuedAt` with U+0131 LATIN SMALL LETTER DOTLESS I in place of the `i`. Refused before check 1: compared code point for code point, the name is not one the response body defines. The reason names it as an `undefined` member of the response. |
| `fixtures/challenge-response-undefined-member-ascii.json` | REJECT (PARSE_ERROR) | The valid transcript with an added response member named `issued_at`. Refused before check 1: the name is not one the response body defines, although a decoder that maps snake_case names onto camelCase ones could read it as `issuedAt`. The reason names it as an `undefined` member of the response. |
| `fixtures/challenge-response-challenge-not-an-object.json` | REJECT (PARSE_ERROR) | The valid transcript with the challenge body written as a JSON array of its six values, in the order §5.1.1 writes the members. Refused before check 1, although a decoder that reads an array by position could fill every member. The reason is `challenge is an array, not a JSON object`. |
| `fixtures/challenge-response-response-not-an-object.json` | REJECT (PARSE_ERROR) | The valid transcript with the response body written as a JSON string that holds the valid response body's JSON text. Refused before check 1, although a decoder that parses the string again could read every member. The reason is `response is a string, not a JSON object`. |
| `fixtures/challenge-response-missing-member.json` | REJECT (PARSE_ERROR) | The valid transcript with the response's `keyId` left out. No check reads `keyId`, so only the form test refuses the transcript. The reason is `response.keyId is missing`. |
| `fixtures/challenge-response-null-member.json` | REJECT (PARSE_ERROR) | The valid transcript with the response's `signedAt` set to `null`. No check reads `signedAt`, so only the form test refuses the transcript; `null` is not a JSON string. The reason is `response.signedAt is null, not a JSON string`. |
| `fixtures/challenge-response-non-string-member.json` | REJECT (PARSE_ERROR) | The valid transcript with the challenge's `expiresAt` set to the JSON number `1779926580`, the valid `expiresAt` in seconds since 1970-01-01T00:00:00Z. Refused before check 1. The reason is `challenge.expiresAt is a number, not a JSON string`. |
| `fixtures/challenge-response-issued-at-not-date-time.json` | REJECT (PARSE_ERROR) | The valid transcript with the challenge's `issuedAt` set to `2026-05-27 23:58:00Z`, a space in place of the `T`. Refused before check 1, which would otherwise refuse the response's echo as `SIGNATURE_INVALID`. The reason names `challenge.issuedAt` as not an RFC 3339 date-time. |
| `fixtures/challenge-response-expires-at-not-date-time.json` | REJECT (PARSE_ERROR) | The valid transcript with the challenge's `expiresAt` set to `2026-05-28T00:03:00`, which has no UTC offset. Refused before check 1, which would otherwise refuse the response's echo as `SIGNATURE_INVALID`. The reason names `challenge.expiresAt` as not an RFC 3339 date-time. |

## Load-error fixtures

The files in [`fixtures/load-errors/`](../fixtures/load-errors) are the
valid fixture with one edit that the fixture format refuses, pinned in
`MANIFEST.sha256`. They are not part of `fixtures/*.json`: no verifier walk
of `fixtures/` reads them, and neither does the Go verifier's embedded set.
A conforming verifier refuses to load each one; their `expected` member is
the valid fixture's ACCEPT and is never reached. Both reference verifiers
print the same line for each, and a run over the directory exits 1:

| Fixture | Line both verifiers print |
|---|---|
| `challenge-response-repeated-challenge.json` | `parse error: "challengeResponse.challenge": duplicate member name` |
| `challenge-response-repeated-response.json` | `parse error: "challengeResponse.response": duplicate member name` |
| `verifier-state-agent-bindings-not-an-array.json` | `fixture error: verifierState.agentBindings: an object, not an array` |
| `verifier-state-seen-nonces-not-an-array.json` | `fixture error: verifierState.seenNonces: a number, not an array` |
| `verifier-state-trusted-issuers-not-an-array.json` | `fixture error: verifierState.trustedIssuers: a string, not an array` |

The two rules they pin: a JSON object outside the two §5.1 bodies
(`challengeResponse.challenge` and `challengeResponse.response`) that
writes one member name twice fails to load, `challengeResponse` included;
and a `trustedIssuers`, `agentBindings` or `seenNonces` member of
`verifierState` that is present must be an array or null (null and a
missing member read as the empty array).

Both reference verifiers also refuse to load a fixture whose `fixtureType`
is a number, a boolean, an array or an object, before they check its
`verifierState`; no file here pins this rule. A fixture whose `fixtureType` is
missing, `null` or a string that names no type they handle is skipped, which
counts as a pass. For the valid fixture with one edit, both print:

| Edit | Line both verifiers print |
|---|---|
| `fixtureType` set to `5` | `fixture error: fixtureType: a number, not a string` |
| `fixtureType` set to `true` | `fixture error: fixtureType: a boolean, not a string` |
| `fixtureType` set to `[]` | `fixture error: fixtureType: an array, not a string` |
| `fixtureType` set to `{}` | `fixture error: fixtureType: an object, not a string` |

Both reference verifiers also refuse to load a `challengeResponse` fixture
with no `verifierState` object or whose `verifierState` writes no
`clockRfc3339`, a fixture of another type whose `verifierState` is neither
an object nor null, and a fixture of any type whose `verifierState` holds an
`agentBindings` entry that is not an object, an `agentBindings` entry whose
`agentDid`, `algorithm` or `publicKeyHex` is missing or is not a string, a
`clockRfc3339` that is not a string, or a `seenNonces` or `trustedIssuers`
entry that is not a non-empty string, null included; no file here pins
those rules. The line names `verifierState`, or the first such member or
entry, with the members checked in the order `agentBindings`,
`clockRfc3339`, `seenNonces`, `trustedIssuers`, the entries of an array
after its value, and the members of an `agentBindings` entry, in the order
`agentDid`, `algorithm`, `publicKeyHex`, before the next entry. A
`clockRfc3339` string loads as written; one that is not a date-time of the
form both verifiers read fails the fixture when the expiry check reads it
([how it works](how-it-works.md)). For the valid fixture with one edit,
both print:

| Edit | Line both verifiers print |
|---|---|
| no `verifierState` member | `fixture error: verifierState: missing` |
| `verifierState` set to `null` | `fixture error: verifierState: null, not an object` |
| `agentBindings` set to `[null, <the bound entry>]` | `fixture error: verifierState.agentBindings[0]: null, not an object` |
| the bound entry's `agentDid` removed | `fixture error: verifierState.agentBindings[0].agentDid: missing` |
| the bound entry's `algorithm` set to `7` | `fixture error: verifierState.agentBindings[0].algorithm: a number, not a string` |
| the bound entry's `publicKeyHex` set to `null` | `fixture error: verifierState.agentBindings[0].publicKeyHex: null, not a string` |
| no `clockRfc3339` member | `fixture error: verifierState.clockRfc3339: missing` |
| `clockRfc3339` set to `7` | `fixture error: verifierState.clockRfc3339: a number, not a string` |
| `seenNonces` set to `[null, ""]` | `fixture error: verifierState.seenNonces[0]: null, not a string` |
| `trustedIssuers` set to `["did:opena2a:authority:opena2a.org", 5]` | `fixture error: verifierState.trustedIssuers[1]: a number, not a string` |
| `trustedIssuers` set to `["", "did:opena2a:authority:opena2a.org"]` | `fixture error: verifierState.trustedIssuers[0]: an empty string` |

Both also refuse to load a fixture file that is not valid Unicode text: one
holding bytes that are not UTF-8, or a string value, in any member, holding
an unpaired surrogate escape. The line gives the byte offset in the file,
counted from 0, of the first one. An unpaired surrogate escape in a member
name is read as U+FFFD by the member-name rules instead. No file here pins
this rule, so that every file in the repository stays valid text; each
verifier's unit tests build the cases when they run. Both print, with the
offset of the case for `N`:

| Edit | Line both verifiers print |
|---|---|
| a signed field holding `\ud800` | `parse error: unpaired surrogate escape \ud800 at byte offset N` |
| `challenge.challenge` holding `\ud800` and `response.challenge` holding `\udbff` | `parse error: unpaired surrogate escape \ud800 at byte offset N` |
| a string holding the byte `0xFF` | `parse error: invalid UTF-8 at byte offset N` |

Both also refuse to load a fixture file that holds `NaN`, `Infinity` or
`-Infinity` as a value, in any member: RFC 8259 JSON has no such number. No
file here pins this rule, so that every file in the repository stays valid
JSON; the tests build the cases when they run. Both print:

| Value | Line both verifiers print |
|---|---|
| `NaN` | `parse error: invalid character 'N' looking for beginning of value` |
| `Infinity` | `parse error: invalid character 'I' looking for beginning of value` |
| `-Infinity` | `parse error: invalid character 'I' in numeric literal` |

The `trust-score-measured-at-included-weight-0.50` fixture writes no
`verifierState`. With a `verifierState` member of `0` added, both print
`fixture error: verifierState: a number, not an object`; with one of `null`
added, both print the fixture's `MEASURED` result.

## §6.1 trust-score composition fixtures

A `trustScoreComposition` fixture carries the nine §6.1 factors in table
order, each with its weight in points of 100, its per-factor score (null
when there is no data) and its data-availability confidence, plus the
state a verifier must reach: `expected.verifyResult` is `MEASURED` or
`UNSCORED`, and `expected.composition` pins `scoreStatus`, `score`
(`null` when unscored), `includedWeight` and `unscoredReason`. Both
verifiers compose the inputs under §6.1: exclusion of no-data factors,
proportional redistribution, the neutral-imputed ceiling, and the
unscored state when the included weight is below 0.50 (the section is the
one home of that threshold). A fixture whose `scoreStatus` is not
`measured` for `MEASURED` or `unscored` for `UNSCORED`, or that pins an
`unscoredReason` for `MEASURED`, fails on both verifiers.

Both verifiers do this arithmetic the same way, so equal factor values give
equal scores and equal verdicts in either language:

- A weight is a whole number of points of 100. A score, a confidence and an
  expected value are the decimal numbers the fixture writes (`0.49985` is
  9997/20000, not the binary floating-point number nearest it). A verifier
  that holds the number as an IEEE 754 double reads back the shortest
  decimal that parses to that double, which is the number as written for a
  number of up to 15 significant digits.
- The sums, the products, the division by the included weight, the
  comparison with the threshold and the choice of the lower of the two
  composites are exact, with no rounding on the way.
- The published score is rounded once, at the end, to four decimals, and a
  tie goes away from zero: exactly `0.49985` is `0.4999`, and `0.49975` is
  `0.4998`.
- The observed score is compared with `expected.composition.score` as a
  number at four decimals, and both are printed with four decimals.

[`verifiers/testdata/trust-score-rounding.json`](../verifiers/testdata/trust-score-rounding.json)
pins scores for inputs on and beside a tie, with the text both verifiers
print; each verifier's unit tests read that one table. It is test data,
not part of the fixture set.

| Fixture | includedWeight | Expected |
|---|---|---|
| `trust-score-unscored-zero-event-agent` | 0.30 | `UNSCORED`, score `null`, `insufficient_data` (the composition rule alone would publish 0.575) |
| `trust-score-measured-six-factors-capped` | 0.85 | `MEASURED`, score 0.81 (the ceiling binds: renormalised 0.8647) |
| `trust-score-measured-at-included-weight-0.50` | 0.50 | `MEASURED`, score 0.66 (the threshold is strict) |

The unscored cell was proven red first: against §6.1 as it read before the
unscored amendment both verifiers composed 0.575 for the zero-event agent
and the cell failed; with the amended rule it passes and the two measured
controls are unchanged.
