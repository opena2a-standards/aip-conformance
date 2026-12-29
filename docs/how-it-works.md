# How the suite works

The signing form and wire format this suite pins, how CI enforces the
README's claims, how the fixtures are generated, and where each part lives.

## Honest scope notes

This is the section that future reviewers, second-implementation authors,
and A2A coordination-map readers should read before forming judgments.

### Canonicalization: 5 signed fields, not the full JSON

AIP §5.1 underspecifies what the agent signs ("Sign this challenge with
your private key"). This conformance suite pins the canonical signing
form as a 5-field pipe-delimited string, mirroring the ATX 11-field and
ATP 7-field precedent:

```
challenge | agentDid | nonce | issuedAt | expiresAt
```

The signed bytes are that string encoded as UTF-8: both reference
verifiers put a character outside ASCII into the payload as its UTF-8
bytes.

Both reference verifiers read `issuedAt` and `expiresAt` as RFC 3339
date-times of the form `YYYY-MM-DDThh:mm:ss`, an optional `.fraction`,
then `Z`, `+hh:mm` or `-hh:mm`, with `T` and `Z` in upper case and each
field in range. Such a value enters the payload as the same time in UTC,
written `YYYY-MM-DDThh:mm:ssZ` without its fraction. A challenge `issuedAt`
or `expiresAt` not of that form, or one whose offset moves it to the year
before `0000` or after `9999` in UTC, never reaches the payload: both
verifiers reject the transcript before check 1 (`PARSE_ERROR`,
[below](#challenge-and-response-members-aip-spec-511-and-512)). They read
`verifierState.clockRfc3339` the same way: a `clockRfc3339` that is missing
or is not a string fails the fixture before any check runs
([catalogue](checks.md#load-error-fixtures)), and when the expiry check
reaches a clock string not of that form, the fixture fails with a fixture
error naming the member instead of a verdict.

Fields in the response body that are NOT covered by the signature include
`publicKey`, `keyId`, `signedAt`, `algorithm`. A consequence is that an
attacker who can write to a stored response could rewrite `signedAt`
without breaking signature verification. This is a known shape of the
pinned canonical form and is documented here so reviewers do not have to
discover it from the code. JCS-canonical JSON signing (RFC 8785) is a
candidate hardening for a future revision.

The 5-field signing prevents cross-RP replay: a signature over Alice's
challenge cannot be replayed at Bob's relying party because the agentDid
and IdP-issued nonce are part of the signed payload, and Bob's IdP would
issue different bytes.

The response echoes the five signed fields. Both verifiers compare each
echo with the challenge body's value as written and reject a response
whose echo differs (`SIGNATURE_INVALID`, naming the field); the bound-key,
nonce and trusted-issuer checks read the challenge body
([the checks in order](checks.md#51-challenge-response-fixtures)).

### Challenge and response members (AIP-SPEC §5.1.1 and §5.1.2)

AIP-SPEC §5.1.1 gives the challenge body (IdP → RP) its members, and
§5.1.2 gives the response body (agent → RP) its members:

- Challenge body: `{challenge, agentDid, nonce, issuedAt, expiresAt, issuerDid}`
- Response body: `{agentDid, challenge, nonce, issuedAt, expiresAt, signature, publicKey, keyId, signedAt, algorithm}`

Before check 1, both verifiers reject a transcript in which an object in
either body writes one member name twice, or in which either body has a
member whose name is not one of these (`PARSE_ERROR`). Names are compared
code point for code point after JSON escapes are resolved
([the rule and its fixtures](checks.md#51-challenge-response-fixtures)).

Next, and still before check 1, both verifiers reject a transcript with a
body outside the form these sections define, with the same category
(`PARSE_ERROR`), the one AIP-SPEC §5.1.4 gives it: a body that is not a
JSON object; one of the members above that is missing from its body or is
not a JSON string, `null` included; and a challenge `issuedAt` or
`expiresAt` that is not an RFC 3339 date-time. The date-time form is
`YYYY-MM-DDThh:mm:ss`, an optional fraction of a second, and `Z` or an
offset `+hh:mm` or `-hh:mm`, with `T` and `Z` in upper case, each field in
range (no second `60`), naming an instant in a year from `0000` to `9999`
in UTC. The response's `issuedAt`, `expiresAt` and `signedAt` are not
tested for it: check 1 compares the first two with the challenge body's,
and no check reads `signedAt`.

### Replay detection in a stateless verifier

AIP §5.1 mentions "Nonce not reused" but the spec is silent on how a
relying party tracks nonces. This conformance verifier is stateless by
default — each fixture is verified independently. To exercise the
NONCE_REPLAY path, the fixture self-declares the verifier's prior state
via `verifierState.seenNonces` (a list of base64-no-padding nonces the
verifier should treat as already-consumed). The replay fixture lists its
own nonce in that array.

### Trusted-issuer DID and keypair reuse with atx / atp conformance

The `issuer-primary` Ed25519 keypair in
[`vectors/issuer-primary.json`](../vectors/issuer-primary.json) is the
SAME bytes as
[`atx-conformance/vectors/issuer-primary.json`](https://github.com/opena2a-standards/atx-conformance/blob/main/vectors/issuer-primary.json)
and [`atp-conformance/vectors/issuer-primary.json`](https://github.com/opena2a-standards/atp-conformance/blob/main/vectors/issuer-primary.json):
RFC 8032 §7.1 Test 1 seed, `did:opena2a:authority:opena2a.org` issuer
DID. A peer cosigner who has already audited atx-conformance or
atp-conformance vectors can rely on the same audit for this suite. The
agent-bound and agent-unbound keypairs are RFC 8032 §7.1 Test 2 and Test
3 respectively, and the second agent's bound keypair (`agent-second-key`)
is TEST 1024. All four vector files are TEST-ONLY; the seeds are publicly
known and MUST NOT be used in production.

## Continuous verification

[`.github/workflows/conformance.yml`](../.github/workflows/conformance.yml)
runs the gates below on pull requests and on pushes to `main`; the
[README](../README.md#continuous-verification) summarizes them:

1. Both reference verifiers run against `fixtures/` and must report
   `0 fail`.
2. The fixture generator re-runs and the committed fixture bytes plus
   `MANIFEST.sha256` must reproduce exactly (byte-pin).
3. The cross-implementation parity gate
   ([`scripts/parity/parity.py`](../scripts/parity/parity.py)) asserts the Go
   and Python verifiers agree per fixture on gate status, verdict, reject
   category and, for a §6.1 composition, the score and included weight
   they print, and publishes `parity-report.json` as a CI artifact.
4. `conformance.json` and the rows about this repository in
   `docs/ecosystem.md` must match the fixture set
   ([`scripts/conformance_profile.py --check`](../scripts/conformance_profile.py)):
   the verifier status rows, and the sibling-repositories row's version (the
   one the README status line declares), fixture count per spec section and
   verifier count. The same command compares each AIP spec version citation in
   the README, `COSIGNERS.md`, `docs/USE-CASES.md`,
   `verifiers/python/verify.py` and `scripts/generate-fixtures/main.go`, the
   generator's `aipVersion` constant, the `AIP spec` row of
   [versioning.md](versioning.md) and that sibling row's Spec cell with the
   `spec.version` that `conformance.json` pins. It fails when one names
   another version, when one of those five files or that Spec cell holds no
   citation, when the generator sets no `aipVersion`, and when versioning.md
   has no `AIP spec` row.
5. Schema validation
   ([`scripts/schema_validation.py`](../scripts/schema_validation.py)): every
   fixture's `challengeResponse.challenge` / `.response` must validate against
   the AIP-SPEC machine-readable schemas, vendored under
   `schemas/vendor/agent-identity-protocol/` and byte-drift-gated against a
   pinned agent-identity-protocol ref. A member whose schema names the
   `date-time` format must hold an RFC 3339 date-time.

## Expected output

Both verifiers report `summary: N pass, 0 fail (N fixtures)` against the
shipped fixture set, N being the number of `*.json` files in `fixtures/`
(sample run: [README](../README.md#running-the-verifiers)). Any divergence
on bytes (the fixture file was modified) or on verifier semantics (the
verifier has drifted from the canonical signing form) shows up as one or
more FAIL lines. The files under `fixtures/load-errors/` are not in that
set: both verifiers refuse to load each one, and a run over that directory
exits 1 ([the line for each](checks.md#load-error-fixtures)).

## Reproducing the fixtures

The generator:

1. Loads each Ed25519 keypair vector. Re-derives the public key from the
   seed and panics on drift against the pinned `publicKeyHex`.
2. Constructs the challenge body, computes the pipe-delimited canonical
   5-field payload, Ed25519-signs it with the appropriate key. `issuedAt`
   and `expiresAt` enter the payload as both reference verifiers read them,
   and the generator panics on a value they do not read.
3. Builds the response body with the back-refs to the challenge fields
   plus the signature, base64-no-padding public key, and signing metadata.
4. Marshals each fixture to byte-stable JSON (`encoding/json` with 2-space
   indent, fields in struct-declaration order) with a POSIX trailing
   newline.
5. Writes the fixture file. Recomputes its SHA-256. Updates
   `MANIFEST.sha256` in path-sorted order.

## Repository layout

```
LICENSE                          Apache 2.0
README.md                        the README: overview and verifier commands
MANIFEST.sha256                  per-fixture SHA-256 (path-sorted)
COSIGNERS.md                     second-party cosigner registry
conformance.json                 requirement-to-fixture profile (generated)
go.mod                           Go module root; `go run .../verifiers/go@<version>` resolves here
fixtures.go                      embeds fixtures/*.json into the Go verifier's no-argument run
fixtures_test.go                 checks the embedded fixtures against MANIFEST.sha256
docs/                            reference pages, this one included
fixtures/                        conformance fixtures (byte-stable JSON)
fixtures/load-errors/            fixtures both verifiers refuse to load (byte-stable JSON)
vectors/                         test keypair vectors (TEST-ONLY)
schemas/                         vendored AIP-SPEC JSON schemas (drift-gated)
verifiers/go/                    Go reference verifier (Ed25519 stdlib), the published entry point
verifiers/python/                Python reference verifier (Ed25519 cryptography)
verifiers/testdata/              pinned §6.1 score-rounding table both verifiers' unit tests read
scripts/generate-fixtures/       deterministic fixture generator (Go)
scripts/parity/                  Go/Python verifier parity gate
scripts/conformance_profile.py   writes conformance.json; --check gates drift
scripts/schema_validation.py     validates fixture transcripts against schemas/
scripts/docs_check.py            checks docs fixture counts, this layout and the ref of every `go run` command in the docs
tests/                           tests for scripts/ (test_docs_check.py holds those of the `go run` ref check), for the JSON the Python verifier refuses to load, and a run of the Python verifier over fixtures/ and fixtures/load-errors/ (test_python_verifier.py) (unittest)
```
