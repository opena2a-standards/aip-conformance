# Versions and stability

The spec, DID method and library versions this suite pins, and the rules
for changing the fixture set.

## Version pinning

| Component | Version | Source |
|---|---|---|
| AIP spec | v1.2.0-draft | [`opena2a-org/agent-identity-protocol/AIP-SPEC.md`](https://github.com/opena2a-org/agent-identity-protocol/blob/main/AIP-SPEC.md) |
| `did:opena2a` method | v0.1 (W3C registration filed, PR `w3c/did-extensions#717`) | [`opena2a-standards/did-method-opena2a`](https://github.com/opena2a-standards/did-method-opena2a/blob/main/did-method-opena2a.md) |
| Ed25519 test vector source | RFC 8032 §7.1 Tests 1, 2, 3 and TEST 1024 | [datatracker.ietf.org/doc/html/rfc8032](https://datatracker.ietf.org/doc/html/rfc8032) |
| Go Ed25519 | `crypto/ed25519` (Go 1.22+ standard library) | [pkg.go.dev/crypto/ed25519](https://pkg.go.dev/crypto/ed25519) |
| Python Ed25519 | `cryptography >= 42.0.0` | [pyca/cryptography](https://github.com/pyca/cryptography) |
| Conformance fixture format | v1 (this repo) | [`fixtures/challenge-response-valid.json#$schema`](../fixtures/challenge-response-valid.json) |

The AIP spec row's version is the `spec.version` that
[`conformance.json`](../conformance.json) pins;
`scripts/conformance_profile.py --check` fails when the row names another
version ([gate 4](how-it-works.md#continuous-verification)).

That version is the one `AIP-SPEC.md` declares on its `**Version:**` line
at main, the text that `spec.ref` in `conformance.json` and every fixture's
spec reference link to. The three §6.1 fixtures expect the unscored or the
measured state, which the spec's changelog lists under 1.2.0-draft; the
twelve `PARSE_ERROR` and two `UNTRUSTED_ISSUER` fixtures expect §5.1.4 reject
categories that the changelog lists under Unreleased, after 1.2.0-draft.
The schema gate ([gate 5](how-it-works.md#continuous-verification)) checks
out an earlier spec commit, whose `AIP-SPEC.md` declares 1.0.1-draft; the
two vendored schema files are byte-identical at that commit and at main
(measured 2026-11-06 at spec commit 9824de3). To compare `spec.version`
with a checkout of the spec repository, run
`python3 scripts/conformance_profile.py --check --spec-src <checkout>`: it
also exits 1 when that checkout's `AIP-SPEC.md` declares another version,
is not UTF-8 text or cannot be read.

The `agentDid`, `issuerDid`, and `keyId` strings in the vectors and fixtures
are ecosystem-scoped `did:opena2a` identifiers, carried as opaque strings per
AIP-SPEC §3.2. The suite pins the challenge-response transcript and the key
binding; DID resolution is not exercised, for `did:opena2a` or for the
provider-scoped `did:web` identifiers an identity provider issues. The
`did:opena2a` registration is merged (`w3c/did-extensions#717`, 2026-07-04);
the pinned method version stays v0.1 until a fixture depends on a later
revision.

## Versioning and stability

- The conformance fixture file format (`$schema: fixture-v1`) is stable
  across patch revisions of this repository. Adding new fixture fields is
  a minor version bump; renaming or removing fields is a major version
  bump.
- The set of fixtures may grow. New fixtures are additive and do not
  invalidate prior `MANIFEST.sha256` entries; each new fixture appears as
  a new line in the manifest.
- Existing fixtures are immutable once published. If a fixture needs to
  change semantically, it ships under a new name. This is what makes
  `MANIFEST.sha256` a useful regression check.
- The Go module has no version tag. The README's first command names a
  commit of `main` by its full 40-digit id, and the go command gives that
  commit a version of the form `v0.0.0-<commit time>-<first 12 digits>`;
  the fixture set a run verifies is the one that commit holds, so the id
  moves to a later commit of `main` when the fixtures change, and the
  version in the README's sample output moves with it. A tag such as
  `v0.3.0`, the suite version the README's status line declares, is answered
  with `unknown revision`. Do not name `@latest` either: the public module
  proxy answers `@latest` and `@main` on the `verifiers/go` path with the
  module that lived there before the entry point was published, whose
  go.mod declares another path, and the go command stops on that module
  before it tries the root module (measured 2026-10-18 through
  proxy.golang.org; the command with the commit named ran every fixture
  through the same proxy and exited 0, measured 2026-12-24).
- The Go unit tests (`verifiers/go/published_test.go`) run the README's
  first command at the commit it names, with the go command, against a copy
  of the checkout's history that holds no tag. They contact no network, so
  they do not show what the public module proxy answers. They fail in a
  clone that does not hold the commit in the history of `HEAD`, such as a
  depth-1 clone; `git fetch --unshallow` fetches it. The workflow's
  `conformance` job checks out the whole history and runs these tests.
  `scripts/docs_check.py` fails in such a clone too.
