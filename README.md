# webauthn

`github.com/islishude/webauthn` is a Go server-side WebAuthn/passkey
relying-party library.

## Start here

Requires Go 1.27.0 or newer, with the standard-library `encoding/json/v2` codec.
See the [JSON v2 migration notes](docs/release.md#go-127-and-json-v2-migration).
The library is licensed under
[MIT](LICENSE); see [security reporting](SECURITY.md) and [changes](CHANGELOG.md).

Install it in your application module:

```sh
go get github.com/islishude/webauthn
```

Start with the executable [`ExampleNew`](relying_party_test.go) and the
[integration guide](docs/integration.md). To try the browser demo from a
library checkout, install mkcert and run from the repository root:

```sh
mkcert -install
make demo-cert
go run ./examples/quickstart
```

Open [the local demo](https://demo.webauthn.localhost:8443). Choose the Passkey
or Security key section to register or sign in. Registration and security key
sign-in require an email. The Session panel shows the current account, the
result of the last action, and guidance for browser or server errors. Sign in
to add a credential to an existing account.
Email addresses are demo identifiers and are not verified. Restarting loses all
data. A browser with native WebAuthn JSON conversion APIs is required. The
server only listens on `127.0.0.1:8443` and must not be exposed as a production
service.

If the name does not resolve locally, map `demo.webauthn.localhost` to
`127.0.0.1` in your hosts file. Stop the manual server before running `make e2e`. Playwright starts the same quickstart once for the entire suite.

For your application, create explicit configuration with `preset.PasskeyConfig`
and validate it once with `webauthn.New`. Then:

1. Start registration; store the returned state server-side and send options.
2. Consume state once, verify registration, and atomically insert the credential.
3. Start authentication and store its state; discoverable login omits the allow-list.
4. Consume state, look up the credential, verify, persist the conditional update,
   and only then create your application session.

Read the [integration guide](docs/integration.md),
[persistence contracts](docs/persistence.md) and the tested
[passkey example](examples/passkey/main.go). Manual dependency wiring remains
available through the original package-level functions.

The core package is intentionally framework-neutral. It creates and verifies
registration and authentication ceremonies, then returns credential records,
conditional credential updates, attestation results, extension results, and
policy outcomes for the application to persist in its own storage.

The library provides
transport-neutral registration and authentication APIs, optional attestation
format packages, a 25 August 2026 WebAuthn Level 3 Recommendation
baseline, strict CTAP2 canonical CBOR/COSE validation, Level 3 extension handlers
with persisted semantic bindings and deprecated `uvm` retained, a separately opt-in non-normative
`remoteClientDataJSON` preview handler, optional browser JSON and
standard-library HTTP helpers, bounded untrusted-input work, RFC 8230 RSA key
bounds, compile-checked examples, a complete 45-case W3C Level 3 vector
inventory, real-browser conformance tests, fuzz smoke targets, minimum-Go and
TypeScript checks, import graph checks, dependency license checks, and release
documentation.

Before v1, patch releases do not intentionally break the public API; minor
releases may introduce incompatible changes with migration notes. Security
fixes may tighten accepted behavior. See the [version policy and release
checklist](docs/release.md).

Live browser tests currently cover Chromium with virtual authenticators.
Real hardware authenticators and broader OS/browser coverage remain future
validation work; see [test coverage](docs/testing.md).

## What It Provides

The root package supports the relying-party ceremony flow:

1. Create registration options.
2. Verify registration responses.
3. Create authentication options.
4. Verify authentication assertions.
5. Return verified credential state plus explicit conditional updates.

Implemented areas:

| Area                | Status                                                                                                                                                                                      |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Registration        | Transport-neutral start and finish APIs, including conditional-mediation state binding.                                                                                                     |
| Authentication      | Username-first and discoverable credential/passkey flows.                                                                                                                                   |
| Attestation formats | Optional `none`, `packed`, `fido-u2f`, `tpm`, `android-key`, legacy policy-bound `android-safetynet`, `apple`, and `compound` packages.                                                     |
| Attestation trust   | Explicit caller-selected trust policies, trust-root hooks, metadata hooks, certificate status hooks, and AAGUID rules.                                                                      |
| Extensions          | Recommendation `appid`, `appidExclude`, `credProps`, `largeBlob`, and `prf`; deprecated `uvm` and non-default `remoteClientDataJSON` remain opt-in.                                         |
| Browser transport   | Optional JSON DTO conversion helpers in `browser` using unpadded base64url for WebAuthn binary fields and Level 3 DTOs.                                                                     |
| HTTP transport      | Optional bounded JSON read/write helpers in `transport/http`.                                                                                                                               |
| Signature verifier  | Optional standard-library verifier for common EC, RFC 8230-bounded RSA PKCS#1/PSS, Ed25519, and ML-DSA-44/65/87 for credential and packed signatures; Ed448 routes through caller adapters. |
| Server storage JSON | Optional v1-only bounded encoding with extension-handler bindings and strict credential type validation.                                                                                    |
| Examples            | Compile-checked manual, HTTP, passkey, and attestation examples.                                                                                                                            |
| Quality gates       | Formatting, TypeScript, linting, unit/race/fuzz tests, minimum Go, examples, import graph, and license checks.                                                                              |

## Design Principles

The library is built around a few constraints that are enforced by tests and CI:

- the root package does not depend on `net/http`, routers, sessions, cookies,
  CSRF mechanisms, account lookup, databases, or persistence adapters;
- applications supply trusted origins, RP IDs, stored ceremony state, user
  bindings, credential storage, rate limits, sessions, and audit behavior;
- finish operations reject caller-stored state that omits its expiry or resolved
  user-verification policy;
- extension handlers publish stable revisions, and finish operations require the
  exact start-time handler bindings for every known or reserved built-in input;
- WebAuthn byte values stay byte-oriented in the core API, while browser JSON
  conversion lives in optional packages;
- attestation formats are selected explicitly by the caller and are not imported
  automatically by the root package;
- attestation statement validity and relying-party trust acceptance are separate
  results;
- foundational cryptography and codecs are delegated to the Go standard library,
  explicit dependencies, or injected interfaces instead of being reimplemented
  here.

No implementation logic or tests may be copied, translated, adapted, or derived
from public WebAuthn/passkey libraries. Stable protocol behavior is based on the
[25 August 2026 WebAuthn Level 3 Recommendation](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/).
All Level 3 conformance claims and default behavior follow this Recommendation
exclusively. The separate `remoteClientDataJSON` preview handler is excluded
from the default Level 3 registries and from the conformance baseline. MDN is
used only for browser-facing context and terminology.

## Package Layout

The package graph is designed so applications only import what they need:

- root `webauthn`: registration and authentication ceremony APIs;
- `preset`: optional explicit passkey configuration; never imported by root;
- `protocol`: WebAuthn values, option dictionaries, collected client data, and
  authenticator data parsing;
- `codec`: CBOR attestation object, COSE key, and extension map decoder
  contracts;
- `codec/cbor`: optional concrete CBOR and COSE_Key decoder;
- `crypto`: algorithm policy, signature, certificate-chain, and JWS/JWT verifier
  contracts;
- `crypto/standard`: optional common-algorithm verifier using Go cryptography;
- `attestation`: format verifier registry and trust policy contracts;
- `attestation/none`: optional `none` verifier;
- `attestation/packed`: optional `packed` self and x5c verifier;
- `attestation/fidou2f`: optional `fido-u2f` verifier;
- `attestation/tpm`: optional `tpm` verifier;
- `attestation/androidkey`: optional `android-key` verifier;
- `attestation/androidsafetynet`: optional legacy verifier with explicit
  application identity, freshness, integrity, and outer trust policy;
- `attestation/apple`: optional Apple anonymous attestation verifier;
- `attestation/compound`: optional `compound` verifier that dispatches
  sub-statements through a caller-supplied attestation registry;
- `extension`: operation-aware extension handler registry, Level 2 compatibility
  handlers, and Level 3 registry helpers;
- `browser`: optional browser JSON DTO conversion helpers;
- `transport/http`: optional standard-library HTTP JSON helpers;
- `storage/json`: optional versioned server-side state/credential encoding;
- `tools/checklicenses`: local dependency manifest checker.

The root package import graph must not include `net/http`, `browser`,
`transport/http`, `crypto/standard`, `storage/json`, or optional attestation
format packages.

## Examples

Public examples are compiled by `make example-build` and by CI:

- `examples/quickstart` is the runnable, browser-tested local passkey demo.
- `examples/integration` tests existing-account enrollment, username-first and
  discoverable login, encoded persistence, risk decisions and application row versions.

- `examples/manual` shows framework-neutral registration and authentication
  wiring with caller-owned ceremony state and credential storage.
- `examples/http` shows how to use the optional `transport/http` JSON helpers
  and the reusable RP object
  with `net/http`, per-session one-time state, expiry, atomic credential
  insertion, and conditional credential updates.
- `examples/passkey` shows discoverable credential authentication, including
  lookup by returned user handle and credential ID before verification.
- `examples/attestation` shows explicit attestation format selection and a
  restricted enrollment policy that requires a trusted certificate path and
  good certificate status in addition to format and AAGUID policy.

The README intentionally points to compile-checked examples instead of carrying
untested Go snippets.

## Security Model

The core package never infers trusted origins from request headers and never
creates sessions, cookies, database records, or account bindings. Applications
must store ceremony state server-side without dropping required fields, enforce
single use, atomically insert unique credential IDs, map user handles to
accounts, persist conditional credential updates, rate-limit endpoints, and
provide their own session and CSRF protections.

Safe behavior is the default shape:

- challenges are server-generated and compared against their exact canonical
  unpadded base64url encoding;
- the five-minute browser timeout hint is separate from the default ten-minute
  trusted challenge-state lifetime;
- origins and RP IDs are explicit policy inputs;
- origins use canonical HTTPS or loopback-HTTP serialization and are scoped to
  the RP ID unless `AllowRelatedOrigins` explicitly delegates related-origin
  validation to the caller;
- cross-origin `topOrigin` checks are explicit `OriginPolicy` inputs;
- a present `topOrigin` cannot be collapsed into an absent value;
- user presence is required except for ceremony state explicitly bound to
  conditional registration mediation;
- user verification is enforced according to ceremony policy;
- invalid backup-state flags and authentication-time backup-eligibility changes
  are rejected;
- signature counter rollback is surfaced as clone risk;
- clone-risk counters are preserved unless explicit policy authorizes updating;
- incomplete caller-stored ceremony state fails closed;
- caller-stored credentials validate their type, key, ownership fields,
  attestation type, attachment, and BE/BS invariants before authentication;
- unsupported algorithms and formats are rejected;
- RSA credential keys require minimally encoded parameters and a 2048–16384 bit
  modulus;
- extension and attestation identifiers and concrete CBOR/COSE encodings are
  validated against their Level 3 grammar and canonical form;
- browser JSON, CBOR containers, compound statements, extension maps, recursive
  extension copies, and storage envelopes have explicit work or size limits;
- attestation acceptance requires caller-supplied trust policy such as
  `attestation.AcceptNone()` for consumer passkey `none` attestation;
- unknown, unsolicited, or unrequested extensions are ignored or rejected
  according to explicit extension policy;
- optional HTTP helpers write generic errors and do not expose raw protocol
  material.

More detail is recorded in `docs/security-model.md`.

## Dependencies

The root API is kept behind narrow interfaces where possible. Concrete
CBOR decoding lives in the optional `codec/cbor`
package, with local WebAuthn-specific COSE public-key field validation, and dependency inventory is maintained in `docs/dependencies.json`.

Before adding a dependency, document why it is needed, which protocol surface it
supports, whether it is root or optional, whether replacing it affects public API
compatibility, and its license.

## Development

The module path is `github.com/islishude/webauthn`; `go.mod` records Go
`1.27.0`.

Run the local quality gate from the library repository root:

```sh
make ci
```

`make ci` is the required local readiness gate. It runs documentation checks,
README checks, formatting and strict TypeScript checks, linting, unit tests, race
tests, bounded fuzz smoke tests, example builds, root import graph checks,
dependency license checks, and module tidy verification.

Useful narrower targets:

- `make format` rewrites Go and repository text formatting.
- `make format-check` verifies formatting.
- `make lint` runs golangci-lint.
- `make test` runs unit tests.
- `make test-race` runs race-enabled tests.
- `make test-fuzz-smoke` runs bounded fuzz targets.
- `make benchmark` runs allocation-reporting Go benchmarks without unit tests.
- `make e2e-typecheck` runs strict TypeScript checking for the E2E suite.
- `make example-build` builds public examples.
- `make import-graph-check` verifies root package dependency boundaries.
- `make license-check` verifies dependency manifest coverage.
- `make readme-check` verifies README example references.
- `make browser-fixtures` writes a reviewable `fixtures.next.json` by default;
  set `BROWSER_FIXTURE_OUTPUT` only when deliberately selecting another path.
- `make e2e` runs Chromium native-CDP and Playwright Credentials passkey tests.
- `make mod-check` runs `go mod tidy -diff` and rejects module drift without rewriting files.

CI behavior is documented in `docs/ci.md`.

## Documentation

- `AGENTS.md` defines repository rules for automated contributors.
- `docs/technical.md` describes architecture and package boundaries.
- `docs/protocol-map.md` maps WebAuthn Level 3 protocol areas to packages.
- `docs/api-boundaries.md` defines public API and transport boundaries.
- `docs/type-safety.md` describes typed inputs, evidence, and explicit raw boundaries.
- `docs/security-model.md` records security and privacy decisions.
- `docs/testing.md` defines the test and conformance strategy.
- `docs/ci.md` documents local and GitHub Actions quality gates.
- `docs/release.md` defines the release checklist and version policy.
- `docs/dependencies.json` records module dependency licenses and scope.

When scope, deliverables, tests, dependencies, package boundaries, or quality
gates change, update the relevant docs in the same change.

## Release Readiness

The full checklist is maintained in
[release requirements](docs/release.md). A release candidate requires:

- fixed-version installation without local replacements, checked after tag
  publication with `make release-install-check RELEASE_VERSION=<published-version>`;
- local `make ci` passing from a clean worktree;
- GitHub Actions passing on the release branch;
- Go 1.27.0 compatibility, the independent consumer module, and Chromium E2E
  passing in their dedicated gates;
- root import graph independence from optional attestation, browser, HTTP,
  standard crypto, storage JSON, and `net/http` packages;
- compile-checked examples for framework-neutral and optional HTTP integration;
- conformance coverage documented in `docs/testing.md`;
- dependency inventory in `docs/dependencies.json` matching `go list -m all`;
- README claims matching implemented and tested behavior.
