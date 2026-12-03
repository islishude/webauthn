# Integration guide

Start with `preset.PasskeyConfig(rp, origins)`, customize explicitly if needed,
then call `webauthn.New(config)` once at application startup. See the executable
Go example attached to `New`, [passkey wiring](../examples/passkey/main.go),
[HTTP wiring](../examples/http/main.go), and the runnable
[quickstart](../examples/quickstart). The quickstart creates in-memory demo accounts with opaque user handles. Adding a credential to an existing email requires its active session.

## Data and example paths

Root values are transport-neutral. Send `start.Options` through `browser` or
`transport/http`; store `start.State` through `storage/json` or a complete
application schema. Ordinary JSON serialization of root byte wrappers silently
produces `{}` and loses their bytes. The storage codec has no replay prevention
or client-cookie sealing. See [persistence contracts](persistence.md) for the
executable codec lifecycle, conditional updates and reference SQL.

The [existing-account example](../examples/integration) demonstrates authenticated
passkey enrollment and both login modes, with application-owned interfaces and
real signed tests. Run `go test -race ./examples/integration`. It rejects clone
risk and pending UV initialization before persistence/session creation; those are
explicit example decisions, not changes to the library or preset defaults.

## Choose policy once

`Config` uses required RP/origin values, all three decoders, a signature
verifier, an algorithm policy, an attestation registry and an explicit trust
policy. Registration and authentication defaults are grouped separately.
The constructor validates values without generating challenges, calling the
clock or performing cryptographic/trust verification. It queries the algorithm
policy, which must accept every advertised algorithm. Non-empty authenticator selection fields are validated at construction and
before low-level registration generates a challenge; invalid values return typed
field errors. Custom adapters remain
responsible for actually supporting those algorithms.

The passkey preset requires discoverable credentials and UV for both ceremonies,
accepts only none attestation, and imposes no attachment restriction. It uses
EdDSA, ES256, RS256, ML-DSA-44, ML-DSA-65 and ML-DSA-87, in that order,
in both advertisement and verification. This is an explicit
preference list: leaving low-level credential parameters empty still selects
ES256/RS256. When built with the frozen Go cryptographic module v1.0.0,
the preset offers only the three classical algorithms because that module lacks ML-DSA. Neither the preset nor registration success proves hardware binding.

To require a particular parameter set, set `config.PubKeyCredParams` to
the desired ordered list and construct `standard.NewVerifier` with the same
algorithms, for example `protocol.AlgorithmMLDSA65`. Assign the verifier to
both `config.AlgorithmPolicy` and `config.SignatureVerifier` before calling
`webauthn.New`. Registration requires a client and authenticator that support
at least one offered algorithm.

For packed proofs, register `packed.New(attestationVerifier)` and configure
the RP's attestation conveyance and trust policy. Enable the expected signing
algorithms on that verifier. A packed x5c statement can use an ML-DSA leaf
to attest a classical credential. Select trusted roots and a certificate-chain
verifier through `attestation.RequireTrustedRoots` for path-based trust.

Root defaults remain a five-minute browser hint and a ten-minute server state
lifetime. Configure both when shortening the lifetime. The default counter
policy reports clone risk without rolling back the stored count. Review
`Counter`, `UserVerified` and `UVInitializationPending` for application policy.

Configuration slices and selection criteria are copied. Supplied decoders,
policies, registries, generators and clocks must be stable and concurrency-safe.
Do not mutate their implementations after construction. RP methods return
`ErrInvalidConfiguration` for nil/uninitialized objects.

## Registration and browser transport

Use a stable opaque user handle, unrelated to email or username. Pass all
existing account credential descriptors to registration so the browser can
exclude them. The browser receives only `start.Options` through `browser` or
`transport/http`; `start.State` stays in trusted server storage.

On the frontend use `PublicKeyCredential.parseCreationOptionsFromJSON`,
`navigator.credentials.create`, and `credential.toJSON()`. Authentication uses
`parseRequestOptionsFromJSON` and `navigator.credentials.get`. Check capabilities
before use. The server expects the complete Level 3 JSON shape, not a hand-built
subset. The public quickstart demonstrates these native calls without test shims.
Conditional creation additionally requires a capability check and matching outer
`mediation: "conditional"`; only then set `ConditionalMediation` in the request.

## Authentication and persistence

Username-first login passes `ExpectedUserHandle` and the account's
`AllowCredentials`. Discoverable login leaves both empty. Its returned user
handle and raw credential ID are **untrusted lookup hints** until verification
succeeds. Look up both together and pass the stored record to finish. Do not
establish identity merely because the database lookup succeeded.

Atomically consume each ceremony state before finish, even when parsing or
verification will fail. Bind it to the initiating browser/session and account
where applicable; enforce expiry, capacity limits and endpoint rate limits.
`storage/json` preserves required fields and extension bindings but provides no
storage I/O, sealing or replay prevention. Persist the complete v1 state; do not
serialize root byte wrappers with ordinary JSON or place unsealed state in cookies.

After registration use a database uniqueness constraint on credential ID. After
authentication apply `result.Update` conditionally: compare ID plus all of
`PreviousSignCount`, `PreviousBackupState`, `PreviousUVInitialized`, and
`PreviousAuthenticatorAttachment`, then update only the `*Changed` fields. `CredentialUpdate.ApplyTo` implements
these comparisons and returns a validated copy; call it under a storage lock or
implement the equivalent atomic database predicate. Use `CredentialRecord.Descriptor`
for account selection/exclusion lists. Zero
counters do not remove the other comparisons. A conflict must not be ignored;
require a new attempt or an explicit application transaction/reverification
strategy. The comparison checks values, not a database revision; applications
that require detecting intervening writes should additionally use their own row
version or transaction. Create the session only after successful persistence.

Replace the quickstart's maps with application storage, authenticated enrollment
and recovery, HTTPS cookies, CSRF protections and rate limits before deployment.
The public HTTP example shows primitives and account/session integration points;
the quickstart binds its registration and username-first login state to the selected account on a fixed HTTPS origin.

## Extensions, state changes and errors

Request extensions explicitly. Read known results with `extension.Find` and
check `Accepted`; `FindRaw` preserves untrusted unknown/unrequested evidence.
Default registries omit UVM and preview handlers. Legacy callers can explicitly
select `NewLevel3RegistryWithDeprecated` and request UVM; keep that compatibility
configuration out of normal passkey enrollment.

Persist exact extension `Binding` ID/revision pairs. Finish requires compatible
handlers; changed RP/origin policy, UV, registration algorithms or conveyance is
also rejected by the RP object. Configuration order is retained, including origin
and algorithm lists. Start a new ceremony after changing these values. Clock,
timeout and stateless policies are not a stored config-version token; the state
retains its expiry and currently selected trust/counter policies still apply.

Use `errors.Is` for the existing sentinels and `errors.As` for typed field/length
errors; see [executable error classification](../examples/passkey/errors_test.go).
Treat invalid configuration/state/credential storage as operator issues, expired
state as a fresh-attempt condition, malformed input as a request failure, and
signature/ownership/trust failures as authentication or policy rejections.
Stored-record errors now consistently retain `ErrInvalidCredentialRecord`;
`ErrUnsupportedAlgorithm` describes a valid record rejected by algorithm policy.
`ErrInvalidCredentialUpdate` is an application-update error and takes precedence
over its nested record cause. `ErrCredentialUpdateConflict` requires a new attempt
or an explicit re-verification strategy. Cancellation takes precedence when
classifying wrapped adapter errors. Storage
I/O and conflicts belong to the application. Helpers return generic client
errors; do not log raw error chains containing adapter-supplied secrets.

## Browser verification boundary

The quickstart checks `PublicKeyCredential`, both native JSON parsing methods and
`PublicKeyCredential.prototype.toJSON` before enabling credential operations.
The server expects the complete Level 3 response JSON shape. A browser missing
those capabilities receives an explanatory message; no polyfill is shipped.
Automated live browser coverage is Chromium only. Other browser/device combinations
are not certified by that gate; deployments should test their target environments.
