# Security policy

## Reporting a vulnerability

Please report privately, through GitHub's
[private vulnerability reporting](https://github.com/hupe1980/ocpp-kit/security/advisories/new)
for this repository — not as a public issue. Include the version, the feature flags, and, if
you can, an input that reproduces it (a frame, a capture line, an upgrade request, or a fuzzer
crash file).

You get an acknowledgement within a week. A confirmed vulnerability is fixed in a release
whose `CHANGELOG.md` entry has a **Security** section.

## Supported versions

ocpp-kit is pre-1.0: only the **latest minor release** receives fixes. Upgrading is the fix;
each release's `CHANGELOG.md` names the migration for any break.

## Threat model

What the crate defends, against whom, and with what:

| Position | What they can do | What stops them |
|---|---|---|
| On the network, no credentials | connect, speak nonsense, open sockets and go quiet | TLS (1.2/1.3 only, no configuration below that), the authenticator, `max_pending_handshakes` and `handshake_timeout` |
| Recording traffic today to decrypt later | store TLS sessions until a quantum computer breaks classical key exchange | TLS 1.3 offers and prefers the hybrid `X25519MLKEM768` first — set in code, independent of the rustls patch release a lockfile resolves |
| On the path, able to block TLS | push a station to a slot with a lower security profile and read its password there | after connecting with a higher profile, the station removes the lower ones (A05.FR.06) |
| Breaking P-256 | impersonate a CSMS or a station | `p384_only()`: P-384 for key exchange, handshake signature and every certificate (OCA-SecAdv-2026-001) |
| A compromised charging station | send anything a station may send, under its own identity | the 401 on a username/identity mismatch, per-session bounds, the payload-size cap; work sized by what it sent, never by a number it chose |
| A station impersonating another | — | the username-versus-identity check (A00.FR.207), enforced before the application's authenticator sees the request |
| A Local Controller in the path | read and rewrite every OCPP-J frame; TLS terminates at it | Part 4 chapter 7 JWS signed messages with `SignaturePolicy::Required` |
| An intermediary stripping a signature | downgrade a signed frame to an unsigned one | `SignaturePolicy` has no default; `Required` refuses the unsigned frame |
| Anyone who can put bytes on the socket | malformed frames and payloads, malformed WebSocket frames, request smuggling, compression bombs, deeply nested JSON | strict parsing with the error code each version prescribes; six fuzz targets run on every push; bounded inflation; nesting beyond 128 levels refused as `FormatViolation` |

A malformed call — an action that is an array, an object, a number or `null`, or JSON nested
100 000 levels deep — is answered with the version's `CALLERROR` and the id that was sent, and
the session stays open. Tests pin this for every version and role, and over a live socket.

Not in the model: a hostile CSMS operator (the station owner's contractual problem), key
management inside a secure element (the `Signer` trait is the seam), the correctness of the meter
itself, and deployment choices a library cannot make for you — default credentials, and stations
run on security profile 1 in production. The builders refuse to make either easy.

## What is checked, and how

- **Fuzzing**: six `cargo fuzz` targets (frame, payload, engine, WebSocket, upgrade handshake,
  and a structure-aware target driven by the message generator) cover OCPP 1.6, 2.0.1 and 2.1
  and run for 60 seconds each on every push and pull request. Every corpus file and every
  recorded crash is replayed by the stable test suite.
- **Schema conformance**: every generated type is checked against the OCA JSON schemas by an
  independent validator in the test suite.
- **Dependencies**: `cargo deny` on every push (advisories, licences, sources).
- **TLS**: a test reads the first key share of a real ClientHello and the group a client and
  server negotiate. `tests/p384.rs` runs security profiles 2 and 3 with P-384 alone, over TLS 1.2
  and 1.3, and installs, signs and renews a station certificate through OCPP.

See the [security guide](https://hupe1980.github.io/ocpp-kit/docs/security/) for the profiles,
passwords, TLS and signed messages.
