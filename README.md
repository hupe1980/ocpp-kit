# ocpp-kit

[![crates.io](https://img.shields.io/crates/v/ocpp-kit.svg)](https://crates.io/crates/ocpp-kit)
[![docs.rs](https://docs.rs/ocpp-kit/badge.svg)](https://docs.rs/ocpp-kit)
[![CI](https://github.com/hupe1980/ocpp-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/hupe1980/ocpp-kit/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#-license)

An [Open Charge Point Protocol](https://openchargealliance.org/) toolkit for Rust —
**OCPP 1.6J, 2.0.1 and 2.1** over JSON/WebSocket, for charging stations, CSMS backends and
local controllers.

📖 **[Documentation](https://hupe1980.github.io/ocpp-kit/docs/)** ·
[API reference](https://docs.rs/ocpp-kit)

```console
$ cargo add ocpp-kit --features tokio,rustls
```

## 🧱 Five layers

| Layer | Module | What it gives you | `no_std` |
|---|---|---|---|
| **L0** | `v1_6` · `v2_0_1` · `v2_1` | Typed, validated payloads for all **39 / 64 / 91** actions, generated from the official OCA JSON schemas | ✅ `alloc` |
| **L1** | `rpc` | OCPP-J framing: `CALL`, `CALLRESULT`, `CALLERROR`, `CALLRESULTERROR`, `SEND`, with version-exact error codes, plus JWS signed messages | ✅ `alloc` |
| **L2** | `engine` | A **sans-I/O** protocol engine: correlation, the one-outstanding-`CALL` rule, timeouts, transaction retries, the offline queue, the boot state machine | ✅ `alloc` |
| **L3** | `transport` | Tokio + `rustls`, with its own RFC 6455 WebSocket and RFC 7692 compression: charging station, CSMS and local controller; security profiles 0 (1.6 only) to 3, profile 2 and 3 on one listener; per-station message rate and idle timeout; network failover | – |
| **L4** | `station` · `csms` | Opt-in blocks: device model, 1.6 configuration keys, transaction rules, local authorization, an idempotent CSMS ledger, version-agnostic events with phase-aware telemetry | partial |
| — | `smart_charging` | Block K for both sides: the composite schedule, a quarter-hour plan into a valid `TxProfile` within the station's limits, `ChargingProfile` across the wire for every version, 2.1 bidirectional charging (V2X operation modes, dynamic setpoints), what the EV needs on 2.0.1 and 2.1, and the 2.1 DER controls a station reports | ✅ `alloc` |
| — | `standard` | The catalogues that live outside the schemas: security events with their criticality, 74 standardized components, 458 variables, reason codes | ✅ `alloc` |
| — | `metering` | Signed meter values: where each version hides the record a customer may be billed for, and how to read its public-key envelope | ✅ `alloc` |

The default build includes all three protocol versions, framing, the engine, smart charging,
metering and catalogues. Transport and station/CSMS services are opt-in.

## 🔌 A charging station

```rust
use ocpp_kit::transport::{BasicAuthPassword, ClientTls, Handler, SecurityProfile, Station};
use ocpp_kit::{Version, v2_1};

async fn boot(handler: impl Handler) -> Result<(), Box<dyn std::error::Error>> {
    let handle = Station::builder()
        .identity("CS-0001")?
        .url("wss://csms.example.com/ocpp")
        // Part 4 §3.2 recommends that a 2.1 station also offer 2.0.1.
        .versions([Version::V2_1, Version::V2_0_1])
        .security_profile(SecurityProfile::TlsBasicAuth)
        .password(BasicAuthPassword::utf8("a-sixteen-plus-character-secret")?)
        .tls(ClientTls::with_webpki_roots()?)
        .handler(handler)
        .build()?
        .spawn()?;

    let request = v2_1::BootNotificationRequest::new(
        v2_1::ChargingStation::new("Model-1", "ACME"),
        v2_1::BootReason::PowerUp,
    );
    let boot = tokio::select! {
        boot = handle.call(request) => boot?,
        // Stopped? Then say why: a 401, a missing subprotocol, a TLS error.
        ended = handle.closed() => return Err(ended.into()),
    };

    println!("{:?}, heartbeat every {}s", boot.status, boot.interval);
    Ok(())
}
```

The offline queue, the reconnect back-off, the heartbeat and the boot gate are all handled
underneath: anything you send before the CSMS accepts the station is queued and released the
moment it does, and a connection the network has silently dropped is detected by an unanswered
WebSocket ping instead of waiting out the operating system's TCP timeout.

Add `.store(FileStore::open("/var/lib/ocpp/queue.jsonl")?)` and the queue survives a power cut,
which E04/E08/E12 require of a station.

Run the pair for yourself:

```console
$ cargo run --features full --example minimal_csms
$ cargo run --features full --example minimal_station
```

## Working with messages

- `types::DateTime` reads timestamps with an explicit offset and writes UTC. Use
  `as_unix_nanos` and `from_unix_nanos` to exchange instants with another time library.
- `types::Decimal` preserves meter resolution, charging limits and tariff prices.
- Strict decoding reports version-specific OCPP error codes. Lenient decoding reports
  repairs by JSON pointer. [Typed messages](https://hupe1980.github.io/ocpp-kit/docs/messages/) ·
  [Interoperability](https://hupe1980.github.io/ocpp-kit/docs/interop/)

## Protocol differences

| | 1.6J | 2.0.1 | 2.1 |
|---|---|---|---|
| Message types | 2, 3, 4 | 2, 3, 4 | + 5 `CALLRESULTERROR`, 6 `SEND` |
| Unreadable `MessageId` | no rule | answer with id `"-1"` | answer with id `"-1"` |
| "Syntactically incorrect" | `FormationViolation` | `FormatViolation` | `FormatViolation` |
| Occurrence violation | `OccurenceConstraintViolation` | `OccurrenceConstraintViolation` | `OccurrenceConstraintViolation` |
| One outstanding `CALL` | `SHOULD NOT` | `SHALL NOT` | `SHALL NOT` |
| Basic-auth password | `AuthorizationKey`, hexadecimal, 16–20 bytes | `BasicAuthPassword`, UTF-8, ≥ 16 chars, ceiling 40–64 | same |
| `permessage-deflate` | discouraged | – | CSMS and LC **shall** support — [implemented](https://hupe1980.github.io/ocpp-kit/docs/websocket/) |
| Transaction ordering | strictly chronological (§3.7) | same | same |
| Charging point | `connectorId`, no EVSEs | `evseId` | same |
| Signed meter values | serialized into a `SignedData` sample's `value` **string** | `SampledValue.signedMeterValue` | same, with fewer required members |

## Testing a station or CSMS

Use `MockCsms` and `MockStation` for a loopback exchange.

```rust,no_run
# use std::time::Duration;
# use ocpp_kit::Version;
# use ocpp_kit::testkit::{MockCsms, MockStation};
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let csms = MockCsms::start().await?;
let station = MockStation::connect(csms.url(), "CS-0001")?;
station.boot(Version::V2_1).await?;
assert!(csms.wait_for("BootNotification", Duration::from_secs(5)).await);
# Ok(()) }
```

Use `Gen` for schema-valid messages from a seed, and `Gen::mutate` for one that is a single,
reported mutation away — with the error code a strict decoder answers.

```rust
# use ocpp_kit::Version;
# use ocpp_kit::testkit::Gen;
let mut g = Gen::new(7);
let request = g.request(Version::V2_0_1, "BootNotification").expect("a known action");
let hostile = g.hostile_request(Version::V2_0_1, "BootNotification").expect("a known action");
println!("{:?} at {}: {:?}", hostile.mutation.kind, hostile.mutation.pointer, hostile.verdict.error_code());
# let _ = request;
```

Use `Wallbox` and `Ev` to drive charging profiles on a simulated clock.

```rust
# use std::time::Duration;
# use ocpp_kit::Version;
# use ocpp_kit::testkit::{Ev, Wallbox};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut wallbox = Wallbox::new(Version::V2_0_1, "2026-11-20T18:00:00Z".parse()?);
let sent = wallbox.plug_in(Ev::builder().soc(30).build())?;   // what your CSMS receives
let reports = wallbox.advance(Duration::from_secs(8 * 3600));  // a night, in milliseconds
# let _ = (sent, reports);
# Ok(()) }
```

## 🛠️ `ocpp`

```console
$ brew install hupe1980/tap/ocpp-kit     # or: cargo install ocpp-kit --features cli

$ ocpp actions --version 2.1 --block R
ACTION                               BLOCK                    KIND    DIRECTION
ClearDERControl                      R                        CALL    CSMS -> CS
GetDERControl                        R                        CALL    CSMS -> CS
NotifyDERAlarm                       R                        CALL    CS  -> CSMS
…

$ ocpp replay capture.ocppcap --version 2.1     # validate a whole capture
$ ocpp signed --key MzA1OTMwMTMw…                # read a signed meter value as a CSMS must
$ ocpp generate --action MeterValues --seed 7   # a schema-valid payload, reproducible by seed
$ ocpp generate --action Authorize --hostile    # …one mutation away, with the error it earns
$ ocpp csms --bind 127.0.0.1:9000               # a mock CSMS
$ ocpp station --url ws://… --identity CS-0001  # a mock charging station
```

## 🚩 Feature flags

| Feature | Default | What it turns on |
|---|---|---|
| `std` | ✅ | `std` types and `std::error::Error`; off gives `alloc`-only L0–L2 |
| `v1_6`, `v2_0_1`, `v2_1` | ✅ | The per-version types and dispatch tables |
| `tokio` | – | L3: the Tokio + WebSocket transport |
| `rustls` | – | TLS for security profiles 2 and 3, on `aws-lc-rs` (needs a C compiler) |
| `compression` | – | RFC 7692 `permessage-deflate`, which 2.1 requires of a CSMS |
| `signed-messages` | – | JWS signed messages (Part 4 ch. 7) |
| `getrandom` | – | Random `MessageId`s and `transactionId`s, which is what Part 4 §4.1.4 and E01.FR.08 need; implied by `tokio` |
| `testkit` | – | A recorder for the sans-I/O engine, mock peers, a simulated vehicle and wallbox, and a seeded message generator and mutator, for your `[dev-dependencies]` |
| `jws-es256` | – | A ready-made software ES256 signer and verifier |
| `station`, `csms` | – | The L4 building blocks |
| `tracing` | – | `tracing` spans and events in the transport |
| `cli` | – | The `ocpp` binary |
| `full` | – | Everything above |

`ocpp_kit::standard` — the security events, standardized components and reason codes — and
`ocpp_kit::metering` are always available: protocol knowledge, not machinery.

## 🧪 Status

Pre-1.0: the API can change between minor releases.

**Tested:**

* Every action of 1.6, 2.0.1 and 2.1 round-trips and passes an independent JSON-Schema
  validator — and so does every payload the message generator produces.
* Six fuzz targets, covering all three versions, run on every push.
* A malformed call gets a `CALLERROR`; the session stays open.
* The WebSocket layer interoperates with `tokio-tungstenite` in both directions.
* TLS 1.3 offers `X25519MLKEM768` first, checked on a real ClientHello.
* All 76 actions of the 2.0.1 certification profiles run as real exchanges over TCP.

**Not yet:**

* No OCA certification or OCTT run, and no independent security audit.
* Interop with other OCPP implementations is tested externally against released versions
  (issues such as [#20](https://github.com/hupe1980/ocpp-kit/issues/20) came from it), not on
  every commit. Regressions from their traffic, EVerest's among them, are in the test suite.

Vulnerabilities: see [`SECURITY.md`](SECURITY.md).

## 📖 Documentation

* [The guide](https://hupe1980.github.io/ocpp-kit/docs/) — layer by layer, with the
  specification citations
* [API reference](https://docs.rs/ocpp-kit)
* [`SPEC_EDITIONS.md`](SPEC_EDITIONS.md) — exactly which editions and errata the generated
  code targets
* [`CHANGELOG.md`](CHANGELOG.md)
* [`SECURITY.md`](SECURITY.md) — reporting a vulnerability, and the threat model

## 🧑‍💻 Development

```console
$ cargo xtask codegen           # regenerate src/v1_6, src/v2_0_1, src/v2_1 from schemas/
$ cargo xtask codegen --check   # what CI runs; fails if the committed code is stale
$ cargo xtask schema-report     # action, enum and type counts per version
$ cargo xtask schema-diff       # what actually differs between 2.0.1 and 2.1 (--check in CI)
$ cargo xtask coverage          # requirement IDs cited; fails on one Part 2 does not define
$ cargo xtask coverage --profile all    # how much of each certification profile the tests drive
$ cargo xtask appendix          # regenerate src/standard from Part 2 — Appendices
$ cargo xtask no-floats         # fail if an f32/f64 reaches a public signature
$ cargo xtask schemas-check     # fail if a vendored schema is not the OCA file SHA256SUMS records
$ cargo xtask ci                # run what CI runs — commands *and* env — from the workflow
$ cargo xtask ci --all          # …even the ones whose tooling looks to be missing
$ cargo test --features full
```

Generated code is committed, so building the crate needs neither the schemas nor a network
connection, and a schema change shows up as a readable diff.

## 🗂️ JSON schemas

The OCPP JSON schemas in [`schemas/`](schemas/) are published by the Open Charge Alliance and
are redistributed unmodified — OCPP 1.6 (all files & errata) with the Security Whitepaper
edition 4, 2.0.1 edition 4, 2.1 edition 2 — and `schemas/SHA256SUMS` lists every file; see
[`schemas/NOTICE`](schemas/NOTICE). They are **not** covered
by this crate's license. The specification PDFs are not redistributed.

## 📄 License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion
in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.
