# ocpp-kit

An [Open Charge Point Protocol](https://openchargealliance.org/) toolkit for Rust —
**OCPP 1.6J, 2.0.1 and 2.1** over JSON/WebSocket, for charging stations, CSMS backends and
local controllers.

The default build includes all three protocol versions, framing, the engine, smart charging,
metering and catalogues. Transport and station/CSMS services are opt-in.

| Layer | Module | What it gives you | `no_std` |
|---|---|---|---|
| **L0** | [`v1_6`], [`v2_0_1`], [`v2_1`] | Typed, validated payloads for all 39 / 64 / 91 actions, generated from the official OCA JSON schemas | ✅ `alloc` |
| **L1** | [`rpc`] | OCPP-J framing: `CALL`, `CALLRESULT`, `CALLERROR`, `CALLRESULTERROR`, `SEND`, with version-exact error codes, plus JWS signed messages | ✅ `alloc` |
| **L2** | [`engine`] | A sans-I/O protocol engine: correlation, the one-outstanding-`CALL` rule, timeouts, transaction retries, the offline queue, the boot state machine | ✅ `alloc` |
| **L3** | [`transport`] | Tokio + `rustls`, with its own RFC 6455 WebSocket and RFC 7692 compression: [`Station`](transport::Station), [`Csms`](transport::Csms), [`LocalController`](transport::LocalController), security profiles 0 (1.6 only) to 3, P-384, certificate renewal over OCPP, network failover | – |
| **L4** | [`station`], [`csms`] | Opt-in building blocks: device model, 1.6 configuration keys, transaction rules, local authorization, an idempotent CSMS ledger, version-agnostic events | partial |
| — | [`smart_charging`] | Block K for both sides: composite schedules, plans into valid profiles, `ChargingProfile` for every version, 2.1 V2X and DER control | ✅ `alloc` |
| — | [`standard`] | The catalogues that live outside the schemas: security events with their criticality, 74 standardized components, 458 variables, reason codes | ✅ `alloc` |
| — | [`metering`] | Signed meter values: the record a customer may be billed for, in every version's hiding place | ✅ `alloc` |

## Getting started

A Charging Station that boots and then talks to its CSMS:

```no_run
# #[cfg(all(feature = "tokio", feature = "v2_1"))]
# mod example {
use ocpp_kit::transport::{BasicAuthPassword, ClientTls, SecurityProfile, Station};
use ocpp_kit::{Version, v2_1};

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let handle = Station::builder()
    .identity("CS-0001")?
    .url("wss://csms.example.com/ocpp")
    // Part 4 §3.2 recommends that a 2.1 station also offer 2.0.1.
    .versions([Version::V2_1, Version::V2_0_1])
    .security_profile(SecurityProfile::TlsBasicAuth)
    .password(BasicAuthPassword::utf8("a-sixteen-plus-character-secret")?)
    .tls(ClientTls::with_webpki_roots()?)
    .build()?
    .spawn()?;

let boot = handle
    .call(v2_1::BootNotificationRequest::new(
        v2_1::ChargingStation::new("Model-1", "ACME"),
        v2_1::BootReason::PowerUp,
    ))
    .await?;
println!("{:?}, heartbeat every {}s", boot.status, boot.interval);
# Ok(()) }
# }
```

The CSMS side is the mirror image — see [`transport::Csms`]. The guide at
<https://hupe1980.github.io/ocpp-kit/docs/> walks through each layer with the specification
citations.

## Payload types

- [`types::DateTime`] parses timestamps with an explicit offset and serializes them in UTC.
  Use signed Unix nanoseconds to exchange instants with other time libraries.
- [`types::Decimal`] preserves the scale of meter readings, charging limits and prices.
  Use [`decimal!`](decimal) for literals.
- [`decode::DecodeOptions`] selects strict validation or reported repairs for incoming messages.

## Feature flags

| Feature | Default | What it turns on |
|---|---|---|
| `std` | ✅ | `std` types and `std::error::Error`; off gives `alloc`-only L0–L2 |
| `v1_6`, `v2_0_1`, `v2_1` | ✅ | The per-version types and dispatch tables |
| `tokio` | – | L3: the Tokio + WebSocket transport |
| `rustls` | – | TLS for security profiles 2 and 3, on `aws-lc-rs` (needs a C compiler) |
| `compression` | – | RFC 7692 `permessage-deflate`, required of a CSMS by 2.1 |
| `getrandom` | – | An entropy source, so `MessageId`s are UUIDs. Implied by `tokio` |
| `signed-messages` | – | JWS signed messages (Part 4 ch. 7) |
| `jws-es256` | – | A ready-made software ES256 signer and verifier |
| `station` | – | L4 Charging Station blocks |
| `csms` | – | L4 CSMS blocks |
| `tracing` | – | `tracing` spans and events in the transport |
| `cli` | – | The `ocpp` binary |
| `testkit` | – | [`Sim`](testkit::Sim), [`Recorder`](testkit::Recorder), mock peers, and a simulated vehicle ([`Ev`](testkit::Ev)) and [`Wallbox`](testkit::Wallbox), for your `[dev-dependencies]` |
| `full` | – | Everything above |

## The JSON schemas

The OCPP JSON schemas are published by the Open Charge Alliance and are redistributed
unmodified in the repository's `schemas/` directory; see `schemas/NOTICE`. They are **not**
covered by this crate's license. Generated code is committed, so building `ocpp-kit` needs
neither the schemas nor a network connection.
