+++
title = "Testing and conformance"
description = "Test an OCPP station or CSMS: mock peers, a simulated EV and wallbox with signed meter values, seeded valid and hostile messages, and a virtual clock."
weight = 120
+++

## Test your station or CSMS

Add `ocpp-kit` with `features = ["testkit"]` to your `[dev-dependencies]`.

| To test | Use |
|---|---|
| a station or CSMS over a real socket | [`MockCsms`, `MockStation`](#mock-peers) |
| smart charging, V2X and billing | [`Ev`, `Wallbox`](#a-simulated-vehicle-and-wallbox) |
| every message, valid and hostile | [`Gen`](#messages-from-a-seed) |
| timeouts, retries, the offline queue | [`Sim`](#a-virtual-clock) |

### A virtual clock

`Sim` is the engine plus the clock a real driver would own, so a test
reads as a transcript and every timing rule runs in microseconds.

```rust
use std::time::Duration;
use ocpp_kit::Version;
use ocpp_kit::engine::{EngineConfig, Role, Timer};
use ocpp_kit::testkit::Sim;

let mut sim = Sim::new(EngineConfig::new(Role::ChargingStation, Version::V2_1));
sim.connect(Version::V2_1);
sim.call("BootNotification", r#"{"reason":"PowerUp"}"#).unwrap();
assert!(sim.only_frame().contains("BootNotification"));

// The id was minted inside the engine, so this is the only way to answer the call.
let id = sim.only_frame_id();
assert!(sim.armed_at(Timer::CallTimeout).is_some());

// Thirty seconds of message timeout, in microseconds of wall clock.
sim.advance(Duration::from_secs(31));
assert_eq!(sim.failures().len(), 1);
```

`advance_to_next_timer()` jumps to whatever is due next, so a test never guesses an interval.

`Sim` derefs to `Recorder`, the half that answers questions: `frames()`,
`requests()`, `outcomes()`, `failures()`, `violations()`, `timers()`. Use it directly when
something other than `Sim` drives the engine.

### Mock peers

A working CSMS or Charging Station on a loopback port, in one line, that
records what it was asked for.

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use std::time::Duration;
use ocpp_kit::Version;
use ocpp_kit::testkit::{MockCsms, MockStation};

let csms = MockCsms::start().await?;
let station = MockStation::connect(csms.url(), "CS-0001")?;

station.boot(Version::V2_1).await?;
assert!(csms.wait_for("BootNotification", Duration::from_secs(5)).await);
# Ok(()) }
```

The canned responses are valid for the version the peer negotiated.
`MockCsms::builder().answer(…)` replaces them, which is how the failure paths
get exercised: return `Err(CallError::…)` and the mock answers a `CALLERROR`.

### A simulated vehicle and wallbox

A controller — an energy manager, a CSMS doing
smart charging — is tested against what a vehicle *does*, not against messages. `Ev` is a
vehicle on virtual time, and every failure a controller meets in the field is a reaction it
models:

| The vehicle… | `Ev` |
|---|---|
| follows a new ceiling seconds later | `reaction(delay)`, default 2 s |
| draws nothing below 6 A — a 4 A ceiling is a pause, not a slow charge | `current(min, max)`, state `SuspendedEvse` |
| pauses when the station switches 3 → 1 phase, or never recovers until replugged | `PhaseSwitching::Follows { pause }` / `StopsCharging` |
| stops at its target state of charge, or tapers before it | `target_soc`, `taper_above`, state `SuspendedEv` |
| discharges to a floor and no further | `bidirectional(max_w)`, `floor_soc` |

Energy is integrated exactly. `Wallbox` holds one: it applies `SetChargingProfile`,
`ClearChargingProfile` and (2.1) `UpdateDynamicSchedule` with the crate's own composite
calculation, and returns what a station would send — `StatusNotification`, `TransactionEvent`
(1.6: `StartTransaction`, `MeterValues`, `StopTransaction`) and `NotifyEVChargingNeeds`.

```rust
use std::time::Duration;
use ocpp_kit::Version;
use ocpp_kit::testkit::{Ev, EvState, PhaseSwitching, Wallbox};
use ocpp_kit::types::Decimal;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut wallbox = Wallbox::new(Version::V2_0_1, "2026-11-20T18:00:00Z".parse()?);
let vehicle = Ev::builder()
    .battery_wh(60_000).soc(30).target_soc(80)
    .phase_switching(PhaseSwitching::StopsCharging)
    .build();
let sent = wallbox.plug_in(vehicle)?;       // StatusNotification, TransactionEvent, NotifyEVChargingNeeds

// What your CSMS sends: one phase at 16 A.
let answer = wallbox.handle("SetChargingProfile", r#"{"evseId":1,"chargingProfile":{
    "id":1,"stackLevel":0,"chargingProfilePurpose":"TxDefaultProfile","chargingProfileKind":"Relative",
    "chargingSchedule":[{"id":1,"chargingRateUnit":"A",
    "chargingSchedulePeriod":[{"startPeriod":0,"limit":16,"numberPhases":1}]}]}}"#);
assert!(answer.unwrap()?.contains("Accepted"));

let reported = wallbox.advance(Duration::from_secs(3600)); // an hour, instantly
// This vehicle started on one phase, so nothing switched: it charged at 3.68 kW.
assert_eq!(wallbox.ev().unwrap().reading().power, Decimal::from(3680));
assert_eq!(wallbox.ev().unwrap().state(), EvState::Charging);
# let _ = (sent, reported);
# Ok(()) }
```

The wallbox does no I/O: deliver its `Outgoing` messages however your test reaches the CSMS, or
over a real socket with `MockStation::builder(id).answer(..).connect(url)`; `.versions([Version::V1_6])`
plays a 1.6-only station. On 1.6, hand it the CSMS's
`StartTransaction` answer with `answered`; it never invents a transaction id. On 2.1 a `Dynamic`
setpoint profile lapses when your arbiter stops updating it (K28.FR.13).

On 1.6 `meterStart` and `meterStop` are integers in Wh (§6.45, §6.49), so every energy register
the wallbox reports is whole Wh, truncated the way a register counts: a sample and a stop at the
same instant carry the same value, and neither runs ahead of the energy delivered. 2.x registers
stay exact decimals.

### Signed meter values and V2X billing

A CSMS that bills by the meter's signature, or pays for energy fed back, needs signed import and
export registers. Give the wallbox a function that signs; the record format and the key are yours:

```rust
use std::time::Duration;
use ocpp_kit::Version;
use ocpp_kit::metering::SignedMeterValue;
use ocpp_kit::testkit::{Ev, Wallbox};
use ocpp_kit::types::IdToken;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut wallbox = Wallbox::new(Version::V2_1, "2026-10-05T08:07:00Z".parse()?)
    .id_token(IdToken::new("04A1B2C3", "ISO14443"))
    .meter_start(12_345_000, 0)                    // where the registers stand, in Wh
    .clock_every(Some(Duration::from_secs(900)))   // 08:15, 08:30, …
    .sign_with(|reading| {
        // number, at, context, import and export: sign them as your meter does.
        let record = format!("{}|{}|{}", reading.number, reading.import, reading.export);
        SignedMeterValue::new(record).with_encoding_method("MY-METER")
    });

let mut sent = wallbox.plug_in(Ev::builder().soc(80).bidirectional(10_000).build())?;
sent.extend(wallbox.advance(Duration::from_secs(1800)));
sent.extend(wallbox.unplug()?.0);
let signed = sent.iter().filter(|message| message.payload.contains("signedMeterValue"));
assert_eq!(signed.count(), 4); // the start, 08:15, 08:30 and the end
# Ok(()) }
```

The start, the clock-aligned and the end readings are signed; periodic samples are not. A vehicle
that can discharge has its export register in each of them. On 1.6 the records of the start and the
end arrive together in `StopTransaction.transactionData`, as
[signed meter values](@/docs/metering.md) do there. Clock-aligned readings count from midnight UTC.

### Messages from a seed

`Gen` produces a schema-valid request or response for any action
of any version, the same one for the same seed. It is generated code, emitted from the schemas
alongside the types — no schema engine at run time — and it leans on the edges: a string is
as often at its `minLength` or `maxLength` as anywhere between, characters include multi-byte
UTF-8 and the JSON escapes, lists run from empty to full, and optional members come and go.

```rust
use ocpp_kit::Version;
use ocpp_kit::testkit::{Gen, Generate, Verdict};
use ocpp_kit::v2_0_1::AuthorizeRequest;

let mut g = Gen::new(42);

// Untyped: whatever the action, as JSON — what a fuzz harness or a simulator wants.
let payload = g.request(Version::V2_1, "MeterValues").expect("a known action");

// Typed: valid by construction.
let request = AuthorizeRequest::generate(&mut g);

// Hostile: one mutation, where it landed, and what a strict decoder answers.
let hostile = g.hostile_request(Version::V2_0_1, "Authorize").expect("a known action");
match &hostile.verdict {
    Verdict::Valid => println!("{:?} at {} is still valid", hostile.mutation.kind, hostile.mutation.pointer),
    Verdict::Invalid(error) => println!("answer {:?}: {error}", hostile.verdict.error_code()),
}
# let _ = (payload, request);
```

A hostile payload is the generator's message with exactly one change at `mutation.pointer`: a
member removed, a value retyped or nulled, a string stretched past its maximum or emptied, an
enum in the wrong case, a number at an extreme or given a fraction, an array grown, an unknown
member, deep nesting. The verdict is what this crate's strict decoder makes of the result — a
mutation is not always an error (a removed optional member is still valid), and the verdict
says which. `ocpp generate --hostile` prints the same thing as JSON lines.

### What is deliberately not in it

There is **no JSON Schema validator**: the test suite checks every type against the schemas, and
`verdict` says what a strict decoder makes of a payload. There is no scenario file format either:
with `Sim`, a transcript is a handful of statements in a `#[test]`.

## How ocpp-kit is tested

### Schema conformance

`tests/schema_conformance.rs` takes every action of every version and, for both its request and
its response:

1. generates pseudo-random **schema-valid** payloads directly from the official OCA schema;
2. feeds them through the Rust types and serializes the result back;
3. checks that nothing was **dropped or invented** — every member and value survives;
4. validates the output **against the schema again**.

```console
$ cargo test --test schema_conformance -- --nocapture
OCPP 1.6: 1872 payload round trips checked
OCPP 2.0.1: 3072 payload round trips checked
OCPP 2.1: 4344 payload round trips checked
```

It catches a required member typed as optional, a missing enumeration value, a dropped field and a
widened constraint. A failure reproduces from its seed. The round trip runs in `pedantic` mode, so
a member the Rust types do not model is an error.

### Error classification

`tests/decode_classification.rs` asserts the mapping from every kind of bad payload to the OCPP
error code the specification names, and to the JSON pointer of the offending member. The mapping
depends on the wording of `serde`'s messages, so a `serde` change that alters them fails CI.

### Protocol rules

`tests/engine_rules.rs` drives the sans-I/O engine with a synthetic clock. Each test is named
after the rule it checks, and several cite the requirement id:

```text
only_one_call_is_outstanding_at_a_time_and_the_rest_queue
a_send_bypasses_the_outstanding_call_slot
a_send_received_as_a_call_is_a_protocol_error_n15_fr_01
a_send_is_never_answered_even_when_it_is_unusable
before_acceptance_only_boot_notification_leaves_the_station_b02_fr_02
pending_schedules_a_boot_retry_and_keeps_the_connection
interval_zero_falls_back_to_a_local_backoff_b02_fr_07
a_csms_answers_an_unsolicited_call_from_a_pending_station_with_security_error_b02_fr_09
transaction_messages_are_retried_on_the_linear_schedule_and_then_skipped
transaction_messages_survive_a_disconnection_and_replay_in_order
a_durable_store_replays_what_a_power_cut_interrupted
an_unknown_message_type_is_ignored_on_21_and_on_201
```

A 90-second boot back-off and a three-attempt retry schedule spanning five minutes both run in
microseconds, because time is an input.

### Properties

`tests/properties.rs` checks, over hundreds of pseudo-random scenarios from a deterministic
generator, that:

* a transaction message is never **lost or reordered**, however the link flaps (1.6 §3.7);
* every call reaches **exactly one** terminal outcome, or is still legitimately queued;
* the CSMS ledger reaches the **same state** whatever order events arrive in, and always
  recognises a repeat;
* a gap is reported **exactly** when a sequence number is missing;
* a composite schedule agrees with the stacking rules **evaluated directly**, and never
  contains two consecutive steps with the same limit, compared exactly.

`tests/domain_events.rs` holds the version-agnostic model to the same standard: for every
action of every version it generates a schema-valid request, runs it through the funnel, and
asserts that it maps to a modelled event exactly when `COVERED_ACTIONS` says it does — 77
station-originated actions.

`tests/schema_conformance.rs` also checks that a JSON number goes back out spelled as it arrived:
`2935.600` states three decimals of resolution, and stays `2935.600`.

### WebSocket interoperability

`tests/websocket_interop.rs` puts every frame past `tokio-tungstenite`, an independent and
widely used implementation, in both directions, fragmented messages included. Compression is
checked on the wire: a raw socket verifies the `Sec-WebSocket-Extensions` response, sends a frame
with `RSV1` set, and checks the answer comes back compressed.

### End to end

`tests/transport_e2e.rs` runs a Charging Station, a CSMS and a Local Controller against each
other over loopback TCP: the boot handshake, a CSMS-initiated call, the 401/404 distinction, a
negotiation failure when there is no common version, and a Local Controller intercepting
`SetChargingProfile` while everything else passes through.

`tests/rpc_framing.rs` covers framing in both directions: parse, re-serialize, the
version-specific error spellings, the `"-1"` rule, `SEND` and `CALLRESULTERROR` being 2.1-only,
and unknown message types being ignored on every version.

`tests/transport_resilience.rs` covers what goes wrong between two peers: silent servers, slow
readers, racing connections of one identity, and calls made while offline. `tests/p384.rs` runs
security profiles 2 and 3 on P-384 alone, and installs, signs and renews a certificate over OCPP.

### Fuzzing

Six `cargo fuzz` targets, over the parsers that face hostile input. Each covers OCPP 1.6, 2.0.1
and 2.1, and each runs for 60 seconds on every push and pull request:

| Target | Property |
|---|---|
| `frame` | the OCPP-J parser never panics, and anything it parses re-serializes and re-parses to the same frame |
| `payload` | decoding never panics under any policy, and whatever it accepts is a fixed point: decoded again, it encodes to the same bytes |
| `generated` | structure-aware: the input drives the generator; a generated message re-encodes byte-identically, a mutation of it gets a deterministic verdict, and generated `TransactionEvent`s get consistent ledger gap verdicts |
| `engine` | the engine survives arbitrary peer input, in both roles, and only ever emits frames it can parse itself |
| `websocket` | the WebSocket codec always terminates, never panics, and round-trips whatever it decodes |
| `handshake` | the HTTP upgrade parser never panics, is deterministic, and refuses only with 400, 405 or 426 |

`payload` also has a custom mutator that applies the generator's field-aware mutations (a
string past its `maxLength`, an enum in the wrong case, an integer at `i64::MAX`, a removed
member), so the fuzzer spends its time on values rather than on broken JSON.

The properties live in `ocpp_kit::testkit::properties`. The stable test suite replays every
corpus file and recorded crash through them, so a regression fails `cargo test`.

`tests/generate.rs` checks thousands of generated payloads per run against the OCA schemas with
an independent validator, and checks that the generator reaches the boundaries.

### Certification profiles

`tests/scenarios.rs` drives every action OCPP 2.0.1 Part 5 names — all 76, across all eight
profiles — as a real exchange over loopback TCP, asserting the typed response on both sides.
The schema round trips prove the *types* match the schemas; this proves the action dispatches,
reaches a handler, and comes back as the right type.

```console
$ cargo xtask coverage --profile all
Certification profiles (OCPP 2.0.1 Part 5)

                                             actions   requirements
  [x] Core                                     34/34         61/640
  [x] Advanced Security                          3/3         23/149
  [x] Local Authorization List Management        3/3           9/30
  [x] Smart Charging                             8/8          25/78
  [x] Advanced Device Management                 8/8          3/101
  [x] Advanced User Interface                    5/5           0/73
  [x] Reservation                                3/3           0/34
  [x] ISO 15118 support                        12/12         33/235

  76/76 action(s) driven by a scenario test
```

An action counts only when a test names its typed payload or puts it on the wire; comments are
stripped first, so a sentence mentioning an action is not coverage. The requirements column is
the stricter unit a test lab uses: of the requirement ids in the profile's Part 2 use cases, how
many the source or a test cites. `cargo xtask coverage` fails if a cited id (`E01.FR.08`) is not
one Part 2 defines — the ids are extracted from the specification and committed, so a typo is
a build failure, not coverage.

This is a coverage signal, not a certification, which is a test-lab activity against the OCA test
tool (OCTT).

### Platforms and generated code

CI builds the crate with `--no-default-features` for `thumbv7em-none-eabihf`, and for
`wasm32-unknown-unknown`. `cargo xtask ci` runs the commands of `.github/workflows/ci.yml` locally
and names each one it skips because a tool or target is not installed.

`cargo xtask codegen --check` regenerates from the schemas and fails if the committed output
differs.
