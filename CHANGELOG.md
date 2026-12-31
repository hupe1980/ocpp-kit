# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.16.0] — 2026-12-31

Which connection a station is on, and a simulated meter that signs. Nothing breaks.

### Added

- `CsmsHandle::session_id`, `Handle::session_id` and `Ctx::session_id`: the `SessionId` of a
  station's current connection, of the one a handle sends on, and of the one a request came on.
- `testkit::Wallbox::sign_with`: a function signs the import and export registers at the start, on
  the clock and at the end of a transaction, in the form of each version. `clock_every` adds
  clock-aligned readings (`Sample.Clock`), `meter_start` sets the registers and `id_token` the card.

### Changed

- `testkit::Wallbox` reports the export register of a vehicle that can discharge at the start and the
  end too. On 1.6 that is `StopTransaction.transactionData`.

### Fixed

- A superseded session whose drain ran out was cut without a `SessionEvent::Closed`, and without a
  close frame to the station. It is now reported with `DrainTimedOut`.
- A session whose task panicked stayed listed as connected.
- docs.rs showed the default features only: `transport`, `station`, `csms` and `testkit` were missing
  from the API reference.
- The guide gave the events of a reconnect in the wrong order.

## [0.15.0] — 2026-12-31

One report for a transaction's start, updates and end, with the charging state on all of them.

### Changed (breaking)

- `DomainEvent::{TransactionStarted, TransactionUpdated, TransactionEnded}` are
  `DomainEvent::Transaction(TransactionReport)`; `TransactionReport::kind` is the ledger's
  `EventKind`. `meter_start`, `meter` and `meter_stop` are `energy`, and `transaction_id` is an
  `Option` on every kind. Match on `Transaction(report)`, or use `DomainEvent::transaction()`.
- `charging_state` is a `ChargingState`, not a `String`.
- `station::authorization::IdToken` is `types::IdToken`. `TransactionReport`,
  `DomainEvent::AuthorizeRequested`, `ledger::TransactionEvent` and `ledger::Record` carry it, so
  the token's type is no longer lost; `AuthorizeRequested::id_token_type` is gone.
- `id_token` in a ledger journal or snapshot is `{"value", "kind"}`. A file 0.14 wrote with a token
  in it is refused, with an error that names it. To migrate, replace each `"id_token":"X"` by
  `"id_token":{"value":"X"}`.

### Added

- `DomainEvent::charging_state()`: one answer for every version. `StatusChanged::charging_state`
  is filled from the 1.6 statuses `Charging`, `SuspendedEV` and `SuspendedEVSE`.
- `WarningKind::MissingChargingState`: a 2.x event triggered by `CablePluggedIn` or
  `ChargingStateChanged` without the state (E01.FR.18, E02.FR.13).

### Fixed

- The charging state of a 2.x `Started` event was dropped. A session that begins with
  `EVConnected` looked like one that charges, and the station does not send the state again until
  it changes.

## [0.14.0] — 2026-12-28

P-384 end to end, certificate renewal over OCPP, and corrections from an audit against the
specifications.

### Security

- `ClientTlsBuilder::p384_only` and `ServerTlsBuilder::p384_only`: P-384 for the key exchange,
  the handshake signature and every certificate, as OCA-SecAdv-2026-001 recommends. CI runs
  security profiles 2 and 3 this way, over TLS 1.2 and 1.3.
- A station that has connected with a higher security profile drops its configuration slots with
  a lower one (A05.FR.06), so blocking TLS no longer brings it back to plaintext Basic
  authentication. `Event::NetworkProfilesRemoved` names them;
  `NetworkProfiles::allow_security_downgrade` is `AllowSecurityProfileDowngrade`.
- An upgrade request with control characters in it is refused. The Local Controller used to pass
  them on to the CSMS as header lines of its own.
- `SEND`s are limited to 256 at once per session, and a peer that stops reading is dropped after
  30 s without progress.
- `AuthorizationKey` is `Access::WriteOnly`: `ConfigurationKeys::report` never returns its value.
  Key, component and variable names compare without ASCII case, so another spelling no longer
  gets past the password check.
- `ProfileStore::composite` is bounded: at most 1024 periods, with `truncated` where the answer
  was cut.

### Added

- `ClientTls::renew`, `ServerTls::renew` and `ClientTls::verify_station_certificate`: renewing a
  station certificate through OCPP (A02/A03), with fallback to the old one.
  `Event::{CertificateRenewed, RenewalDiscarded}`.
- `ClientTlsBuilder::{root_pem, client_certificate_pem}` and `ServerTls::builder`.
- `StationBuilder::connect_timeout` (30 s), and `max_connections` (1000) and `connect_timeout`
  (20 s) on the Local Controller.
- `Handle::wait_connected`: the negotiated version, before the `BootNotification`.
- `SessionId` on `SessionEvent::{Opened, Closed, Superseded}`.
- `Handler` for `Arc<H>`.
- The OCA errata of 2026-11: `R04.FR.57` for voltage trip curves, and stacked `TxProfile`s have to
  offer the same schedules (K15.FR.25).
- `SetRefusal`, `ClearCriteria` and `ActiveTransaction` for `ProfileStore`.
- `WarningKind::UnattributableReading`, `V2xError::FieldDropped`, `IdTokenInfo::evse_ids`, and the
  missing `AuthorizationStatus` values.

### Changed

All of these are breaking.

- `events()` returns `Events<T>`: `recv` gives `Option<T>`, and a subscriber that falls behind
  keeps receiving. Write `while let Some(event)` for `while let Ok(event)`.
- `ServerTls::with_client_auth` and `with_optional_client_auth` are now
  `ServerTls::builder().client_roots(…)` and `.allow_missing_client_certificate()`;
  `ClientTlsBuilder::root_der` is `root_pem`.
- `LocalControllerBuilder::upstream` takes a scheme, host and port. The path is the station's own
  (Part 4 §6.2).
- `CsmsHandle::{session, sessions, len, is_empty}` are no longer `async`, and
  `CsmsHandle::shutdown` makes `Csms::serve` return.
- Offline, a call that may not be queued fails with `CallFailure::Disconnected` at once.
  `BootNotification` waits for the connection.
- Dropping a call's future withdraws the call, unless it is a transaction message.
- A call queued for one OCPP version is not sent over another: `QueuedCall::version`,
  `ProtocolViolation::HeldForOtherVersion`, `CallFailure::VersionChanged`. A `MessageStore` has to
  store the version.
- `OfflinePolicy::max_queued` counts transaction messages and all others separately.
- `Engine::cancel` and `set_heartbeat_interval` take the current `Instant`;
  `has_unanswered_requests` is gone, use `awaiting_response`. `Handler::on_event` is gone, use
  `events`. `CallFailure::UnreadableAnswer`, and `TransportError::{Handshake, Timeout}`, are new.
- `DecodeOptions::max_repairs` is gone; the bound is fixed.
- `DateTime` has millisecond resolution and accepts only the RFC 3339 form.
- `Decimal` no longer implements `Div`; use `checked_div`.
- `ProfileStore::new` takes a `Version`, and `set` and `clear` apply that version's rules.
  `composite` takes an `ActiveTransaction`.
- Strict 1.6 decoding enforces `multipleOf`: a charging rate has one decimal.
- `Authorizer::decide` takes the EVSE.
- `TransactionMachine::stop` replaces `abort` and `stop_locally`.
- `TransactionStarted` and `TransactionEnded` have `offline`, `TransactionUpdated` has
  `id_token`, and `LedgerSnapshot` has no `next_seq`.
- `NetworkConfigurationPriority` is a `SequenceList`.

### Fixed

- **Engine**: the boot state follows only answers to `BootNotification`. A `CALLERROR` on a
  transaction message is retried, and a lost connection costs no attempt (E13). A `Rejected`
  station sends nothing else and refuses what the CSMS asks (B03.FR.08). Every trigger for a
  certificate allows `SignCertificate`. An unreadable answer ends its call.
- **Station**: transaction messages are stored while the station is dialling or backing off.
  `shutdown` works offline. A server that accepts and stays silent no longer holds the station for
  ever. `WebSocketPingInterval` 0 turns pings off. IPv6 literals connect.
- **CSMS**: concurrent connections of one station leave one session, and one that closes at once
  leaves none. A station can reconnect at capacity. A transient `accept` error no longer stops
  the server.
- **Local Controller**: the station's own path is used upstream, and it gets the CSMS's refusal
  instead of a dropped connection.
- **WebSocket**: the end of a connection no longer discards the close frame, or an answer before
  it. A DEFLATE stream that ends inside a session is handled. `server_max_window_bits=15` is
  accepted.
- **Decoding**: repairs reach array elements, keep every digit elsewhere, and work on decimals.
- **`FileStore`, `FileLedgerStore`**: a failed append is taken back, a damaged line is an error,
  and a second process that opens the journal ends the first one's writes (on Windows it is refused).
- **Ledger and metering**: transaction energy comes from outlet registers only, phases are summed
  only when all are readable, and `Updated` readings stand in for missing start and stop values.
- **Smart charging**: 2.x replaces by id and refuses duplicates, and W to A never rounds above the
  limit. `PriorityCharging` applies only once activated.
- **Authorization**: a token is checked against the EVSE it is valid for, and a duplicate in a
  list update fails the update.
- **Telemetry**: reads the `Celcius` of the 1.6 schemas.
- **`ocpp csms`** answers `BootNotification` and `Heartbeat`, and **`ocpp station`** boots on 1.6.

## [0.13.0] — 2026-12-18

### Security

- `csms::ledger`: one `TransactionEvent` with a `seqNo` near `i32::MAX` made `Ledger::ingest`
  enumerate every lower number, which cost minutes of CPU and up to 8 GB per event, and the
  same again at every `DurableLedger` restart. Gaps are now computed from the events received,
  so the cost no longer depends on the `seqNo` value. Reported by emob.

### Changed

- **Breaking:** `Ingested::AppliedWithGap { missing }`, `Record::missing()` and
  `Ledger::incomplete()` report gaps as `Vec<RangeInclusive<i32>>` (`[4..=6]`), not as single
  `seqNo`s.
- `DurableLedger` replays its journal without recomputing verdicts.
- Fuzzing fails an input that runs longer than 10 s.

### Added

- `testkit::properties::ledger`, which the `generated` fuzz target runs: generated
  `TransactionEvent`s must get consistent gap verdicts.

## [0.12.0] — 2026-12-18

A seeded message generator for testing and fuzzing, fuzzing of all three versions in CI, and a
TLS fix.

### Fixed

- TLS 1.3 now really offers `X25519MLKEM768` first, as 0.10.0 promised. With `rustls` before
  0.23.48 it came last. The crate now sets the order itself and requires `rustls` 0.23.48 or
  later. Run `cargo update -p rustls` if your lockfile pins an older one.

### Added

- `testkit::Gen`: a seeded, schema-valid request or response for every action of 1.6, 2.0.1
  and 2.1, biased towards boundaries. `Generate` does the same for typed messages.
- `Gen::hostile_request` / `hostile_response` / `mutate`: one field-aware mutation, where it
  landed, and the `Verdict` (and `CALLERROR` code) of the strict decoder. `testkit::verdict`
  judges any payload.
- `testkit::properties`: the fuzz targets' properties as plain functions.
- `ocpp generate`: the generator as JSON lines, with `--hostile`. The `cli` feature now
  enables `testkit`.
- Fuzz target `generated`, and a field-aware custom mutator for `payload`.
- CI runs every fuzz target for 60 s per push; `scripts/fuzz.sh` does the same locally.
- `SECURITY.md`: vulnerability reporting and the threat model.

### Changed

- The `payload` and `engine` fuzz targets cover 1.6, 2.0.1 and 2.1. Their first input byte now
  selects the version; old corpora need re-seeding.
- `DecodeOptions::strict()` docs: it drops undefined members instead of refusing them;
  `pedantic()` refuses them.

## [0.11.0] — 2026-12-16

The CSMS and the Local Controller refuse every upgrade that RFC 6455 and RFC 9112 refuse, and
say which rule it broke. A short frame is answered with its own id.
([#20](https://github.com/hupe1980/ocpp-kit/issues/20))

### Fixed

- A CALL without a payload (`[2, "id-1", "Heartbeat"]`), or any frame short of elements whose
  `MessageId` is readable, is answered with that id instead of `"-1"`. The caller correlates
  the CALLERROR (CALLRESULTERROR on 2.1) and no longer waits for its timeout.
- The server refuses an upgrade below HTTP/1.1 and a `Sec-WebSocket-Key` that is absent,
  repeated or not base64 of 16 bytes with 400 (RFC 6455 §4.2.1). It also refuses an absent or
  repeated `Host`, and header lines with whitespace before the colon, folded lines and lines
  without a colon (RFC 9112 §3.2, §5.1, §5.2: the request-smuggling forms). A method other than
  `GET` gets 405 with `Allow: GET` instead of a dropped socket.
- The Local Controller had no handshake timeout and no bound on pending handshakes, so a
  connection that sent nothing held a task for ever. It now applies the CSMS's rules and
  answers.

### Added

- `UpgradeDefect`: the rule an upgrade broke, with `status()` and `reason()`. It contains no
  request bytes.
- `LocalControllerBuilder::handshake_timeout` (default 15 s) and `max_pending_handshakes`
  (default 512).
- Fuzz target `handshake`.

### Changed

- **Breaking:** `Refusal::BadUpgrade { status }` is now `Refusal::BadUpgrade(UpgradeDefect)`.
  Match `BadUpgrade(defect)` and read `defect.status()`. Upgrades that used to end in
  `Refusal::Failed` (a non-GET method) are now `BadUpgrade(MethodNotAllowed)`.
- **Breaking:** `FrameError::WrongArity` has a new field, `id: Option<MessageId>`. Patterns
  that list every field add `id` or `..`.

## [0.10.0] — 2026-12-15

### Changed

- The `rustls` feature uses the `aws-lc-rs` crypto provider instead of `ring`, which rustls
  0.23.48 deprecates. TLS 1.3 now prefers the post-quantum hybrid `X25519MLKEM768`. Building
  with `rustls` needs a C compiler. The API is unchanged.

## [0.9.1] — 2026-12-15

### Security

- Requires `serde_json` 1.0.157 or later, which fixes RUSTSEC-2026-0649, RUSTSEC-2026-0650
  (stack overflow on untrusted input) and RUSTSEC-2026-0659. Run `cargo update -p serde_json`.

### Fixed

- A station fails the WebSocket handshake when the CSMS accepts an extension it did not offer,
  including one listed after `permessage-deflate` or on a second header line (RFC 6455 §4.1).
  ([#14](https://github.com/hupe1980/ocpp-kit/issues/14))
- 2.0.1 and 2.1 DataTransfer: `"data": null` decodes to `Some(Value::Null)` and is sent on as
  `null` instead of being dropped. ([#16](https://github.com/hupe1980/ocpp-kit/issues/16))

### Documentation

- The security guide states that the `TLS_RSA_*` suites of A00.FR.318 cannot be negotiated, and
  what to use instead. ([#12](https://github.com/hupe1980/ocpp-kit/issues/12))

## [0.9.0] — 2026-11-28

### Changed

- **Breaking:** `DateTime` now uses Jiff 1 internally. Its public Jiff accessors
  and `From` conversions have been removed. Replace `DateTime::from_timestamp(ts)` with
  `DateTime::from_unix_nanos(ts.as_nanosecond())`, which returns `Option<DateTime>`.
  Replace `dt.timestamp()` with `jiff::Timestamp::from_nanosecond(dt.as_unix_nanos())`
  when a Jiff timestamp is needed.

## [0.8.0] — 2026-11-21

A station that cannot connect says why, a CSMS pins each station's version, and passwords are
provisioned the way each version needs them. `ocpp` installs from Homebrew.

### Added

- `Handle::closed()` / `Handle::ended()`: why a session ended — `Ended::Disconnected(reason)`,
  `ConnectFailed(Arc<TransportError>)` or `Stopped`. Every clone gets the cause, however late it
  asks; the CSMS's per-station `Handle` has it too.
- `Event::ConnectFailed { attempt, configuration_slot, error }` for every failed attempt, before
  `Reconnecting`.
- `Admission::version(v)`: the authenticator pins the version a station must use. Not offered or
  not served → refused like a version mismatch (Part 4 §3.2; 2.1 §3.3).
- `Refusal`: every refused connection is one `SessionEvent::Refused` with a typed reason and
  `status()`, including handshakes that time out or fail TLS. The peer sees nothing new.
- `BasicAuthPassword::generate(version)` and `configuration_value(version)` — the
  `AuthorizationKey` hex or `BasicAuthPassword` text to send the station, as a redacted, zeroized
  `ConfigurationValue`. A 1.6 key from a passphrase: `raw(passphrase).configuration_value(V1_6)`.
- `ocpp_kit::credentials` (always compiled): `check_password`, `authorization_key_octets`,
  `PASSWORD_STRING_CHARSET`.
- `Decimal::trunc_to(scale)`.
- `MockStation::builder(identity)` with `versions(..)` and `answer(..)`; `MockCsmsBuilder` and
  `MockStationBuilder` are exported.
- `brew install hupe1980/tap/ocpp-kit`; release binaries for macOS (arm64) and Linux
  (x86_64, arm64) with `checksums.txt`.

### Changed

- **Breaking:** the binary `ocpp-cli` is `ocpp`.
- **Breaking:** `Handle::wait_ready()` returns `Result<(), Ended>`: `assert!(h.wait_ready().await)`
  → `h.wait_ready().await?`.
- **Breaking:** `Station::run()` returns `Result<Ended, TransportError>`; a refused connection with
  reconnect off is `Ok(Ended::ConnectFailed(_))`.
- **Breaking:** `AuthOutcome::Accept(SessionContext::new(x))` → `Admission::new().context(x).into()`.
- **Breaking:** `SessionEvent::Refused { status, .. }` → `Refused { reason, .. }`, `reason.status()`.
- **Breaking:** a 2.x password outside `passwordString` (`a-z A-Z 0-9 * - _ = : + | @ .`) is refused
  with `CredentialError::Character(c)`.
- **Breaking:** a station URL carrying `user:password@` is refused at build; use
  `NetworkProfile::password`. `TransportError::Url` never prints userinfo.
- **Breaking:** the station blocks reject an `AuthorizationKey` that is not 16–20 octets of hex and
  a `BasicAuthPassword` that is not a `passwordString` within `maxLimit` (declared 40), keeping the
  old credential; `DeviceModel` enforces `maxLimit` as the length of string and list variables.
- **Breaking:** `MockStation::connect_with(url, id, answer)` →
  `MockStation::builder(id).answer(answer).connect(url)`; a mock station does not reconnect.
- **Breaking:** the 1.6 `Wallbox` reports `meterStart`, `meterStop` and sampled energy registers
  as whole Wh, truncated, so a sample and a stop at the same instant agree.

### Removed

- The scheduled fuzz workflow. CI still builds every fuzz target; running them is local.

### Fixed

- With `supersede_existing(false)` a duplicate connection was dropped without a close frame or an
  event; it is closed with 1008 and reported as `Refusal::Duplicate`.
- Citations: the no-subprotocol rule and the 404 are Part 4 §3.2 (2.1: §3.3); the 401 is HTTP Basic.

## [0.7.0] — 2026-11-21

A vehicle to test a controller against, the 2.1 DER controls a station reports, and EV needs on
2.0.1 as well as 2.1.

### Added

- `smart_charging::der` (2.1): `DerReport` collects a `GetDERControl` answer into `DerControls`;
  `effective_at(t)` applies the §2.9 precedence, `limiting_at(t)` names the controls that can lower
  or stop active power; `DerAlarmState` tracks the one alarm (R05); `der::check` refuses a
  `SetDERControlRequest` that breaks R04.FR.13/15/17/50–56.
- `smart_charging::EvNeeds`: `NotifyEVChargingNeeds` from 2.0.1 and 2.1 — AC, DC and V2X — with
  phases from the transfer mode and `max_charge_power(Supply)`.
- `testkit::Ev`: a vehicle on virtual time — reaction delay, minimum current, phase switching,
  target, taper, bidirectional discharge to a floor — with exact energy integration.
- `testkit::Wallbox`: one simulated EVSE for 1.6, 2.0.1 and 2.1 that applies `SetChargingProfile`,
  `ClearChargingProfile` and `UpdateDynamicSchedule` and reports what a station sends.
- `MockStation::connect_with(url, identity, answer)`; the mocks answer `StartTransaction`,
  `StopTransaction`, `NotifyEVChargingNeeds` and the DER notifications.
- `decode::from_str::<T>(text)`: a strictly decoded, validated payload from JSON text.

### Changed

- **Breaking:** `smart_charging::v2x::EvV2x` is `smart_charging::EvNeeds`:
  `EvV2x::from_v2_1` → `EvNeeds::from_v2_1`, `target_energy` → `energy`.
- The `tracing` feature enables `tokio`: only the transport traces.

## [0.6.0] — 2026-11-20

The CSMS edge, per-phase telemetry, and smart charging from plan to wire, including 2.1
bidirectional charging.

### Added

- `ServerTls::with_optional_client_auth`: profiles 2 and 3 on one listener. A presented certificate
  is still verified; the authenticator enforces A00.FR.002 against `Auth::profile`.
- `CsmsBuilder::message_rate(RateLimit)` (`EngineConfig::with_inbound_rate`): over the rate a `CALL`
  is answered `SecurityError` before the handler; `SessionEvent::RateLimited` once per episode.
- `CsmsBuilder::idle_timeout`: closes a session without OCPP traffic (G02.FR.04).
- `DisconnectReason` on `Event::Disconnected` and `SessionEvent::Closed`.
- `csms::telemetry` and `DomainEvent::measurements()`: every sampled value, normalized, with
  `per_phase(measurand)` → lines, neutral, `Total::Reported`/`Summed`, `phases_in_use`.
- `smart_charging::ChargingPlan::to_profile`: per-slot ceilings into one `TxProfile` within
  `StationLimits`, never above the plan.
- `Profile::to_v1_6`/`to_v2_0_1`/`to_v2_1`, `set_request_*`, `from_v1_6`/`from_v2_0_1`/`from_v2_1`
  with `ConversionError`.
- `smart_charging::v2x` (2.1): `Operation` per V2X mode, `V2xPlan`, `DynamicSetpoint` (mandatory
  fallback), `EvV2x` from `NotifyEVChargingNeeds`.

### Changed

- **Breaking:** `station::smart_charging` is now `smart_charging`, without the `station` feature.
- **Breaking:** `DomainEvent::MeterValues::samples` is replaced by `measurements`
  (`measurements.len()`); transaction events gain `measurements`.
- **Breaking:** `SessionEvent::Closed::reason` and `Event::Disconnected::reason` are a
  `DisconnectReason`; `Event::Disconnected::peer_close` is `DisconnectReason::PeerClosed(frame)`.
- **Breaking:** `ServerTls::from_config(config)` takes no `mutual` flag; `is_mutual` is removed.
- Unreadable values of every measurand raise warnings; a `Warning`'s `Display` escapes control
  characters.
- Crate `homepage` points at the documentation site.

## [0.5.0] — 2026-11-08

Behaviour now follows OCPP 2.0.1 Edition 4, 2.1 Edition 2 (errata 2026-09 included) and the
1.6 Security Whitepaper Edition 4. No schema changed; these are the requirement changes that
touch what the crate implements.

### Changed

- **Breaking:** 2.0.1 ignores an unknown message type, as 1.6J and 2.1 do (2.0.1 errata
  2026-02: Part 4 §4.4 removed, `MessageTypeNotSupported` deprecated).
  `FrameError::is_ignorable()` takes no version: drop the argument.
- **Breaking:** `smart_charging::Supply` has no `phases`; a period without `numberPhases`
  converts as three phases (K01.FR.49). Build it with `Supply::new(voltage)`; a single-phase
  site sends `numberPhases = 1`.
- **Breaking:** `BasicAuthPassword::hex` (1.6 `AuthorizationKey`) requires 16–20 bytes
  (Whitepaper A00.FR.205), failing with `CredentialError::KeyLength`.
- **Breaking:** `ClientTls` refuses a CSMS certificate with a wildcard name, as 2.x
  `AllowCSMSTLSWildcards` / 1.6 `AllowCentralSystemTLSWildcards` require by default. Opt in
  with `ClientTls::builder().allow_wildcard_server_certificates()`.
- **Breaking:** local authorization keys tokens by value **and** type (C01.FR.25):
  `IdToken::new(value, kind)`, or `IdToken::tag(value)` for 1.6. `LocalAuthorizationList::update`,
  `get`, `AuthorizationCache::remember`/`get` and `Authorizer::decide`/`remember` take it;
  the cache calls take `now`.
- **Breaking:** the 1.6 `SecurityProfile` key refuses being lowered or re-set, except 3 → 2
  while the new `AllowSecurityProfileDowngrade` key is `true`, and refuses 1 or 2 without an
  `AuthorizationKey` (Whitepaper A05).
- The authorization cache never stores a `Central` token (C05.FR.02) and, with
  `with_lifetime(AuthCacheLifeTime)`, drops an entry without its own expiry that long after its
  last update (C10.FR.08/10).
- `DataSigned` in `TxStopPoint` no longer ends a transaction (its stop requirement removed).
- The composite schedule reports the lowest `numberPhases` of the applicable periods
  (K01.FR.140).
- A network profile without its own password uses the station's `.password()` (B09.FR.16)
  instead of failing `build()`.
- `src/standard` catalogues regenerated from Appendices v2.1: new variables and reason codes;
  `DisplayMessageCtrlr.PersonalMessageSize` is gone.

### Added

- `NetworkProfile::identity`: a slot connects under its own identity — path and Basic-auth
  user (B09.FR.18).
- `standard::security_events_1_6`: the 1.6 Security Whitepaper's 21 events with their own
  criticality, generated from edition 4 §8.
- `Engine::require_boot`: re-opens the boot gate. The Tokio station calls it after
  connecting over a different configuration slot (B10.FR.10).
- `AuthorizationPolicy::local_list_supports_expiry` (`LocalAuthListCtrlr.SupportsExpiryDateTime`,
  C13/C14); the default `true` keeps honouring list expiry.
- `TransactionMachine::stop_locally`: an EV driver's stop at the station, `Local` /
  `StopAuthorized` (E07.FR.05).
- `Purpose::settable_by_csms`: `ChargingStationExternalConstraints` and `LocalGeneration`
  are refused from a CSMS (K01.FR.62/64).
- `DeviceModel::report_matching` and `ComponentKey::matches`: `GetReport` honours component
  instance, EVSE and connector (B08.FR.22–25).
- `Engine::adopt_pending` queues what another process added to the engine's store since it
  was built — in sequence order, never twice, within `max_queued`. `StationBuilder::store_poll`
  does it on connect and every interval. `examples/sqlite_store.rs` asserts live delivery.

## [0.4.0] — 2026-11-07

A hard cut. Breaking changes are marked **Breaking** with what to do.

### Fixed

- `NotifyWebPaymentStarted` is sent by the CSMS (2.1 C25.FR.21/27), so both roles can exchange
  it ([#1]). **Breaking:** it moved from `CsRequest` to `CsmsRequest`.
- 2.x functional blocks: `Heartbeat` is G, `NotifySettlement`, `VatNumberValidation` and
  `NotifyWebPaymentStarted` are C.
- An `integer` accepts `20000.0` wherever its schema is draft-06 — all of 2.0.1 and 2.1, and the
  1.6 security extensions ([#2]). Real fractions are still a `TypeConstraintViolation`; 1.6 core
  (draft-04) accepts it only with `DecodeOptions::whole_floats` (on in `lenient()`).
- The vendored schemas are the OCA's own files, byte for byte. **Breaking:** 1.6
  `UnitOfMeasure` has no `Hertz` (1.6 defines no frequency unit), and 2.0.1
  `Get15118EVCertificateResponse.exiResponse` is bounded at 5600, as Part 2 says.

### Added

- Leniency is reported: `decode_payload_reporting` returns `Decoded { value, repairs }`, each
  `Repair` with a JSON pointer and a `RepairKind`. Free for conforming payloads.
- `Ctx::decode::<v2_1::CsRequest>(&request)?` — decode with the peer's options in one line and
  publish repairs as `Event::Repaired`. Responses from `Handle::call` report the same way.
- Fleet-wide `SessionEvent::Violation` and `SessionEvent::Repaired`, tagged with the station.
- `Event::Connected::compressed`, `SessionEvent::Opened::compressed`, and
  `Event::Disconnected::peer_close` (the peer's close frame).
- Security profile 0 (`SecurityProfile::Unsecured`) for OCPP 1.6 without the Security
  Whitepaper; refused for any 2.x version (A00.FR.202). A CSMS reports such a connection as
  profile 0, not 1.
- `csms::ledger_store`: `DurableLedger` over a `LedgerStore` (`MemLedgerStore`,
  `FileLedgerStore`) — retries after a CSMS restart are still `Duplicate`s.
- `DecodeOptions::with_*` setters for every knob.
- `examples/sqlite_store.rs`: a `MessageStore` two processes share safely.
- Tooling: `cargo xtask schemas-check` (vendored schemas match `schemas/SHA256SUMS`),
  `cargo xtask requirements` and a `coverage` that fails on a requirement id Part 2 does not
  define, `cargo xtask footprint` (recorded on each release), cited schema patches that fail once
  the schema is fixed, a committed fuzz corpus with regression replay, a scheduled fuzz job, and
  synthesised field-quirk captures. `cargo xtask appendix` reads `OCPP_APPENDIX`.

### Security

- Updated `rustls` 0.23.46, `rustls-webpki` 0.103.16, `webpki-roots` 1.0.11, `tokio` 1.54.1,
  `crypto-bigint` 0.7.10 and `ctutils` 0.4.8 for RUSTSEC-2026-0346, -0347, -0348, -0349, -0381,
  -0382, -0385, -0386 and -0387.

### Changed

- **Breaking:** MSRV 1.87 (was 1.85): every fixed `crypto-bigint` and `ctutils` release needs it.
- **Breaking:** `Record::energy_wh() -> Option<Decimal>` is now
  `Record::energy() -> Option<RegisterDelta>`, which carries the signed records and spells its
  number `unverified_wh()`. Migrate: `record.energy().map(|e| e.unverified_wh())`.
- **Breaking:** `Event::Connected`/`Disconnected` and `SessionEvent::Opened` gained fields; match
  with `..`.

[#1]: https://github.com/hupe1980/ocpp-kit/issues/1
[#2]: https://github.com/hupe1980/ocpp-kit/issues/2

## [0.3.0] — 2026-09-15

### Added

**`cargo xtask schema-diff`** derives how much OCPP 2.0.1 and 2.1 actually differ from the
vendored schemas — 95 of the 128 files they share by name, across 58 actions — and `--check`
fails the build when that moves. The comparison is structural: 2.1 re-indented every file and
added an `$id`, so a textual diff reports 128 of 128 and means nothing.

**`SignedMeterValue::record`** returns the signed record together with the `RecordEncoding` the
station used. 2.0.1 Part 2 §2.46 specifies Base64 and many stations send the record in plain;
both were already read, but which one arrived was discarded. `decoded` is now shorthand for
`record().bytes`, so the two cannot disagree.

**`cargo xtask coverage --profile all`** reports every certification profile at once.

### Changed

**Every action of every certification profile is driven by a scenario test.** `tests/scenarios.rs`
runs each of the 76 actions OCPP 2.0.1 Part 5 names — across all eight profiles — as a real
exchange over loopback TCP, asserting the typed response on both sides. Previously 13 of the 34
Core actions were driven and the rest were covered only by the schema round trips, which say
nothing about dispatch.

**Every verdict type is `#[must_use]`.** `Ingested`, `Decision`, `SetStatus`,
`ConfigurationStatus`, `UpdateStatus` and `RelayDecision` are answers a caller has to act on, and
discarding one compiled silently at any lint level. `Ingested` is the one that costs money:
OCPP requires a station to retry, so a lost answer to `StopTransaction` brings the message back,
and a CSMS that ignores `Duplicate` settles a second record out of it. The attribute is on the
enums, so it covers every method returning one. `Ingested` also now documents which way to fall
for an unrecognised variant, since it is `#[non_exhaustive]`.

**`cargo xtask coverage --profile` no longer counts a comment.** It stripped nothing and matched
the action name anywhere in the test sources, so a sentence in a doc comment counted as
coverage. It now requires evidence that a test drives the action — a typed payload or the action
name on the wire — and prints which.

### Security

**`rustls` 0.23.45 and `wnaf` 0.14.1** in `Cargo.lock`. RUSTSEC-2026-0285: rustls accepted TLS
1.3 handshake messages sent at the wrong encryption level when they followed a key-changing
message in the same record, against RFC 8446 §5.1. The transcript stays authenticated, so it is
not a handshake-forgery bug, but a peer could send in plaintext what should have been encrypted.
`wnaf` 0.14.0 was yanked. Neither affects a consumer resolving its own dependencies — the
`tokio-rustls = "0.26"` requirement already admits the fix — but it affects
`cargo install --locked` and anyone building from this lock file.

### Fixed

**`FileStore` assumed a single writer.** Two processes on one journal silently interleaved
records into a queue neither of them had, on messages a station is obliged to deliver exactly
once. A single writer's sequence numbers only move forward, so a duplicate on replay is proof of
a second writer: `open` refuses the file and names the cause. Deliberately not a lock file — a
stale lock would refuse to start a station that had just lost power, which is when its queue
most needs replaying.

**`cargo xtask schema-report`** printed direction counts that did not sum to the action total,
because `DataTransfer` is originated by either peer and was counted under both. The overlap is
named.

## [0.2.0] — 2026-09-01

A hard cut, driven by what a CSMS billing under German calibration law could not get out of
`0.1.0`: an exact number type, and the signed meter record itself.

### Changed

**Every OCPP `number` is an exact decimal.** `types::Decimal` is a signed mantissa and a
decimal scale, not an `f64`. The scale the station sent survives end to end — a meter's
`2935.600` decodes, compares, prints and re-encodes as `2935.600` — the subtraction OCPP
*defines* a session's energy as is exact, and unit conversion (`kWh`, and the 2.x
`unitOfMeasure.multiplier`) moves the decimal point rather than multiplying by `1000.0`.
Literals are `decimal!(32.5)`, parsed at compile time. There is no `From<f64>`; the conversions
are named `Decimal::to_f64_lossy` and `Decimal::from_f64_lossy`.

The same change reaches the composite-schedule calculation (limits, `Supply::voltage`, the
ampere/watt conversion), the device model's numeric limits, and the ledger's meter registers.
`engine::Backoff::delay` takes an integer `engine::Jitter`. `cargo xtask no-floats` fails the
build if an `f32` or `f64` reaches any public signature, and CI runs it.

**The version-agnostic funnel carries what a CDR needs.** The transaction events gained
`signed`, `charging_state`, `evse_id` and `connector_id`; `Record` gained `signed`, `evse_id`
and `connector_id`, and `signed_with_context` to tell a begin record from an end one. 1.6 has
connectors and no EVSEs and says so everywhere, rather than reporting a connector number as an
EVSE id in `MeterValues`.

**`AuthOutcome::Accept` carries a `SessionContext`** — whatever an `Authenticator` resolved
about a station while deciding to admit it rides the session, and is read back by
`Ctx::session` and `Handle::session`. A CSMS keeps no second map keyed on `Identity`, and does
not have to decide what to do when that map misses for a station it definitely admitted.
`AuthOutcome::accept()` is the short spelling for storing nothing.

**`base64` is no longer optional.** Reading a public-key envelope is protocol knowledge, not an
opt-in extra.

### Added

**`cargo xtask schema-diff`** derives how much OCPP 2.0.1 and 2.1 actually differ from the
vendored schemas — 95 of the 128 files they share by name, across 58 actions — and `--check`
fails the build when that moves. The comparison is structural: 2.1 re-indented every file and
added an `$id`, so a textual diff reports 128 of 128 and means nothing.

**`cargo xtask coverage --profile all`** reports every certification profile in one line each.

**`metering` — signed meter values**, the record a customer may actually be billed for. Under
`MessEG` §33 a billable value is one the customer can check, which is the data set the meter
signed — not the protocol's own number, and often not the same quantity: in the OCA's example
message a 1.6 `meterStop` is the meter's *lifetime* register while the signed record beside it
reports the session.

* 1.6 has no `signedMeterValue` field. The OCA application note (§3.2.1) reuses 2.x's
  `SignedMeterValueType` by serializing the whole object into the `value` **string** of a
  `SampledValue` whose `format` is `SignedData` — a string holding JSON holding Base64 holding
  the record. `v1_6::SampledValue::signed_meter_value` reads it, and `SampledValue::signed`
  writes it, setting the `format` a station writing the shape by hand forgets.
* `SignedMeterValueType.publicKey` is not key bytes. §3.2.2 specifies Base64 over an
  `oca:<encoding>:<content-type>:<printed key>` envelope, where the last part is the key as
  printed on the meter so a customer can compare it with the label; the same document's example
  message sends Base64 over plain hexadecimal with no envelope. `metering::decode_public_key`
  reads both and reports which arrived, keeping the printed form. It is a claim, not a binding:
  OCMF wants the key out of band.
* `SignedMeterValue::decoded` / `decoded_str` return the record whether the station sent it
  Base64 — as 2.0.1 Part 2 §2.46 specifies — or put the `OCMF|` text in plain, which many do.
  The two cannot collide, because `|` is not in the Base64 alphabet.
* Every record reaches the funnel untouched, and converts back with `TryFrom` for the 2.x
  types, failing with the member the target version requires: 2.0.1 makes all four mandatory,
  2.1 only the record and its encoding.

**`Observed::warnings`** reports what a message said that the version-neutral view could not
carry, where the drop would otherwise be silent and about a value that decides money: an
unreadable 1.6 `SignedData` document, a reading that is not a number, an energy register in a
unit that is not an energy unit, one out of range. A station that *claims* to sign and does not
is otherwise indistinguishable from one that does not claim, and the difference surfaces when a
month of sessions turns out to be unbillable. No schema catches these — 1.6 types a sampled
value as a plain string, and 2.x puts no bound on the multiplier.

**`csms::events::to_ledger_event_with_id`** completes a 1.6 start event with the transaction id
the CSMS assigned in `StartTransaction.conf`. Without it the start register is lost and the
first periodic `MeterValues` silently takes its place.

**`ocpp-cli signed`** reads a `SignedMeterValueType`, or the 1.6 `SignedData` string that holds
one, and reports the record and the key as the station meant them.

**`cargo xtask no-floats`** fails the build on an `f32` or `f64` in any public signature.

**`COVERED_ACTIONS` is checked, not trusted.** A schema-driven test generates a valid request
for every action of every version — 77 station-originated ones — and asserts that each maps to
a modelled event exactly when the list says it does.

### Fixed

* A 1.6 sampled value that is not a number became an `f64::NAN` that poisoned every total it
  reached. It is skipped, and reported as a warning.
* The 2.x `unitOfMeasure.multiplier` was ignored — a factor-10ⁿ error in an invoice.
* An `Ended` transaction event took the first matching sample rather than the closing one, so
  a message carrying both a periodic and a `Transaction.End` reading billed the wrong end.
* A 1.6 `StopTransaction.transactionData` was ignored entirely, which is where every
  calibration-law-compliant 1.6 station puts its billable records.
* A 1.6 `MeterValues` naming a `transactionId` never reached the ledger, so the claim that
  `StartTransaction` / `MeterValues` / `StopTransaction` are one shape was not true.
* 1.6 deduplication did not cover a retried `MeterValues`, though the ledger documented that it
  did — two readings of the same kind bearing the same instant are one reading sent twice.
* The composite schedule compared limits with `f64::EPSILON`, which is the wrong tolerance at
  both ends of the range it has to cover. Exact decimals compare exactly.
* `cargo test` with default features did not compile: the integration tests now declare their
  `required-features`.
* `cargo xtask ci` skipped six checks from a hardcoded list — including the feature powerset,
  on a machine that had `cargo-hack`. It reads the workflow's `env:` block as well as its
  `- run:` commands, so `RUSTFLAGS: -D warnings` means the same thing locally, and decides what
  to skip by probing for the tool.

## [0.1.0] — 2026-08-30

The first functional release. `0.0.1` reserved the crate name and contained nothing.

### Added

**Typed messages (L0)** — all 39 OCPP 1.6J, 64 OCPP 2.0.1 and 91 OCPP 2.1 actions in modules
`v1_6`, `v2_0_1` and `v2_1`, generated from the official OCA JSON schemas by
`cargo xtask codegen` and committed. Constructors for required fields, `with_…` setters for
optional ones, generated `Validate` impls, open enumerations that never fail to parse, and
direction-aware dispatch unions (`CsRequest` / `CsResponse` / `CsmsRequest` / `CsmsResponse`).

The module and feature names are the protocol's own version strings with dots replaced by
underscores, so `2.0.1` is `v2_0_1` and never the ambiguous `v201`.

**OCPP-J framing (L1)** — `CALL`, `CALLRESULT`, `CALLERROR`, and the 2.1 `CALLRESULTERROR` and
`SEND`. Zero-copy two-stage parsing, version-exact error-code spellings
(`FormationViolation` and `OccurenceConstraintViolation` on 1.6), the `"-1"` message-id rule,
and the 2.0.1-versus-2.1 difference in what an unknown message type deserves. `FrameError::reply`
gives §4.2.3's answer for an unparseable frame — `CALLERROR` for a `CALL`, `CALLRESULTERROR`
for a `CALLRESULT`, nothing for a `SEND` or an error frame.

**Signed messages (feature `signed-messages`)** — Part 4 chapter 7: the `<Action>-Signed`
wrapper, the flattened JWS JSON serialization, and the `OCPPAction`, `OCPPMessageTypedId` and
`x5t#S256` protected-header fields. `Signer` and `Verifier` are traits, so a key in a secure
element never has to reach RAM; feature `jws-es256` adds a software ES256 implementation.
`verify_frame` takes a `SignaturePolicy` and has no default: a verifier can only check a
signature that is present, so accepting an unsigned frame is a downgrade, not leniency.

**Sans-I/O engine (L2)** — request/response correlation, the one-outstanding-`CALL` rule with
`SEND` exempt and a bound on how far a non-conforming peer may push it, refusal of a reused
`MessageId` (Part 4 §4.2.3), message timeouts, the linear transaction-retry schedule, a durable
offline queue behind a `MessageStore` trait — `MemStore` in memory, `FileStore` on disk — the
boot state machine on both the station and the CSMS side, heartbeats on the inactivity timer
`OCPPCommCtrlr.HeartbeatInterval` actually defines, clock samples, and graceful drain.

Time is a parameter of every entry point rather than state the engine keeps, as in
`quinn-proto` and `str0m`, so every timing rule is tested in microseconds and no deadline can
be armed against a stale clock. A `CALL` completes with `Answer::Result`, a `SEND` with
`Answer::Sent`, and `Handle::call`'s `Confirmed` bound keeps the two apart at compile time.

Outgoing `MessageId`s are version 4 UUIDs wherever an entropy source is available, because
Part 4 §4.1.4 requires uniqueness across *every* connection under one Charging Station
identity — not just within one. `CounterIds` remains for targets without entropy, and documents
that its prefix has to change on every boot.

**Transport (L3, feature `tokio`)** — `Station`, `Csms` and `LocalController`. `Handle::call`
is typed both ways; `call_with` carries `CallOptions`, which is how the answer to a
`TriggerMessage` passes the boot gate while a station is still `Pending` (B02.FR.02). Subprotocol
negotiation per Part 4 §3.1.2, reconnect back-off per §5.4, security profiles 1–3 with
`rustls` (feature `rustls`), a per-identity session router with single-active-connection
policy, and the 404 / 401 / "no common subprotocol" handshake outcomes. A00.FR.207's check
that the Basic username is the identity from the URL is enforced before the `Authenticator`
runs, and `authenticate(…)` is required — `AcceptEveryStation` exists for the case where
accepting everyone is the intent. The Local Controller implements Part 4 chapter 6: one
upstream connection per station under the station's own identity, close propagation both ways,
§5.3's ping/pong check on each of its two legs, and unchanged relaying of the OCPP-J text so
signed messages survive.

`Keepalive` carries both halves of Part 4 §5.3's liveness check — how often to ping and how
long to wait for the pong — so a connection the network dropped silently ends the session
instead of staying writable until the operating system's TCP timeout expires. The CSMS bounds
pending handshakes and per-session handler tasks as well as established sessions, so a peer
that opens sockets and says nothing cannot crowd out the fleet.

**Its own WebSocket layer, with RFC 7692 compression (feature `compression`)** — OCPP 2.1
Part 4 §3.4 Table 2 makes `permessage-deflate` *required* for a CSMS and a Local Controller,
and RFC 6455 obliges a WebSocket implementation that lacks the extension to reject the `RSV1`
bit a compressed message sets. No general-purpose Rust crate implements it, so the frame layer
is in this crate: full RFC 6455 framing and validation, both halves of the handshake, and
per-message DEFLATE with context takeover. Checked against `tokio-tungstenite` in both
directions (a dev-dependency: the reference, never the runtime), fuzzed, and verified
compressed on the wire.

**Network configuration slots** — the 2.x model of numbered slots,
`NetworkConfigurationPriority` and `NetworkProfileConnectionAttempts`, so failing over to a
second CSMS (use case B10) is a configuration change. Every slot is validated at build time,
and `NetworkConnectionProfile.messageTimeout` overrides the engine's default while its slot is
active.

**Domain building blocks (L4, features `station` and `csms`)** — the 2.x device model, the
1.6 configuration-key registry, transaction start/stop rules, local authorization list and
cache, a charging-profile store with composite-schedule calculation, an idempotent CSMS
transaction ledger with gap detection, and version-agnostic domain events.

Three of these encode rules the specification states as *lists of independent requirements*,
and each is implemented as such rather than collapsed into a compound condition:
`TxStartPoint` and `TxStopPoint` are disjunctions with transition semantics (E01.FR.01–06,
E06.FR.01–07); the composite schedule takes the leading profile *per purpose* — highest stack
level that is both valid and has a period at that instant — then the minimum across purposes,
with `LocalGeneration` added on top (§3.6); and local authorization is gated by all three of
`LocalAuthListEnabled`, `LocalAuthorizeOffline` and `LocalPreAuthorize`, with an online
station asking the CSMS even about a token its own list refuses (C10).

**`testkit` (feature `testkit`)** — the scaffolding this crate tests itself with, for
downstream `[dev-dependencies]`: `Sim`, an `Engine` plus the clock a driver would own, so a
test reads as a transcript; `Recorder`, the half that answers questions about what came out;
and `MockCsms` / `MockStation`, working peers on a loopback port. The protocol-rule tests here
are written against these, so they cannot drift into a parallel API.

**The standard catalogues (`ocpp_kit::standard`)** — the vocabulary that lives in OCPP 2.1
Part 2 — Appendices rather than in any schema: 21 security events with their criticality, 74
standardized components and 448 variables with their data types and units, and 56 standardized
reason codes. Extracted by `cargo xtask appendix` and wired into the device model through
`DeviceModel::declare_standard`.

**Decoding policy** — `DecodeOptions` with `strict()`, `pedantic()` and `lenient()` presets.
Leniency is a bounded repair loop that runs only after a strict parse has failed, so
conforming traffic costs nothing.

**`ocpp-cli` (feature `cli`)** — `actions`, `validate`, `frame`, `replay`, and mock `csms` and
`station` peers.

**Verification** — 250+ tests. 9 000+ schema round trips per run across all three versions;
the error-code mapping pinned by tests; protocol rules driven with simulated time; randomised
property tests over the engine, the ledger and the composite-schedule calculation; WebSocket
interop against an independent implementation; end-to-end tests over real sockets; four
`cargo fuzz` targets; and `thumbv7em-none-eabihf` (`no_std`) and `wasm32` builds in CI.

[0.16.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.16.0
[0.15.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.15.0
[0.14.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.14.0
[0.13.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.13.0
[0.12.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.12.0
[0.11.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.11.0
[0.10.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.10.0
[0.9.1]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.9.1
[0.9.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.9.0
[0.8.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.8.0
[0.7.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.7.0
[0.6.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.6.0
[0.5.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.5.0
[0.4.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.4.0
[0.3.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.3.0
[0.2.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.2.0
[0.1.0]: https://github.com/hupe1980/ocpp-kit/releases/tag/v0.1.0
