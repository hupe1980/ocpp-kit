+++
title = "Tokio transport"
description = "Charging station, CSMS and local controller over Tokio: subprotocol negotiation, security profiles 0-3, session tracking, failover and reconnect back-off."
weight = 50
+++

`ocpp_kit::transport` (feature `tokio`) turns the engine into three running programs. All
three drive the same [`Engine`](@/docs/engine.md); this layer only moves bytes and time.

## Charging Station

```rust,no_run
use ocpp_kit::transport::{ClientTls, SecurityProfile, Station};
use ocpp_kit::engine::Backoff;
use ocpp_kit::Version;
use std::time::Duration;

# fn build(my_handler: impl ocpp_kit::transport::Handler, store: ocpp_kit::engine::MemStore)
#     -> Result<(), Box<dyn std::error::Error>> {
let station = Station::builder()
    .identity("CS-0001")?
    .url("wss://csms.example.com/ocpp")   // the identity is appended as the last segment
    .versions([Version::V2_1, Version::V2_0_1, Version::V1_6])
    .security_profile(SecurityProfile::TlsClientCertificate)
    .tls(
        ClientTls::builder()
            .root_file("csms-root.pem")?
            .client_certificate("station-chain.pem", "station-key.pem")?
            .build()?,
    )
    .ping_interval(Some(Duration::from_secs(60)))  // WebSocketPingInterval
    .backoff(Backoff::default())                   // Part 4 §5.4
    .store(store)                                  // durable transaction queue
    .handler(my_handler)
    .build()?;

let handle = station.spawn()?;
# Ok(()) }
```

* **Negotiation follows Part 4 §3.1.2 exactly.** The client lists its subprotocols in
  preference order and the server must echo back exactly one. A handshake that completes
  *without* the header is how a CSMS says "I agree to none of these" (§3.2; §3.3 in 2.1); it is
  reported as `NegotiationError::NoSubprotocol` rather than silently assumed to be 1.6.
* **Reconnect keeps the engine.** Queue, boot state and heartbeat survive a reconnect, so a
  station does not repeat `BootNotification` on one (Part 4 §5.4). The back-off is the
  specification's own: `wait_minimum + random(random_range)`, doubled up to `repeat_times`
  and then held. The random part comes from the operating system, not the clock, which a fleet
  synchronises.
* **Every lost connection is retried.** A failed write or a peer that breaks the WebSocket
  protocol ends the *connection* and starts the back-off; it does not stop the station.
* **Basic auth is version-correct.** 1.6's `AuthorizationKey` is a hexadecimal string whose
  *decoded octets* are the password; 2.x's `BasicAuthPassword` is sent as UTF-8 and must be
  a `passwordString` of at least 16 characters (A00.FR.205). `BasicAuthPassword::for_version`
  picks the right one; an identity containing `:` (A00.FR.204), and a URL carrying
  `user:password@`, are rejected at build time — the password has its own field, and would
  otherwise be echoed into every event and error that names the URL.
* **An unanswered ping ends the session** (Part 4 §5.3), so a link the network has dropped becomes
  a reconnect instead of a hang. `Keepalive` says how often to ping and how long to wait for the
  pong.
* **Compression is offered** when the `compression` feature is on — optional for a station,
  recommended by Part 4 §3.4. See [the WebSocket layer](@/docs/websocket.md).

### Why a station could not connect

The handle keeps why the station stopped, so asking late still gets the answer; every failed
attempt is also an event, before the back-off:

```rust,no_run
use ocpp_kit::transport::{Ended, Event, Station, TransportError};

# async fn run(station: Station) -> Result<(), Box<dyn std::error::Error>> {
let handle = station.spawn()?;

let mut events = handle.events();
tokio::spawn(async move {
    while let Some(event) = events.recv().await {
        if let Event::ConnectFailed { attempt, configuration_slot, error } = event {
            // "the CSMS rejected the handshake with HTTP 401", "server did not select a
            // WebSocket subprotocol (Part 4 §3.1.2)", a TLS or I/O error …
            eprintln!("attempt {attempt} on slot {configuration_slot}: {error}");
        }
    }
});

match handle.closed().await {
    Ended::ConnectFailed(error) if matches!(*error, TransportError::Rejected { status: 401 }) => {
        // the CSMS does not accept this password
    }
    ended if ended.is_requested() => {}           // you drained it
    ended => eprintln!("station stopped: {ended}"),
}
# Ok(()) }
```

| `Ended` | When |
|---|---|
| `ConnectFailed(error)` | reconnect is off and the attempt failed; `error` is the typed `TransportError` |
| `Disconnected(reason)` | a session was open and ended (reconnect off, or a drain) — the `DisconnectReason` below |
| `Stopped` | the task was aborted or panicked |

`Handle::wait_ready` — connected and `BootNotification` accepted — fails with the same `Ended`,
and `Station::run` returns it; `run`'s `Err` is reserved for a station that could not start. The
CSMS's per-station `Handle` has `closed()` too, resolving to the reason the fleet's
`SessionEvent::Closed` carries.

### While the station is offline

| Call | Offline |
|---|---|
| transaction message | queued, and stored before `call` waits; delivered in order later, even if nobody waits |
| `BootNotification` | waits for the connection |
| anything else | fails with `CallFailure::Disconnected`; `CallOptions::queue_when_offline` makes it wait |

Dropping a call's future — a `timeout` around it, a `select!` — withdraws the call if it has not
been sent, unless it is a transaction message. `connect_timeout` (30 s) bounds each attempt, so a
server that accepts the TCP connection and says nothing costs one attempt. `Handle::shutdown`
works offline too.

A station that offers several versions learns the chosen one from
`Handle::wait_connected().await?`, before it builds its `BootNotification`: 1.6 and 2.x have
different payloads.

### Network configuration slots

A 2.x station does not have *a* CSMS URL. It has numbered configuration slots, an ordered
priority list (`OCPPCommCtrlr.NetworkConfigurationPriority`) and a per-slot attempt budget
(`NetworkProfileConnectionAttempts`). That is what makes migrating to a new CSMS — use case
B10 — a configuration change rather than a reflash.

```rust,no_run
use ocpp_kit::transport::{
    BasicAuthPassword, ClientTls, NetworkProfile, NetworkProfiles, SecurityProfile, Station,
};
use std::time::Duration;

# fn build() -> Result<(), Box<dyn std::error::Error>> {
# let password = || BasicAuthPassword::utf8("0123456789abcdef").unwrap();
let station = Station::builder()
    .identity("CS-0001")?
    .network_profiles(
        NetworkProfiles::new([
            NetworkProfile::new(0, "wss://old-csms.example.com/ocpp")
                .security_profile(SecurityProfile::TlsBasicAuth)
                .tls(ClientTls::with_root_file("old-root.pem")?)
                .password(password()),
            NetworkProfile::new(1, "wss://new-csms.example.com/ocpp")
                .security_profile(SecurityProfile::TlsBasicAuth)
                .tls(ClientTls::with_root_file("new-root.pem")?)
                .password(password())
                // Part 4 §4.1.1: overrides the default message timeout while this slot is active.
                .message_timeout(Duration::from_secs(45)),
        ])
        // Try the new CSMS first; fall back to the old one.
        .priority([1, 0])?
        .connection_attempts(3),
    )
    .build()?;
# let _ = station;
# Ok(()) }
```

Every slot is validated at build time, not when the station first fails over to it. A slot
without its own password uses the station's `.password()` (B09.FR.16), and
`NetworkProfile::identity` gives a slot its own identity — path segment and Basic-auth user —
for a CSMS that knows the station by another name (B09.FR.18). Connecting over a different
slot than last time re-opens the boot gate, so the station registers with the new CSMS
(B10.FR.10): `Event::BootState(Idle)` is the cue to send `BootNotification`. A
successful connection resets the attempt counter, so a flapping link does not walk the list,
and `Event::NetworkProfileSelected` reports the slot in use — what
`OCPPCommCtrlr.ActiveNetworkProfile` shows the CSMS. A connection with a higher security profile
[removes the slots with a lower one](@/docs/security.md#no-way-back-down).

## CSMS

```rust,no_run
use ocpp_kit::transport::{Auth, AuthOutcome, Csms, ServerTls};
use ocpp_kit::decode::DecodeOptions;
use ocpp_kit::Version;

# fn build(my_handler: impl ocpp_kit::transport::Handler) -> Result<(), Box<dyn std::error::Error>> {
let csms = Csms::builder()
    .bind("0.0.0.0:9000".parse()?)
    .versions([Version::V2_1, Version::V2_0_1, Version::V1_6])
    .tls(
        ServerTls::builder()
            .certificate("csms-chain.pem", "csms-key.pem")?
            .client_roots("station-roots.pem")?
            .build()?,
    )
    .authenticate(|auth: Auth| async move { check(&auth).await })
    // Vendor quirk profiles: forgiving with the fleet that needs it, strict with the rest.
    .decode_options_for(|identity| {
        if identity.as_str().starts_with("LEGACY-") {
            DecodeOptions::lenient()
        } else {
            DecodeOptions::strict()
        }
    })
    .max_connections(50_000)
    // 2.1 Part 4 §3.4 Table 2 makes RFC 7692 *required* for a CSMS; it is on by default.
    .compression(true)
    .handler(my_handler)
    .build()?;
# Ok(()) }
# async fn check(_: &Auth) -> AuthOutcome { AuthOutcome::accept() }
```

Authentication is `async`, so it can be a database lookup. An unknown identity is answered **404**
(Part 4 §3.2; §3.3 in 2.1) and bad credentials **401**, so an operator can tell a typo from a wrong
password. A client whose subprotocols the CSMS does not agree to gets a *successful* handshake with
no `Sec-WebSocket-Protocol` header, followed by an immediate close.

### What the authenticator resolved rides the session

The authenticator has already looked the station up. `Admission` keeps the result on the session,
so handlers need no second lookup, and pins the version the station is provisioned for:

```rust,no_run
use ocpp_kit::transport::{Admission, Auth, AuthOutcome, Ctx};
use ocpp_kit::Version;

struct ChargePoint { row_id: u64, tenant: String, version: Version }

async fn authenticate(auth: Auth) -> AuthOutcome {
    match lookup(auth.identity.as_str()).await {
        Some(point) => Admission::new().version(point.version).context(point).into(),
        None => AuthOutcome::Unknown,
    }
}

fn handle(ctx: &Ctx) {
    // Present for every request on this session, with no lookup and no `expect`.
    let point: &ChargePoint = ctx.session().unwrap();
    let _ = (&point.row_id, &point.tenant);
}
# async fn lookup(_: &str) -> Option<ChargePoint> { None }
```

`Handle::session` reads the same value, so code calling *out* to a station sees the same
resolution as code answering a call from one. `AuthOutcome::accept()` is the short spelling
for admitting a station without storing or pinning anything.

**Pinning a version.** The client lists its versions "in order of preference" (Part 4 §3.1.2);
agreeing to one is the CSMS's call (§3.2). With `Admission::version(v)` the CSMS serves exactly
`v` — a station provisioned for 2.0.1 that offers `[2.1, 2.0.1]` runs 2.0.1 — and refuses a station
that did not offer it like a version mismatch (`Refusal::VersionNotOffered`). Serve every version
you implement and pin each station: a station on a newly registered version needs no restart.

### One session per station

`CsmsHandle::call(&identity, request)` reaches any connected station from anywhere in your
application. A station that reconnects supersedes its own old session, which gets
`supersede_drain` (5 s) to finish what it is answering. The events are `Superseded` (old), `Opened`
(new), then `Closed` (old); every `Opened` gets exactly one `Closed`.

**Is the station still on the connection I sent this on?** Compare ids. A new connection has a new
`SessionId`:

```rust,no_run
use ocpp_kit::transport::CsmsHandle;
use ocpp_kit::{types::Identity, v2_1};

# async fn limit(csms: CsmsHandle, station: Identity, profile: v2_1::SetChargingProfileRequest)
# -> Result<(), Box<dyn std::error::Error>> {
let session = csms.session(&station).ok_or("offline")?;
session.call(profile).await?;

// Later: false after a reconnect, and while the station is offline.
let same = csms.session_id(&station) == session.session_id();
# let _ = same;
# Ok(()) }
```

Send through the `Handle` whose id you keep: `CsmsHandle::call` looks the station up again, and it may
have reconnected in between. In a handler, `ctx.session_id()` is the connection the request came on.
Ids count up from 0 in each process, so do not store one without a mark of the process it belongs to.

`CsmsHandle::shutdown(deadline)` drains every session, closes it and makes `Csms::serve` return.

### Bounding the station edge

`max_connections` bounds established sessions, `max_pending_handshakes` the ones still opening, and
`handshake_timeout` how long each of those may take. A station reconnecting at capacity takes
the place of its own old session. A peer that stops reading is dropped after 30 s without
progress. Per session, handler tasks are bounded
too: a peer that ignores the one-outstanding-`CALL` rule is served, but not at unlimited cost.

Those bound what is *in flight*. Two settings bound what an authenticated station does with its
session; both are off by default, because the right values depend on the fleet:

```rust,no_run
use std::time::Duration;
use ocpp_kit::engine::RateLimit;
use ocpp_kit::transport::{AcceptEveryStation, Csms};

# fn build() -> Result<(), Box<dyn std::error::Error>> {
let csms = Csms::builder()
    .bind("0.0.0.0:9000".parse()?)
    .authenticate(AcceptEveryStation)
    .message_rate(RateLimit::per_minute(120)?.with_burst(30)?)
    .idle_timeout(Duration::from_secs(900)) // 3 × a 300 s HeartbeatInterval
    .build()?;
# Ok(()) }
```

**`message_rate`** counts every `CALL`, `SEND`, malformed frame and answer to nothing — never the
answer to your own call. Over the rate, a `CALL` gets `CALLERROR` `SecurityError` before your handler
runs and everything else is dropped silently. `SessionEvent::RateLimited` fires once per episode.
Size the burst for a station's boot (a `StatusNotification` per connector at least).

**`idle_timeout`** closes a session that has received no OCPP message for that long. Any message
counts (G02.FR.04); pings do not (Part 4 §5.3). A conforming station sends a `Heartbeat` after
`HeartbeatInterval` of silence (G02.FR.02), so set it to a few of the intervals you hand out.

### Why a session ended

`SessionEvent::Closed` and `Event::Disconnected` carry a `DisconnectReason`:

| `DisconnectReason` | Cause |
|---|---|
| `Idle(timeout)` | no OCPP message within `idle_timeout` |
| `PongTimeout(timeout)` | a WebSocket ping went unanswered |
| `PeerClosed(frame)` | the peer sent a close frame |
| `Closed(reason)` | the engine closed it: drained, drain timed out, or requested |
| `CertificateRenewal` | the station reconnects with its [renewed certificate](@/docs/security.md#renewing-certificates-while-connected) |
| `Transport(error)` | the socket failed or ended without a close frame |

`Display` is one log line with the peer's text escaped. A station reconnects after every reason
except `Closed`.

### Why a connection was refused

Every connection the CSMS turns away is one `SessionEvent::Refused { identity, remote, reason }`.
The reason is for the operator; the peer sees only the HTTP status — both 401s get the identical
response, and a pin refusal the same handshake as a version mismatch.

| `Refusal` | `status()` | Cause |
|---|---|---|
| `BadUpgrade(defect)` | 400 / 405 / 426 | the request breaks an upgrade rule; see below |
| `NoIdentity` | 400 | no usable identity in the path |
| `UsernameMismatch` | 401 | Basic username ≠ the identity in the URL (A00.FR.204/207) |
| `Rejected` | 401 | the authenticator rejected the credentials |
| `Unknown` | 404 | the authenticator does not know the identity |
| `AtCapacity` | 503 | `max_connections` sessions are open; closed with 1013 if the last place went during the handshake |
| `NoCommonVersion { offered }` | 101 | none of the offered versions is served |
| `VersionNotOffered { required, offered }` | 101 | the pinned version was not offered, or is not served |
| `Duplicate` | 101 | a session for the identity is open and `supersede_existing(false)`; closed with 1008 |
| `TimedOut` | — | the handshake outlived `handshake_timeout` |
| `Failed(error)` | — | TLS or I/O failed, or the head exceeded 16 KiB |

A peer that connects and closes without sending a request — a load balancer's TCP probe — is not
reported: nothing was asked, so nothing was refused.

The CSMS and the Local Controller check every upgrade request against RFC 6455 §4.2.1 and
RFC 9112 and refuse the first rule broken. `UpgradeDefect` carries no request bytes, so it is
safe to log:

| `UpgradeDefect` | Status | Refused |
|---|---|---|
| `MalformedRequest` | 400 | a request line that is not `GET /path HTTP/x.y`; a header line with whitespace before the colon, a folded line, or no colon, or a control character |
| `MethodNotAllowed` | 405 + `Allow: GET` | any method but `GET` |
| `HttpVersion` | 400 | below HTTP/1.1 |
| `NotAnUpgrade` | 400 | no `Upgrade: websocket` or `Connection: Upgrade` |
| `UnsupportedVersion` | 426 + `Sec-WebSocket-Version: 13` | `Sec-WebSocket-Version` other than 13 |
| `InvalidKey` | 400 | `Sec-WebSocket-Key` absent, repeated, or not base64 of 16 bytes |
| `InvalidHost` | 400 | `Host` absent, empty or repeated |

The header-line rules matter behind a reverse proxy: a request that the proxy and the CSMS
would read differently is refused rather than smuggled through.

## Local Controller

Part 4 chapter 6, implemented literally.

```rust,no_run
use ocpp_kit::rpc::{CallError, Frame};
use ocpp_kit::transport::{Direction, LocalController, RelayDecision};
use ocpp_kit::types::Identity;

# fn build() -> Result<(), Box<dyn std::error::Error>> {
let controller = LocalController::builder()
    .bind("0.0.0.0:9100".parse()?)
    .upstream("wss://csms.example.com")   // the path is the station's own
    // The site controller owns smart charging; the CSMS may not address the stations directly.
    .relay(|_: &Identity, direction: Direction, frame: &Frame<'_>| {
        if direction == Direction::Southbound && frame.action() == Some("SetChargingProfile") {
            RelayDecision::Reject(CallError::not_supported("SetChargingProfile"))
        } else {
            RelayDecision::Forward
        }
    })
    .build()?;
# Ok(()) }
```

* **§6.2** — one upstream connection per attached station, under the *station's* identity and
  path, so the CSMS cannot tell the controller is there. If the CSMS refuses the station (401,
  403, 404, 503, or no common version), the station gets the same refusal; a CSMS that cannot be
  reached is a 502, one that does not answer within `connect_timeout` (20 s) a 504.
* **§6.3** — losing either leg closes the other, which is what makes the station start
  queueing its transaction messages instead of believing it is still online.
* **§6.4** — the relay never originates a `CALL` of its own: everything it emits is an answer
  quoting the id it is answering, so there is nothing to collide. A `Relay` that *does* want to
  inject calls should use `CounterIds::with_prefix` to keep its ids disjoint from the CSMS's.
* **§3.4** — compression is negotiated separately on each leg, because they are two separate
  connections and a Local Controller must support it on both.
* **§5.3** — so is the ping/pong check: without it, a dropped upstream would leave the station
  believing it is online, and so *not queueing*. Set it with `keepalive(…)`.
* The OCPP-J text is relayed unchanged, so a [signed message](@/docs/security.md#signed-messages)
  still verifies at the far end.
* The station edge is bounded like the CSMS's: `max_connections` (1000), `handshake_timeout`
  (15 s) and `max_pending_handshakes` (512), and a malformed upgrade gets the
  [same status](#why-a-connection-was-refused). Refusals are logged through `tracing`.

## Handlers

One trait, one method. Decode with the version's dispatch union and `match`.

```rust,no_run
use ocpp_kit::engine::IncomingRequest;
use ocpp_kit::rpc::CallError;
use ocpp_kit::transport::{BoxFuture, Ctx, Handler};
use ocpp_kit::v2_1;
use ocpp_kit::RawValue;

struct MyStation;

impl Handler for MyStation {
    fn on_request(
        &self,
        ctx: Ctx,
        request: IncomingRequest,
    ) -> BoxFuture<'_, Result<Box<RawValue>, CallError>> {
        Box::pin(async move {
            match ctx.decode::<v2_1::CsmsRequest>(&request)? {
                v2_1::CsmsRequest::Reset(_) => {
                    // `ctx.handle()` can call the peer back from inside a handler: reverse
                    // calls are queued by the engine, so this cannot deadlock.
                    ctx.reply(&v2_1::ResetResponse::new(v2_1::ResetStatus::Accepted))
                }
                other => Err(CallError::not_supported(other.action().as_str())),
            }
        })
    }
}
```

Returning `Err` sends a `CALLERROR` with the code your `CallError` names — and a decoding
failure converts into the *right* code automatically, because `CallError: From<DecodeError>`.
A `SEND` is dispatched to the same handler and whatever it returns is discarded (FR.07).

`ctx.decode` uses the peer's configured `DecodeOptions`, and when leniency had to forgive
something it says so: an `Event::Repaired` on the session, carrying each member's JSON pointer
and `RepairKind`. Responses that `Handle::call` decodes report the same way.

To keep a reference to a handler you install, install an `Arc` of it: `Arc<H>` is a `Handler`.

### Watching a fleet

`CsmsHandle::events()` is one stream for every station. Besides `Superseded`, `Opened`, `Closed`
and `Refused`, it carries each session's protocol violations, repairs and rate-limit
episodes, tagged with the station:

```rust,no_run
use ocpp_kit::transport::{CsmsHandle, SessionEvent};

# async fn watch(csms: CsmsHandle) {
let mut events = csms.events();
while let Some(event) = events.recv().await {
    match event {
        SessionEvent::Repaired { identity, action, repairs, .. } => {
            for repair in repairs {
                // e.g. a counter `ocpp_repairs_total{station, action, kind}`
                println!("{identity} {action} {} {}", repair.kind.as_str(), repair.pointer);
            }
        }
        SessionEvent::Violation { identity, violation } => println!("{identity}: {violation:?}"),
        SessionEvent::RateLimited { identity } => println!("{identity} is over its rate"),
        SessionEvent::Closed { identity, reason, .. } => println!("{identity} left: {reason}"),
        SessionEvent::Refused { remote, reason, .. } => println!("{remote} refused: {reason}"),
        _ => {}
    }
}
# }
```

A subscriber that falls behind loses the oldest events and keeps receiving; `Events::missed` says
how many.
