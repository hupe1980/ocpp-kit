//! The CSMS side of the transport: a WebSocket server with a per-identity session router.
//!
//! The HTTP upgrade is performed here rather than delegated, because OCPP puts requirements
//! on it that a synchronous callback cannot meet:
//! authentication is a database lookup (so it must be `async`), an unknown Charging Station
//! identity should be answered with **404** (Part 4 §3.2; §3.3 in 2.1), bad credentials with
//! **401** (HTTP Basic, Part 2 A00), and a client whose subprotocols the CSMS does not agree to
//! must get a *successful* handshake **without** a `Sec-WebSocket-Protocol` header followed by
//! an immediate close (the same section).
//!
//! Every connection the CSMS turns away is one [`SessionEvent::Refused`] with a typed
//! [`Refusal`]; what the *peer* sees does not depend on it beyond the HTTP status.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, watch};

use crate::decode::DecodeOptions;
use crate::engine::{
    BootState, CallFailure, CallOptions, CloseReason, Engine, EngineConfig, MemStore, RateLimit,
    Role,
};
use crate::message::{Confirmed, NoResponse, Request, Unconfirmed};
use crate::types::Identity;
use crate::version::{Subprotocol, Version};

use super::TransportError;
use super::connection::{
    BoxFuture, Command, DisconnectReason, Driver, Ended, Escaped, Events, Handle, Handler,
    Keepalive, SessionContext, SessionState, Shared,
};
use super::security::{Credentials, SecurityProfile};
use super::stream::MaybeTls;
use super::ws::handshake::{UpgradeDefect, read_request, write_accept, write_refusal};
use super::ws::{
    CloseCode, CloseFrame, Config as WsConfig, Role as WsRole, WebSocket, WsCodec, finish,
};

/// What a CSMS is told about a connecting Charging Station.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Auth {
    /// The identity from the URL path, already length- and character-checked.
    pub identity: Identity,
    /// What the station presented.
    ///
    /// For HTTP Basic the user name has already been checked against
    /// [`identity`](Self::identity) (A00.FR.204, A00.FR.207): a mismatch is answered 401
    /// before an [`Authenticator`] is asked anything.
    pub credentials: Credentials,
    /// Where it connected from.
    pub remote: SocketAddr,
    /// Which profile *this connection* is using, derived from what it presented: a verified
    /// client certificate is profile 3, TLS without one profile 2, plain HTTP with Basic
    /// credentials profile 1. Never the listener's configuration.
    ///
    /// On a listener built with
    /// [`ServerTlsBuilder::allow_missing_client_certificate`](super::ServerTlsBuilder::allow_missing_client_certificate),
    /// comparing this with the profile the station is provisioned for is **the
    /// authenticator's job**: A00.FR.002 makes the CSMS terminate a station that connects
    /// with a different profile, and only the CSMS's records know which one that is. See
    /// [`Authenticator`].
    pub profile: SecurityProfile,
    /// The full request path, for multi-tenant deployments.
    pub path: String,
    /// The versions the station offered, most preferred first.
    pub offered: Vec<Version>,
}

/// The verdict on a connecting Charging Station.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum AuthOutcome {
    /// Let it in — see [`Admission`] for what can come with it.
    Accept(Admission),
    /// The credentials are wrong — answered with HTTP 401.
    Reject,
    /// The identity is not provisioned — answered with HTTP 404, as Part 4 §3.2 (2.1: §3.3)
    /// suggests, so an operator can tell a typo from a bad password.
    Unknown,
}

impl AuthOutcome {
    /// Let the station in, carrying nothing, on whichever served version it prefers.
    #[must_use]
    pub const fn accept() -> Self {
        Self::Accept(Admission::new())
    }
}

impl From<Admission> for AuthOutcome {
    fn from(admission: Admission) -> Self {
        Self::Accept(admission)
    }
}

/// How a Charging Station is let in: what the authenticator resolved about it, and the
/// version it must use.
///
/// The authenticator has already looked the station up to decide; hanging the result on the
/// session ([`context`](Self::context)) spares every handler the same lookup — see
/// [`SessionContext`]. Pinning the [`version`](Self::version) makes the CSMS serve exactly
/// that one: the client lists its versions "in order of preference" (Part 4 §3.1.2), but it is
/// the CSMS that agrees or not (§3.2; 2.1 §3.3).
///
/// ```
/// use ocpp_kit::transport::{Admission, Auth, AuthOutcome};
/// use ocpp_kit::Version;
///
/// struct ChargePoint { row_id: i64, version: Version }
///
/// async fn authenticate(auth: Auth) -> AuthOutcome {
///     let point = ChargePoint { row_id: 42, version: Version::V2_0_1 }; // a lookup, really
///     // Offered [2.1, 2.0.1] → served 2.0.1. Offered [2.1] → refused like no common version.
///     Admission::new().version(point.version).context(point).into()
/// }
/// # let _ = authenticate;
/// ```
#[derive(Clone, Debug, Default)]
pub struct Admission {
    context: SessionContext,
    version: Option<Version>,
}

impl Admission {
    /// An admission carrying nothing, on whichever served version the station prefers.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            context: SessionContext::empty(),
            version: None,
        }
    }

    /// Hangs `value` on the session, for handlers to read through
    /// [`Ctx::session`](super::Ctx::session) and [`Handle::session`].
    #[must_use]
    pub fn context<T: core::any::Any + Send + Sync>(mut self, value: T) -> Self {
        self.context = SessionContext::new(value);
        self
    }

    /// Serves exactly `version`. A station that did not offer it — or a CSMS that does not
    /// serve it — is refused the way Part 4 §3.2 prescribes (handshake without a subprotocol,
    /// then close), with [`Refusal::VersionNotOffered`]; never with another version.
    #[must_use]
    pub const fn version(mut self, version: Version) -> Self {
        self.version = Some(version);
        self
    }
}

/// Decides whether a Charging Station may connect.
///
/// It runs after the TLS handshake (so a client certificate, when there is one, has already
/// been verified against the listener's roots) and after the Basic username has been checked
/// against the identity in the URL (A00.FR.204/207). What is left is the CSMS's own records:
/// is this station provisioned, are these its credentials, and — on a listener that accepts
/// profile 2 and 3 alike — is this the profile it is provisioned for (A00.FR.002).
///
/// ```
/// use ocpp_kit::transport::{Auth, AuthOutcome, BasicAuthPassword, Credentials, SecurityProfile};
///
/// struct Provisioned { profile: SecurityProfile, password: Option<BasicAuthPassword> }
///
/// fn lookup(_identity: &str) -> Option<Provisioned> {
///     Some(Provisioned { profile: SecurityProfile::TlsClientCertificate, password: None })
/// }
///
/// async fn authenticate(auth: Auth) -> AuthOutcome {
///     let Some(station) = lookup(auth.identity.as_str()) else {
///         return AuthOutcome::Unknown;
///     };
///     // A00.FR.002: one profile per station. Without this line, a leaked Basic password
///     // downgrades a profile-3 station to profile 2 on a mixed listener.
///     if auth.profile != station.profile {
///         return AuthOutcome::Reject;
///     }
///     match (&auth.credentials, &station.password) {
///         // The certificate chain was verified by TLS; bind it to this station here
///         // (A00.FR.405: its CN carries the station's serial number).
///         (Credentials::ClientCertificate { .. }, None) => AuthOutcome::accept(),
///         // Constant time, and the username was already checked against the URL.
///         (Credentials::Basic { password, .. }, Some(expected)) if expected.verify(password) => {
///             AuthOutcome::accept()
///         }
///         _ => AuthOutcome::Reject,
///     }
/// }
/// # let _ = authenticate;
/// ```
pub trait Authenticator: Send + Sync + 'static {
    /// Runs one authentication.
    fn authenticate(&self, auth: Auth) -> BoxFuture<'_, AuthOutcome>;
}

impl<F, Fut> Authenticator for F
where
    F: Fn(Auth) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = AuthOutcome> + Send + 'static,
{
    fn authenticate(&self, auth: Auth) -> BoxFuture<'_, AuthOutcome> {
        Box::pin(self(auth))
    }
}

/// An [`Authenticator`] that accepts every station, whatever it presents.
///
/// For development and tests. It has to be passed to [`CsmsBuilder::authenticate`] explicitly:
/// a CSMS that authenticates nobody should be something you chose, not something you forgot.
pub struct AcceptEveryStation;

impl Authenticator for AcceptEveryStation {
    fn authenticate(&self, _auth: Auth) -> BoxFuture<'_, AuthOutcome> {
        Box::pin(async { AuthOutcome::accept() })
    }
}

/// Something that happened to a station's session.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum SessionEvent {
    /// A station connected.
    Opened {
        /// Which station.
        identity: Identity,
        /// Which of its sessions.
        session: SessionId,
        /// The negotiated version.
        version: Version,
        /// Where it connected from.
        remote: SocketAddr,
        /// Whether RFC 7692 `permessage-deflate` was negotiated.
        compressed: bool,
    },
    /// A station's session ended. Every `Opened` gets exactly one.
    ///
    /// A superseded session closes *after* its successor opened, so compare `session` before
    /// calling the station offline.
    Closed {
        /// Which station.
        identity: Identity,
        /// Which of its sessions.
        session: SessionId,
        /// Why — [`DisconnectReason::Idle`] for the
        /// [`idle_timeout`](CsmsBuilder::idle_timeout), [`DisconnectReason::PongTimeout`] for
        /// keepalive, and so on.
        reason: DisconnectReason,
    },
    /// A station went over the [`message_rate`](CsmsBuilder::message_rate): its calls are
    /// being answered `SecurityError` and everything else it sends is dropped.
    ///
    /// Once per episode — the first refusal after a message that was admitted — so a flood
    /// cannot crowd lifecycle events out of this stream. Disconnecting or blocking the
    /// station is the CSMS's call:
    /// `handle.session(&identity).map(|s| s.shutdown(deadline))`.
    RateLimited {
        /// Which station.
        identity: Identity,
    },
    /// A station reconnected while an older session was still open. The successor's `Opened`
    /// comes next; the older session's `Closed` follows once it has
    /// [drained](CsmsBuilder::supersede_drain).
    Superseded {
        /// Which station.
        identity: Identity,
        /// The older session.
        session: SessionId,
    },
    /// A station broke a protocol rule. Never fatal by itself; the session continues.
    ///
    /// The same event as the session's own [`Event::Violation`](super::Event::Violation),
    /// lifted onto the fleet-wide stream so nothing has to subscribe per session (and miss
    /// what happened before it did).
    Violation {
        /// Which station.
        identity: Identity,
        /// What it did.
        violation: crate::engine::ProtocolViolation,
    },
    /// A station's payload decoded only because leniency forgave something — the
    /// fleet-wide copy of the session's [`Event::Repaired`](super::Event::Repaired).
    Repaired {
        /// Which station.
        identity: Identity,
        /// The action the payload belongs to.
        action: String,
        /// The `MessageId` it arrived under.
        id: crate::types::MessageId,
        /// What was forgiven, and where.
        repairs: Vec<crate::decode::Repair>,
    },
    /// A connection was turned away — exactly one event per connection, with why.
    ///
    /// A peer that closes before sending a complete request (a TCP health probe) is not
    /// reported: nothing was asked, so nothing was refused.
    Refused {
        /// The identity it claimed, when the path carried a usable one.
        identity: Option<Identity>,
        /// Where it connected from.
        remote: SocketAddr,
        /// Why; [`Refusal::status`] is the HTTP status the peer received, if any.
        reason: Refusal,
    },
}

/// Why the CSMS turned a connection away.
///
/// Local knowledge for the operator: the peer sees only the HTTP status (both kinds of `401`
/// get the identical response) and, for the `101` cases, the same handshake and close frame.
///
/// ```
/// use ocpp_kit::transport::Refusal;
/// use ocpp_kit::Version;
/// let reason = Refusal::VersionNotOffered { required: Version::V2_0_1, offered: vec![Version::V2_1] };
/// assert_eq!(reason.status(), Some(101));
/// assert_eq!(reason.to_string(), "the station must use OCPP 2.0.1 but offered [2.1]");
/// assert_eq!(Refusal::UsernameMismatch.status(), Some(401));
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Refusal {
    /// Not an acceptable WebSocket upgrade (RFC 6455 §4.2.1, RFC 9112); the defect names the
    /// rule and the status the client got.
    BadUpgrade(UpgradeDefect),
    /// The path carries no usable Charging Station identity (Part 4 §3.1.1).
    NoIdentity,
    /// The Basic username is not the identity in the URL (A00.FR.204/207).
    UsernameMismatch,
    /// The [`Authenticator`] rejected the credentials.
    Rejected,
    /// The [`Authenticator`] does not know the identity.
    Unknown,
    /// [`CsmsBuilder::max_connections`] sessions are already open.
    AtCapacity,
    /// None of the offered versions is served (Part 4 §3.2; 2.1 §3.3).
    NoCommonVersion {
        /// What the station offered, most preferred first.
        offered: Vec<Version>,
    },
    /// The authenticator pinned a version ([`Admission::version`]) that the station did not
    /// offer, or that this CSMS does not serve.
    VersionNotOffered {
        /// The pinned version.
        required: Version,
        /// What the station offered, most preferred first.
        offered: Vec<Version>,
    },
    /// A session for this identity is already open and
    /// [`supersede_existing`](CsmsBuilder::supersede_existing) is off; the newer connection was closed with
    /// 1008 "already connected".
    Duplicate,
    /// The handshake did not finish within [`CsmsBuilder::handshake_timeout`].
    TimedOut,
    /// The handshake failed: TLS, I/O, or a malformed request.
    Failed(Arc<TransportError>),
}

impl Refusal {
    /// The HTTP status the peer received: `101` for the cases the WebSocket handshake
    /// completed and was then closed, `None` when no response was sent.
    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        match self {
            Self::BadUpgrade(defect) => Some(defect.status()),
            Self::NoIdentity => Some(400),
            Self::UsernameMismatch | Self::Rejected => Some(401),
            Self::Unknown => Some(404),
            Self::AtCapacity => Some(503),
            Self::NoCommonVersion { .. } | Self::VersionNotOffered { .. } | Self::Duplicate => {
                Some(101)
            }
            Self::TimedOut | Self::Failed(_) => None,
        }
    }
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let versions = |offered: &[Version]| {
            offered
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        match self {
            Self::BadUpgrade(defect) => {
                write!(f, "bad upgrade: {defect} (HTTP {})", defect.status())
            }
            Self::NoIdentity => f.write_str("no Charging Station identity in the path"),
            Self::UsernameMismatch => {
                f.write_str("the Basic username is not the identity in the URL")
            }
            Self::Rejected => f.write_str("the authenticator rejected the credentials"),
            Self::Unknown => f.write_str("the authenticator does not know the identity"),
            Self::AtCapacity => f.write_str("the CSMS is at max_connections"),
            Self::NoCommonVersion { offered } => {
                write!(f, "no common OCPP version; offered [{}]", versions(offered))
            }
            Self::VersionNotOffered { required, offered } => write!(
                f,
                "the station must use OCPP {required} but offered [{}]",
                versions(offered)
            ),
            Self::Duplicate => f.write_str("a session for this identity is already open"),
            Self::TimedOut => f.write_str("the handshake timed out"),
            Self::Failed(error) => write!(f, "handshake failed: {}", Escaped(&error.to_string())),
        }
    }
}

/// Builds a [`Csms`].
pub struct CsmsBuilder {
    bind: Option<SocketAddr>,
    versions: Subprotocol,
    #[cfg(feature = "rustls")]
    tls: Option<super::tls::ServerTls>,
    authenticator: Option<Arc<dyn Authenticator>>,
    handler: Option<Arc<dyn Handler>>,
    decode: Arc<dyn Fn(&Identity) -> DecodeOptions + Send + Sync>,
    engine: Option<EngineConfig>,
    max_connections: usize,
    max_pending_handshakes: usize,
    handshake_timeout: Duration,
    keepalive: Keepalive,
    ws_config: WsConfig,
    #[cfg(feature = "compression")]
    compression: bool,
    supersede: bool,
    supersede_drain: Duration,
    message_rate: Option<RateLimit>,
    idle_timeout: Option<Duration>,
}

impl Default for CsmsBuilder {
    fn default() -> Self {
        Self {
            bind: None,
            versions: Subprotocol::default(),
            #[cfg(feature = "rustls")]
            tls: None,
            authenticator: None,
            handler: None,
            decode: Arc::new(|_| DecodeOptions::strict()),
            engine: None,
            max_connections: 10_000,
            max_pending_handshakes: 512,
            handshake_timeout: Duration::from_secs(15),
            keepalive: Keepalive::default(),
            ws_config: WsConfig::default(),
            // 2.1 Part 4 §3.4 Table 2: a CSMS is *required* to support permessage-deflate.
            #[cfg(feature = "compression")]
            compression: true,
            supersede: true,
            supersede_drain: Duration::from_secs(5),
            message_rate: None,
            idle_timeout: None,
        }
    }
}

impl CsmsBuilder {
    /// The address to listen on.
    #[must_use]
    pub fn bind(mut self, addr: SocketAddr) -> Self {
        self.bind = Some(addr);
        self
    }

    /// The versions this CSMS speaks, most preferred first.
    ///
    /// Negotiation follows the *client's* preference order among these (Part 4 §3.1.2).
    #[must_use]
    pub fn versions(mut self, versions: impl IntoIterator<Item = Version>) -> Self {
        self.versions = Subprotocol::new(versions);
        self
    }

    /// Serves TLS — security profile 2, profile 3 when the configuration demands a client
    /// certificate, or either per station when it accepts one optionally. See
    /// [`ServerTls`](super::ServerTls).
    #[cfg(feature = "rustls")]
    #[must_use]
    pub fn tls(mut self, tls: super::tls::ServerTls) -> Self {
        self.tls = Some(tls);
        self
    }

    /// How to authenticate connecting stations. **Required** —
    /// [`build`](Self::build) fails without it; pass [`AcceptEveryStation`] to accept
    /// everyone on purpose.
    ///
    /// HTTP Basic credentials have already been checked against the identity in the URL
    /// (A00.FR.204, A00.FR.207), so [`Auth::credentials`]'s user name and
    /// [`Auth::identity`] are the same string.
    #[must_use]
    pub fn authenticate(mut self, authenticator: impl Authenticator) -> Self {
        self.authenticator = Some(Arc::new(authenticator));
        self
    }

    /// The handler for requests stations send.
    #[must_use]
    pub fn handler(mut self, handler: impl Handler) -> Self {
        self.handler = Some(Arc::new(handler));
        self
    }

    /// Per-station decoding policy — the hook for vendor quirk profiles.
    ///
    /// The *frame* size limit is not per-station, because it applies before the identity is
    /// even known; set it with [`max_message_size_bytes`](Self::max_message_size_bytes).
    #[must_use]
    pub fn decode_options_for(
        mut self,
        pick: impl Fn(&Identity) -> DecodeOptions + Send + Sync + 'static,
    ) -> Self {
        self.decode = Arc::new(pick);
        self
    }

    /// The largest WebSocket message the server will buffer.
    ///
    /// Refused at the socket, before the payload is parsed, so a hostile peer cannot make the
    /// server allocate on demand. A compressed message is measured as it inflates, so a small
    /// frame cannot expand past the limit either.
    #[must_use]
    pub fn max_message_size_bytes(mut self, bytes: usize) -> Self {
        self.ws_config.max_message_size = bytes;
        self.ws_config.max_frame_size = bytes;
        self
    }

    /// Whether to negotiate RFC 7692 `permessage-deflate`.
    ///
    /// On by default with the `compression` feature, because 2.1 Part 4 §3.4 Table 2 makes it
    /// **required** for a CSMS. Turning it off is for debugging: a capture of uncompressed
    /// frames is a great deal easier to read.
    #[cfg(feature = "compression")]
    #[must_use]
    pub fn compression(mut self, enabled: bool) -> Self {
        self.compression = enabled;
        self
    }

    /// Overrides the engine configuration. The role and version are set per session.
    #[must_use]
    pub fn engine_config(mut self, config: EngineConfig) -> Self {
        self.engine = Some(config);
        self
    }

    /// The maximum number of simultaneous sessions.
    #[must_use]
    pub fn max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }

    /// How often to send a WebSocket ping to each station.
    ///
    /// A station that stops answering pings has its session closed after
    /// [`Keepalive::timeout`](super::Keepalive::timeout), which is what frees the identity
    /// for the station's own reconnect instead of leaving a zombie session holding it.
    #[must_use]
    pub fn ping_interval(mut self, interval: Option<Duration>) -> Self {
        self.keepalive.interval = interval;
        self
    }

    /// The full WebSocket keepalive policy: ping interval and pong deadline.
    #[must_use]
    pub fn keepalive(mut self, keepalive: Keepalive) -> Self {
        self.keepalive = keepalive;
        self
    }

    /// How many connections may be in the TLS or HTTP handshake at once.
    ///
    /// [`max_connections`](Self::max_connections) bounds *established* sessions, which is no
    /// help against a peer that opens sockets and then says nothing. This bounds the other
    /// half, and [`handshake_timeout`](Self::handshake_timeout) makes each slot turn over.
    #[must_use]
    pub fn max_pending_handshakes(mut self, max: usize) -> Self {
        self.max_pending_handshakes = max.max(1);
        self
    }

    /// How long a connection may take to get from `accept` to a finished OCPP-J handshake.
    #[must_use]
    pub fn handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// How often each station may send unprompted messages. Off by default.
    ///
    /// OCPP sets no rate, and the other bounds here limit how much is in flight, not how
    /// often: without this, an authenticated station reaches the handler — and its database
    /// — as fast as its socket allows. A call over the rate is answered `CALLERROR`
    /// `SecurityError` before the handler runs; a `SEND`, a malformed frame or an answer to
    /// nothing is dropped. Answers to the CSMS's own calls are never counted.
    /// [`SessionEvent::RateLimited`] reports each episode.
    ///
    /// Each connection starts with a full burst. Size the burst for what a station sends
    /// unprompted at boot — one `StatusNotification` per connector at least — and the rate
    /// well above the busiest conforming traffic you expect (meter values during charging),
    /// because a refused `TransactionEvent` is retried, not lost, but it is late.
    ///
    /// ```no_run
    /// # use ocpp_kit::{engine::RateLimit, transport::{Csms, AcceptEveryStation}};
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let csms = Csms::builder()
    ///     .bind("0.0.0.0:9000".parse()?)
    ///     .authenticate(AcceptEveryStation)
    ///     .message_rate(RateLimit::per_minute(120)?.with_burst(30)?)
    ///     .build()?;
    /// # Ok(()) }
    /// ```
    #[must_use]
    pub fn message_rate(mut self, rate: RateLimit) -> Self {
        self.message_rate = Some(rate);
        self
    }

    /// Closes a session that has received no OCPP message for this long. Off by default.
    ///
    /// Keepalive ends a session whose *pongs* stop; a peer that answers pings but never speaks
    /// OCPP would hold its connection slot, and its identity, for ever. Any received message
    /// counts as activity (G02.FR.04); pings and pongs do not, because they prove only the
    /// path to the next hop (Part 4 §5.3).
    ///
    /// Set it comfortably above the `HeartbeatInterval` you hand out in
    /// `BootNotificationResponse`: G02.FR.02 makes a conforming station send a `Heartbeat`
    /// after that much inactivity, so three intervals tolerate two lost ones. The session ends
    /// with [`DisconnectReason::Idle`].
    #[must_use]
    pub fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = Some(timeout);
        self
    }

    /// Whether a new connection closes an existing session for the same identity.
    ///
    /// On by default: a station that reconnects after a network partition would otherwise be
    /// locked out by its own zombie session.
    #[must_use]
    pub fn supersede_existing(mut self, supersede: bool) -> Self {
        self.supersede = supersede;
        self
    }

    /// How long a superseded session may take to drain before it is cut. Default 5 s.
    #[must_use]
    pub fn supersede_drain(mut self, deadline: Duration) -> Self {
        self.supersede_drain = deadline;
        self
    }

    /// Builds the server.
    pub fn build(self) -> Result<Csms, TransportError> {
        let bind = self
            .bind
            .ok_or_else(|| TransportError::Configuration("bind address is required".into()))?;
        let authenticator = self.authenticator.ok_or_else(|| {
            TransportError::Configuration(
                "an authenticator is required: call `authenticate(…)`, or \
                 `authenticate(AcceptEveryStation)` to accept every station on purpose"
                    .into(),
            )
        })?;
        Ok(Csms {
            bind,
            versions: self.versions,
            #[cfg(feature = "rustls")]
            tls: self.tls,
            authenticator,
            handler: self
                .handler
                .unwrap_or_else(|| Arc::new(super::connection::NotImplemented)),
            decode: self.decode,
            engine: self.engine,
            max_connections: self.max_connections,
            handshake_timeout: self.handshake_timeout,
            handshakes: Arc::new(tokio::sync::Semaphore::new(self.max_pending_handshakes)),
            keepalive: self.keepalive,
            ws_config: self.ws_config,
            #[cfg(feature = "compression")]
            compression: self.compression,
            supersede: self.supersede,
            supersede_drain: self.supersede_drain,
            message_rate: self.message_rate,
            idle_timeout: self.idle_timeout,
            router: Arc::new(Router::default()),
            events: broadcast::channel(1024).0,
        })
    }
}

/// Tells the sessions of a CSMS apart, including two of the same station.
///
/// Counted up by each [`Csms`]: a newer session compares greater, and a restart starts over, so
/// it means nothing outside the process. [`CsmsHandle::session_id`] is a station's current one,
/// [`Handle::session_id`] the one a handle belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(u64);

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Default)]
struct Router {
    /// Held only for as long as it takes to look something up, never across an `await`.
    table: Mutex<Table>,
    /// Tells [`Csms::serve`] to stop accepting.
    closing: watch::Sender<bool>,
}

#[derive(Default)]
struct Table {
    sessions: HashMap<Identity, Session>,
    next_id: u64,
}

impl Router {
    fn table(&self) -> MutexGuard<'_, Table> {
        // Nothing panics while holding it, and a map is consistent between calls anyway.
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_closing(&self) -> bool {
        *self.closing.borrow()
    }
}

struct Session {
    /// Identifies *this* session among all the ones this identity has had.
    ///
    /// Without it, a superseded session tearing down would remove the entry its successor had
    /// already installed, and the station would be connected but unreachable through
    /// [`CsmsHandle`] until it reconnected again.
    id: SessionId,
    handle: Handle,
    task: tokio::task::JoinHandle<()>,
}

/// An OCPP CSMS server.
pub struct Csms {
    bind: SocketAddr,
    versions: Subprotocol,
    #[cfg(feature = "rustls")]
    tls: Option<super::tls::ServerTls>,
    authenticator: Arc<dyn Authenticator>,
    handler: Arc<dyn Handler>,
    decode: Arc<dyn Fn(&Identity) -> DecodeOptions + Send + Sync>,
    engine: Option<EngineConfig>,
    max_connections: usize,
    handshake_timeout: Duration,
    handshakes: Arc<tokio::sync::Semaphore>,
    keepalive: Keepalive,
    ws_config: WsConfig,
    #[cfg(feature = "compression")]
    compression: bool,
    supersede: bool,
    supersede_drain: Duration,
    message_rate: Option<RateLimit>,
    idle_timeout: Option<Duration>,
    router: Arc<Router>,
    events: broadcast::Sender<SessionEvent>,
}

impl Csms {
    /// Starts building a CSMS.
    #[must_use]
    pub fn builder() -> CsmsBuilder {
        CsmsBuilder::default()
    }

    /// A handle for talking to connected stations. Clone it freely.
    #[must_use]
    pub fn handle(&self) -> CsmsHandle {
        CsmsHandle {
            router: self.router.clone(),
            events: self.events.clone(),
        }
    }

    /// Serves until [`CsmsHandle::shutdown`], or until the listener fails.
    pub async fn serve(self) -> Result<(), TransportError> {
        let listener = TcpListener::bind(self.bind).await?;
        #[cfg(feature = "tracing")]
        tracing::info!(address = ?listener.local_addr(), "CSMS listening");
        self.serve_on(listener).await
    }

    /// Serves on a listener the caller already bound — for tests, and for socket activation.
    pub async fn serve_on(self, listener: TcpListener) -> Result<(), TransportError> {
        let server = Arc::new(self);
        let mut closing = server.router.closing.subscribe();
        loop {
            let (stream, remote) = tokio::select! {
                accepted = super::stream::accept(&listener) => accepted?,
                _ = closing.wait_for(|closing| *closing) => return Ok(()),
            };
            // Admission control before the task, not inside it: a peer that opens sockets
            // faster than they can be handshaked must be made to wait on the accept queue,
            // where the kernel bounds it, rather than in a task of its own.
            let Ok(permit) = server.handshakes.clone().acquire_owned().await else {
                continue;
            };
            let server = server.clone();
            tokio::spawn(async move {
                let timeout = server.handshake_timeout;
                let events = server.events.clone();
                let outcome = tokio::time::timeout(timeout, server.accept(stream, remote)).await;
                drop(permit);
                let reason = match outcome {
                    Ok(Ok(()) | Err(TransportError::Closed)) => return,
                    Ok(Err(error)) => {
                        #[cfg(feature = "tracing")]
                        tracing::debug!(%remote, %error, "connection rejected");
                        Refusal::Failed(Arc::new(error))
                    }
                    Err(_) => {
                        #[cfg(feature = "tracing")]
                        tracing::debug!(%remote, ?timeout, "handshake timed out");
                        Refusal::TimedOut
                    }
                };
                let _ = events.send(SessionEvent::Refused {
                    identity: None,
                    remote,
                    reason,
                });
            });
        }
    }

    /// The address the server was *configured* with.
    ///
    /// Not necessarily the address it is listening on: `0.0.0.0:0` binds to an ephemeral
    /// port, and only the [`TcpListener`] knows which. Bind the listener yourself and use
    /// [`serve_on`](Self::serve_on) when the actual port matters.
    #[must_use]
    pub fn configured_addr(&self) -> SocketAddr {
        self.bind
    }

    #[allow(clippy::too_many_lines)]
    async fn accept(
        self: Arc<Self>,
        stream: TcpStream,
        remote: SocketAddr,
    ) -> Result<(), TransportError> {
        stream.set_nodelay(true)?;

        let mut socket = if cfg!(feature = "rustls") {
            #[cfg(feature = "rustls")]
            match &self.tls {
                Some(tls) => MaybeTls::ServerTls(Box::new(tls.acceptor().accept(stream).await?)),
                None => MaybeTls::Plain(stream),
            }
            #[cfg(not(feature = "rustls"))]
            MaybeTls::Plain(stream)
        } else {
            MaybeTls::Plain(stream)
        };

        let request = read_request(&mut socket).await?;
        // RFC 6455 §4.2.1 / §4.4 — answer a malformed upgrade rather than dropping the
        // socket, so an operator can see why.
        if let Some(defect) = request.upgrade_defect() {
            self.refuse(
                &mut socket,
                request.identity(),
                (defect.status(), defect.reason()),
                Refusal::BadUpgrade(defect),
                remote,
            )
            .await;
            return Ok(());
        }
        let identity = request.identity();
        let peer_certificate = socket.peer_certificate();

        let authorization = request.header("authorization");
        let profile = match (&peer_certificate, socket_is_tls(&socket), authorization) {
            (Some(_), _, _) => SecurityProfile::TlsClientCertificate,
            (None, true, _) => SecurityProfile::TlsBasicAuth,
            (None, false, Some(_)) => SecurityProfile::BasicAuth,
            // Plain transport and no credentials: say so, rather than report profile 1 to an
            // authenticator that then has to notice `Credentials::None` itself.
            (None, false, None) => SecurityProfile::Unsecured,
        };

        let Some(identity) = identity else {
            self.refuse(
                &mut socket,
                None,
                (400, "Bad Request"),
                Refusal::NoIdentity,
                remote,
            )
            .await;
            return Ok(());
        };

        let credentials = match peer_certificate {
            Some(der) => Credentials::ClientCertificate { der },
            None => authorization.map_or(Credentials::None, Credentials::from_authorization_header),
        };

        // A00.FR.204 makes the Basic username the identity from the URL; A00.FR.207 makes
        // validating that the CSMS's duty. Checked here rather than in the `Authenticator`,
        // because the natural way to write one is to look the password up by the username
        // while the session is filed under the identity from the *path* — so a peer could
        // present its own credentials under someone else's identity.
        if let Credentials::Basic { user, .. } = &credentials {
            if user != identity.as_str() {
                #[cfg(feature = "tracing")]
                tracing::warn!(
                    path_identity = %identity,
                    basic_user = %user,
                    %remote,
                    "the Basic username does not match the URL identity (A00.FR.204/207)"
                );
                self.refuse(
                    &mut socket,
                    Some(identity),
                    (401, "Unauthorized"),
                    Refusal::UsernameMismatch,
                    remote,
                )
                .await;
                return Ok(());
            }
        }

        let offered: Vec<Version> = request.subprotocols();
        let auth = Auth {
            identity: identity.clone(),
            credentials,
            remote,
            profile,
            path: request.path.clone(),
            offered: offered.clone(),
        };

        let admission = match self.authenticator.authenticate(auth).await {
            AuthOutcome::Accept(admission) => admission,
            AuthOutcome::Reject => {
                self.refuse(
                    &mut socket,
                    Some(identity),
                    (401, "Unauthorized"),
                    Refusal::Rejected,
                    remote,
                )
                .await;
                return Ok(());
            }
            AuthOutcome::Unknown => {
                self.refuse(
                    &mut socket,
                    Some(identity),
                    (404, "Not Found"),
                    Refusal::Unknown,
                    remote,
                )
                .await;
                return Ok(());
            }
        };

        // Answered here while there is still an HTTP status to answer with, and decided for
        // good when the session is registered.
        if self.router.is_closing() || !self.has_room(&self.router.table(), &identity) {
            self.refuse(
                &mut socket,
                Some(identity),
                (503, "Service Unavailable"),
                Refusal::AtCapacity,
                remote,
            )
            .await;
            return Ok(());
        }

        // Part 4 §3.1.2: the client lists its versions "in order of preference"; §3.2 (2.1:
        // §3.3) leaves agreeing to one to the CSMS. Without a pin, the most preferred served
        // version; with one, exactly the pinned version, or none.
        let served = self.versions.offered();
        let selected = match admission.version {
            None => Subprotocol::new(offered.iter().copied()).select(served),
            Some(pinned) => {
                (offered.contains(&pinned) && served.contains(&pinned)).then_some(pinned)
            }
        };
        let key = request.websocket_key().to_owned();

        let Some(version) = selected else {
            // Part 4 §3.2 (2.1: §3.3): complete the handshake *without* the subprotocol
            // header, then close immediately. Answering with an error status would be wrong.
            // A pin refusal looks exactly the same on the wire: the station learns nothing
            // about what it is provisioned for.
            write_accept(&mut socket, &key, None, None).await?;
            let ws = super::ws::attach(
                socket,
                WsCodec::new(WsRole::Server, self.ws_config),
                &request.head.rest,
            );
            let frame = CloseFrame::new(CloseCode::PROTOCOL_ERROR, "no common OCPP subprotocol");
            let reason = match admission.version {
                None => Refusal::NoCommonVersion { offered },
                Some(required) => Refusal::VersionNotOffered { required, offered },
            };
            let _ = self.events.send(SessionEvent::Refused {
                identity: Some(identity),
                remote,
                reason,
            });
            finish(ws, Some(frame)).await;
            return Ok(());
        };

        // 2.1 Part 4 §3.4: the CSMS *shall* support RFC 7692. A station that does not offer
        // it is served uncompressed and must not be disconnected for it.
        #[allow(unused_mut)]
        let mut codec = WsCodec::new(WsRole::Server, self.ws_config);
        #[allow(unused_mut)]
        let mut extensions: Option<String> = None;
        #[cfg(feature = "compression")]
        if self.compression {
            if let Some((params, response)) =
                super::ws::deflate::accept_offer(request.extensions().as_deref())
            {
                codec = codec.with_deflate(params);
                extensions = Some(response);
            }
        }

        write_accept(
            &mut socket,
            &key,
            Some(version.subprotocol()),
            extensions.as_deref(),
        )
        .await?;
        let ws = super::ws::attach(socket, codec, &request.head.rest);

        self.run_session(ws, identity, version, remote, admission.context)
            .await;
        Ok(())
    }

    /// Answers `status` with its reason phrase, closes, and reports `reason`. The wire answer
    /// depends only on `status`, never on `reason`.
    async fn refuse(
        &self,
        socket: &mut MaybeTls,
        identity: Option<Identity>,
        (status, phrase): (u16, &str),
        reason: Refusal,
        remote: SocketAddr,
    ) {
        let _ = write_refusal(socket, status, phrase).await;
        let _ = tokio::io::AsyncWriteExt::shutdown(socket).await;
        let _ = self.events.send(SessionEvent::Refused {
            identity,
            remote,
            reason,
        });
    }

    /// Whether one more session fits. A station that replaces its own session always does: it
    /// must not be locked out by the connection it has just lost.
    fn has_room(&self, table: &Table, identity: &Identity) -> bool {
        table.sessions.len() < self.max_connections || table.sessions.contains_key(identity)
    }

    /// Refuses a connection whose handshake is complete, with a close frame, and reports it.
    async fn refuse_open(
        &self,
        socket: WebSocket<MaybeTls>,
        identity: Identity,
        remote: SocketAddr,
        reason: Refusal,
    ) {
        let frame = match reason {
            Refusal::Duplicate => CloseFrame::new(CloseCode::POLICY, "already connected"),
            _ => CloseFrame::new(CloseCode::TRY_AGAIN_LATER, "at capacity"),
        };
        let _ = self.events.send(SessionEvent::Refused {
            identity: Some(identity),
            remote,
            reason,
        });
        finish(socket, Some(frame)).await;
    }

    async fn run_session(
        self: &Arc<Self>,
        socket: WebSocket<MaybeTls>,
        identity: Identity,
        version: Version,
        remote: SocketAddr,
        session: SessionContext,
    ) {
        let (commands_tx, commands_rx) = mpsc::channel(64);
        let (events_tx, session_events) = broadcast::channel(256);
        // Subscribed before the driver starts, so nothing the session emits can be missed.
        lift_to_fleet(
            Events::new(session_events),
            self.events.clone(),
            identity.clone(),
        );
        let (state_tx, state_rx) = watch::channel(SessionState {
            connected: false,
            version,
            boot: BootState::Idle,
            queued: 0,
        });
        let shared = Arc::new(Shared {
            session_id: std::sync::OnceLock::new(),
            identity: identity.clone(),
            remote: Some(remote),
            session,
            decode: (self.decode)(&identity),
            commands: commands_tx,
            calls: std::sync::atomic::AtomicU64::new(0),
            events: events_tx,
            state: state_rx,
            ended: watch::channel(None).0,
        });
        let handle = Handle::new(shared.clone());

        let mut config = self
            .engine
            .clone()
            .unwrap_or_else(|| EngineConfig::new(Role::Csms, version));
        config.role = Role::Csms;
        config.version = version;
        if self.message_rate.is_some() {
            config.inbound_rate = self.message_rate;
        }

        let Ok(engine) = Engine::with_store(config, MemStore::new()) else {
            return;
        };
        let mut driver = Driver::new(engine, shared.clone(), self.handler.clone(), state_tx);
        driver.idle_timeout = self.idle_timeout;

        // One critical section from the look-up to the entry: two connections of one station
        // arriving together must find each other.
        let refused = {
            let mut table = self.router.table();
            if self.router.is_closing() || !self.has_room(&table, &identity) {
                Some((socket, Refusal::AtCapacity))
            } else if !self.supersede && table.sessions.contains_key(&identity) {
                Some((socket, Refusal::Duplicate))
            } else {
                let session = SessionId(table.next_id);
                table.next_id += 1;
                // Under the lock, so that ids are in the order the sessions opened.
                let _ = shared.session_id.set(session);
                if let Some(previous) = table.sessions.remove(&identity) {
                    let _ = self.events.send(SessionEvent::Superseded {
                        identity: identity.clone(),
                        session: previous.id,
                    });
                    self.drain_superseded(previous);
                }
                let _ = self.events.send(SessionEvent::Opened {
                    identity: identity.clone(),
                    session,
                    version,
                    remote,
                    compressed: socket.codec().is_compressed(),
                });
                let task =
                    tokio::spawn(
                        self.clone()
                            .drive(driver, commands_rx, socket, version, session),
                    );
                table.sessions.insert(
                    identity.clone(),
                    Session {
                        id: session,
                        handle,
                        task,
                    },
                );
                None
            }
        };
        if let Some((socket, reason)) = refused {
            self.refuse_open(socket, identity, remote, reason).await;
        }
    }

    /// Lets a superseded session finish what it is answering before it is cut.
    fn drain_superseded(&self, previous: Session) {
        let drain = self.supersede_drain;
        tokio::spawn(async move {
            // Bounded by itself. Cutting the task at the same deadline would beat the driver to
            // it: no close frame, and an answer in flight never reaches the station.
            previous.handle.shutdown(drain).await;
            // Only a peer that no longer reads is still here.
            previous.task.abort();
        });
    }

    /// Runs one session to its end and takes it off the table.
    async fn drive(
        self: Arc<Self>,
        mut driver: Driver<MemStore>,
        mut commands: mpsc::Receiver<Command>,
        socket: WebSocket<MaybeTls>,
        version: Version,
        session: SessionId,
    ) {
        let mut end = SessionEnd {
            shared: driver.shared.clone(),
            router: self.router.clone(),
            events: self.events.clone(),
            session,
            reason: None,
        };
        let reason = driver
            .run(
                socket,
                &mut commands,
                version,
                self.keepalive,
                std::future::pending(),
            )
            .await;
        driver.abandon(&CallFailure::Disconnected);
        end.reason = Some(reason);
    }
}

/// Takes a session off the table and reports it `Closed` when dropped — so also when its task is
/// cut or panics, which would otherwise leave a station listed that is not there.
struct SessionEnd {
    shared: Arc<Shared>,
    router: Arc<Router>,
    events: broadcast::Sender<SessionEvent>,
    session: SessionId,
    /// `None` until the driver has returned.
    reason: Option<DisconnectReason>,
}

impl Drop for SessionEnd {
    fn drop(&mut self) {
        let reason = self.reason.take().unwrap_or_else(|| {
            if std::thread::panicking() {
                DisconnectReason::Transport("the session task panicked".to_owned())
            } else {
                // Only `drain_superseded` cuts a session.
                DisconnectReason::Closed(CloseReason::DrainTimedOut)
            }
        });
        let identity = self.shared.identity.clone();
        {
            // Remove *this* session, not whichever one holds the identity now: a superseded
            // session finishing must not evict the successor that replaced it, which would
            // leave a connected station unreachable through `CsmsHandle`.
            let mut table = self.router.table();
            if table
                .sessions
                .get(&identity)
                .is_some_and(|current| current.id == self.session)
            {
                table.sessions.remove(&identity);
            }
        }
        self.shared.end(Ended::Disconnected(reason.clone()));
        let _ = self.events.send(SessionEvent::Closed {
            identity,
            session: self.session,
            reason,
        });
    }
}

fn socket_is_tls(socket: &MaybeTls) -> bool {
    !matches!(socket, MaybeTls::Plain(_))
}

/// A handle on the running CSMS.
#[derive(Clone)]
pub struct CsmsHandle {
    router: Arc<Router>,
    events: broadcast::Sender<SessionEvent>,
}

impl CsmsHandle {
    /// The session for one station, if it is connected.
    #[must_use]
    pub fn session(&self, identity: &Identity) -> Option<Handle> {
        self.router
            .table()
            .sessions
            .get(identity)
            .map(|session| session.handle.clone())
    }

    /// The id of the station's current session, if it is connected.
    ///
    /// The one its last [`SessionEvent::Opened`] carried, until that session ends. To learn
    /// whether something was sent on this session, compare it with the
    /// [`Handle::session_id`] it was sent through: a station can reconnect between a look-up
    /// here and a [`call`](Self::call).
    #[must_use]
    pub fn session_id(&self, identity: &Identity) -> Option<SessionId> {
        self.router
            .table()
            .sessions
            .get(identity)
            .map(|session| session.id)
    }

    /// Every connected station.
    #[must_use]
    pub fn sessions(&self) -> Vec<Identity> {
        self.router.table().sessions.keys().cloned().collect()
    }

    /// How many stations are connected.
    #[must_use]
    pub fn len(&self) -> usize {
        self.router.table().sessions.len()
    }

    /// Whether any station is connected.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Sends a typed request to one station and waits for its answer.
    pub async fn call<R: Request + Confirmed>(
        &self,
        identity: &Identity,
        request: R,
    ) -> Result<R::Response, CallFailure> {
        self.call_with(identity, request, CallOptions::default())
            .await
    }

    /// Sends a typed request with per-call overrides.
    pub async fn call_with<R: Request + Confirmed>(
        &self,
        identity: &Identity,
        request: R,
        options: CallOptions,
    ) -> Result<R::Response, CallFailure> {
        match self.session(identity) {
            Some(handle) => handle.call_with(request, options).await,
            None => Err(CallFailure::Disconnected),
        }
    }

    /// Sends an unconfirmed OCPP 2.1 `SEND` to one station.
    pub async fn send<R>(&self, identity: &Identity, request: R) -> Result<(), CallFailure>
    where
        R: Request<Response = NoResponse> + Unconfirmed,
    {
        match self.session(identity) {
            Some(handle) => handle.send(request).await,
            None => Err(CallFailure::Disconnected),
        }
    }

    /// Subscribes to connect / disconnect / refusal events.
    #[must_use]
    pub fn events(&self) -> Events<SessionEvent> {
        Events::new(self.events.subscribe())
    }

    /// Stops accepting connections, then drains every session and closes it.
    ///
    /// [`Csms::serve`] returns. The stations reconnect to whatever listens next.
    pub async fn shutdown(&self, deadline: Duration) {
        // Before the table is read, so that no session can slip in behind it.
        self.router.closing.send_replace(true);
        let handles: Vec<Handle> = self
            .router
            .table()
            .sessions
            .values()
            .map(|session| session.handle.clone())
            .collect();
        // Concurrently: a fleet of ten thousand sessions must not be drained one after the
        // other, or the deadline becomes a per-session cost rather than a total one.
        let drains = handles
            .into_iter()
            .map(|handle| async move { handle.shutdown(deadline).await });
        futures_util::future::join_all(drains).await;
    }
}

/// Lifts what an operator watches across a fleet — violations, repairs, rate limiting — from one
/// session's channel onto the CSMS-wide stream, tagged with the station.
fn lift_to_fleet(
    mut session_events: Events<super::Event>,
    fleet: broadcast::Sender<SessionEvent>,
    identity: Identity,
) {
    tokio::spawn(async move {
        while let Some(event) = session_events.recv().await {
            let lifted = match event {
                super::Event::Violation(violation) => SessionEvent::Violation {
                    identity: identity.clone(),
                    violation,
                },
                super::Event::Repaired {
                    action,
                    id,
                    repairs,
                } => SessionEvent::Repaired {
                    identity: identity.clone(),
                    action,
                    id,
                    repairs,
                },
                super::Event::RateLimited => SessionEvent::RateLimited {
                    identity: identity.clone(),
                },
                _ => continue,
            };
            let _ = fleet.send(lifted);
        }
    });
}

#[cfg(test)]
mod session_end {
    use super::*;

    /// A session whose task panics leaves the table and is reported, instead of staying listed
    /// as a station that is not there.
    #[tokio::test]
    async fn a_panicked_session_is_not_left_behind() {
        let identity = Identity::new("CS-1").unwrap();
        let shared = super::super::connection::shared_for_tests("CS-1");
        let router = Arc::new(Router::default());
        let (events, mut receiver) = broadcast::channel(4);
        let session = SessionId(7);
        router.table().sessions.insert(
            identity.clone(),
            Session {
                id: session,
                handle: Handle::new(shared.clone()),
                task: tokio::spawn(async {}),
            },
        );
        let end = SessionEnd {
            shared: shared.clone(),
            router: router.clone(),
            events,
            session,
            reason: None,
        };
        let task = tokio::spawn(async move {
            let _end = end;
            panic!("the session task failed");
        });
        assert!(task.await.unwrap_err().is_panic());
        assert!(router.table().sessions.is_empty());
        let Ok(SessionEvent::Closed {
            session, reason, ..
        }) = receiver.recv().await
        else {
            panic!("no Closed event");
        };
        assert_eq!(session, SessionId(7));
        assert!(matches!(reason, DisconnectReason::Transport(_)), "{reason}");
        assert!(receiver.recv().await.is_err(), "reported once");
    }
}
