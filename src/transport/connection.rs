//! The loop that couples a WebSocket to an [`Engine`].
//!
//! Everything version- and role-specific lives in the engine; this file only turns
//! [`Output`]s into socket writes, timer sleeps and handler tasks, and turns socket reads
//! and application commands into [`Input`]s.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::value::RawValue;
use tokio::sync::{Semaphore, broadcast, mpsc, oneshot, watch};

use crate::decode::{DecodeOptions, Repair};
use crate::engine::{
    Answer, BootState, CallFailure, CallOptions, CallToken, ClockSample, CloseReason, Engine,
    Input, Instant, MessageStore, Output, ProtocolViolation, Timer,
};
use crate::message::{ActionName, Confirmed, DecodeRequest, NoResponse, Request, Unconfirmed};
use crate::rpc::CallError;
use crate::types::{Identity, MessageId};
use crate::version::Version;

use super::TransportError;
use super::stream::{Ticker, until};
use super::ws::{CloseCode, CloseFrame, Message, WebSocket, WsError, finish};

/// A boxed future, so the handler traits stay object-safe without a macro crate.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How many handler tasks one session may run at once.
///
/// The specification allows a single outstanding `CALL` per direction; this is generous
/// headroom for the peers that break the rule, and a hard stop for the ones that abuse it.
const MAX_CONCURRENT_HANDLERS: usize = 32;

/// A request that arrived from the peer.
pub use crate::engine::IncomingRequest;

/// What an application implements to answer the peer.
///
/// One method, taking the action name and the still-unparsed payload. Decode it with the
/// per-version dispatch union — `v2_1::CsmsRequest::decode` on a station,
/// `v2_1::CsRequest::decode` on a CSMS — and `match` on the result.
///
/// ```no_run
/// use ocpp_kit::rpc::CallError;
/// use ocpp_kit::transport::{BoxFuture, Ctx, Handler};
/// use ocpp_kit::engine::IncomingRequest;
/// use ocpp_kit::v2_1;
/// use serde_json::value::RawValue;
///
/// struct MyStation;
///
/// impl Handler for MyStation {
///     fn on_request(
///         &self,
///         ctx: Ctx,
///         request: IncomingRequest,
///     ) -> BoxFuture<'_, Result<Box<RawValue>, CallError>> {
///         Box::pin(async move {
///             let action = v2_1::Action::from_wire(&request.action)
///                 .ok_or_else(|| CallError::not_implemented(&request.action))?;
///             match v2_1::CsmsRequest::decode(action, &request.payload, ctx.decode_options())? {
///                 v2_1::CsmsRequest::Reset(_) => ctx.reply(&v2_1::ResetResponse::new(
///                     v2_1::ResetStatus::Accepted,
///                 )),
///                 other => Err(CallError::not_supported(other.action().as_str())),
///             }
///         })
///     }
/// }
/// ```
pub trait Handler: Send + Sync + 'static {
    /// Answers one request. Returning `Err` sends a `CALLERROR`.
    ///
    /// A `SEND` (`request.kind == MessageKind::Send`) is never answered; whatever this
    /// returns for one is discarded.
    fn on_request(
        &self,
        ctx: Ctx,
        request: IncomingRequest,
    ) -> BoxFuture<'_, Result<Box<RawValue>, CallError>>;
}

/// A handler shared between servers, or between a server and the code around it.
impl<H: Handler + ?Sized> Handler for Arc<H> {
    fn on_request(
        &self,
        ctx: Ctx,
        request: IncomingRequest,
    ) -> BoxFuture<'_, Result<Box<RawValue>, CallError>> {
        (**self).on_request(ctx, request)
    }
}

/// A handler that answers every request with `NotImplemented`.
///
/// Useful as a starting point and in tests.
pub struct NotImplemented;

impl Handler for NotImplemented {
    fn on_request(
        &self,
        _ctx: Ctx,
        request: IncomingRequest,
    ) -> BoxFuture<'_, Result<Box<RawValue>, CallError>> {
        Box::pin(async move { Err(CallError::not_implemented(&request.action)) })
    }
}

/// What happened to a session.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Event {
    /// The WebSocket handshake completed.
    Connected {
        /// The negotiated version.
        version: Version,
        /// Whether RFC 7692 `permessage-deflate` was negotiated.
        compressed: bool,
    },
    /// The connection ended.
    Disconnected {
        /// Why — match on it, or `Display` it for a log line.
        reason: DisconnectReason,
    },
    /// The peer went over its [`RateLimit`](crate::engine::RateLimit): what it sends is being
    /// refused.
    ///
    /// Once per *episode* — the first refused message after one that was admitted — so a
    /// flood cannot also flood the event stream.
    RateLimited,
    /// The boot state machine moved.
    BootState(BootState),
    /// A `currentTime` was observed in a `BootNotificationResponse` or `HeartbeatResponse`.
    ClockSample(ClockSample),
    /// The peer broke a rule. Not fatal.
    Violation(ProtocolViolation),
    /// The peer could not use a `CALLRESULT` we sent (OCPP 2.1 `CALLRESULTERROR`).
    ResultRejected {
        /// The id of the rejected result.
        id: MessageId,
        /// Why.
        error: CallError,
    },
    /// The Charging Station switched to a different network configuration slot.
    ///
    /// This is what `OCPPCommCtrlr.ActiveNetworkProfile` reports.
    NetworkProfileSelected {
        /// The configuration slot now in use.
        configuration_slot: i32,
        /// Where it points.
        url: String,
    },
    /// The Charging Station connected with a higher security profile than these configuration
    /// slots have, and will not use them again (A05.FR.06).
    ///
    /// Remove them from `NetworkConfigurationPriority` where the station keeps it, so that a
    /// restart does not bring them back.
    NetworkProfilesRemoved {
        /// The configuration slots.
        configuration_slots: Vec<i32>,
    },
    /// A Charging Station's attempt to connect failed — sent for every failed attempt, before
    /// [`Reconnecting`](Self::Reconnecting) when the station will try again.
    ///
    /// `error` is the typed cause: [`TransportError::Rejected`] with the HTTP status the CSMS
    /// answered (401, 404), [`TransportError::Negotiation`] when it chose no subprotocol, an
    /// I/O or TLS error otherwise. With reconnect off the same cause is also what
    /// [`Handle::closed`] returns.
    ConnectFailed {
        /// How many attempts had failed before this one (0 for the first).
        attempt: u32,
        /// The network configuration slot that was tried.
        configuration_slot: i32,
        /// Why it failed.
        error: Arc<TransportError>,
    },
    /// A Charging Station is waiting before dialling again (Part 4 §5.4).
    Reconnecting {
        /// How many attempts have failed.
        attempt: u32,
        /// How long the station will wait.
        delay: Duration,
    },
    /// A Charging Station connected with the TLS identity given to
    /// [`ClientTls::renew`](super::ClientTls::renew); the previous one is no longer used.
    #[cfg(feature = "rustls")]
    CertificateRenewed,
    /// A Charging Station could not connect with a renewed TLS identity and is back on the
    /// previous one. Send the `DiscardedRenewedClientCertificate` security event (A02.FR.29),
    /// or the CSMS will not know to renew again.
    #[cfg(feature = "rustls")]
    RenewalDiscarded,
    /// A payload from the peer decoded only because leniency forgave something.
    ///
    /// Emitted by [`Ctx::decode`] for a request and by [`Handle::call`] for a response; a
    /// conforming payload emits nothing. Count these per [`RepairKind`] and identity to know
    /// what a fleet actually sends.
    ///
    /// [`RepairKind`]: crate::decode::RepairKind
    Repaired {
        /// The action the payload belongs to.
        action: String,
        /// The `MessageId` it arrived under.
        id: MessageId,
        /// What was forgiven, and where.
        repairs: Vec<Repair>,
    },
}

/// A snapshot of a session, published on a `watch` channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionState {
    /// Whether the WebSocket is up.
    pub connected: bool,
    /// The negotiated version.
    pub version: Version,
    /// The boot state machine's state.
    pub boot: BootState,
    /// How many messages are waiting to be sent.
    pub queued: usize,
}

/// A subscription to a stream of events, from [`Handle::events`] or
/// [`CsmsHandle::events`](super::CsmsHandle::events).
///
/// It starts at the moment of subscribing. A subscriber that falls too far behind loses the
/// oldest events and keeps receiving; [`missed`](Self::missed) says how many it lost.
///
/// ```no_run
/// # async fn example(handle: ocpp_kit::transport::Handle) {
/// let mut events = handle.events();
/// while let Some(event) = events.recv().await {
///     println!("{event:?}");
/// }
/// # }
/// ```
#[derive(Debug)]
pub struct Events<T> {
    receiver: broadcast::Receiver<T>,
    missed: u64,
}

impl<T: Clone> Events<T> {
    pub(crate) fn new(receiver: broadcast::Receiver<T>) -> Self {
        Self {
            receiver,
            missed: 0,
        }
    }

    /// The next event, or `None` once every handle is gone and everything was delivered.
    ///
    /// The stream does not end with the session: [`Handle::closed`] reports that.
    ///
    /// Cancel-safe: a dropped future loses no event.
    pub async fn recv(&mut self) -> Option<T> {
        loop {
            match self.receiver.recv().await {
                Ok(event) => return Some(event),
                Err(broadcast::error::RecvError::Lagged(count)) => self.missed += count,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }

    /// How many events were lost so far because this subscriber fell behind.
    #[must_use]
    pub fn missed(&self) -> u64 {
        self.missed
    }
}

/// What a completed call hands back: how it ended, and the id it was correlated with.
pub(crate) type CallAnswer = Result<(Answer, Option<MessageId>), CallFailure>;

pub(crate) enum Command {
    Call {
        /// Names the call for [`Command::Abandon`].
        number: u64,
        action: String,
        payload: Box<RawValue>,
        options: CallOptions,
        /// Carries the answer and the `MessageId` it arrived under, which a
        /// `CALLRESULTERROR` has to quote.
        reply: oneshot::Sender<CallAnswer>,
    },
    /// Nobody waits for this call any more.
    Abandon {
        number: u64,
    },
    Respond {
        /// The connection the request arrived on.
        connection: u64,
        id: MessageId,
        result: Result<Box<RawValue>, CallError>,
    },
    /// A `CALLRESULT` we received could not be used (OCPP 2.1 `CALLRESULTERROR`).
    RejectResult {
        id: MessageId,
        error: CallError,
    },
    Shutdown {
        deadline: Duration,
    },
}

/// Whatever an [`Authenticator`](super::Authenticator) resolved about a station, carried on
/// its session.
///
/// A CSMS maps a connection's [`Identity`] to something of its own — a charge point row, a
/// tenant, an EVSE inventory — and the lookup is the same one every deployment writes. Doing
/// it once, in the authenticator that had to look the station up anyway, and hanging the
/// result here spares every handler a second map keyed on `Identity` and the question of what
/// to do when it misses. The authenticator puts it there with
/// [`Admission::context`](super::Admission::context); handlers read it with
/// [`Ctx::session`] and [`Handle::session`].
///
/// ```
/// # use ocpp_kit::transport::SessionContext;
/// struct ChargePoint { row_id: u64 }
///
/// let context = SessionContext::new(ChargePoint { row_id: 42 });
/// assert_eq!(context.get::<ChargePoint>().unwrap().row_id, 42);
/// // Asking for a type that was never put in is `None`, not a panic.
/// assert!(context.get::<String>().is_none());
/// ```
#[derive(Clone, Default)]
pub struct SessionContext(Option<Arc<dyn core::any::Any + Send + Sync>>);

impl SessionContext {
    /// A context carrying nothing.
    #[must_use]
    pub const fn empty() -> Self {
        Self(None)
    }

    /// A context carrying `value`.
    #[must_use]
    pub fn new<T: core::any::Any + Send + Sync>(value: T) -> Self {
        Self(Some(Arc::new(value)))
    }

    /// The value, when one was stored and it has the type asked for.
    #[must_use]
    pub fn get<T: core::any::Any + Send + Sync>(&self) -> Option<&T> {
        self.0.as_ref()?.downcast_ref::<T>()
    }

    /// Whether anything was stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_none()
    }
}

impl fmt::Debug for SessionContext {
    /// The value is opaque — it is whatever the application put there — so only its presence
    /// is reported. Printing it would need a `Debug` bound the store deliberately does not
    /// impose.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SessionContext")
            .field(&if self.is_empty() { "empty" } else { "set" })
            .finish()
    }
}

pub(crate) struct Shared {
    /// Which session of its CSMS this is, written when it opens. Never on a station.
    pub session_id: std::sync::OnceLock<super::SessionId>,
    pub identity: Identity,
    pub remote: Option<SocketAddr>,
    pub session: SessionContext,
    pub decode: DecodeOptions,
    pub commands: mpsc::Sender<Command>,
    /// Numbers the calls of this session.
    pub calls: AtomicU64,
    pub events: broadcast::Sender<Event>,
    pub state: watch::Receiver<SessionState>,
    /// Why the session ended: written once, read by every [`Handle`] clone.
    pub ended: watch::Sender<Option<Ended>>,
}

impl Shared {
    /// Records why the session ended. The first cause wins; later ones are ignored.
    pub(crate) fn end(&self, cause: Ended) {
        self.ended.send_if_modified(|slot| {
            if slot.is_some() {
                return false;
            }
            *slot = Some(cause);
            true
        });
    }

    /// Publishes what leniency forgave in one payload. Nothing for a conforming one.
    pub(crate) fn report_repairs(&self, action: &str, id: &MessageId, repairs: Vec<Repair>) {
        if repairs.is_empty() {
            return;
        }
        #[cfg(feature = "tracing")]
        for repair in &repairs {
            tracing::debug!(
                identity = %self.identity,
                action,
                pointer = %repair.pointer,
                kind = repair.kind.as_str(),
                "lenient decode repaired a member"
            );
        }
        let _ = self.events.send(Event::Repaired {
            action: action.to_owned(),
            id: id.clone(),
            repairs,
        });
    }
}

/// Everything a handler needs: who the peer is, what was negotiated, and a way to call back.
#[derive(Clone)]
pub struct Ctx {
    shared: Arc<Shared>,
    version: Version,
    id: MessageId,
}

impl Ctx {
    pub(crate) fn new(shared: Arc<Shared>, version: Version, id: MessageId) -> Self {
        Self {
            shared,
            version,
            id,
        }
    }

    /// The Charging Station this session belongs to.
    #[must_use]
    pub fn identity(&self) -> &Identity {
        &self.shared.identity
    }

    /// The peer's address, when the transport knows it.
    #[must_use]
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.shared.remote
    }

    /// What the [`Authenticator`](super::Authenticator) resolved about this station, if it
    /// stored anything of type `T`.
    ///
    /// See [`SessionContext`]. Always `None` on a Charging Station or Local Controller
    /// session, which has no authenticator to store anything.
    #[must_use]
    pub fn session<T: core::any::Any + Send + Sync>(&self) -> Option<&T> {
        self.shared.session.get::<T>()
    }

    /// The session the request arrived on, as [`Handle::session_id`].
    #[must_use]
    pub fn session_id(&self) -> Option<super::SessionId> {
        self.shared.session_id.get().copied()
    }

    /// The negotiated protocol version.
    #[must_use]
    pub fn version(&self) -> Version {
        self.version
    }

    /// The `MessageId` of the request being handled.
    #[must_use]
    pub fn message_id(&self) -> &MessageId {
        &self.id
    }

    /// The decoding policy configured for this peer.
    #[must_use]
    pub fn decode_options(&self) -> &DecodeOptions {
        &self.shared.decode
    }

    /// Decodes the request being handled into this side's request union, with this peer's
    /// [`DecodeOptions`], and reports anything leniency forgave as [`Event::Repaired`].
    ///
    /// The one call a handler needs before matching:
    ///
    /// ```no_run
    /// # use ocpp_kit::{RawValue, engine::IncomingRequest, rpc::CallError, v2_1};
    /// # fn example(ctx: ocpp_kit::transport::Ctx, request: IncomingRequest) -> Result<Box<RawValue>, CallError> {
    /// match ctx.decode::<v2_1::CsRequest>(&request)? {
    ///     v2_1::CsRequest::Heartbeat(_) => ctx.reply(&v2_1::HeartbeatResponse::new(
    ///         ocpp_kit::types::DateTime::now(),
    ///     )),
    ///     other => Err(CallError::not_supported(other.action().as_str())),
    /// }
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// `NotImplemented` for an action this version does not define, and otherwise the
    /// [`CallError`] the specification names for the decode failure.
    pub fn decode<U: DecodeRequest>(&self, request: &IncomingRequest) -> Result<U, CallError> {
        let action = U::Action::from_wire(&request.action)
            .ok_or_else(|| CallError::not_implemented(&request.action))?;
        let decoded = U::decode_reporting(action, &request.payload, &self.shared.decode)?;
        self.shared
            .report_repairs(&request.action, &request.id, decoded.repairs);
        Ok(decoded.value)
    }

    /// A handle for calling the peer back, including from inside a handler.
    ///
    /// Reverse calls are queued by the engine, so using this does not deadlock against the
    /// one-outstanding-`CALL` rule.
    #[must_use]
    pub fn handle(&self) -> Handle {
        Handle {
            shared: self.shared.clone(),
        }
    }

    /// Serializes a typed response payload.
    pub fn reply<R: serde::Serialize>(&self, response: &R) -> Result<Box<RawValue>, CallError> {
        serde_json::value::to_raw_value(response)
            .map_err(|error| CallError::internal(format!("response is not serializable: {error}")))
    }
}

/// The application's handle on a session.
#[derive(Clone)]
pub struct Handle {
    shared: Arc<Shared>,
}

impl Handle {
    pub(crate) fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    /// What the [`Authenticator`](super::Authenticator) resolved about this station, if it
    /// stored anything of type `T`. See [`SessionContext`].
    #[must_use]
    pub fn session<T: core::any::Any + Send + Sync>(&self) -> Option<&T> {
        self.shared.session.get::<T>()
    }

    /// The CSMS session this handle belongs to: the id its
    /// [`SessionEvent::Opened`](super::SessionEvent::Opened) carried, also after it ended.
    ///
    /// Compare it with [`CsmsHandle::session_id`](super::CsmsHandle::session_id) to learn
    /// whether the station is still on the connection something was sent on. Always `None` on a
    /// Charging Station, whose handle outlives its connections.
    ///
    /// ```no_run
    /// # use ocpp_kit::{transport::CsmsHandle, types::Identity, v2_1};
    /// # async fn example(
    /// #     csms: CsmsHandle, station: Identity, profile: v2_1::SetChargingProfileRequest,
    /// # ) -> Result<(), Box<dyn std::error::Error>> {
    /// let session = csms.session(&station).ok_or("offline")?;
    /// session.call(profile).await?;
    /// // … later: does the station still have it, or did it reconnect?
    /// let same = csms.session_id(&station) == session.session_id();
    /// # Ok(()) }
    /// ```
    #[must_use]
    pub fn session_id(&self) -> Option<super::SessionId> {
        self.shared.session_id.get().copied()
    }

    /// The Charging Station identity this handle talks to.
    #[must_use]
    pub fn identity(&self) -> &Identity {
        &self.shared.identity
    }

    /// The current session state.
    #[must_use]
    pub fn state(&self) -> SessionState {
        *self.shared.state.borrow()
    }

    /// Subscribes to session events.
    #[must_use]
    pub fn events(&self) -> Events<Event> {
        Events::new(self.shared.events.subscribe())
    }

    /// Waits until the WebSocket is up and says which version was negotiated — or until the
    /// session has ended, with why.
    ///
    /// A station that offers more than one version needs this before its `BootNotification`,
    /// whose payload differs between OCPP 1.6 and 2.x.
    pub async fn wait_connected(&self) -> Result<Version, Ended> {
        self.wait_state(|state| state.connected.then_some(state.version))
            .await
    }

    /// Waits until the session is connected and the boot state machine allows traffic — or
    /// until it has ended, with why.
    ///
    /// A station that reconnects keeps waiting through failed attempts (each one is an
    /// [`Event::ConnectFailed`]); only the end of the station ends the wait.
    ///
    /// Readiness needs an accepted `BootNotification`, so send that first — or race the boot
    /// call against [`closed`](Self::closed) to fail fast with the cause.
    ///
    /// ```no_run
    /// # async fn example(handle: ocpp_kit::transport::Handle) -> Result<(), Box<dyn std::error::Error>> {
    /// # use ocpp_kit::v2_1;
    /// handle.call(v2_1::BootNotificationRequest::new(
    ///     v2_1::ChargingStation::new("Model-1", "ACME"),
    ///     v2_1::BootReason::PowerUp,
    /// )).await?;
    /// // Accepted — or "could not connect: …", "disconnected: …".
    /// handle.wait_ready().await?;
    /// # Ok(()) }
    /// ```
    pub async fn wait_ready(&self) -> Result<(), Ended> {
        self.wait_state(|state| (state.connected && state.boot.allows_traffic()).then_some(()))
            .await
    }

    async fn wait_state<T>(&self, wanted: impl Fn(&SessionState) -> Option<T>) -> Result<T, Ended> {
        let mut state = self.shared.state.clone();
        let mut ended = self.shared.ended.subscribe();
        loop {
            if let Some(cause) = ended.borrow_and_update().clone() {
                return Err(cause);
            }
            if let Some(found) = wanted(&state.borrow_and_update()) {
                return Ok(found);
            }
            tokio::select! {
                changed = state.changed() => {
                    if changed.is_err() {
                        return Err(self.closed().await);
                    }
                }
                _ = ended.changed() => {}
            }
        }
    }

    /// Waits until the session has ended and says why.
    ///
    /// Every clone gets the same cause, however late it asks: the cause is kept, not
    /// broadcast. A task that was aborted or panicked ends as [`Ended::Stopped`].
    ///
    /// ```no_run
    /// # async fn example(handle: ocpp_kit::transport::Handle) {
    /// match handle.closed().await {
    ///     ended if ended.is_requested() => {}
    ///     ended => eprintln!("station stopped: {ended}"),
    /// }
    /// # }
    /// ```
    pub async fn closed(&self) -> Ended {
        let mut ended = self.shared.ended.subscribe();
        match ended.wait_for(Option::is_some).await {
            Ok(cause) => cause.clone().unwrap_or(Ended::Stopped),
            Err(_) => Ended::Stopped,
        }
    }

    /// Why the session ended, if it has — without waiting.
    #[must_use]
    pub fn ended(&self) -> Option<Ended> {
        self.shared.ended.borrow().clone()
    }

    /// Sends a typed request and waits for the typed response.
    ///
    /// Dropping the future withdraws the call if it has not been sent yet — except a
    /// transaction message, which is delivered whether or not anyone waits.
    ///
    /// While the station is offline a transaction message is queued, and stored, at once; a
    /// `BootNotification` waits for the connection; anything else fails with
    /// [`CallFailure::Disconnected`] unless [`CallOptions::queue_when_offline`] says to wait.
    ///
    /// The [`Confirmed`] bound excludes the OCPP 2.1 `SEND`s, which are never answered
    /// (Part 4 §4.2.4); they go through [`send`](Self::send).
    ///
    /// ```no_run
    /// # async fn example(handle: ocpp_kit::transport::Handle) -> Result<(), Box<dyn std::error::Error>> {
    /// use ocpp_kit::v2_1;
    /// let response = handle.call(v2_1::HeartbeatRequest::new()).await?;
    /// println!("CSMS time is {}", response.current_time);
    /// # Ok(()) }
    /// ```
    pub async fn call<R>(&self, request: R) -> Result<R::Response, CallFailure>
    where
        R: Request + Confirmed,
    {
        self.call_with(request, CallOptions::default()).await
    }

    /// Sends a typed request with per-call overrides.
    ///
    /// [`CallOptions::triggered`] is the one that matters most: B02.FR.02 keeps a station
    /// quiet until the CSMS accepts it, *except* for messages the CSMS asked for. A
    /// `TriggerMessage` answered without it sits in the queue until boot completes.
    ///
    /// ```no_run
    /// # async fn example(handle: ocpp_kit::transport::Handle) -> Result<(), Box<dyn std::error::Error>> {
    /// use ocpp_kit::engine::CallOptions;
    /// use ocpp_kit::v2_1;
    ///
    /// // Answering a TriggerMessage(StatusNotification) while the boot is still `Pending`.
    /// handle
    ///     .call_with(
    ///         v2_1::StatusNotificationRequest::new(
    ///             ocpp_kit::types::DateTime::now(),
    ///             v2_1::ConnectorStatus::Available,
    ///             1,
    ///             1,
    ///         ),
    ///         CallOptions::triggered(),
    ///     )
    ///     .await?;
    /// # Ok(()) }
    /// ```
    pub async fn call_with<R>(
        &self,
        request: R,
        options: CallOptions,
    ) -> Result<R::Response, CallFailure>
    where
        R: Request + Confirmed,
    {
        let payload = serde_json::value::to_raw_value(&request).map_err(|error| {
            CallFailure::Rejected(CallError::internal(format!(
                "request is not serializable: {error}"
            )))
        })?;
        let (answer, id) = self
            .call_raw_with_id(R::ACTION.as_str(), payload, options)
            .await?;
        let Some(raw) = answer.into_payload() else {
            // Unreachable: `Confirmed` is only implemented for actions with a response.
            return Err(CallFailure::Rejected(CallError::internal(
                "a CALL was completed as a SEND",
            )));
        };
        match crate::decode::decode_payload_reporting::<R::Response>(&raw, &self.shared.decode) {
            Ok(decoded) => {
                if let Some(id) = &id {
                    self.shared
                        .report_repairs(R::ACTION.as_str(), id, decoded.repairs);
                }
                Ok(decoded.value)
            }
            Err(error) => {
                let error = CallError::from(error);
                // Part 4 §4.2.3: on 2.1 the sender of an unusable `CALLRESULT` is told so
                // with a `CALLRESULTERROR` instead of being left believing it succeeded.
                // Older versions have no such message, so the failure stays local.
                if let Some(id) = id {
                    let _ = self
                        .shared
                        .commands
                        .send(Command::RejectResult {
                            id,
                            error: error.clone(),
                        })
                        .await;
                }
                Err(CallFailure::Rejected(error))
            }
        }
    }

    /// Sends an unconfirmed OCPP 2.1 `SEND` and returns once it has been written.
    ///
    /// Part 4 §4.2.4 forbids the receiver from answering, so `Ok(())` means "on the wire",
    /// not "accepted".
    ///
    /// ```no_run
    /// # async fn example(handle: ocpp_kit::transport::Handle) -> Result<(), Box<dyn std::error::Error>> {
    /// use ocpp_kit::types::DateTime;
    /// use ocpp_kit::v2_1;
    /// handle
    ///     .send(v2_1::NotifyPeriodicEventStreamRequest::new(
    ///         vec![],
    ///         1,
    ///         0,
    ///         DateTime::now(),
    ///     ))
    ///     .await?;
    /// # Ok(()) }
    /// ```
    pub async fn send<R>(&self, request: R) -> Result<(), CallFailure>
    where
        R: Request<Response = NoResponse> + Unconfirmed,
    {
        self.send_with(request, CallOptions::default()).await
    }

    /// Sends an unconfirmed `SEND` with per-call overrides.
    pub async fn send_with<R>(&self, request: R, options: CallOptions) -> Result<(), CallFailure>
    where
        R: Request<Response = NoResponse> + Unconfirmed,
    {
        let payload = serde_json::value::to_raw_value(&request).map_err(|error| {
            CallFailure::Rejected(CallError::internal(format!(
                "request is not serializable: {error}"
            )))
        })?;
        self.call_raw_with_id(R::ACTION.as_str(), payload, options)
            .await
            .map(|_| ())
    }

    /// Sends a request the caller has already serialized.
    ///
    /// Returns [`Answer::Sent`] for a `SEND` and [`Answer::Result`] for everything else.
    pub async fn call_raw(
        &self,
        action: &str,
        payload: Box<RawValue>,
        options: CallOptions,
    ) -> Result<Answer, CallFailure> {
        self.call_raw_with_id(action, payload, options)
            .await
            .map(|(answer, _)| answer)
    }

    /// As [`call_raw`](Self::call_raw), but also reports the `MessageId` the call went out
    /// with — which is what a `CALLRESULTERROR` has to quote.
    async fn call_raw_with_id(
        &self,
        action: &str,
        payload: Box<RawValue>,
        options: CallOptions,
    ) -> Result<(Answer, Option<MessageId>), CallFailure> {
        let (reply, answer) = oneshot::channel();
        let number = self.shared.calls.fetch_add(1, Ordering::Relaxed);
        let command = Command::Call {
            number,
            action: action.to_owned(),
            payload,
            options,
            reply,
        };
        if self.shared.commands.send(command).await.is_err() {
            return Err(CallFailure::Disconnected);
        }
        let mut waiting = Waiting {
            shared: &self.shared,
            number,
            answered: false,
        };
        let outcome = answer.await.unwrap_or(Err(CallFailure::Disconnected));
        waiting.answered = true;
        outcome
    }

    /// Starts a graceful drain and waits until the session has ended.
    ///
    /// `deadline` bounds the drain, connected or not: a station that is between connections
    /// keeps trying to deliver its transaction messages until then, and what is left stays in
    /// its store. A peer that has stopped reading cannot hold this up for more than a second
    /// beyond it.
    pub async fn shutdown(&self, deadline: Duration) {
        let drained = async {
            let _ = self
                .shared
                .commands
                .send(Command::Shutdown { deadline })
                .await;
            self.closed().await;
        };
        let _ = tokio::time::timeout(deadline.saturating_add(CLOSE_GRACE), drained).await;
    }
}

/// How long closing the socket may take after a drain.
const CLOSE_GRACE: Duration = Duration::from_secs(1);

/// A caller waiting for its answer. Dropped before it came — a timeout around the call, a
/// `select!` — it withdraws the call, so that what the caller has given up on does not reach
/// the peer later.
struct Waiting<'a> {
    shared: &'a Arc<Shared>,
    number: u64,
    answered: bool,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if self.answered {
            return;
        }
        let abandon = Command::Abandon {
            number: self.number,
        };
        if let Err(mpsc::error::TrySendError::Full(abandon)) =
            self.shared.commands.try_send(abandon)
        {
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let commands = self.shared.commands.clone();
                runtime.spawn(async move { commands.send(abandon).await });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The driver loop
// ---------------------------------------------------------------------------

/// Why one connection of a session ended.
///
/// Every case but [`Closed`](Self::Closed) is something that happened *to* the session; a
/// Charging Station reconnects after those (Part 4 §5.4) and stops only after `Closed`, which
/// the application asked for.
///
/// `Display` renders one line for a log, with the peer's own text escaped — a close reason is
/// whatever the peer chose to send, and must not be able to forge a second log line.
///
/// ```
/// # use std::time::Duration;
/// # use ocpp_kit::transport::{CloseCode, CloseFrame, DisconnectReason};
/// let reason = DisconnectReason::PeerClosed(Some(CloseFrame::new(CloseCode::NORMAL, "bye\r\nok")));
/// assert_eq!(reason.to_string(), r"peer closed: 1000 bye\r\nok");
/// assert_eq!(DisconnectReason::Idle(Duration::from_secs(600)).to_string(),
///            "no OCPP message for 600s");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DisconnectReason {
    /// The engine closed it: a drain finished or ran out of time, or the application asked.
    Closed(CloseReason),
    /// The peer sent a WebSocket close frame — its code and reason verbatim, when it gave one.
    PeerClosed(Option<CloseFrame>),
    /// A WebSocket ping went unanswered for this long (Part 4 §5.3).
    PongTimeout(Duration),
    /// No OCPP message arrived for this long — the CSMS's idle timeout.
    Idle(Duration),
    /// The Charging Station is reconnecting to use a renewed TLS identity (A02.FR.08).
    CertificateRenewal,
    /// The socket failed, or ended without a close frame.
    Transport(String),
}

impl DisconnectReason {
    /// Whether the application asked for this — the one reason a Charging Station does not
    /// reconnect after.
    #[must_use]
    pub const fn is_requested(&self) -> bool {
        matches!(self, Self::Closed(_))
    }
}

impl fmt::Display for DisconnectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed(CloseReason::Drained) => f.write_str("drained"),
            Self::Closed(CloseReason::DrainTimedOut) => f.write_str("drain timed out"),
            Self::Closed(CloseReason::Requested) => f.write_str("closed on request"),
            Self::PeerClosed(None) => f.write_str("peer closed"),
            Self::PeerClosed(Some(frame)) if frame.reason.is_empty() => {
                write!(f, "peer closed: {}", frame.code)
            }
            Self::PeerClosed(Some(frame)) => {
                write!(f, "peer closed: {} {}", frame.code, Escaped(&frame.reason))
            }
            Self::PongTimeout(after) => {
                write!(f, "no pong within {}s of a WebSocket ping", after.as_secs())
            }
            Self::Idle(after) => write!(f, "no OCPP message for {}s", after.as_secs()),
            Self::CertificateRenewal => f.write_str("switching to a renewed certificate"),
            Self::Transport(error) => write!(f, "transport: {}", Escaped(error)),
        }
    }
}

/// Why a session — or the attempt to open one — ended, as [`Handle::closed`] reports it.
///
/// ```
/// # use ocpp_kit::transport::{DisconnectReason, Ended, TransportError};
/// # use std::{sync::Arc, time::Duration};
/// let lost = Ended::Disconnected(DisconnectReason::PongTimeout(Duration::from_secs(30)));
/// assert_eq!(lost.to_string(), "disconnected: no pong within 30s of a WebSocket ping");
/// let refused = Ended::ConnectFailed(Arc::new(TransportError::Rejected { status: 401 }));
/// assert_eq!(refused.to_string(), "could not connect: the CSMS rejected the handshake with HTTP 401");
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Ended {
    /// A session was open, and ended for this reason.
    Disconnected(DisconnectReason),
    /// No session could be opened: the last attempt failed with this error.
    ConnectFailed(Arc<TransportError>),
    /// The task stopped without saying why — it was aborted, or it panicked.
    Stopped,
}

impl Ended {
    /// Whether the application asked for this end (a drain or a shutdown).
    #[must_use]
    pub const fn is_requested(&self) -> bool {
        matches!(self, Self::Disconnected(reason) if reason.is_requested())
    }
}

impl fmt::Display for Ended {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disconnected(reason) => write!(f, "disconnected: {reason}"),
            Self::ConnectFailed(error) => {
                write!(f, "could not connect: {}", Escaped(&error.to_string()))
            }
            Self::Stopped => f.write_str("the session task stopped without a reason"),
        }
    }
}

impl std::error::Error for Ended {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ConnectFailed(error) => Some(&**error),
            _ => None,
        }
    }
}

/// Held by a station's task: records [`Ended::Stopped`] if the task ends — by abort or panic —
/// without having recorded anything better.
pub(crate) struct EndGuard(pub Arc<Shared>);

impl Drop for EndGuard {
    fn drop(&mut self) {
        self.0.end(Ended::Stopped);
    }
}

/// Renders text a peer chose with every control character escaped, so it stays on one line.
pub(crate) struct Escaped<'a>(pub &'a str);

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fmt::Write as _;
        for c in self.0.chars() {
            if c.is_control() {
                write!(f, "{}", c.escape_debug())?;
            } else {
                f.write_char(c)?;
            }
        }
        Ok(())
    }
}

/// How many of a peer's `SEND`s may wait for, or be in, their handler at once.
const MAX_PENDING_SENDS: usize = 256;

struct PendingCall {
    number: u64,
    /// Delivered even when nobody waits for the answer.
    durable: bool,
    reply: oneshot::Sender<CallAnswer>,
}

pub(crate) struct Driver<S: MessageStore> {
    pub engine: Engine<S>,
    pub shared: Arc<Shared>,
    pub handler: Arc<dyn Handler>,
    pub state: watch::Sender<SessionState>,
    pub started: tokio::time::Instant,
    pending: HashMap<CallToken, PendingCall>,
    /// Numbers the connections of this session, so that an answer goes to the connection its
    /// request came from: a peer may use the same `MessageId` again on the next one.
    connection: u64,
    timers: BTreeMap<Timer, Instant>,
    /// Bounds how many handler tasks may run at once for this session.
    ///
    /// The engine already caps the peer's unanswered calls; this caps the *work* they can
    /// start, so one talkative station cannot occupy the runtime on behalf of the rest.
    slots: Arc<Semaphore>,
    /// Bounds how many `SEND`s may be waiting or running: no answer paces them.
    sends: Arc<Semaphore>,
    /// How often to adopt what another process added to the store; `None` never.
    pub store_poll: Option<Duration>,
    /// How long the peer may go without sending an OCPP message; `None` for ever.
    ///
    /// Measured on text messages only: a pong proves the TCP path, not that the peer speaks
    /// OCPP (Part 4 §5.3), and G02.FR.04 makes *any* received message proof of availability.
    pub idle_timeout: Option<Duration>,
}

/// How the driver watches for a connection that has died without saying so.
///
/// A TCP connection that a mobile network silently dropped stays writable for minutes. The
/// WebSocket ping is the only end-to-end liveness signal there is (Part 4 §5.3), and it is
/// only a signal if an unanswered one eventually ends the session.
#[derive(Clone, Copy, Debug)]
pub struct Keepalive {
    /// How often to send a ping. `None` or zero disables both the ping and the timeout.
    pub interval: Option<Duration>,
    /// How long to wait for the pong before giving up on the connection.
    pub timeout: Duration,
}

impl Default for Keepalive {
    fn default() -> Self {
        Self {
            interval: Some(Duration::from_secs(60)),
            timeout: Duration::from_secs(30),
        }
    }
}

impl Keepalive {
    /// A keepalive with the given ping interval and the default timeout.
    #[must_use]
    pub fn every(interval: Duration) -> Self {
        Self {
            interval: Some(interval),
            ..Self::default()
        }
    }

    /// No pings, and therefore no liveness check.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            interval: None,
            timeout: Duration::ZERO,
        }
    }

    /// Sets how long an unanswered ping may go unanswered.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl<S: MessageStore> Driver<S> {
    pub fn new(
        engine: Engine<S>,
        shared: Arc<Shared>,
        handler: Arc<dyn Handler>,
        state: watch::Sender<SessionState>,
    ) -> Self {
        Self {
            engine,
            shared,
            handler,
            state,
            started: tokio::time::Instant::now(),
            pending: HashMap::new(),
            timers: BTreeMap::new(),
            connection: 0,
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT_HANDLERS)),
            sends: Arc::new(Semaphore::new(MAX_PENDING_SENDS)),
            store_poll: None,
            idle_timeout: None,
        }
    }

    /// Queues what another process added to the store (`StationBuilder::store_poll`).
    fn adopt_pending(&mut self) {
        if let Err(error) = self.engine.adopt_pending(self.now()) {
            let _ = self
                .shared
                .events
                .send(Event::Violation(ProtocolViolation::StoreFailure { error }));
        }
    }

    pub(crate) fn now(&self) -> Instant {
        Instant::from_millis(u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    /// Runs one connection until it ends. The engine survives, so a station keeps its queue
    /// and its boot state across reconnects (Part 4 §5.4: no `BootNotification` on a mere
    /// reconnect).
    ///
    /// This cannot fail, only end: every way a socket can break is a reason to reconnect, and
    /// there is no error a caller could usefully do anything else with.
    ///
    /// `renewal` completing asks for a new connection: once the requests already received are
    /// answered, or the call timeout later, after which the peer has stopped waiting for them.
    pub async fn run<St>(
        &mut self,
        socket: WebSocket<St>,
        commands: &mut mpsc::Receiver<Command>,
        version: Version,
        keepalive: Keepalive,
        renewal: impl Future<Output = ()>,
    ) -> DisconnectReason
    where
        St: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    {
        let compressed = socket.codec().is_compressed();
        let (mut sink, mut stream) = socket.split();

        self.connection += 1;
        self.engine.handle(self.now(), Input::Connected { version });
        if self.store_poll.is_some() {
            self.adopt_pending();
        }
        self.publish(true, version);
        let _ = self.shared.events.send(Event::Connected {
            version,
            compressed,
        });

        let mut ping = Ticker::new(keepalive.interval, Duration::ZERO);
        let mut store_poll = Ticker::new(self.store_poll, self.store_poll.unwrap_or_default());
        // `Some` while a ping is outstanding: the deadline by which a pong must arrive.
        let mut pong_due: Option<tokio::time::Instant> = None;
        // The deadline by which the peer must have said something in OCPP.
        let idle_timeout = self.idle_timeout;
        let mut idle_due = idle_timeout.map(|idle| tokio::time::Instant::now() + idle);
        let mut renewal = std::pin::pin!(renewal);
        // `Some` once a renewal is waiting: the latest moment to reconnect for it.
        let mut renew_by: Option<tokio::time::Instant> = None;

        // Every failure inside the loop ends this *connection*, never the driver: the engine
        // has to be told the socket is gone so it can fail or requeue what was outstanding,
        // and a station has to be free to reconnect (Part 4 §5.4, which says to reconnect
        // when the connection is lost and does not enumerate the ways it can be lost).
        // Returning early — which a bare `?` on the write path did — skipped both.
        let mut ended = loop {
            match self.flush(&mut sink).await {
                Ok(Some(outcome)) => break outcome,
                Ok(None) => {}
                Err(error) => break DisconnectReason::Transport(error.to_string()),
            }
            if renew_by.is_some() && self.engine.awaiting_response() == 0 {
                break DisconnectReason::CertificateRenewal;
            }

            let sleep = self.next_deadline();
            // No `biased`: a fair poll keeps a flood of application commands from starving
            // the socket, and vice versa.
            tokio::select! {
                Some(command) = commands.recv() => self.apply(command),

                message = stream.next() => {
                    // A pong proves the peer is alive; RFC 6455 §5.5.3 does not require the
                    // payload to match, and some peers do not echo it.
                    if matches!(message, Some(Ok(Message::Pong(_)))) {
                        pong_due = None;
                    }
                    if let (Some(Ok(Message::Text(_))), Some(idle)) = (&message, idle_timeout) {
                        idle_due = Some(tokio::time::Instant::now() + idle);
                    }
                    if let Some(ended) = self.on_message(message, &mut sink).await {
                        break ended;
                    }
                }

                () = sleep => self.on_timeout(),

                () = ping.tick() => {
                    if pong_due.is_none() {
                        pong_due = Some(tokio::time::Instant::now() + keepalive.timeout);
                    }
                    if let Err(error) = sink.send(Message::Ping(Vec::new())).await {
                        break DisconnectReason::Transport(error.to_string());
                    }
                }

                () = store_poll.tick() => self.adopt_pending(),

                // Part 4 §5.3: the ping is the end-to-end liveness check. A connection that
                // stops answering is gone, however healthy the TCP socket still looks.
                () = until(pong_due) => {
                    break DisconnectReason::PongTimeout(keepalive.timeout);
                }

                () = &mut renewal, if renew_by.is_none() => {
                    renew_by =
                        Some(tokio::time::Instant::now() + self.engine.config().call_timeout);
                }

                () = until(renew_by) => break DisconnectReason::CertificateRenewal,

                // The CSMS's idle timeout: a peer that keeps answering pings but never speaks
                // OCPP holds a connection slot, and its identity, for nothing.
                () = until(idle_due) => {
                    break DisconnectReason::Idle(idle_timeout.unwrap_or_default());
                }
            }
        };

        self.engine.handle(self.now(), Input::Disconnected);
        // Losing the connection may be what completes a drain; the session is then over, not
        // merely this connection.
        if let (_, Some(closed)) = self.settle() {
            ended = closed;
        }
        let _ = self.shared.events.send(Event::Disconnected {
            reason: ended.clone(),
        });
        // Our own close frame: ours to send when the engine or an idle timeout ended it.
        let close = match &ended {
            DisconnectReason::Closed(_) | DisconnectReason::CertificateRenewal => {
                Some(CloseFrame::new(CloseCode::NORMAL, ""))
            }
            DisconnectReason::Idle(_) => Some(CloseFrame::new(CloseCode::POLICY, "idle")),
            _ => None,
        };
        // A peer that no longer answers gets no farewell: writing to it can only stall.
        if !matches!(ended, DisconnectReason::PongTimeout(_)) {
            if let Ok(socket) = stream.reunite(sink) {
                finish(socket, close).await;
            }
        }
        ended
    }

    /// Runs the session without a connection until `wait` completes: calls are queued, stored
    /// or refused, timers fire, and a drain can finish.
    ///
    /// # Errors
    ///
    /// The engine closed the session; `wait` was dropped.
    pub async fn offline<T>(
        &mut self,
        commands: &mut mpsc::Receiver<Command>,
        wait: impl Future<Output = T>,
    ) -> Result<T, DisconnectReason> {
        let mut wait = std::pin::pin!(wait);
        loop {
            if let (_, Some(closed)) = self.settle() {
                return Err(closed);
            }
            let sleep = self.next_deadline();
            tokio::select! {
                done = &mut wait => return Ok(done),
                Some(command) = commands.recv() => self.apply(command),
                () = sleep => self.on_timeout(),
            }
        }
    }

    fn on_timeout(&mut self) {
        let now = self.now();
        self.engine.handle(now, Input::Timeout);
        self.timers.retain(|_, at| *at > now);
    }

    /// Handles one message off the socket. `Some` ends the connection.
    async fn on_message<Si>(
        &mut self,
        message: Option<Result<Message, WsError>>,
        sink: &mut Si,
    ) -> Option<DisconnectReason>
    where
        Si: futures_util::Sink<Message, Error = WsError> + Unpin,
    {
        match message {
            Some(Ok(Message::Text(text))) => {
                self.engine.handle(self.now(), Input::Received(&text));
                None
            }
            Some(Ok(Message::Ping(payload))) => {
                // RFC 6455 §5.5.2: answer as soon as practical.
                sink.send(Message::Pong(payload))
                    .await
                    .err()
                    .map(|error| DisconnectReason::Transport(error.to_string()))
            }
            // Part 4 §4.1: OCPP-J is text-only. A binary frame — and a pong, already
            // accounted for by the caller — is ignored rather than treated as fatal.
            Some(Ok(Message::Pong(_) | Message::Binary(_))) => None,
            Some(Ok(Message::Close(frame))) => {
                // §5.5.1: echo the close, then stop.
                let echo = frame.as_ref().map(|frame| CloseFrame::new(frame.code, ""));
                let _ = sink.send(Message::Close(echo)).await;
                Some(DisconnectReason::PeerClosed(frame))
            }
            Some(Err(error)) => {
                // A protocol error deserves the close code RFC 6455 assigns it, so the peer
                // learns what it did wrong.
                if let Some(code) = error.close_code() {
                    let _ = sink
                        .send(Message::Close(Some(CloseFrame::new(
                            code,
                            error.to_string(),
                        ))))
                        .await;
                }
                Some(DisconnectReason::Transport(error.to_string()))
            }
            None => Some(DisconnectReason::Transport("stream ended".to_owned())),
        }
    }

    /// Fails every outstanding call, for a session that ends without the engine running.
    pub fn abandon(&mut self, why: &CallFailure) {
        for (_, call) in self.pending.drain() {
            let _ = call.reply.send(Err(why.clone()));
        }
    }

    fn apply(&mut self, command: Command) {
        match command {
            Command::Call {
                number,
                action,
                payload,
                options,
                reply,
            } => {
                let durable = options.persist.unwrap_or_else(|| {
                    crate::actions::is_transaction_related(self.engine.version(), &action)
                });
                if reply.is_closed() && !durable {
                    return;
                }
                match self.engine.call_with(self.now(), &action, payload, options) {
                    Ok(token) => {
                        let call = PendingCall {
                            number,
                            durable,
                            reply,
                        };
                        self.pending.insert(token, call);
                    }
                    Err(error) => {
                        let _ = reply.send(Err(CallFailure::Rejected(CallError::internal(
                            error.to_string(),
                        ))));
                    }
                }
            }
            Command::Abandon { number } => {
                let abandoned = self
                    .pending
                    .iter()
                    .find(|(_, call)| call.number == number && !call.durable)
                    .map(|(token, _)| *token);
                if let Some(token) = abandoned {
                    self.engine.cancel(self.now(), token);
                }
            }
            Command::RejectResult { id, error } => {
                // Only 2.1 has CALLRESULTERROR; on older versions the engine says so and the
                // failure has already been reported to the caller.
                let _ = self.engine.reject_result(self.now(), &id, error);
            }
            Command::Respond {
                connection,
                id,
                result,
            } => {
                // The connection that asked is gone, and with it whoever waited for this.
                if connection != self.connection || !self.engine.is_connected() {
                    return;
                }
                let now = self.now();
                // Each request is answered once, so its id is still open.
                let _ = match result {
                    Ok(payload) => self.engine.respond(now, &id, &payload),
                    Err(error) => self.engine.respond_error(now, &id, error),
                };
            }
            Command::Shutdown { deadline } => {
                let now = self.now();
                self.engine.shutdown(now, now.saturating_add(deadline));
            }
        }
    }

    /// Carries out the engine's outputs and writes its frames.
    ///
    /// Returns `Some` when the engine asked for the connection to close.
    async fn flush<Si>(&mut self, sink: &mut Si) -> Result<Option<DisconnectReason>, TransportError>
    where
        Si: futures_util::Sink<Message, Error = WsError> + Unpin,
    {
        let (frames, close) = self.settle();
        if !frames.is_empty() {
            for frame in frames {
                sink.feed(Message::Text(frame)).await?;
            }
            sink.flush().await?;
        }
        Ok(close)
    }

    /// Carries out the engine's outputs — completing calls, spawning handler tasks, arming
    /// timers — and returns the frames to write, and why to close if the engine wants that.
    fn settle(&mut self) -> (Vec<String>, Option<DisconnectReason>) {
        let mut close = None;
        let mut frames = Vec::new();
        while let Some(output) = self.engine.poll_output() {
            match output {
                Output::Transmit(text) => frames.push(text),
                Output::Request(request) => self.dispatch(request),
                Output::Outcome(outcome) => {
                    if let Some(call) = self.pending.remove(&outcome.token) {
                        let id = outcome.id;
                        let _ = call.reply.send(outcome.result.map(|answer| (answer, id)));
                    }
                }
                Output::SetTimer { timer, at } => {
                    self.timers.insert(timer, at);
                }
                Output::ClearTimer(timer) => {
                    self.timers.remove(&timer);
                }
                Output::BootState(state) => {
                    let _ = self.shared.events.send(Event::BootState(state));
                }
                Output::ClockSample(sample) => {
                    let _ = self.shared.events.send(Event::ClockSample(sample));
                }
                Output::ResultRejected { id, error } => {
                    let _ = self.shared.events.send(Event::ResultRejected { id, error });
                }
                Output::Violation(violation) => {
                    let _ = self.shared.events.send(Event::Violation(violation));
                }
                Output::Close(reason) => close = Some(DisconnectReason::Closed(reason)),
                Output::RateLimited => {
                    let _ = self.shared.events.send(Event::RateLimited);
                }
            }
        }
        let version = self.engine.version();
        self.publish(self.engine.is_connected(), version);
        (frames, close)
    }

    fn dispatch(&self, request: IncomingRequest) {
        let handler = self.handler.clone();
        let shared = self.shared.clone();
        let slots = self.slots.clone();
        let ctx = Ctx::new(shared.clone(), self.engine.version(), request.id.clone());
        let connection = self.connection;
        // FR.07 — a SEND is never answered.
        let send = if request.kind == crate::message::MessageKind::Send {
            let Ok(permit) = self.sends.clone().try_acquire_owned() else {
                let _ = shared
                    .events
                    .send(Event::Violation(ProtocolViolation::TooManySends {
                        action: request.action,
                    }));
                return;
            };
            Some(permit)
        } else {
            None
        };
        let id = request.id.clone();
        tokio::spawn(async move {
            // Acquiring the permit *inside* the task keeps the driver loop non-blocking:
            // the request waits its turn instead of the socket doing so.
            let Ok(_permit) = slots.acquire().await else {
                return;
            };
            let result = handler.on_request(ctx, request).await;
            if send.is_some() {
                return;
            }
            let respond = Command::Respond {
                connection,
                id,
                result,
            };
            let _ = shared.commands.send(respond).await;
        });
    }

    fn publish(&self, connected: bool, version: Version) {
        let next = SessionState {
            connected,
            version,
            boot: self.engine.boot_state(),
            queued: self.engine.queued(),
        };
        self.state.send_if_modified(|state| {
            if *state == next {
                false
            } else {
                *state = next;
                true
            }
        });
    }

    /// Sleeps until the earliest armed timer, or forever when none is armed.
    fn next_deadline(&self) -> impl Future<Output = ()> + use<S> {
        let next = self.timers.values().min().copied();
        let started = self.started;
        async move {
            match next {
                Some(at) => {
                    tokio::time::sleep_until(started + Duration::from_millis(at.as_millis())).await;
                }
                None => std::future::pending::<()>().await,
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn shared_for_tests(identity: &str) -> Arc<Shared> {
    let (commands, _) = mpsc::channel(1);
    let (_, state) = watch::channel(SessionState {
        connected: false,
        version: Version::V2_1,
        boot: BootState::Idle,
        queued: 0,
    });
    Arc::new(Shared {
        session_id: std::sync::OnceLock::new(),
        identity: Identity::new(identity).unwrap(),
        remote: None,
        session: SessionContext::empty(),
        decode: DecodeOptions::default(),
        commands,
        calls: AtomicU64::new(0),
        events: broadcast::channel(1).0,
        state,
        ended: watch::channel(None).0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_aborted_or_panicked_task_still_ends_its_handles() {
        for panics in [false, true] {
            let shared = shared_for_tests("CS-GUARD");
            let handle = Handle::new(shared.clone());
            let guard = EndGuard(shared.clone());
            let task = tokio::spawn(async move {
                let _guard = guard;
                assert!(!panics, "the session task failed");
                std::future::pending::<()>().await;
            });
            if !panics {
                task.abort();
            }
            let _ = task.await;
            let ended = tokio::time::timeout(Duration::from_secs(1), handle.closed())
                .await
                .expect("closed() resolves");
            assert!(matches!(ended, Ended::Stopped), "{ended}");
            assert!(handle.wait_ready().await.is_err());
        }
    }

    #[test]
    fn the_first_cause_wins() {
        let shared = shared_for_tests("CS-GUARD");
        shared.end(Ended::Disconnected(DisconnectReason::Idle(
            Duration::from_secs(5),
        )));
        drop(EndGuard(shared.clone()));
        shared.end(Ended::Stopped);
        let handle = Handle::new(shared);
        assert!(matches!(
            handle.ended(),
            Some(Ended::Disconnected(DisconnectReason::Idle(_)))
        ));
    }
}
