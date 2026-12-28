//! Layer 3 — Tokio + WebSocket transport (feature `tokio`).
//!
//! Three roles, one engine:
//!
//! * [`Station`] — a Charging Station client, with subprotocol negotiation, security
//!   profiles 1–3, WebSocket ping, and reconnect back-off exactly as Part 4 §5.4 defines it.
//! * [`Csms`] — a CSMS server, with a per-identity session router, single-active-connection
//!   policy, constant-time Basic authentication and the 404 / 401 / "no subprotocol" rules
//!   of Part 4 §3.1.
//! * [`LocalController`] — the Part 4 chapter 6 proxy: one upstream connection per attached
//!   station under the *same* identity, close propagation in both directions, and
//!   frame-level relaying so signed messages survive untouched.
//!
//! All three drive the same [`Engine`](crate::engine::Engine); the transport only moves
//! bytes and time.

mod connection;
mod csms;
mod local_controller;
mod network_profile;
mod security;
mod station;
mod stream;
#[cfg(feature = "rustls")]
mod tls;
mod ws;

pub use connection::{
    BoxFuture, Ctx, DisconnectReason, Ended, Event, Events, Handle, Handler, Keepalive,
    NotImplemented, SessionContext, SessionState,
};
pub use csms::{
    AcceptEveryStation, Admission, Auth, AuthOutcome, Authenticator, Csms, CsmsBuilder, CsmsHandle,
    Refusal, SessionEvent, SessionId,
};
pub use local_controller::{
    Direction, LocalController, LocalControllerBuilder, PassThrough, RefuseActions, Relay,
    RelayDecision, UpstreamCredentials,
};
pub use network_profile::{NetworkProfile, NetworkProfiles};
pub use security::{
    AUTHORIZATION_KEY_MAX_BYTES, AUTHORIZATION_KEY_MIN_BYTES, BASIC_AUTH_INTEROPERABLE_MAX_LEN,
    BASIC_AUTH_MAX_LEN, BASIC_AUTH_MIN_LEN, BasicAuthPassword, ConfigurationValue, CredentialError,
    Credentials, SecurityProfile, basic_auth_header, constant_time_eq,
};
pub use station::{Station, StationBuilder};
pub use stream::MaybeTls;
#[cfg(feature = "compression")]
pub use ws::deflate::{DeflateError, DeflateParams, NegotiationError as DeflateNegotiationError};
pub use ws::handshake::UpgradeDefect;
pub use ws::{
    CloseCode, CloseFrame, Config as WsConfig, Message as WsMessage, ProtocolError, Role as WsRole,
    WsError,
};

/// Internals the crate's own WebSocket tests reach into.
///
/// Not part of the supported API: it exists so the interop suite can drive a raw socket the
/// way a peer would, and it may change without notice.
#[doc(hidden)]
pub mod ws_test_support {
    /// A client-side codec with `permessage-deflate` already negotiated.
    #[cfg(feature = "compression")]
    #[must_use]
    pub fn client_codec_with_deflate() -> super::ws::WsCodec {
        super::ws::WsCodec::new(super::ws::Role::Client, super::ws::Config::default())
            .with_deflate(super::ws::deflate::DeflateParams::default())
    }
}

/// The WebSocket codec, exposed for fuzzing.
///
/// Not part of the supported API. The frame layer is the crate's most security-sensitive
/// code — masking, fragmentation, length parsing — so `cargo fuzz run websocket` drives it
/// directly rather than through a socket.
#[doc(hidden)]
pub mod ws_fuzz {
    pub use super::ws::{Config, Message, Role, WsCodec, WsError};
    use bytes::BytesMut;
    use tokio_util::codec::{Decoder as _, Encoder as _};

    /// Decodes one message, if the buffer holds a whole one.
    pub fn decode(codec: &mut WsCodec, buffer: &mut BytesMut) -> Result<Option<Message>, WsError> {
        codec.decode(buffer)
    }

    /// Parses `head` as an upgrade request (everything up to the first blank line, or all of
    /// it) and returns the first rule it breaks.
    pub fn upgrade_defect(head: &[u8]) -> Option<super::UpgradeDefect> {
        let end = head
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap_or(head.len());
        let request = super::ws::handshake::UpgradeRequest::new(super::ws::handshake::Head::parse(
            &head[..end],
            Vec::new(),
        ));
        // The other readers of a request the server runs before it answers.
        let _ = (request.identity(), request.subprotocols());
        request.upgrade_defect()
    }

    /// Encodes one message.
    pub fn encode(
        codec: &mut WsCodec,
        message: Message,
        buffer: &mut BytesMut,
    ) -> Result<(), WsError> {
        codec.encode(message, buffer)
    }
}
#[cfg(feature = "rustls")]
pub use tls::{ClientTls, ClientTlsBuilder, ServerTls, ServerTlsBuilder, TlsError};

use core::fmt;

/// Anything that can go wrong while moving OCPP over a socket.
#[derive(Debug)]
#[non_exhaustive]
pub enum TransportError {
    /// The TCP or TLS connection failed.
    Io(std::io::Error),
    /// The WebSocket layer failed.
    WebSocket(ws::WsError),
    /// Subprotocol negotiation failed (Part 4 §3.1.2).
    Negotiation(crate::version::NegotiationError),
    /// The URL could not be used.
    Url(String),
    /// The CSMS rejected the handshake.
    Rejected {
        /// The HTTP status it answered with — 401 for bad credentials, 404 for an unknown
        /// Charging Station identity (Part 4 §3.2; §3.3 in 2.1).
        status: u16,
    },
    /// A credential does not satisfy the rules of the negotiated version.
    Credential(CredentialError),
    /// The configuration is incomplete or contradictory. Yours to fix; retrying cannot help.
    Configuration(String),
    /// The peer answered the handshake with something that is not a valid WebSocket upgrade.
    Handshake(String),
    /// The peer did not answer in time.
    Timeout {
        /// What was being waited for.
        waiting_for: &'static str,
    },
    /// The durable message store failed.
    Store(crate::engine::StoreError),
    /// The session ended.
    Closed,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Io(error) => write!(f, "i/o error: {error}"),
            TransportError::WebSocket(error) => write!(f, "websocket error: {error}"),
            TransportError::Negotiation(error) => write!(f, "{error}"),
            TransportError::Url(url) => write!(f, "unusable URL: {}", without_userinfo(url)),
            TransportError::Rejected { status } => {
                write!(f, "the CSMS rejected the handshake with HTTP {status}")
            }
            TransportError::Credential(error) => write!(f, "{error}"),
            TransportError::Configuration(what) => write!(f, "configuration error: {what}"),
            TransportError::Handshake(what) => write!(f, "handshake failed: {what}"),
            TransportError::Timeout { waiting_for } => {
                write!(f, "timed out waiting for {waiting_for}")
            }
            TransportError::Store(error) => write!(f, "message store error: {error}"),
            TransportError::Closed => f.write_str("the session is closed"),
        }
    }
}

/// `url` with any `user:password@` in its authority replaced by `***@`, so an error never
/// prints a credential someone put in a URL.
fn without_userinfo(url: &str) -> std::borrow::Cow<'_, str> {
    let start = url.find("://").map_or(0, |i| i + 3);
    let end = url[start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| start + i);
    match url[start..end].rfind('@') {
        Some(at) => format!("{}***{}", &url[..start], &url[start + at..]).into(),
        None => url.into(),
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TransportError::Io(error) => Some(error),
            TransportError::WebSocket(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for TransportError {
    fn from(error: std::io::Error) -> Self {
        TransportError::Io(error)
    }
}

impl From<ws::WsError> for TransportError {
    fn from(error: ws::WsError) -> Self {
        TransportError::WebSocket(error)
    }
}

impl From<crate::version::NegotiationError> for TransportError {
    fn from(error: crate::version::NegotiationError) -> Self {
        TransportError::Negotiation(error)
    }
}

impl From<CredentialError> for TransportError {
    fn from(error: CredentialError) -> Self {
        TransportError::Credential(error)
    }
}

impl From<crate::engine::StoreError> for TransportError {
    fn from(error: crate::engine::StoreError) -> Self {
        TransportError::Store(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_error_never_prints_userinfo() {
        let error = TransportError::Url("wss://cp1:s3cret@csms.example:443/ocpp".into());
        assert_eq!(
            error.to_string(),
            "unusable URL: wss://***@csms.example:443/ocpp"
        );
        assert_eq!(
            TransportError::Url("ftp://host/a@b".into()).to_string(),
            "unusable URL: ftp://host/a@b",
            "an @ in the path is not userinfo"
        );
        assert_eq!(
            TransportError::Url("not a url".into()).to_string(),
            "unusable URL: not a url"
        );
    }
}
