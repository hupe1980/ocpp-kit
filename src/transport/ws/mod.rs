//! A WebSocket implementation for OCPP-J.
//!
//! OCPP 2.1 makes RFC 7692 `permessage-deflate` **required** for a CSMS and a Local Controller
//! (Part 4 §3.4 Table 2), and no general-purpose Rust WebSocket crate implements it — the
//! frame layer has to surface `RSV1`, and the ones that do not simply reject it. So the frame
//! layer lives here.
//!
//! It is deliberately narrow: OCPP-J uses text messages, ping/pong and close, over a
//! handshake this crate already performs itself in order to answer 404 and 401 correctly. What
//! is *not* narrow is the validation — every rule RFC 6455 places on a frame is enforced, and
//! each has a test named after it.

pub(crate) mod codec;
pub(crate) mod frame;
pub(crate) mod handshake;

#[cfg(feature = "compression")]
pub mod deflate;

pub use codec::{Config, Message, ProtocolError, Role, WsCodec, WsError};
pub use frame::{CloseCode, CloseFrame};

use std::time::Duration;

use super::stream::WriteStall;
use futures_util::SinkExt as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_util::codec::{Framed, FramedParts};

/// A WebSocket connection: a `Stream` of [`Message`]s and a `Sink` for them.
pub type WebSocket<S> = Framed<WriteStall<S>, WsCodec>;

/// How long a peer gets to take in the end of a connection.
const LINGER: Duration = Duration::from_millis(500);

/// Ends a connection: our close frame, if it is ours to send, then the end of our side, then
/// whatever the peer still says until it has ended its own (RFC 6455 §7.1.1).
///
/// Dropping the socket while the peer's bytes sit unread makes TCP reset the connection, and
/// the reset discards what the peer has not read yet: the close frame, and any answer before
/// it.
pub(crate) async fn finish<S>(mut socket: WebSocket<S>, frame: Option<CloseFrame>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ending = async {
        if let Some(frame) = frame {
            socket.send(Message::Close(Some(frame))).await.ok()?;
        }
        let mut io = socket.into_inner();
        io.shutdown().await.ok()?;
        let mut unread = [0; 1024];
        while io.read(&mut unread).await.ok()? > 0 {}
        Some(())
    };
    let _ = tokio::time::timeout(LINGER, ending).await;
}

/// Wraps a socket whose handshake is already done.
///
/// `leftover` is whatever arrived in the same read as the end of the HTTP head — on a fast
/// link the first OCPP message routinely does, and dropping it would lose a `BootNotification`.
pub(crate) fn attach<S>(io: S, codec: WsCodec, leftover: &[u8]) -> WebSocket<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut parts = FramedParts::new(WriteStall::new(io), codec);
    parts.read_buf = bytes::BytesMut::from(leftover);
    Framed::from_parts(parts)
}
