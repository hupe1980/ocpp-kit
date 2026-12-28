//! A socket that may or may not be wrapped in TLS.

use std::future::Future as _;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Sleep;

/// Either a plain TCP stream (security profile 1) or a TLS stream (profiles 2 and 3).
#[derive(Debug)]
pub enum MaybeTls {
    /// An unencrypted connection.
    Plain(TcpStream),
    /// A TLS client connection.
    #[cfg(feature = "rustls")]
    ClientTls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    /// A TLS server connection.
    #[cfg(feature = "rustls")]
    ServerTls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl MaybeTls {
    /// The DER-encoded end-entity certificate the peer presented, if any.
    ///
    /// A CSMS uses it to bind a security-profile-3 connection to a Charging Station identity.
    #[must_use]
    pub fn peer_certificate(&self) -> Option<Vec<u8>> {
        match self {
            #[cfg(feature = "rustls")]
            MaybeTls::ServerTls(stream) => stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(<[_]>::first)
                .map(|cert| cert.as_ref().to_vec()),
            _ => None,
        }
    }
}

macro_rules! project {
    ($self:ident, $stream:ident => $body:expr) => {
        match $self.get_mut() {
            MaybeTls::Plain($stream) => $body,
            #[cfg(feature = "rustls")]
            MaybeTls::ClientTls($stream) => $body,
            #[cfg(feature = "rustls")]
            MaybeTls::ServerTls($stream) => $body,
        }
    };
}

impl AsyncRead for MaybeTls {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        project!(self, stream => Pin::new(stream).poll_read(cx, buf))
    }
}

impl AsyncWrite for MaybeTls {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        project!(self, stream => Pin::new(stream).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        project!(self, stream => Pin::new(stream).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        project!(self, stream => Pin::new(stream).poll_shutdown(cx))
    }
}

/// How long a write may make no progress before the connection counts as dead.
///
/// Progress, not completion: a large message over a slow mobile link takes as long as it takes.
const WRITE_STALL: Duration = Duration::from_secs(30);

/// A socket whose writes fail once the peer has accepted nothing for [`WRITE_STALL`].
///
/// A peer that stops reading would otherwise hold whoever writes to it, and with it every
/// timer of that session, until TCP gives up.
#[derive(Debug)]
pub struct WriteStall<S> {
    inner: S,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl<S> WriteStall<S> {
    pub(crate) const fn new(inner: S) -> Self {
        Self {
            inner,
            stalled: None,
        }
    }

    fn watch<T>(
        &mut self,
        cx: &mut Context<'_>,
        polled: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if polled.is_ready() {
            self.stalled = None;
            return polled;
        }
        let stalled = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(WRITE_STALL)));
        stalled.as_mut().poll(cx).map(|()| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the peer stopped reading",
            ))
        })
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WriteStall<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WriteStall<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.watch(cx, polled)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_flush(cx);
        self.watch(cx, polled)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.watch(cx, polled)
    }
}

/// Accepts the next connection. Returns an error only when the listener itself is unusable.
///
/// `accept` also reports what happened to one connection, or to the network, or that the
/// process is out of file descriptors: all of that passes, and none of it is a reason to
/// take the whole server down.
pub(crate) async fn accept(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    /// `EBADF`, the same everywhere.
    const BAD_DESCRIPTOR: i32 = 9;
    loop {
        let error = match listener.accept().await {
            Ok(accepted) => return Ok(accepted),
            Err(error) => error,
        };
        if error.kind() == io::ErrorKind::InvalidInput
            || error.raw_os_error() == Some(BAD_DESCRIPTOR)
        {
            return Err(error);
        }
        #[cfg(feature = "tracing")]
        tracing::warn!(%error, "could not accept a connection");
        if !matches!(
            error.kind(),
            io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
        ) {
            // Out of descriptors or buffers: wait for a session to give some back.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// The host to resolve and to name in SNI: an IPv6 literal without its URL brackets.
pub(crate) fn bare_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

/// An interval timer for `period`; `None` — and zero, which OCPP uses for "off" — never ticks.
pub(crate) struct Ticker(Option<tokio::time::Interval>);

impl Ticker {
    /// `first` is how long until the first tick.
    pub(crate) fn new(period: Option<Duration>, first: Duration) -> Self {
        Self(period.filter(|period| !period.is_zero()).map(|period| {
            let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + first, period);
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            timer
        }))
    }

    pub(crate) async fn tick(&mut self) {
        match &mut self.0 {
            Some(timer) => {
                timer.tick().await;
            }
            None => std::future::pending().await,
        }
    }
}

/// Completes at `deadline`, or never.
pub(crate) async fn until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// Progress resets the clock, however slow; no progress for `WRITE_STALL` is an error.
    #[tokio::test(start_paused = true)]
    async fn a_write_fails_only_once_the_peer_stops_reading() {
        let (ours, mut theirs) = tokio::io::duplex(8);
        let mut socket = WriteStall::new(ours);
        let writing = tokio::spawn(async move {
            socket.write_all(&[0; 64]).await?;
            Ok::<_, io::Error>(socket)
        });
        let mut chunk = [0; 8];
        for _ in 0..8 {
            tokio::time::sleep(WRITE_STALL.mul_f32(0.9)).await;
            theirs.read_exact(&mut chunk).await.unwrap();
        }
        let mut socket = writing
            .await
            .unwrap()
            .expect("a slow peer is not a dead one");

        let started = tokio::time::Instant::now();
        let error = socket.write_all(&[0; 64]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed().as_secs(), WRITE_STALL.as_secs());
    }

    #[test]
    fn an_ipv6_literal_loses_its_brackets() {
        assert_eq!(bare_host("[::1]"), "::1");
        assert_eq!(bare_host("csms.example.com"), "csms.example.com");
    }

    #[tokio::test(start_paused = true)]
    async fn a_zero_interval_never_ticks() {
        for period in [None, Some(Duration::ZERO)] {
            let mut ticker = Ticker::new(period, Duration::ZERO);
            tokio::time::timeout(Duration::from_secs(3600), ticker.tick())
                .await
                .unwrap_err();
        }
    }
}
