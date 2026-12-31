//! What the transport does when the other side, or the network, misbehaves: silence, floods,
//! races, lost links and refusals.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures_util::StreamExt as _;
use ocpp_kit::engine::{Backoff, CallFailure, CloseReason, FileStore, IncomingRequest};
use ocpp_kit::rpc::CallError;
use ocpp_kit::transport::{
    AcceptEveryStation, Admission, Auth, AuthOutcome, BasicAuthPassword, BoxFuture, Csms,
    CsmsBuilder, CsmsHandle, Ctx, DisconnectReason, Event, Handle, Handler, LocalController,
    LocalControllerBuilder, NetworkProfile, NetworkProfiles, Refusal, SecurityProfile,
    SessionEvent, SessionId, Station, StationBuilder, TransportError,
};
use ocpp_kit::types::{DateTime, Identity};
use ocpp_kit::{RawValue, Version, v2_1};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

const fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// Longer than anything here should take; only a failure waits this long.
const WAIT: Duration = secs(10);

fn retry_after(wait: Duration) -> Backoff {
    Backoff {
        wait_minimum: wait,
        random_range: Duration::ZERO,
        repeat_times: 0,
    }
}

fn station(url: impl Into<String>) -> StationBuilder {
    Station::builder()
        .identity("CS-1")
        .unwrap()
        .url(url)
        .versions([Version::V2_1])
        .password(BasicAuthPassword::utf8("0123456789abcdef").unwrap())
        .backoff(retry_after(ms(100)))
}

fn started(seq_no: i32) -> v2_1::TransactionEventRequest {
    v2_1::TransactionEventRequest::new(
        v2_1::TransactionEventEnum::Started,
        DateTime::now(),
        v2_1::TriggerReason::from_wire("CablePluggedIn"),
        seq_no,
        v2_1::Transaction::new("tx-1"),
    )
}

async fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

async fn csms(configure: impl FnOnce(CsmsBuilder) -> CsmsBuilder) -> (SocketAddr, CsmsHandle) {
    let (listener, addr) = listen().await;
    let builder = Csms::builder().bind(addr).authenticate(AcceptEveryStation);
    let csms = configure(builder).build().unwrap();
    let handle = csms.handle();
    tokio::spawn(csms.serve_on(listener));
    (addr, handle)
}

async fn local_controller(
    upstream: SocketAddr,
    configure: impl FnOnce(LocalControllerBuilder) -> LocalControllerBuilder,
) -> SocketAddr {
    let (listener, addr) = listen().await;
    let builder = LocalController::builder()
        .bind(addr)
        .upstream(format!("ws://{upstream}"));
    tokio::spawn(configure(builder).build().unwrap().serve_on(listener));
    addr
}

/// Accepts one WebSocket as a reference CSMS that says only what the test tells it to.
async fn reference_csms(
    listener: &TcpListener,
    subprotocol: &'static str,
) -> tokio_tungstenite::WebSocketStream<TcpStream> {
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
    let (stream, _) = listener.accept().await.unwrap();
    #[allow(clippy::result_large_err, clippy::unnecessary_wraps)]
    let choose = |_: &Request, mut response: Response| {
        let version = subprotocol.parse().unwrap();
        response
            .headers_mut()
            .insert("sec-websocket-protocol", version);
        Ok(response)
    };
    tokio_tungstenite::accept_hdr_async(stream, choose)
        .await
        .unwrap()
}

fn upgrade(path: &str, extra: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Protocol: ocpp2.1\r\n{extra}\r\n"
    )
}

/// Upgrades by hand and returns the socket with the response head.
async fn raw_client(addr: SocketAddr, path: &str, extra: &str) -> (TcpStream, String) {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket
        .write_all(upgrade(path, extra).as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match timeout(WAIT, socket.read_u8()).await.expect("an answer") {
            Ok(byte) => head.push(byte),
            Err(_) => break,
        }
    }
    (socket, String::from_utf8(head).unwrap())
}

/// A final client frame with an all-zero mask.
fn masked(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x80 | opcode];
    if payload.len() < 126 {
        frame.push(0x80 | u8::try_from(payload.len()).unwrap());
    } else {
        frame.push(0x80 | 0x7e);
        frame.extend(u16::try_from(payload.len()).unwrap().to_be_bytes());
    }
    frame.extend([0; 4]);
    frame.extend(payload);
    frame
}

/// Whether the peer has closed this socket, reading what it still sends.
async fn is_closed(socket: &mut TcpStream) -> bool {
    let mut buffer = [0; 1024];
    loop {
        match timeout(ms(50), socket.read(&mut buffer)).await {
            Ok(Ok(0) | Err(_)) => return true,
            Ok(Ok(_)) => {}
            Err(_) => return false,
        }
    }
}

/// The next text message; pings in between are skipped.
async fn read_text(socket: &mut TcpStream) -> String {
    timeout(WAIT, async {
        loop {
            let opcode = socket.read_u8().await.unwrap() & 0x0f;
            let length = match socket.read_u8().await.unwrap() {
                126 => usize::from(socket.read_u16().await.unwrap()),
                short => usize::from(short),
            };
            let mut payload = vec![0; length];
            socket.read_exact(&mut payload).await.unwrap();
            if opcode == 0x01 {
                return String::from_utf8(payload).unwrap();
            }
        }
    })
    .await
    .expect("a message")
}

async fn eventually(what: &str, mut holds: impl FnMut() -> bool) {
    timeout(WAIT, async {
        while !holds() {
            sleep(ms(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never happened: {what}"));
}

fn identity(name: &str) -> Identity {
    Identity::new(name).unwrap()
}

async fn session(csms: &CsmsHandle, name: &str) -> Handle {
    eventually("the session opens", || {
        csms.session(&identity(name)).is_some()
    })
    .await;
    csms.session(&identity(name)).unwrap()
}

// --- a station without a CSMS ----------------------------------------------------------------

/// E04: what a transaction produces while offline survives a restart, so it must reach the
/// store at once, not when the link is back. A call that cannot wait says so at once.
#[tokio::test]
async fn an_offline_station_stores_its_transactions_and_fails_the_rest() {
    let path = std::env::temp_dir().join(format!("ocpp-kit-offline-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let handle = station("ws://127.0.0.1:1/ocpp")
        .backoff(retry_after(secs(3600)))
        .store(FileStore::open(&path).unwrap())
        .build()
        .unwrap()
        .spawn()
        .unwrap();
    for seq_no in 0..20 {
        let handle = handle.clone();
        tokio::spawn(async move { handle.call(started(seq_no)).await });
    }
    eventually("all 20 are queued", || handle.state().queued == 20).await;
    let journal = std::fs::read_to_string(&path).unwrap();
    assert_eq!(journal.matches("\"TransactionEvent\"").count(), 20);

    let refused = timeout(WAIT, handle.call(v2_1::HeartbeatRequest::new())).await;
    assert!(matches!(refused, Ok(Err(CallFailure::Disconnected))));

    // Nothing to drain to: shutdown does not wait out the back-off.
    let asked = Instant::now();
    timeout(WAIT, handle.shutdown(secs(1))).await.unwrap();
    assert!(asked.elapsed() < secs(5));
    assert!(handle.ended().is_some_and(|ended| ended.is_requested()));
    let _ = std::fs::remove_file(&path);
}

/// A server that accepts the TCP connection and says nothing must not hold a station that has
/// somewhere else to try, and must not keep one from shutting down.
#[tokio::test]
async fn a_silent_server_costs_one_connect_timeout() {
    let (listener, addr) = listen().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            held.push(listener.accept().await.unwrap());
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    let handle = station(format!("ws://{addr}/ocpp"))
        .connect_timeout(ms(200))
        .build()
        .unwrap()
        .spawn()
        .unwrap();
    let mut events = handle.events();
    let error = timeout(WAIT, async {
        loop {
            if let Some(Event::ConnectFailed { error, .. }) = events.recv().await {
                return error;
            }
        }
    })
    .await
    .unwrap();
    assert!(
        matches!(*error, TransportError::Timeout { .. }),
        "{error:?}"
    );
    eventually("it dials again", || accepted.load(Ordering::SeqCst) >= 2).await;
    timeout(secs(3), handle.shutdown(secs(1))).await.unwrap();
}

/// A shutdown asked for while a call is in flight still holds when the link goes away instead
/// of the answer arriving: the station does not come back.
#[tokio::test]
async fn a_station_told_to_stop_does_not_reconnect() {
    let (listener, addr) = listen().await;
    let handle = station(format!("ws://{addr}/ocpp"))
        .build()
        .unwrap()
        .spawn()
        .unwrap();
    let mut socket = reference_csms(&listener, "ocpp2.1").await;
    let caller = handle.clone();
    tokio::spawn(async move {
        caller
            .call(v2_1::BootNotificationRequest::new(
                v2_1::ChargingStation::new("m", "v"),
                v2_1::BootReason::PowerUp,
            ))
            .await
    });
    socket.next().await.unwrap().unwrap();
    let stopping = handle.clone();
    let stop = tokio::spawn(async move { stopping.shutdown(secs(10)).await });
    sleep(ms(100)).await;
    drop(socket);
    timeout(secs(5), stop).await.unwrap().unwrap();
    assert!(handle.ended().is_some_and(|ended| ended.is_requested()));
    assert!(timeout(ms(500), listener.accept()).await.is_err());
}

#[tokio::test]
async fn a_station_connects_to_an_ipv6_literal() {
    let Ok(listener) = TcpListener::bind("[::1]:0").await else {
        eprintln!("skipped: this machine has no IPv6 loopback");
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let handle = station(format!("ws://[::1]:{port}/ocpp"))
        .build()
        .unwrap()
        .spawn()
        .unwrap();
    let _socket = timeout(WAIT, reference_csms(&listener, "ocpp2.1"))
        .await
        .unwrap();
    let version = timeout(WAIT, handle.wait_connected()).await.unwrap();
    assert_eq!(version.unwrap(), Version::V2_1);
}

/// A05.FR.06: once a station has connected with a higher security profile, blocking that way
/// in does not push it back to a lower one.
#[tokio::test]
async fn a_station_does_not_fall_back_to_a_lower_security_profile() {
    let (secured, secured_addr) = listen().await;
    let (unsecured, unsecured_addr) = listen().await;
    let handle = Station::builder()
        .identity("CS-1")
        .unwrap()
        .versions([Version::V1_6])
        .network_profiles(
            NetworkProfiles::new([
                NetworkProfile::new(1, format!("ws://{secured_addr}/ocpp"))
                    .password(BasicAuthPassword::raw(*b"0123456789abcdef")),
                NetworkProfile::new(2, format!("ws://{unsecured_addr}/ocpp"))
                    .security_profile(SecurityProfile::Unsecured),
            ])
            .connection_attempts(1),
        )
        .backoff(retry_after(ms(20)))
        .build()
        .unwrap()
        .spawn()
        .unwrap();
    let mut events = handle.events();
    let socket = reference_csms(&secured, "ocpp1.6").await;
    timeout(WAIT, handle.wait_connected())
        .await
        .unwrap()
        .unwrap();
    drop(socket);
    // Dropping each connection fails it at once; Windows takes 2 s to report a closed port.
    tokio::spawn(async move {
        while let Ok((connection, _)) = secured.accept().await {
            drop(connection);
        }
    });

    let (mut removed, mut failures) = (Vec::new(), 0);
    timeout(WAIT, async {
        while failures < 5 {
            match events.recv().await.unwrap() {
                Event::NetworkProfilesRemoved {
                    configuration_slots,
                } => removed = configuration_slots,
                Event::ConnectFailed {
                    configuration_slot, ..
                } => {
                    assert_eq!(configuration_slot, 1);
                    failures += 1;
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(removed, [2]);
    assert!(timeout(ms(50), unsecured.accept()).await.is_err());
}

/// OCPP configures "no pings" as `WebSocketPingInterval` 0.
#[tokio::test]
async fn a_zero_ping_interval_turns_pings_off() {
    let (listener, addr) = listen().await;
    let handle = station(format!("ws://{addr}/ocpp"))
        .ping_interval(Some(Duration::ZERO))
        .build()
        .unwrap()
        .spawn()
        .unwrap();
    let mut socket = reference_csms(&listener, "ocpp2.1").await;
    assert!(timeout(ms(500), socket.next()).await.is_err());
    assert!(handle.state().connected);
}

// --- a CSMS and its sessions -----------------------------------------------------------------

/// However many sockets of one station race, one session is left, on the wire and in the table.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_connections_leave_one_session() {
    let (addr, csms) = csms(|builder| builder).await;
    for round in 0..20 {
        let name = format!("CS-{round}");
        let connecting: Vec<_> = (0..8)
            .map(|_| {
                let path = format!("/ocpp/{name}");
                tokio::spawn(async move { raw_client(addr, &path, "").await.0 })
            })
            .collect();
        let mut sockets = Vec::new();
        for socket in connecting {
            sockets.push(socket.await.unwrap());
        }
        timeout(WAIT, async {
            loop {
                let mut open = 0;
                for socket in &mut sockets {
                    open += usize::from(!is_closed(socket).await);
                }
                if open == 1 {
                    break;
                }
                assert_ne!(open, 0, "all sessions of {name} are gone");
            }
        })
        .await
        .unwrap();
        assert!(csms.session(&identity(&name)).is_some());
    }
    eventually("every session is gone", || csms.is_empty()).await;
}

/// A station that connects and hangs up at once leaves nothing behind.
#[tokio::test(flavor = "multi_thread")]
async fn sessions_that_close_at_once_leave_no_phantom() {
    let (addr, csms) = csms(|builder| builder).await;
    for round in 0..10 {
        let connecting: Vec<_> = (0..50)
            .map(|index| {
                tokio::spawn(async move {
                    let mut request =
                        upgrade(&format!("/ocpp/CS-{round}-{index}"), "").into_bytes();
                    request.extend(masked(8, &[]));
                    let mut socket = TcpStream::connect(addr).await.unwrap();
                    socket.write_all(&request).await.unwrap();
                    let _ = socket.read_to_end(&mut Vec::new()).await;
                })
            })
            .collect();
        for connection in connecting {
            connection.await.unwrap();
        }
    }
    eventually("every session is gone", || csms.is_empty()).await;
}

/// The events of a reconnect name their sessions, so the late `Closed` of the old one is not
/// mistaken for the station going offline.
#[tokio::test]
async fn a_superseded_session_is_told_apart_from_its_successor() {
    let (addr, csms) = csms(|builder| builder.max_connections(1)).await;
    let mut events = csms.events();
    // At capacity, a station may still replace its own session; another may not come in.
    let (_first, head) = raw_client(addr, "/ocpp/CS-1", "").await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    session(&csms, "CS-1").await;
    let (_second, head) = raw_client(addr, "/ocpp/CS-1", "").await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    let (_other, head) = raw_client(addr, "/ocpp/CS-2", "").await;
    assert!(head.starts_with("HTTP/1.1 503"), "{head}");

    let (mut opened, mut superseded, mut closed) = (Vec::new(), Vec::new(), Vec::new());
    timeout(WAIT, async {
        while closed.is_empty() || opened.len() < 2 {
            match events.recv().await.unwrap() {
                SessionEvent::Opened { session, .. } => opened.push(session),
                SessionEvent::Superseded { session, .. } => superseded.push(session),
                SessionEvent::Closed { session, .. } => closed.push(session),
                SessionEvent::Refused { reason, .. } => {
                    assert!(matches!(reason, Refusal::AtCapacity), "{reason}");
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(superseded, [opened[0]]);
    assert_eq!(closed, [opened[0]]);
}

struct Stuck(AtomicUsize);

impl Handler for Stuck {
    fn on_request(
        &self,
        _: Ctx,
        _: IncomingRequest,
    ) -> BoxFuture<'_, Result<Box<RawValue>, CallError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }
}

/// A `SEND` is never answered, so nothing in the protocol paces it: the handler calls it can
/// occupy are bounded here.
#[tokio::test]
async fn a_flood_of_sends_does_not_occupy_unbounded_handlers() {
    let handler = Arc::new(Stuck(AtomicUsize::new(0)));
    let shared = handler.clone();
    let (addr, csms) = csms(|builder| builder.handler(shared)).await;
    let mut violations = csms.events();
    let (mut socket, _) = raw_client(addr, "/ocpp/CS-1", "").await;
    for number in 0..2_000 {
        let frame = format!("[6,\"m{number}\",\"NotifyPeriodicEventStream\",{{}}]");
        socket
            .write_all(&masked(1, frame.as_bytes()))
            .await
            .unwrap();
    }
    timeout(WAIT, async {
        while !matches!(
            violations.recv().await,
            Some(SessionEvent::Violation { .. })
        ) {}
    })
    .await
    .expect("the excess is reported");
    sleep(ms(300)).await;
    let running = handler.0.load(Ordering::SeqCst);
    assert!((1..=256).contains(&running), "{running} handlers");
}

/// A caller that gave up does not want its command executed later.
#[tokio::test]
async fn an_abandoned_call_is_never_sent() {
    let (addr, csms) = csms(|builder| builder).await;
    let (mut socket, _) = raw_client(addr, "/ocpp/CS-1", "").await;
    let handle = session(&csms, "CS-1").await;
    let caller = handle.clone();
    tokio::spawn(async move { caller.call(v2_1::DataTransferRequest::new("first")).await });
    let first = read_text(&mut socket).await;
    assert!(first.contains("first"), "{first}");

    let abandoned = handle.call(v2_1::DataTransferRequest::new("second"));
    assert!(timeout(ms(100), abandoned).await.is_err());
    let caller = handle.clone();
    tokio::spawn(async move { caller.call(v2_1::DataTransferRequest::new("third")).await });

    let id = first.split('"').nth(1).unwrap();
    let answer = format!("[3,\"{id}\",{{\"status\":\"Accepted\"}}]");
    socket
        .write_all(&masked(1, answer.as_bytes()))
        .await
        .unwrap();
    let next = read_text(&mut socket).await;
    assert!(next.contains("third") && !next.contains("second"), "{next}");
}

/// Shutting down ends the accept loop, and a station that has stopped reading cannot hold it.
#[tokio::test]
async fn shutdown_ends_serving_even_when_a_station_stopped_reading() {
    let (listener, addr) = listen().await;
    let csms = Csms::builder()
        .bind(addr)
        .authenticate(AcceptEveryStation)
        .build()
        .unwrap();
    let handle = csms.handle();
    let serving = tokio::spawn(csms.serve_on(listener));
    let (_deaf, _) = raw_client(addr, "/ocpp/CS-1", "").await;
    let caller = session(&handle, "CS-1").await;
    let large = serde_json::Value::String("x".repeat(20_000_000));
    tokio::spawn(async move {
        caller
            .call(v2_1::DataTransferRequest::new("v").with_data(large))
            .await
    });
    sleep(ms(300)).await;
    timeout(secs(5), handle.shutdown(secs(1))).await.unwrap();
    timeout(secs(5), serving).await.unwrap().unwrap().unwrap();
    assert!(TcpStream::connect(addr).await.is_err());
}

// --- a Local Controller ----------------------------------------------------------------------

/// The CSMS sees the path and the identity the station asked for, and the station sees the
/// refusal the CSMS gave, not one the Local Controller made up.
#[tokio::test]
async fn a_local_controller_passes_the_path_up_and_the_refusal_down() {
    let (upstream, csms) = csms(|builder| {
        builder.authenticate(|auth: Auth| async move {
            match auth.identity.as_str() {
                "CS-WRONG" => AuthOutcome::Reject,
                "CS-NEW" => AuthOutcome::Unknown,
                _ => AuthOutcome::Accept(Admission::default()),
            }
        })
    })
    .await;
    let addr = local_controller(upstream, |builder| builder).await;
    for (path, status) in [
        ("/tenant/7/CS-WRONG", "401"),
        ("/tenant/7/CS-NEW", "404"),
        ("/tenant/7/CS-1", "101"),
    ] {
        let (_socket, head) = raw_client(addr, path, "").await;
        assert!(head.starts_with(&format!("HTTP/1.1 {status}")), "{head}");
        if status == "101" {
            session(&csms, "CS-1").await;
        }
    }
}

/// Bytes of a station's request never become header lines of the Local Controller's own.
#[tokio::test]
async fn control_characters_in_a_header_are_refused() {
    let (upstream, _csms) = csms(|builder| builder).await;
    let addr = local_controller(upstream, |builder| builder).await;
    for target in [upstream, addr] {
        let extra = "Authorization: Basic eA==\nX-Forwarded-For: 10.0.0.1\r\n";
        let (_socket, head) = raw_client(target, "/ocpp/CS-1", extra).await;
        assert!(head.starts_with("HTTP/1.1 400"), "{head}");
    }
}

#[tokio::test]
async fn a_local_controller_bounds_its_upstream_connections() {
    let (listener, upstream) = listen().await;
    let dialled = Arc::new(AtomicUsize::new(0));
    let counter = dialled.clone();
    tokio::spawn(async move {
        let mut silent = Vec::new();
        loop {
            silent.push(listener.accept().await.unwrap());
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    let addr = local_controller(upstream, |builder| {
        builder.max_connections(3).connect_timeout(ms(500))
    })
    .await;
    let answers: Vec<_> = (0..10)
        .map(|index| {
            tokio::spawn(async move { raw_client(addr, &format!("/ocpp/CS-{index}"), "").await.1 })
        })
        .collect();
    let (mut full, mut timed_out) = (0, 0);
    for answer in answers {
        let head = answer.await.unwrap();
        full += usize::from(head.starts_with("HTTP/1.1 503"));
        timed_out += usize::from(head.starts_with("HTTP/1.1 504"));
    }
    assert_eq!((full, timed_out), (7, 3));
    assert_eq!(dialled.load(Ordering::SeqCst), 3);
}

// --- compression -----------------------------------------------------------------------------

/// Some clients offer `server_max_window_bits=15`, the default spelled out.
#[cfg(feature = "compression")]
#[tokio::test]
async fn the_default_window_spelled_out_is_accepted() {
    let (addr, _csms) = csms(|builder| builder).await;
    let extra = "Sec-WebSocket-Extensions: permessage-deflate; server_max_window_bits=15\r\n";
    let (_socket, head) = raw_client(addr, "/ocpp/CS-1", extra).await;
    assert!(
        head.contains("permessage-deflate") && head.contains("server_max_window_bits=15"),
        "{head}"
    );
}

/// RFC 6455 §7.1.1: the end of a session must not overtake what was said before it. A socket
/// dropped with the peer's bytes unread is reset, and the reset discards the close frame.
#[tokio::test]
async fn a_talkative_peer_still_reads_the_close_frame() {
    for _ in 0..20 {
        let (addr, csms) = csms(|builder| builder).await;
        let (mut socket, _) = raw_client(addr, "/ocpp/CS-1", "").await;
        let handle = session(&csms, "CS-1").await;
        let stopping = tokio::spawn(async move { handle.shutdown(Duration::ZERO).await });
        for _ in 0..50 {
            if socket.write_all(&masked(9, b"still here")).await.is_err() {
                break;
            }
        }
        sleep(ms(20)).await;
        let mut said = Vec::new();
        timeout(WAIT, socket.read_to_end(&mut said))
            .await
            .unwrap()
            .expect("ended, not reset");
        assert!(
            said.windows(4).any(|frame| frame == [0x88, 2, 0x03, 0xE8]),
            "no close frame in {said:x?}"
        );
        drop(socket);
        stopping.await.unwrap();
    }
}

/// Records the session each request arrived on.
struct Arrivals(std::sync::Mutex<Vec<Option<SessionId>>>);

impl Handler for Arrivals {
    fn on_request(
        &self,
        ctx: Ctx,
        request: IncomingRequest,
    ) -> BoxFuture<'_, Result<Box<RawValue>, CallError>> {
        self.0.lock().unwrap().push(ctx.session_id());
        Box::pin(async move { Err(CallError::not_implemented(&request.action)) })
    }
}

/// "Is the station still on the connection I sent this on?" — asked of the station, of the
/// handle it was sent through, and of the request that came in.
#[tokio::test]
async fn a_session_names_itself_until_it_ends() {
    let arrivals = Arc::new(Arrivals(std::sync::Mutex::default()));
    let handler = arrivals.clone();
    let (addr, csms) = csms(|builder| builder.handler(handler)).await;
    let mut events = csms.events();
    let mut opened = async || loop {
        if let Some(SessionEvent::Opened { session, .. }) = events.recv().await {
            // Asked the moment the event is there.
            return (session, csms.session_id(&identity("CS-1")));
        }
    };
    assert_eq!(csms.session_id(&identity("CS-1")), None);

    let (mut first, _) = raw_client(addr, "/ocpp/CS-1", "").await;
    let (first_id, asked) = opened().await;
    assert_eq!(asked, Some(first_id));
    let sent_on = session(&csms, "CS-1").await;
    assert_eq!(sent_on.session_id(), Some(first_id));
    first
        .write_all(&masked(1, br#"[2,"1","Heartbeat",{}]"#))
        .await
        .unwrap();
    read_text(&mut first).await;
    assert_eq!(*arrivals.0.lock().unwrap(), [Some(first_id)]);

    let (second, _) = raw_client(addr, "/ocpp/CS-1", "").await;
    let (second_id, asked) = opened().await;
    assert_eq!(asked, Some(second_id));
    assert!(second_id > first_id);
    assert_eq!(sent_on.session_id(), Some(first_id), "still the old one");

    drop(second);
    eventually("the station is gone", || {
        csms.session_id(&identity("CS-1")).is_none()
    })
    .await;
    assert_eq!(sent_on.session_id(), Some(first_id));

    let station = station(format!("ws://{addr}/ocpp")).build().unwrap();
    assert_eq!(station.spawn().unwrap().session_id(), None);
}

/// A superseded session that has to be cut is reported `Closed` like any other: one that waits
/// for an answer, and one whose station has also stopped reading.
#[tokio::test]
async fn a_superseded_session_that_does_not_drain_is_reported_closed_once() {
    for stopped_reading in [false, true] {
        let (addr, csms) = csms(|builder| builder.supersede_drain(ms(100))).await;
        let mut events = csms.events();
        let (_first, _) = raw_client(addr, "/ocpp/CS-1", "").await;
        let handle = session(&csms, "CS-1").await;
        let old = handle.session_id().unwrap();
        let payload = if stopped_reading { 20_000_000 } else { 1 };
        let data = serde_json::Value::String("x".repeat(payload));
        let caller = handle.clone();
        let call = tokio::spawn(async move {
            caller
                .call(v2_1::DataTransferRequest::new("v").with_data(data))
                .await
        });
        eventually("the call is under way", || handle.state().queued == 0).await;
        sleep(ms(200)).await;
        let (_second, _) = raw_client(addr, "/ocpp/CS-1", "").await;

        let mut closed = Vec::new();
        let _ = timeout(secs(3), async {
            loop {
                if let Some(SessionEvent::Closed {
                    session, reason, ..
                }) = events.recv().await
                {
                    closed.push((session, reason));
                }
            }
        })
        .await;
        let timed_out = DisconnectReason::Closed(CloseReason::DrainTimedOut);
        assert_eq!(closed, [(old, timed_out)], "{stopped_reading}");
        assert!(handle.ended().is_some_and(|ended| ended.is_requested()));
        assert!(call.await.unwrap().is_err());
        assert!(csms.session_id(&identity("CS-1")) > Some(old));
    }
}
