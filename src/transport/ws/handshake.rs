//! The HTTP/1.1 upgrade handshake.
//!
//! Performed here rather than delegated, because OCPP puts requirements on it that a generic
//! WebSocket library's callback cannot meet: authentication is a database lookup and so must
//! be `async`; an unknown Charging Station identity is answered with **404** (Part 4 §3.2; §3.3
//! in 2.1) and bad credentials with **401** (HTTP Basic, Part 2 A00); and a client whose
//! subprotocols the server does not agree to gets a *successful* handshake with no
//! `Sec-WebSocket-Protocol` header followed by an immediate close (Part 4 §3.2).

use std::fmt;

use base64::Engine as _;
use sha1::{Digest as _, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::types::Identity;
use crate::version::Version;

use super::super::TransportError;

/// The GUID RFC 6455 §1.3 concatenates with the client key.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// The maximum size of an HTTP head we will read before giving up.
///
/// A handshake that has not finished in 16 KiB is not a handshake.
const MAX_HEAD: usize = 16 * 1024;

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;

/// `Sec-WebSocket-Accept` for a given `Sec-WebSocket-Key`.
#[must_use]
pub(crate) fn accept_key(key: &str) -> String {
    let mut hash = Sha1::new();
    hash.update(key.as_bytes());
    hash.update(WS_GUID.as_bytes());
    B64.encode(hash.finalize())
}

/// A fresh, unpredictable `Sec-WebSocket-Key`.
///
/// The key is what stops a cached or confused intermediary from splicing a stale handshake
/// response into this connection, so there is no safe fallback if the entropy source fails:
/// a predictable key is worse than no connection.
pub(crate) fn client_key() -> Result<String, TransportError> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|error| {
        TransportError::Configuration(format!("no entropy for a Sec-WebSocket-Key: {error}"))
    })?;
    Ok(B64.encode(nonce))
}

/// A parsed HTTP head: a request line or status line, plus lower-cased header names.
#[derive(Debug)]
pub(crate) struct Head {
    /// The request line or the status line, verbatim.
    pub(crate) start_line: String,
    pub(crate) headers: Vec<(String, String)>,
    /// A header line was not a well-formed `field-line` (RFC 9112 §5): whitespace before the
    /// colon, an `obs-fold` continuation, no colon, a name that is not a token, or a control
    /// character in a value or the start line. A server refuses the request (RFC 9112 §5.1,
    /// §5.2; RFC 9110 §5.5).
    pub(crate) malformed: bool,
    /// Bytes that arrived after the head — the first WebSocket frames.
    pub(crate) rest: Vec<u8>,
}

impl Head {
    /// Parses a head (without the blank line that ends it).
    pub(crate) fn parse(head: &[u8], rest: Vec<u8>) -> Self {
        let text = String::from_utf8_lossy(head);
        let mut lines = text.split("\r\n");
        let start_line = lines.next().unwrap_or_default().to_owned();
        let mut headers = Vec::new();
        // A bare CR, LF or NUL is where two parsers disagree about what was sent, and the Local
        // Controller passes values on.
        let has_control = |text: &str| text.bytes().any(|b| b.is_ascii_control() && b != b'\t');
        let mut malformed = has_control(&start_line);
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let Some((name, value)) = line.split_once(':') else {
                malformed = true;
                continue;
            };
            // A name is a non-empty token, which rules out leading whitespace (`obs-fold`)
            // and whitespace before the colon. The line is still kept, trimmed: only a
            // server must refuse it (RFC 9112 §5.1), and a client reading a sloppy response
            // is better served by the lenient reading.
            malformed |= !is_token(name) || has_control(value);
            let name = name.trim();
            if is_token(name) {
                headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
            }
        }
        Self {
            start_line,
            headers,
            malformed,
            rest,
        }
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// How many lines carry `name`.
    fn header_count(&self, name: &str) -> usize {
        self.headers.iter().filter(|(key, _)| key == name).count()
    }

    /// A list-valued header, with every occurrence joined.
    ///
    /// RFC 9110 §5.3 lets a sender split a comma-separated header across several lines, and
    /// proxies do — reading only the first would silently lose half of a client's
    /// `Sec-WebSocket-Protocol` offer.
    pub(crate) fn header_list(&self, name: &str) -> Option<String> {
        let mut joined: Option<String> = None;
        for (key, value) in &self.headers {
            if key != name {
                continue;
            }
            match &mut joined {
                Some(out) => {
                    out.push(',');
                    out.push_str(value);
                }
                None => joined = Some(value.clone()),
            }
        }
        joined
    }

    /// Whether a comma-separated header lists `token`, case-insensitively.
    fn header_lists(&self, name: &str, token: &str) -> bool {
        self.header_list(name).is_some_and(|value| {
            value
                .split(',')
                .any(|item| item.trim().eq_ignore_ascii_case(token))
        })
    }
}

/// RFC 9110 §5.6.2 `token`.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// Reads an HTTP head from the socket.
pub(crate) async fn read_head<S>(socket: &mut S) -> Result<Head, TransportError>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let end = loop {
        let read = socket.read(&mut chunk).await?;
        if read == 0 {
            return Err(TransportError::Closed);
        }
        // Only the bytes that could complete the terminator need searching again.
        let from = buffer.len().saturating_sub(3);
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(index) = find_head_end(&buffer[from..]) {
            break from + index;
        }
        if buffer.len() > MAX_HEAD {
            return Err(TransportError::Handshake(
                "the HTTP head is too large".into(),
            ));
        }
    };
    Ok(Head::parse(&buffer[..end], buffer[end + 4..].to_vec()))
}

fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

// ---------------------------------------------------------------------------
// Server side
// ---------------------------------------------------------------------------

/// What a client asked for.
#[derive(Debug)]
pub(crate) struct UpgradeRequest {
    pub(crate) method: String,
    pub(crate) path: String,
    /// `(major, minor)`, or `None` when the request line is malformed.
    http: Option<(u32, u32)>,
    pub(crate) head: Head,
}

impl UpgradeRequest {
    /// Splits the request line of `head` (RFC 9112 §3: `method SP request-target SP
    /// HTTP-version`).
    pub(crate) fn new(head: Head) -> Self {
        let mut parts = head.start_line.split(' ');
        let (method, path, version) = (parts.next(), parts.next(), parts.next());
        let well_formed = parts.next().is_none();
        let http = version
            .filter(|_| well_formed)
            .and_then(|version| version.strip_prefix("HTTP/"))
            .and_then(|version| version.split_once('.'))
            .and_then(|(major, minor)| {
                let digit = |text: &str| {
                    (text.len() == 1)
                        .then(|| text.parse::<u32>().ok())
                        .flatten()
                };
                Some((digit(major)?, digit(minor)?))
            });
        Self {
            method: method.unwrap_or_default().to_owned(),
            path: path.unwrap_or_default().to_owned(),
            http,
            head,
        }
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.head.header(name)
    }

    /// The Charging Station identity: the last path segment, percent-decoded.
    pub(crate) fn identity(&self) -> Option<Identity> {
        let path = self.path.split(['?', '#']).next().unwrap_or(&self.path);
        let segment = path.rsplit('/').find(|segment| !segment.is_empty())?;
        Identity::new(percent_decode(segment)).ok()
    }

    /// The OCPP versions offered, in the client's preference order.
    pub(crate) fn subprotocols(&self) -> Vec<Version> {
        self.head
            .header_list("sec-websocket-protocol")
            .into_iter()
            .flat_map(|value| {
                value
                    .split(',')
                    .filter_map(|token| Version::from_subprotocol(token.trim()))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The `Sec-WebSocket-Extensions` offer, with every occurrence joined.
    #[cfg(feature = "compression")]
    pub(crate) fn extensions(&self) -> Option<String> {
        self.head.header_list("sec-websocket-extensions")
    }

    /// Whether this is a well-formed RFC 6455 upgrade.
    #[cfg(test)]
    pub(crate) fn is_websocket_upgrade(&self) -> bool {
        self.upgrade_defect().is_none()
    }

    /// The `Sec-WebSocket-Key` the response has to hash. Valid once
    /// [`upgrade_defect`](Self::upgrade_defect) returned `None`.
    pub(crate) fn websocket_key(&self) -> &str {
        self.head.header("sec-websocket-key").unwrap_or_default()
    }

    /// The first rule this upgrade request breaks, if any.
    ///
    /// RFC 6455 §4.2.1: a request that does not match "MUST" be answered with an HTTP error;
    /// §4.4: an unsupported `Sec-WebSocket-Version` gets 426 naming ours. RFC 9112 §3.2 and
    /// §5.1 add `Host` and the field-line syntax — what a front proxy and this server must
    /// read identically, or a request can be smuggled past the proxy.
    pub(crate) fn upgrade_defect(&self) -> Option<UpgradeDefect> {
        let Some(http) = self
            .http
            .filter(|_| !self.head.malformed && !self.path.is_empty())
        else {
            return Some(UpgradeDefect::MalformedRequest);
        };
        // RFC 9110 §9.1: the method token is case-sensitive.
        if self.method != "GET" {
            return Some(UpgradeDefect::MethodNotAllowed);
        }
        if http < (1, 1) {
            return Some(UpgradeDefect::HttpVersion);
        }
        if !self.head.header_lists("upgrade", "websocket")
            || !self.head.header_lists("connection", "upgrade")
        {
            return Some(UpgradeDefect::NotAnUpgrade);
        }
        if self.head.header("sec-websocket-version") != Some("13") {
            return Some(UpgradeDefect::UnsupportedVersion);
        }
        // §11.3.1: the key "MUST NOT appear more than once".
        if self.head.header_count("sec-websocket-key") != 1 || !is_valid_key(self.websocket_key()) {
            return Some(UpgradeDefect::InvalidKey);
        }
        if self.head.header_count("host") != 1 || self.header("host") == Some("") {
            return Some(UpgradeDefect::InvalidHost);
        }
        None
    }
}

/// RFC 6455 §4.2.1 item 5: base64 (RFC 4648 §4, canonical padding) that "when decoded, is 16
/// bytes in length". Decoded on the stack; 18 bytes is what 24 characters can hold.
fn is_valid_key(key: &str) -> bool {
    let mut decoded = [0u8; 18];
    B64.decode_slice(key, &mut decoded) == Ok(16)
}

/// Why an upgrade request was refused.
///
/// Carries no bytes of the request, so it is safe to log as is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UpgradeDefect {
    /// The request line is not `method SP target SP HTTP/x.y`, or a header line is malformed:
    /// whitespace before the colon, a folded line, no colon, a control character (RFC 9112 §3,
    /// §5.1, §5.2; RFC 9110 §5.5). `400`.
    MalformedRequest,
    /// The method is not `GET`. `405` with `Allow: GET`.
    MethodNotAllowed,
    /// Below HTTP/1.1 (RFC 6455 §4.2.1). `400`.
    HttpVersion,
    /// No `Upgrade: websocket` or no `Connection: Upgrade`. `400`.
    NotAnUpgrade,
    /// `Sec-WebSocket-Version` is absent or not 13. `426` with `Sec-WebSocket-Version: 13`
    /// (RFC 6455 §4.4).
    UnsupportedVersion,
    /// `Sec-WebSocket-Key` is absent, repeated, or not base64 of 16 bytes. `400`.
    InvalidKey,
    /// `Host` is absent, empty or repeated (RFC 9112 §3.2). `400`.
    InvalidHost,
}

impl UpgradeDefect {
    /// The HTTP status the client is answered with.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::MethodNotAllowed => 405,
            Self::UnsupportedVersion => 426,
            _ => 400,
        }
    }

    /// The reason phrase for [`status`](Self::status).
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::MethodNotAllowed => "Method Not Allowed",
            Self::UnsupportedVersion => "Upgrade Required",
            _ => "Bad Request",
        }
    }
}

impl fmt::Display for UpgradeDefect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MalformedRequest => "malformed request line or header line",
            Self::MethodNotAllowed => "method is not GET",
            Self::HttpVersion => "HTTP version below 1.1",
            Self::NotAnUpgrade => "no Upgrade: websocket / Connection: Upgrade",
            Self::UnsupportedVersion => "Sec-WebSocket-Version is not 13",
            Self::InvalidKey => "Sec-WebSocket-Key is absent, repeated or not 16 bytes",
            Self::InvalidHost => "Host is absent, empty or repeated",
        })
    }
}

/// Reads a client's upgrade request. Whether it is acceptable is
/// [`UpgradeRequest::upgrade_defect`]'s decision, so that every refusal gets a status.
pub(crate) async fn read_request<S>(socket: &mut S) -> Result<UpgradeRequest, TransportError>
where
    S: AsyncRead + Unpin,
{
    Ok(UpgradeRequest::new(read_head(socket).await?))
}

/// Writes the `101 Switching Protocols` response.
///
/// `subprotocol` is omitted when the server agrees to none of the client's — which Part 4 §3.2
/// (2.1: §3.3) requires, and which the caller follows with an immediate close.
pub(crate) async fn write_accept<S>(
    socket: &mut S,
    key: &str,
    subprotocol: Option<&str>,
    extensions: Option<&str>,
) -> Result<(), TransportError>
where
    S: AsyncWrite + Unpin,
{
    let mut response = String::with_capacity(256);
    response.push_str("HTTP/1.1 101 Switching Protocols\r\n");
    response.push_str("Upgrade: websocket\r\n");
    response.push_str("Connection: Upgrade\r\n");
    response.push_str("Sec-WebSocket-Accept: ");
    response.push_str(&accept_key(key));
    response.push_str("\r\n");
    if let Some(subprotocol) = subprotocol {
        response.push_str("Sec-WebSocket-Protocol: ");
        response.push_str(subprotocol);
        response.push_str("\r\n");
    }
    if let Some(extensions) = extensions {
        response.push_str("Sec-WebSocket-Extensions: ");
        response.push_str(extensions);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    socket.write_all(response.as_bytes()).await?;
    socket.flush().await?;
    Ok(())
}

/// Writes a refusal: an [`UpgradeDefect`]'s status, 401 for bad credentials, 404 for an
/// unknown identity, 503 at capacity.
pub(crate) async fn write_refusal<S>(
    socket: &mut S,
    status: u16,
    reason: &str,
) -> Result<(), TransportError>
where
    S: AsyncWrite + Unpin,
{
    let challenge = match status {
        401 => "WWW-Authenticate: Basic realm=\"OCPP\", charset=\"UTF-8\"\r\n",
        // RFC 9110 §15.5.6: a 405 "MUST" carry `Allow`.
        405 => "Allow: GET\r\n",
        // RFC 6455 §4.4: a 426 says which version the server does speak.
        426 => "Sec-WebSocket-Version: 13\r\n",
        _ => "",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\n{challenge}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    socket.write_all(response.as_bytes()).await?;
    socket.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Client side
// ---------------------------------------------------------------------------

/// What a client wants from the handshake.
pub(crate) struct ClientRequest<'a> {
    pub(crate) host: &'a str,
    pub(crate) path: &'a str,
    pub(crate) subprotocols: &'a str,
    pub(crate) authorization: Option<&'a str>,
    pub(crate) extensions: Option<&'a str>,
}

/// What the server answered.
#[derive(Debug)]
pub(crate) struct ClientHandshake {
    pub(crate) subprotocol: Option<String>,
    #[cfg(feature = "compression")]
    pub(crate) extensions: Option<String>,
    /// Bytes that arrived after the response head.
    pub(crate) rest: Vec<u8>,
}

/// Performs the client half of the handshake.
pub(crate) async fn client_handshake<S>(
    socket: &mut S,
    request: &ClientRequest<'_>,
) -> Result<ClientHandshake, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let key = client_key()?;
    let mut head = String::with_capacity(512);
    head.push_str("GET ");
    head.push_str(request.path);
    head.push_str(" HTTP/1.1\r\nHost: ");
    head.push_str(request.host);
    head.push_str("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n");
    head.push_str("Sec-WebSocket-Key: ");
    head.push_str(&key);
    head.push_str("\r\nSec-WebSocket-Protocol: ");
    head.push_str(request.subprotocols);
    head.push_str("\r\n");
    if let Some(authorization) = request.authorization {
        head.push_str("Authorization: ");
        head.push_str(authorization);
        head.push_str("\r\n");
    }
    if let Some(extensions) = request.extensions {
        head.push_str("Sec-WebSocket-Extensions: ");
        head.push_str(extensions);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    socket.write_all(head.as_bytes()).await?;
    socket.flush().await?;

    let response = read_head(socket).await?;
    let status = response
        .start_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| TransportError::Handshake("malformed HTTP response".into()))?;
    if status != 101 {
        return Err(TransportError::Rejected { status });
    }
    if !response.header_lists("upgrade", "websocket")
        || !response.header_lists("connection", "upgrade")
    {
        return Err(TransportError::Handshake(
            "the server did not switch to the WebSocket protocol".into(),
        ));
    }
    // The accept key proves the response belongs to *this* handshake, and is what stops a
    // confused intermediary from splicing in a cached one.
    if response.header("sec-websocket-accept") != Some(accept_key(&key).as_str()) {
        return Err(TransportError::Handshake(
            "the server's Sec-WebSocket-Accept does not match the key that was sent".into(),
        ));
    }
    // RFC 6455 §4.1 (client requirement 5) and §9.1: an extension in the response that was
    // not in the request fails the connection. This holds whether or not anything was offered,
    // so it is checked here rather than by the extension that was.
    let answered = response.header_list("sec-websocket-extensions");
    if let Some(name) = answered
        .as_deref()
        .and_then(|answered| unoffered_extension(request.extensions, answered))
    {
        return Err(TransportError::Handshake(format!(
            "the server accepted the extension {name:?}, which was not offered"
        )));
    }

    Ok(ClientHandshake {
        subprotocol: response
            .header("sec-websocket-protocol")
            .map(ToOwned::to_owned),
        #[cfg(feature = "compression")]
        extensions: answered,
        rest: response.rest,
    })
}

/// The first extension in a `Sec-WebSocket-Extensions` response that `offer` does not name.
fn unoffered_extension<'a>(offer: Option<&str>, answered: &'a str) -> Option<&'a str> {
    fn names(list: &str) -> impl Iterator<Item = &str> {
        list.split(',')
            .map(|element| element.split(';').next().unwrap_or_default().trim())
            .filter(|name| !name.is_empty())
    }
    names(answered).find(|name| {
        !names(offer.unwrap_or_default()).any(|offered| offered.eq_ignore_ascii_case(name))
    })
}

/// Decodes `%XX` escapes; leaves malformed escapes alone, since the identity is validated
/// afterwards anyway.
pub(crate) fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = core::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encodes everything outside the RFC 3986 unreserved set, so an identity with a space
/// or a slash still produces exactly one path segment.
#[must_use]
pub(crate) fn percent_encode(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char);
            }
            other => {
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
}

impl fmt::Display for UpgradeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.method, self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "GET /ocpp/CS-1 HTTP/1.1\r\nHost: csms.example\r\nUpgrade: websocket\r\n\
                         Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==";

    /// Parses a request head given without its terminating blank line.
    fn parse(head: &str) -> UpgradeRequest {
        UpgradeRequest::new(Head::parse(head.as_bytes(), Vec::new()))
    }

    /// A valid upgrade to `path` with `extra` header lines appended.
    fn request(path: &str, extra: &[(&str, &str)]) -> UpgradeRequest {
        use std::fmt::Write as _;
        let mut head = VALID.replace("/ocpp/CS-1", path);
        for (name, value) in extra {
            let _ = write!(head, "\r\n{name}: {value}");
        }
        parse(&head)
    }

    /// `VALID` with the line starting `name:` replaced by `line` (dropped when empty).
    fn with_line(name: &str, line: &str) -> UpgradeRequest {
        let head: Vec<&str> = VALID
            .split("\r\n")
            .map(|l| if l.starts_with(name) { line } else { l })
            .filter(|l| !l.is_empty())
            .collect();
        parse(&head.join("\r\n"))
    }

    #[test]
    fn the_accept_key_matches_the_rfc_6455_example() {
        // RFC 6455 §1.3 works this exact pair through.
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn client_keys_are_16_bytes_and_do_not_repeat() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let key = client_key().expect("entropy");
            assert_eq!(B64.decode(&key).unwrap().len(), 16);
            seen.insert(key);
        }
        assert!(
            seen.len() > 60,
            "keys must be unpredictable: {} distinct",
            seen.len()
        );
    }

    #[test]
    fn the_identity_is_the_last_path_segment() {
        assert_eq!(
            request("/ocpp/CS-0001", &[]).identity().unwrap().as_str(),
            "CS-0001"
        );
        assert_eq!(
            request("/tenant-a/ocpp/station%20two", &[])
                .identity()
                .unwrap()
                .as_str(),
            "station two"
        );
        assert_eq!(
            request("/ocpp/CS-1?x=1", &[]).identity().unwrap().as_str(),
            "CS-1"
        );
        // A00.FR.204 — an identity with ':' cannot be used with HTTP Basic.
        assert!(request("/ocpp/a%3Ab", &[]).identity().is_none());
        assert!(request("/", &[]).identity().is_none());
    }

    #[test]
    fn subprotocols_are_read_in_the_clients_preference_order() {
        let request = request(
            "/ocpp/CS-1",
            &[("sec-websocket-protocol", "ocpp2.1, ocpp2.0.1, mqtt")],
        );
        assert_eq!(request.subprotocols(), vec![Version::V2_1, Version::V2_0_1]);
        assert!(request.is_websocket_upgrade());
    }

    #[test]
    fn upgrade_headers_are_checked_as_comma_separated_lists() {
        // Browsers and proxies send `Connection: keep-alive, Upgrade`.
        assert!(with_line("Connection", "Connection: keep-alive, Upgrade").is_websocket_upgrade());
        assert!(with_line("Upgrade", "upgrade: WebSocket").is_websocket_upgrade());
    }

    fn defect(request: &UpgradeRequest) -> Option<(UpgradeDefect, u16)> {
        request
            .upgrade_defect()
            .map(|defect| (defect, defect.status()))
    }

    /// RFC 6455 §4.2.1 and §4.4: a server that refuses an upgrade says *why*, with a status.
    #[test]
    fn a_conforming_upgrade_has_no_defect() {
        assert_eq!(parse(VALID).upgrade_defect(), None);
        // "HTTP/1.1 or higher".
        assert_eq!(
            parse(&VALID.replace("HTTP/1.1", "HTTP/1.2")).upgrade_defect(),
            None
        );
    }

    #[test]
    fn the_request_line_and_method_are_checked() {
        use UpgradeDefect::{HttpVersion, MalformedRequest, MethodNotAllowed};
        // hupe1980/ocpp-kit#20.
        assert_eq!(
            defect(&parse(&VALID.replace("HTTP/1.1", "HTTP/1.0"))),
            Some((HttpVersion, 400))
        );
        assert_eq!(
            defect(&parse(&VALID.replace("HTTP/1.1", "HTTP/0.9"))),
            Some((HttpVersion, 400))
        );
        assert_eq!(
            defect(&parse(&VALID.replacen("GET", "POST", 1))),
            Some((MethodNotAllowed, 405))
        );
        // RFC 9110 §9.1: methods are case-sensitive.
        assert_eq!(
            defect(&parse(&VALID.replacen("GET", "get", 1))),
            Some((MethodNotAllowed, 405))
        );
        for line in [
            "GET /ocpp/CS-1",
            "GET  /ocpp/CS-1 HTTP/1.1",
            "GET /ocpp/CS-1 HTTP/1.1 extra",
            "GET /ocpp/CS-1 HTTP/11",
            "GET /ocpp/CS-1 http/1.1",
            "GET /ocpp/CS-1 HTTP/1.10",
        ] {
            let head = VALID.replacen("GET /ocpp/CS-1 HTTP/1.1", line, 1);
            assert_eq!(
                defect(&parse(&head)),
                Some((MalformedRequest, 400)),
                "{line}"
            );
        }
    }

    /// RFC 9112 §5.1/§5.2: the field-line forms a front proxy may read differently.
    #[test]
    fn malformed_header_lines_are_refused() {
        for line in [
            "Host : csms.example",
            "Host\t: csms.example",
            " folded",
            "\tfolded",
            "no colon",
            ": empty name",
        ] {
            let head = format!("{VALID}\r\n{line}");
            assert_eq!(
                defect(&parse(&head)),
                Some((UpgradeDefect::MalformedRequest, 400)),
                "{line:?}"
            );
        }
    }

    #[test]
    fn the_key_must_be_16_bytes_of_padded_base64_exactly_once() {
        use UpgradeDefect::InvalidKey;
        for key in [
            "",
            "YWJj",                     // 3 bytes
            "MDEyMzQ1Njc4OWFiY2RlZmc=", // 17 bytes
            "dGhlIHNhbXBsZSBub25jZQ",   // unpadded
            "dGhlIHNhbXBsZSBub25jZQ-_", // URL-safe alphabet
            "dGhlIHNhbXBsZSBub25jZR==", // non-canonical trailing bits
        ] {
            let request = with_line("Sec-WebSocket-Key", &format!("Sec-WebSocket-Key: {key}"));
            assert_eq!(defect(&request), Some((InvalidKey, 400)), "{key:?}");
        }
        assert_eq!(
            defect(&with_line("Sec-WebSocket-Key", "")),
            Some((InvalidKey, 400))
        );
        let twice = request(
            "/ocpp/CS-1",
            &[("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")],
        );
        assert_eq!(defect(&twice), Some((InvalidKey, 400)));
    }

    #[test]
    fn host_must_appear_exactly_once() {
        use UpgradeDefect::InvalidHost;
        assert_eq!(defect(&with_line("Host", "")), Some((InvalidHost, 400)));
        assert_eq!(
            defect(&with_line("Host", "Host:")),
            Some((InvalidHost, 400))
        );
        assert_eq!(
            defect(&request("/ocpp/CS-1", &[("Host", "other")])),
            Some((InvalidHost, 400))
        );
    }

    #[test]
    fn upgrade_and_version_headers_are_checked() {
        assert_eq!(
            defect(&with_line(
                "Sec-WebSocket-Version",
                "Sec-WebSocket-Version: 8"
            )),
            Some((UpgradeDefect::UnsupportedVersion, 426))
        );
        assert_eq!(
            defect(&with_line("Upgrade", "")),
            Some((UpgradeDefect::NotAnUpgrade, 400))
        );
    }

    /// The defect is logged and shown to operators: it must never echo request bytes.
    #[test]
    fn a_defect_names_the_rule_without_echoing_the_request() {
        let request = parse(&VALID.replacen("GET", "INJECTED\u{1b}[31m", 1));
        let text = request.upgrade_defect().unwrap().to_string();
        assert!(!text.contains("INJECTED"), "{text}");
    }

    #[tokio::test]
    async fn a_405_carries_allow() {
        let mut out = Vec::new();
        write_refusal(&mut out, 405, "Method Not Allowed")
            .await
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Allow: GET\r\n"), "{text}");
    }

    #[tokio::test]
    async fn a_426_names_the_version_the_server_speaks() {
        let mut out = Vec::new();
        write_refusal(&mut out, 426, "Upgrade Required")
            .await
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 426 Upgrade Required\r\n"),
            "{text}"
        );
        assert!(text.contains("Sec-WebSocket-Version: 13\r\n"), "{text}");
    }

    #[test]
    fn percent_coding_round_trips() {
        for text in ["CS-0001", "station two", "a/b", "ünïcödé"] {
            assert_eq!(percent_decode(&percent_encode(text)), text);
        }
        // A malformed escape is left alone rather than dropping the segment.
        assert_eq!(percent_decode("a%zz"), "a%zz");
    }

    #[tokio::test]
    async fn a_head_is_read_and_the_frames_behind_it_are_kept() {
        let head = b"GET /ocpp/CS-1 HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\
                     Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                     Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n\x81\x03abc";
        let mut socket = std::io::Cursor::new(head.to_vec());
        let request = read_request(&mut socket).await.unwrap();
        assert_eq!(request.path, "/ocpp/CS-1");
        assert!(request.is_websocket_upgrade());
        // The first WebSocket frame arrived in the same read and must not be lost.
        assert_eq!(request.head.rest, b"\x81\x03abc");
    }

    /// Runs the client handshake against a server that answers 101 with `answer` as its
    /// `Sec-WebSocket-Extensions` lines.
    async fn handshake_answered_with(
        offer: Option<&str>,
        answer: &[&str],
    ) -> Result<ClientHandshake, TransportError> {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let answer: Vec<String> = answer.iter().map(|line| (*line).to_owned()).collect();
        let server = tokio::spawn(async move {
            let request = read_request(&mut server).await.unwrap();
            let key = request.websocket_key().to_owned();
            let mut response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\
                 Sec-WebSocket-Protocol: ocpp2.0.1\r\n",
                accept_key(&key)
            );
            for line in answer {
                response.push_str("Sec-WebSocket-Extensions: ");
                response.push_str(&line);
                response.push_str("\r\n");
            }
            response.push_str("\r\n");
            server.write_all(response.as_bytes()).await.unwrap();
            server
        });
        let result = client_handshake(
            &mut client,
            &ClientRequest {
                host: "localhost",
                path: "/ocpp/CS-1",
                subprotocols: "ocpp2.0.1",
                authorization: None,
                extensions: offer,
            },
        )
        .await;
        drop(server.await.unwrap());
        result
    }

    #[tokio::test]
    async fn an_extension_the_client_did_not_offer_fails_the_handshake() {
        // RFC 6455 §4.1, client requirement 5 (and §9.1): an extension in the response that
        // was not in the client's handshake MUST fail the WebSocket connection.
        let error = handshake_answered_with(None, &["permessage-deflate"])
            .await
            .unwrap_err();
        assert!(matches!(error, TransportError::Handshake(_)), "{error}");

        let error = handshake_answered_with(Some("permessage-deflate"), &["x-unknown"])
            .await
            .unwrap_err();
        assert!(matches!(error, TransportError::Handshake(_)), "{error}");

        // Also when the unoffered extension is in a second element or a second header line.
        for answer in [
            &["permessage-deflate, x-unknown"][..],
            &["permessage-deflate", "x-unknown"][..],
        ] {
            let error = handshake_answered_with(Some("permessage-deflate"), answer)
                .await
                .unwrap_err();
            assert!(matches!(error, TransportError::Handshake(_)), "{error}");
        }
    }

    #[tokio::test]
    async fn an_offered_extension_or_none_completes_the_handshake() {
        assert!(handshake_answered_with(None, &[]).await.is_ok());
        assert!(
            handshake_answered_with(Some("permessage-deflate"), &[])
                .await
                .is_ok()
        );
        let handshake = handshake_answered_with(
            Some("permessage-deflate; client_max_window_bits"),
            &["Permessage-Deflate; server_no_context_takeover"],
        )
        .await
        .unwrap();
        #[cfg(feature = "compression")]
        assert_eq!(
            handshake.extensions.as_deref(),
            Some("Permessage-Deflate; server_no_context_takeover")
        );
        let _ = handshake;
    }

    #[tokio::test]
    async fn a_head_split_across_reads_is_reassembled() {
        // A pipe delivers the head in two pieces, which is the normal case on a slow link.
        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt as _;
            client
                .write_all(b"GET /ocpp/CS-1 HTTP/1.1\r\nHost: x\r\n")
                .await
                .unwrap();
            client
                .write_all(
                    b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                      Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let request = read_request(&mut server).await.unwrap();
        assert!(request.is_websocket_upgrade());
    }
}
