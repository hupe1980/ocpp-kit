//! TLS for security profiles 2 and 3, on `rustls` (feature `rustls`).
//!
//! `rustls` negotiates TLS 1.2 and 1.3 only and offers no anonymous, null or export cipher
//! suites, which is exactly what A00.FR.313 / A00.FR.416 and A00.FR.320 / A00.FR.423
//! require. Nothing here can be configured back below that line.

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

/// Why a TLS configuration could not be built.
#[derive(Debug)]
#[non_exhaustive]
pub enum TlsError {
    /// A PEM file could not be read.
    Io(io::Error),
    /// `rustls` rejected the configuration.
    Rustls(rustls::Error),
    /// A PEM file held nothing usable.
    Pem(String),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsError::Io(error) => write!(f, "reading a PEM file: {error}"),
            TlsError::Rustls(error) => write!(f, "rustls: {error}"),
            TlsError::Pem(what) => write!(f, "{what}"),
        }
    }
}

impl std::error::Error for TlsError {}

impl From<io::Error> for TlsError {
    fn from(error: io::Error) -> Self {
        TlsError::Io(error)
    }
}

impl From<rustls::Error> for TlsError {
    fn from(error: rustls::Error) -> Self {
        TlsError::Rustls(error)
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    // Chosen explicitly rather than through the process-wide default, so a host application
    // that installs a different provider cannot silently change our cipher suites.
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // The post-quantum hybrid first, whatever the provider's default order: through rustls
    // 0.23.47 it was *last* unless rustls's `prefer-post-quantum` feature was on, and a
    // default can move in a patch release. The provider's own set and the order of the rest
    // are kept, FIPS filtering included; the sort is stable.
    provider
        .kx_groups
        .sort_by_key(|group| group.name() != rustls::NamedGroup::X25519MLKEM768);
    Arc::new(provider)
}

fn read_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certs: Vec<_> = CertificateDer::pem_file_iter(path)
        .map_err(|error| TlsError::Pem(format!("{}: {error}", path.display())))?
        .collect::<Result<_, _>>()
        .map_err(|error| TlsError::Pem(format!("{}: {error}", path.display())))?;
    if certs.is_empty() {
        return Err(TlsError::Pem(format!(
            "{} contains no certificates",
            path.display()
        )));
    }
    Ok(certs)
}

fn read_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    PrivateKeyDer::from_pem_file(path)
        .map_err(|error| TlsError::Pem(format!("{}: {error}", path.display())))
}

/// The client side of TLS, for a Charging Station using security profile 2 or 3.
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use ocpp_kit::transport::ClientTls;
///
/// // Profile 2: trust one private CSMS root.
/// let profile2 = ClientTls::builder().root_file("csms-root.pem")?.build()?;
///
/// // Profile 3: additionally present the station's own certificate.
/// let profile3 = ClientTls::builder()
///     .root_file("csms-root.pem")?
///     .client_certificate("station-chain.pem", "station-key.pem")?
///     .build()?;
/// # let _ = (profile2, profile3);
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct ClientTls {
    config: Arc<rustls::ClientConfig>,
}

impl ClientTls {
    /// Starts an empty configuration.
    #[must_use]
    pub fn builder() -> ClientTlsBuilder {
        ClientTlsBuilder {
            roots: rustls::RootCertStore::empty(),
            identity: None,
            allow_wildcards: false,
        }
    }

    /// Trusts the Mozilla root programme, which is what a publicly issued CSMS certificate
    /// chains to.
    pub fn with_webpki_roots() -> Result<Self, TlsError> {
        ClientTls::builder().webpki_roots().build()
    }

    /// Trusts exactly the certificates in `path` — the usual choice, since a CSMS root is
    /// normally private (`InstallCertificate` with `CSMSRootCertificate`).
    pub fn with_root_file(path: impl AsRef<Path>) -> Result<Self, TlsError> {
        ClientTls::builder().root_file(path)?.build()
    }

    /// Wraps an existing `rustls` configuration.
    ///
    /// Its crypto provider is used as it is: the cipher suites and the key-exchange order are
    /// that configuration's, not this crate's.
    #[must_use]
    pub fn from_config(config: Arc<rustls::ClientConfig>) -> Self {
        Self { config }
    }

    pub(crate) fn connector(&self) -> tokio_rustls::TlsConnector {
        tokio_rustls::TlsConnector::from(self.config.clone())
    }

    pub(crate) fn server_name(host: &str) -> Result<ServerName<'static>, TlsError> {
        ServerName::try_from(host.to_owned())
            .map_err(|_| TlsError::Pem(format!("{host} is not a valid TLS server name")))
    }
}

impl fmt::Debug for ClientTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientTls")
    }
}

/// The standard verifier, plus the refusal of a wildcard name ([`ClientTlsBuilder::
/// allow_wildcard_server_certificates`]).
///
/// The chain, validity and host name are checked by the inner verifier first; only a
/// certificate that already passes is then refused for carrying a wildcard. rustls matches the
/// subjectAltName and ignores the commonName, so the SAN is where a wildcard takes effect.
#[derive(Debug)]
struct NoWildcards {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
}

impl rustls::client::danger::ServerCertVerifier for NoWildcards {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let certificate = webpki::EndEntityCert::try_from(end_entity).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if certificate
            .valid_dns_names()
            .any(|name| name.starts_with("*."))
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Collects the trust anchors and, for profile 3, the client identity.
pub struct ClientTlsBuilder {
    roots: rustls::RootCertStore,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    allow_wildcards: bool,
}

impl ClientTlsBuilder {
    /// Adds the Mozilla root programme.
    #[must_use]
    pub fn webpki_roots(mut self) -> Self {
        self.roots
            .roots
            .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        self
    }

    /// Adds every certificate in a PEM file as a trust anchor.
    pub fn root_file(mut self, path: impl AsRef<Path>) -> Result<Self, TlsError> {
        for cert in read_certs(path.as_ref())? {
            self.roots.add(cert)?;
        }
        Ok(self)
    }

    /// Adds a trust anchor from DER.
    pub fn root_der(mut self, der: CertificateDer<'static>) -> Result<Self, TlsError> {
        self.roots.add(der)?;
        Ok(self)
    }

    /// Presents this certificate chain and key to the CSMS — security profile 3.
    pub fn client_certificate(
        mut self,
        chain: impl AsRef<Path>,
        key: impl AsRef<Path>,
    ) -> Result<Self, TlsError> {
        self.identity = Some((read_certs(chain.as_ref())?, read_key(key.as_ref())?));
        Ok(self)
    }

    /// Accepts a CSMS certificate whose name is a wildcard (`*.example.com`).
    ///
    /// Refused by default, on every version: "OCPP-compliant behavior is that a Charging
    /// Station rejects a connection from a CSMS that presents a wildcard certificate. It is
    /// highly RECOMMENDED to not allow wildcard certificates" (2.x
    /// `SecurityCtrlr.AllowCSMSTLSWildcards`; 1.6 Security Whitepaper edition 4 §7.7,
    /// `AllowCentralSystemTLSWildcards`). Call this when that variable is `true`.
    #[must_use]
    pub fn allow_wildcard_server_certificates(mut self) -> Self {
        self.allow_wildcards = true;
        self
    }

    /// Builds the configuration.
    pub fn build(self) -> Result<ClientTls, TlsError> {
        if self.roots.is_empty() {
            return Err(TlsError::Pem(
                "no trust anchors: call `webpki_roots()` or `root_file()`".to_owned(),
            ));
        }
        let provider = provider();
        let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(self.roots),
            provider.clone(),
        )
        .build()
        .map_err(|error| TlsError::Pem(error.to_string()))?;
        let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> = if self.allow_wildcards
        {
            webpki
        } else {
            Arc::new(NoWildcards { inner: webpki })
        };
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let config = match self.identity {
            Some((chain, key)) => builder.with_client_auth_cert(chain, key)?,
            None => builder.with_no_client_auth(),
        };
        Ok(ClientTls {
            config: Arc::new(config),
        })
    }
}

/// The server side of TLS, for a CSMS or a Local Controller.
///
/// Three ways to treat a client certificate, one constructor each:
///
/// | Constructor | Client certificate | Profile the authenticator sees |
/// |---|---|---|
/// | [`new`](Self::new) | never asked for | 2 |
/// | [`with_client_auth`](Self::with_client_auth) | required | 3 |
/// | [`with_optional_client_auth`](Self::with_optional_client_auth) | verified if presented | 3 with one, 2 without |
///
/// The profile is always derived from what the *connection* presented, never from this
/// configuration — see [`Auth::profile`](super::Auth::profile).
#[derive(Clone)]
pub struct ServerTls {
    config: Arc<rustls::ServerConfig>,
}

impl ServerTls {
    /// Serves `chain` / `key` without asking for a client certificate (profile 2).
    pub fn new(chain: impl AsRef<Path>, key: impl AsRef<Path>) -> Result<Self, TlsError> {
        let certs = read_certs(chain.as_ref())?;
        let key = read_key(key.as_ref())?;
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Demands a client certificate issued under `client_roots` — security profile 3.
    ///
    /// A station without one, or with one that does not verify (A00.FR.407), fails the TLS
    /// handshake. The verified end-entity certificate reaches the authenticator as
    /// [`Credentials::ClientCertificate`](super::Credentials::ClientCertificate), so a CSMS
    /// can still bind it to the identity in the URL (A00.FR.405).
    pub fn with_client_auth(
        chain: impl AsRef<Path>,
        key: impl AsRef<Path>,
        client_roots: impl AsRef<Path>,
    ) -> Result<Self, TlsError> {
        Self::verifying_clients(chain.as_ref(), key.as_ref(), client_roots.as_ref(), false)
    }

    /// Verifies a client certificate when one is presented, and lets a station without one
    /// through — profiles 2 and 3 on one listener.
    ///
    /// For a fleet in migration from Basic-over-TLS to client certificates. A presented
    /// certificate is verified exactly as [`with_client_auth`](Self::with_client_auth)
    /// verifies it — one that does not chain to `client_roots` still fails the handshake
    /// (A00.FR.407); only its *absence* is tolerated.
    ///
    /// **The authenticator then owns A00.FR.002.** OCPP has one security profile per
    /// station, and A00.FR.006 expects a CSMS serving two profiles to do so on two ports. On
    /// one port, a station provisioned for profile 3 that connects without a certificate is
    /// a downgrade — a leaked Basic password is all it takes — and only the CSMS's records
    /// know the station was provisioned for 3. Compare [`Auth::profile`](super::Auth::profile)
    /// with them and refuse a mismatch; the [`Authenticator`](super::Authenticator)
    /// documentation shows the line.
    pub fn with_optional_client_auth(
        chain: impl AsRef<Path>,
        key: impl AsRef<Path>,
        client_roots: impl AsRef<Path>,
    ) -> Result<Self, TlsError> {
        Self::verifying_clients(chain.as_ref(), key.as_ref(), client_roots.as_ref(), true)
    }

    /// One verifier for both modes, so "optional" can only ever mean "may be absent", never
    /// "need not verify".
    fn verifying_clients(
        chain: &Path,
        key: &Path,
        client_roots: &Path,
        optional: bool,
    ) -> Result<Self, TlsError> {
        let certs = read_certs(chain)?;
        let key = read_key(key)?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in read_certs(client_roots)? {
            roots.add(cert)?;
        }
        let mut verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider(),
        );
        if optional {
            verifier = verifier.allow_unauthenticated();
        }
        let verifier = verifier
            .build()
            .map_err(|error| TlsError::Pem(error.to_string()))?;
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)?;
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Wraps a `rustls` configuration built by hand.
    ///
    /// Whatever its client-certificate policy, the profile each connection reports follows
    /// from what that connection presented. Its crypto provider is used as it is: the cipher
    /// suites and the key-exchange order are that configuration's, not this crate's.
    #[must_use]
    pub fn from_config(config: Arc<rustls::ServerConfig>) -> Self {
        Self { config }
    }

    pub(crate) fn acceptor(&self) -> tokio_rustls::TlsAcceptor {
        tokio_rustls::TlsAcceptor::from(self.config.clone())
    }
}

impl fmt::Debug for ServerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerTls").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier as _;

    // `testdata/`: a P-256 CA and two leaves it signed — `csms.example.com` and
    // `*.example.com` — valid for 100 years from 2026-11-07, made with `openssl req -x509` /
    // `openssl x509 -req`. Committed rather than generated per run so the tests need no
    // certificate-generating dependency.
    const CA: &[u8] = include_bytes!("testdata/ca.pem");
    const PLAIN: &[u8] = include_bytes!("testdata/plain.pem");
    const WILD: &[u8] = include_bytes!("testdata/wild.pem");

    /// The group of the first `key_share` entry in a TLS `ClientHello` record.
    fn first_key_share(hello: &[u8]) -> u16 {
        let u16_at = |at: usize| u16::from_be_bytes([hello[at], hello[at + 1]]);
        assert_eq!(hello[0], 22, "a handshake record");
        assert_eq!(hello[5], 1, "a ClientHello");
        // record header 5, handshake header 4, legacy_version 2, random 32
        let mut at = 5 + 4 + 2 + 32;
        at += 1 + usize::from(hello[at]); // legacy_session_id
        at += 2 + usize::from(u16_at(at)); // cipher_suites
        at += 1 + usize::from(hello[at]); // legacy_compression_methods
        let end = at + 2 + usize::from(u16_at(at));
        at += 2;
        while at < end {
            let (kind, length) = (u16_at(at), usize::from(u16_at(at + 2)));
            if kind == 51 {
                // key_share: client_shares length, then the first entry's group
                return u16_at(at + 4 + 2);
            }
            at += 4 + length;
        }
        panic!("no key_share extension");
    }

    fn tls_fixture(name: &str) -> std::path::PathBuf {
        // Read at run time: `tests/data/tls/` is not in the published package.
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/tls")
            .join(name)
    }

    fn kit_client() -> Arc<rustls::ClientConfig> {
        ClientTls::with_root_file(tls_fixture("ca.pem"))
            .unwrap()
            .config
    }

    fn kit_server() -> Arc<rustls::ServerConfig> {
        ServerTls::new(tls_fixture("csms.pem"), tls_fixture("csms.key"))
            .unwrap()
            .config
    }

    /// Runs a handshake in memory and returns the group both sides agreed on.
    fn negotiate(
        client: Arc<rustls::ClientConfig>,
        server: Arc<rustls::ServerConfig>,
    ) -> rustls::NamedGroup {
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let mut client = rustls::ClientConnection::new(client, name).unwrap();
        let mut server = rustls::ServerConnection::new(server).unwrap();
        for _ in 0..16 {
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            server.read_tls(&mut wire.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            wire.clear();
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
            client.read_tls(&mut wire.as_slice()).unwrap();
            client.process_new_packets().unwrap();
            if !client.is_handshaking() && !server.is_handshaking() {
                let group = client.negotiated_key_exchange_group().unwrap().name();
                assert_eq!(
                    Some(group),
                    server
                        .negotiated_key_exchange_group()
                        .map(rustls::crypto::SupportedKxGroup::name)
                );
                return group;
            }
        }
        panic!("the handshake did not complete");
    }

    /// The 0.10.0 promise, on every lockfile: the first key share a station offers is the
    /// post-quantum hybrid (0x11EC), not a classical group.
    #[test]
    fn the_first_key_share_is_x25519mlkem768() {
        let name = ServerName::try_from("csms.example.com").unwrap();
        let mut connection = rustls::ClientConnection::new(kit_client(), name).unwrap();
        let mut hello = Vec::new();
        connection.write_tls(&mut hello).unwrap();
        assert_eq!(first_key_share(&hello), 0x11ec);
        assert_eq!(
            provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn a_kit_client_and_server_agree_on_the_hybrid() {
        assert_eq!(
            negotiate(kit_client(), kit_server()),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    /// A station whose TLS stack offers only `secp256r1` still connects: the hybrid is
    /// preferred, never required.
    #[test]
    fn a_classical_only_client_still_connects() {
        let mut classical = rustls::crypto::aws_lc_rs::default_provider();
        classical.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1];
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_file(tls_fixture("ca.pem")).unwrap())
            .unwrap();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(classical))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        assert_eq!(
            negotiate(Arc::new(client), kit_server()),
            rustls::NamedGroup::secp256r1
        );
    }

    fn der(pem: &[u8]) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(pem).unwrap()
    }

    fn verifier(allow_wildcards: bool) -> Arc<rustls::ClientConfig> {
        let mut builder = ClientTls::builder().root_der(der(CA)).unwrap();
        if allow_wildcards {
            builder = builder.allow_wildcard_server_certificates();
        }
        builder.build().unwrap().config
    }

    /// 2.x `AllowCSMSTLSWildcards`, 1.6 `AllowCentralSystemTLSWildcards`: a wildcard CSMS
    /// certificate is refused unless allowed; a plain one is accepted either way.
    #[test]
    fn a_wildcard_csms_certificate_is_refused_unless_allowed() {
        let name = ServerName::try_from("csms.example.com").unwrap();
        let now = rustls::pki_types::UnixTime::now();
        let check = |leaf: &[u8], name: &ServerName<'_>, allow: bool| {
            let leaf = der(leaf);
            let mut roots = rustls::RootCertStore::empty();
            roots.add(der(CA)).unwrap();
            let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                provider(),
            )
            .build()
            .unwrap();
            if allow {
                inner
                    .verify_server_cert(&leaf, &[], name, &[], now)
                    .map(|_| ())
            } else {
                NoWildcards { inner }
                    .verify_server_cert(&leaf, &[], name, &[], now)
                    .map(|_| ())
            }
        };
        let other = ServerName::try_from("other.example.org").unwrap();
        assert!(check(PLAIN, &name, false).is_ok());
        assert_eq!(
            check(WILD, &name, false).unwrap_err(),
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure
            )
        );
        assert!(check(WILD, &name, true).is_ok());
        // A certificate that fails the ordinary checks still fails them first.
        assert!(matches!(
            check(PLAIN, &other, false).unwrap_err(),
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName
                    | rustls::CertificateError::NotValidForNameContext { .. }
            )
        ));
    }

    /// The builder wires the refusing verifier in by default.
    #[test]
    fn the_builder_refuses_wildcards_by_default() {
        let strict = verifier(false);
        let lax = verifier(true);
        assert!(format!("{strict:?}").contains("NoWildcards"));
        assert!(!format!("{lax:?}").contains("NoWildcards"));
    }
}
