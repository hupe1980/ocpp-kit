//! TLS for security profiles 2 and 3, on `rustls` (feature `rustls`).
//!
//! `rustls` negotiates TLS 1.2 and 1.3 only and offers no anonymous, null or export cipher
//! suites, which is exactly what A00.FR.313 / A00.FR.416 and A00.FR.320 / A00.FR.423
//! require. Nothing here can be configured back below that line.

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use tokio::sync::watch;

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

/// Which curves a configuration negotiates and accepts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Curves {
    /// Everything `aws-lc-rs` offers by default, the post-quantum hybrid first.
    #[default]
    Any,
    /// P-384 for the key exchange, the handshake signature and every certificate.
    P384,
}

/// ECDSA with P-384 and SHA-384, and nothing else.
static P384_SIGNATURES: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::aws_lc_rs::ECDSA_P384_SHA384],
    mapping: &[(
        rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
        &[webpki::aws_lc_rs::ECDSA_P384_SHA384],
    )],
};

fn provider(curves: Curves) -> Arc<CryptoProvider> {
    // Chosen explicitly rather than through the process-wide default, so a host application
    // that installs a different provider cannot silently change our cipher suites.
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    match curves {
        // The post-quantum hybrid first, whatever the provider's default order, which can
        // move in a patch release. The provider's own set and the order of the rest are kept,
        // FIPS filtering included; the sort is stable.
        Curves::Any => provider
            .kx_groups
            .sort_by_key(|group| group.name() != rustls::NamedGroup::X25519MLKEM768),
        Curves::P384 => {
            provider.kx_groups = vec![kx_group::SECP384R1MLKEM1024, kx_group::SECP384R1];
            provider.signature_verification_algorithms = P384_SIGNATURES;
        }
    }
    Arc::new(provider)
}

/// A certificate chain and its private key.
type Identity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// Refuses a private key the P-384-only policy could not use: the peer would, later and less
/// clearly.
fn check_key(
    provider: &CryptoProvider,
    curves: Curves,
    key: &PrivateKeyDer<'static>,
) -> Result<(), TlsError> {
    if curves == Curves::P384
        && provider
            .key_provider
            .load_private_key(key.clone_key())?
            .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP384_SHA384])
            .is_none()
    {
        return Err(TlsError::Pem(
            "`p384_only` needs a P-384 private key".to_owned(),
        ));
    }
    Ok(())
}

fn read(path: &Path) -> Result<Vec<u8>, TlsError> {
    std::fs::read(path).map_err(|error| TlsError::Pem(format!("{}: {error}", path.display())))
}

/// Names the file in an error about its contents.
fn in_file<T>(path: &Path, result: Result<T, TlsError>) -> Result<T, TlsError> {
    result.map_err(|error| TlsError::Pem(format!("{}: {error}", path.display())))
}

fn parse_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certs: Vec<_> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .map_err(|error| TlsError::Pem(error.to_string()))?;
    if certs.is_empty() {
        return Err(TlsError::Pem("no certificate in the PEM".to_owned()));
    }
    Ok(certs)
}

fn parse_identity(chain: &[u8], key: &[u8]) -> Result<Identity, TlsError> {
    let key =
        PrivateKeyDer::from_pem_slice(key).map_err(|error| TlsError::Pem(error.to_string()))?;
    Ok((parse_certs(chain)?, key))
}

fn read_identity(chain: &Path, key: &Path) -> Result<Identity, TlsError> {
    let certs = in_file(chain, parse_certs(&read(chain)?))?;
    let key = in_file(
        key,
        PrivateKeyDer::from_pem_slice(&zeroize::Zeroizing::new(read(key)?))
            .map_err(|error| TlsError::Pem(error.to_string())),
    )?;
    Ok((certs, key))
}

fn add_roots(store: &mut rustls::RootCertStore, pem: &[u8]) -> Result<(), TlsError> {
    for cert in parse_certs(pem)? {
        store.add(cert)?;
    }
    Ok(())
}

/// The client configurations of one station: the one in use and, during a renewal, its
/// successor.
#[derive(Clone)]
struct Identities {
    current: Arc<rustls::ClientConfig>,
    candidate: Option<Arc<rustls::ClientConfig>>,
}

/// How a renewal ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    /// The new configuration is in use.
    Renewed,
    /// The old one connected first; the new one is gone.
    Discarded,
}

/// The configuration one connection attempt uses.
pub(crate) struct Attempt {
    config: Arc<rustls::ClientConfig>,
    /// The candidate that existed when the attempt began, used or not.
    candidate: Option<Arc<rustls::ClientConfig>>,
}

impl Attempt {
    pub(crate) fn connector(&self) -> tokio_rustls::TlsConnector {
        tokio_rustls::TlsConnector::from(self.config.clone())
    }

    /// Whether a renewal is being tried out.
    pub(crate) const fn is_renewal(&self) -> bool {
        self.candidate.is_some()
    }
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
///
/// Clones share one identity, so [`renew`](Self::renew) on any of them renews all.
#[derive(Clone)]
pub struct ClientTls {
    identities: Arc<watch::Sender<Identities>>,
    curves: Curves,
}

impl ClientTls {
    /// Starts an empty configuration.
    #[must_use]
    pub fn builder() -> ClientTlsBuilder {
        ClientTlsBuilder {
            roots: rustls::RootCertStore::empty(),
            identity: None,
            allow_wildcards: false,
            curves: Curves::Any,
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
        Self::sharing(config, Curves::Any)
    }

    fn sharing(config: Arc<rustls::ClientConfig>, curves: Curves) -> Self {
        let identities = Identities {
            current: config,
            candidate: None,
        };
        Self {
            identities: Arc::new(watch::channel(identities).0),
            curves,
        }
    }

    /// Switches a running station to `next`: a renewed certificate, other roots, or both.
    ///
    /// The station answers the requests it has received, `CertificateSigned` among them, then
    /// reconnects with `next` (A02.FR.08), keeping its queue and its registration. If every
    /// network profile fails with it, the station goes back to the previous configuration and
    /// alternates between the two until one connects (A02.FR.28). The other is then discarded
    /// (A02.FR.10), and the station reports
    /// [`Event::CertificateRenewed`](super::Event::CertificateRenewed) or
    /// [`Event::RenewalDiscarded`](super::Event::RenewalDiscarded).
    ///
    /// Persist the new certificate, but keep the old one until `CertificateRenewed`.
    ///
    /// ```no_run
    /// # fn on_certificate_signed(tls: &ocpp_kit::transport::ClientTls, chain: &[u8], key: &[u8], cso_root: &[u8], csms_root: &[u8])
    /// # -> Result<(), ocpp_kit::transport::TlsError> {
    /// use ocpp_kit::transport::ClientTls;
    ///
    /// // An error from here on means: answer `Rejected`.
    /// tls.verify_station_certificate(chain, cso_root)?;
    /// let next = ClientTls::builder()
    ///     .root_pem(csms_root)?
    ///     .client_certificate_pem(chain, key)?
    ///     .build()?;
    /// tls.renew(&next); // and answer `Accepted`
    /// # Ok(()) }
    /// ```
    pub fn renew(&self, next: &ClientTls) {
        let next = next.identities.borrow().current.clone();
        self.identities
            .send_modify(|identities| identities.candidate = Some(next));
    }

    /// Checks a certificate the CSMS sent in `CertificateSigned` before accepting it
    /// (A02.FR.06): within its validity period, issued under one of `roots`, and signed with
    /// algorithms this configuration accepts. Both arguments are PEM.
    ///
    /// The private key is checked against the certificate by
    /// [`build`](ClientTlsBuilder::build). The subject (A00.FR.509 and .511: the operator's
    /// name and the station's serial number) is yours to check.
    pub fn verify_station_certificate(&self, chain: &[u8], roots: &[u8]) -> Result<(), TlsError> {
        let chain = parse_certs(chain)?;
        let mut store = rustls::RootCertStore::empty();
        add_roots(&mut store, roots)?;
        client_verifier(store, provider(self.curves), false)?.verify_client_cert(
            &chain[0],
            &chain[1..],
            UnixTime::now(),
        )?;
        Ok(())
    }

    /// The configuration to connect with: the candidate, unless `previous` asks for the one it
    /// would replace.
    pub(crate) fn attempt(&self, previous: bool) -> Attempt {
        let identities = self.identities.borrow();
        let candidate = identities.candidate.clone();
        Attempt {
            config: match &candidate {
                Some(candidate) if !previous => candidate.clone(),
                _ => identities.current.clone(),
            },
            candidate,
        }
    }

    /// Records that `attempt` opened a session: its configuration stays, the other goes.
    ///
    /// A candidate staged after the attempt began has not been tried, and is kept.
    pub(crate) fn settle(&self, attempt: &Attempt) -> Option<Settled> {
        let tried = attempt.candidate.as_ref()?;
        let renewed = Arc::ptr_eq(tried, &attempt.config);
        let mut settled = None;
        self.identities.send_modify(|identities| {
            let same = |other: &Arc<_>| Arc::ptr_eq(other, tried);
            if identities.candidate.as_ref().is_some_and(same) {
                identities.candidate = None;
                settled = Some(if renewed {
                    Settled::Renewed
                } else {
                    Settled::Discarded
                });
            }
            if renewed {
                identities.current = tried.clone();
            }
        });
        settled
    }

    /// Completes once a renewal is waiting to be tried.
    pub(crate) async fn renewal(&self) {
        let mut identities = self.identities.subscribe();
        // The sender lives as long as `self`.
        let _ = identities
            .wait_for(|identities| identities.candidate.is_some())
            .await;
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
    identity: Option<Identity>,
    allow_wildcards: bool,
    curves: Curves,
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
    pub fn root_file(self, path: impl AsRef<Path>) -> Result<Self, TlsError> {
        let path = path.as_ref();
        in_file(path, self.root_pem(&read(path)?))
    }

    /// Adds every certificate in `pem` as a trust anchor — the form `InstallCertificate`
    /// delivers.
    pub fn root_pem(mut self, pem: &[u8]) -> Result<Self, TlsError> {
        add_roots(&mut self.roots, pem)?;
        Ok(self)
    }

    /// Presents this certificate chain and key to the CSMS — security profile 3.
    pub fn client_certificate(
        mut self,
        chain: impl AsRef<Path>,
        key: impl AsRef<Path>,
    ) -> Result<Self, TlsError> {
        self.identity = Some(read_identity(chain.as_ref(), key.as_ref())?);
        Ok(self)
    }

    /// Presents a certificate chain and key held in memory as PEM — the form
    /// `CertificateSigned` delivers.
    pub fn client_certificate_pem(mut self, chain: &[u8], key: &[u8]) -> Result<Self, TlsError> {
        self.identity = Some(parse_identity(chain, key)?);
        Ok(self)
    }

    /// Uses P-384 alone: for the key exchange (`SECP384R1MLKEM1024`, then `secp384r1`), the
    /// handshake signature and every certificate, on TLS 1.2 and 1.3.
    ///
    /// For a fleet that has finished migrating off P-256 as OCA-SecAdv-2026-001 recommends. A
    /// CSMS that offers less fails the handshake, and [`build`](Self::build) refuses a client
    /// key on another curve.
    #[must_use]
    pub fn p384_only(mut self) -> Self {
        self.curves = Curves::P384;
        self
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
        let provider = provider(self.curves);
        if let Some((_, key)) = &self.identity {
            check_key(&provider, self.curves, key)?;
        }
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
        Ok(ClientTls::sharing(Arc::new(config), self.curves))
    }
}

/// The verifier of client certificates, shared by the server and by a station checking its own.
///
/// "Optional" can only ever mean "may be absent", never "need not verify".
fn client_verifier(
    roots: rustls::RootCertStore,
    provider: Arc<CryptoProvider>,
    optional: bool,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, TlsError> {
    let mut verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
    if optional {
        verifier = verifier.allow_unauthenticated();
    }
    verifier
        .build()
        .map_err(|error| TlsError::Pem(error.to_string()))
}

/// The server side of TLS, for a CSMS or a Local Controller.
///
/// How it treats a client certificate decides the profile the authenticator sees:
///
/// | Builder calls | Client certificate | [`Auth::profile`](super::Auth::profile) |
/// |---|---|---|
/// | neither | never asked for | 2 |
/// | [`client_roots`](ServerTlsBuilder::client_roots) | required | 3 |
/// | and [`allow_missing_client_certificate`](ServerTlsBuilder::allow_missing_client_certificate) | verified if presented | 3 with one, 2 without |
///
/// The profile is always derived from what the *connection* presented, never from this
/// configuration.
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use ocpp_kit::transport::ServerTls;
///
/// // Profile 2.
/// let profile2 = ServerTls::new("csms-chain.pem", "csms-key.pem")?;
///
/// // Profile 3, on P-384 alone.
/// let profile3 = ServerTls::builder()
///     .certificate("csms-chain.pem", "csms-key.pem")?
///     .client_roots("station-roots.pem")?
///     .p384_only()
///     .build()?;
/// # let _ = (profile2, profile3);
/// # Ok(()) }
/// ```
///
/// Clones share one configuration, so [`renew`](Self::renew) on any of them renews all.
#[derive(Clone)]
pub struct ServerTls {
    config: Arc<watch::Sender<Arc<rustls::ServerConfig>>>,
}

impl ServerTls {
    /// Starts an empty configuration.
    #[must_use]
    pub fn builder() -> ServerTlsBuilder {
        ServerTlsBuilder {
            identity: None,
            client_roots: rustls::RootCertStore::empty(),
            optional: false,
            curves: Curves::Any,
        }
    }

    /// Serves `chain` / `key` without asking for a client certificate (profile 2).
    pub fn new(chain: impl AsRef<Path>, key: impl AsRef<Path>) -> Result<Self, TlsError> {
        Self::builder().certificate(chain, key)?.build()
    }

    /// Wraps a `rustls` configuration built by hand.
    ///
    /// Whatever its client-certificate policy, the profile each connection reports follows
    /// from what that connection presented. Its crypto provider is used as it is: the cipher
    /// suites and the key-exchange order are that configuration's, not this crate's.
    #[must_use]
    pub fn from_config(config: Arc<rustls::ServerConfig>) -> Self {
        Self {
            config: Arc::new(watch::channel(config).0),
        }
    }

    /// Serves new connections with `next` — a renewed certificate, or other client roots —
    /// without a restart. Open sessions are untouched.
    pub fn renew(&self, next: &ServerTls) {
        let next = next.config.borrow().clone();
        self.config.send_replace(next);
    }

    pub(crate) fn acceptor(&self) -> tokio_rustls::TlsAcceptor {
        tokio_rustls::TlsAcceptor::from(self.config.borrow().clone())
    }
}

/// Collects the server's certificate and, for profile 3, the roots of the stations'.
pub struct ServerTlsBuilder {
    identity: Option<Identity>,
    client_roots: rustls::RootCertStore,
    optional: bool,
    curves: Curves,
}

impl ServerTlsBuilder {
    /// Serves this certificate chain and key.
    pub fn certificate(
        mut self,
        chain: impl AsRef<Path>,
        key: impl AsRef<Path>,
    ) -> Result<Self, TlsError> {
        self.identity = Some(read_identity(chain.as_ref(), key.as_ref())?);
        Ok(self)
    }

    /// Serves a certificate chain and key held in memory as PEM.
    pub fn certificate_pem(mut self, chain: &[u8], key: &[u8]) -> Result<Self, TlsError> {
        self.identity = Some(parse_identity(chain, key)?);
        Ok(self)
    }

    /// Demands a client certificate issued under the certificates in this PEM file — security
    /// profile 3.
    ///
    /// A station without one, or with one that does not verify (A00.FR.407), fails the TLS
    /// handshake. The verified end-entity certificate reaches the authenticator as
    /// [`Credentials::ClientCertificate`](super::Credentials::ClientCertificate), so a CSMS
    /// can still bind it to the identity in the URL (A00.FR.405).
    pub fn client_roots(self, path: impl AsRef<Path>) -> Result<Self, TlsError> {
        let path = path.as_ref();
        in_file(path, self.client_roots_pem(&read(path)?))
    }

    /// [`client_roots`](Self::client_roots), from PEM in memory.
    pub fn client_roots_pem(mut self, pem: &[u8]) -> Result<Self, TlsError> {
        add_roots(&mut self.client_roots, pem)?;
        Ok(self)
    }

    /// Lets a station *without* a client certificate through — profiles 2 and 3 on one
    /// listener, for a fleet migrating from Basic-over-TLS to client certificates. One that is
    /// presented must still verify (A00.FR.407).
    ///
    /// **The authenticator then owns A00.FR.002.** OCPP has one security profile per
    /// station, and A00.FR.006 expects a CSMS serving two profiles to do so on two ports. On
    /// one port, a station provisioned for profile 3 that connects without a certificate is
    /// a downgrade — a leaked Basic password is all it takes — and only the CSMS's records
    /// know the station was provisioned for 3. Compare [`Auth::profile`](super::Auth::profile)
    /// with them and refuse a mismatch; the [`Authenticator`](super::Authenticator)
    /// documentation shows the line.
    #[must_use]
    pub fn allow_missing_client_certificate(mut self) -> Self {
        self.optional = true;
        self
    }

    /// Uses P-384 alone; see [`ClientTlsBuilder::p384_only`]. A station that offers less fails
    /// the handshake.
    #[must_use]
    pub fn p384_only(mut self) -> Self {
        self.curves = Curves::P384;
        self
    }

    /// Builds the configuration.
    pub fn build(self) -> Result<ServerTls, TlsError> {
        let Some((chain, key)) = self.identity else {
            return Err(TlsError::Pem(
                "no server certificate: call `certificate()`".to_owned(),
            ));
        };
        if self.optional && self.client_roots.is_empty() {
            return Err(TlsError::Pem(
                "`allow_missing_client_certificate` needs `client_roots()`".to_owned(),
            ));
        }
        let provider = provider(self.curves);
        check_key(&provider, self.curves, &key)?;
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()?;
        let builder = if self.client_roots.is_empty() {
            builder.with_no_client_auth()
        } else {
            builder.with_client_cert_verifier(client_verifier(
                self.client_roots,
                provider,
                self.optional,
            )?)
        };
        Ok(ServerTls::from_config(Arc::new(
            builder.with_single_cert(chain, key)?,
        )))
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
            .attempt(false)
            .config
    }

    fn kit_server() -> Arc<rustls::ServerConfig> {
        let tls = ServerTls::new(tls_fixture("csms.pem"), tls_fixture("csms.key")).unwrap();
        Arc::clone(&tls.config.borrow())
    }

    fn negotiate(
        client: Arc<rustls::ClientConfig>,
        server: Arc<rustls::ServerConfig>,
    ) -> rustls::NamedGroup {
        try_negotiate(client, server).unwrap()
    }

    /// Runs a handshake in memory and returns the group both sides agreed on.
    fn try_negotiate(
        client: Arc<rustls::ClientConfig>,
        server: Arc<rustls::ServerConfig>,
    ) -> Result<rustls::NamedGroup, rustls::Error> {
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let mut client = rustls::ClientConnection::new(client, name)?;
        let mut server = rustls::ServerConnection::new(server)?;
        for _ in 0..16 {
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            server.read_tls(&mut wire.as_slice()).unwrap();
            server.process_new_packets()?;
            wire.clear();
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
            client.read_tls(&mut wire.as_slice()).unwrap();
            client.process_new_packets()?;
            if !client.is_handshaking() && !server.is_handshaking() {
                let group = client.negotiated_key_exchange_group().unwrap().name();
                assert_eq!(
                    Some(group),
                    server
                        .negotiated_key_exchange_group()
                        .map(rustls::crypto::SupportedKxGroup::name)
                );
                return Ok(group);
            }
        }
        panic!("the handshake neither completed nor failed");
    }

    /// On every lockfile, the first key share a station offers is the
    /// post-quantum hybrid (0x11EC), not a classical group.
    #[test]
    fn the_first_key_share_is_x25519mlkem768() {
        let name = ServerName::try_from("csms.example.com").unwrap();
        let mut connection = rustls::ClientConnection::new(kit_client(), name).unwrap();
        let mut hello = Vec::new();
        connection.write_tls(&mut hello).unwrap();
        assert_eq!(first_key_share(&hello), 0x11ec);
        assert_eq!(
            provider(Curves::Any).kx_groups[0].name(),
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

    // --- P-384 alone: what is negotiated, and what is refused ---------------------------

    /// A root and a server leaf for 127.0.0.1 under it, on the given curves.
    fn issue(
        root: &'static rcgen::SignatureAlgorithm,
        leaf: &'static rcgen::SignatureAlgorithm,
    ) -> (String, String, String) {
        let root_key = rcgen::KeyPair::generate_for(root).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root_pem = params.self_signed(&root_key).unwrap().pem();
        let issuer = rcgen::Issuer::new(params, root_key);
        let key = rcgen::KeyPair::generate_for(leaf).unwrap();
        let chain = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap()
            .pem();
        (root_pem, chain, key.serialize_pem())
    }

    /// A peer built on plain `rustls`, limited to one version and one key-exchange group.
    fn foreign_client(
        root: &str,
        version: &'static rustls::SupportedProtocolVersion,
        group: &'static dyn rustls::crypto::SupportedKxGroup,
    ) -> Arc<rustls::ClientConfig> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![group];
        let mut roots = rustls::RootCertStore::empty();
        add_roots(&mut roots, root.as_bytes()).unwrap();
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    #[test]
    fn p384_only_negotiates_p384_and_refuses_the_rest() {
        use rcgen::{PKCS_ECDSA_P256_SHA256 as P256, PKCS_ECDSA_P384_SHA384 as P384};
        use rustls::NamedGroup;
        use rustls::version::{TLS12, TLS13};

        let client = |root: &str| {
            ClientTls::builder()
                .root_pem(root.as_bytes())
                .unwrap()
                .p384_only()
                .build()
                .unwrap()
                .attempt(false)
                .config
        };
        let server = |chain: &str, key: &str, p384: bool| {
            let builder = ServerTls::builder()
                .certificate_pem(chain.as_bytes(), key.as_bytes())
                .unwrap();
            let tls = if p384 { builder.p384_only() } else { builder }
                .build()
                .unwrap();
            Arc::clone(&tls.config.borrow())
        };

        let (root, chain, key) = issue(&P384, &P384);
        let strict = server(&chain, &key, true);

        // Both ends ours: P-384 joined with ML-KEM-1024, no other curve offered.
        assert_eq!(
            try_negotiate(client(&root), strict.clone()).unwrap(),
            NamedGroup::secp384r1MLKEM1024
        );
        // A P-384 peer without the hybrid, on either TLS version.
        for version in [&TLS12, &TLS13] {
            assert_eq!(
                try_negotiate(
                    foreign_client(&root, version, kx_group::SECP384R1),
                    strict.clone()
                )
                .unwrap(),
                NamedGroup::secp384r1
            );
            // A peer without P-384.
            for group in [kx_group::SECP256R1, kx_group::X25519] {
                try_negotiate(foreign_client(&root, version, group), strict.clone()).unwrap_err();
            }
        }
        try_negotiate(
            foreign_client(&root, &TLS13, kx_group::X25519MLKEM768),
            strict,
        )
        .unwrap_err();

        // A CSMS still on P-256 anywhere in its chain. A default client accepts each.
        for (root_curve, leaf_curve) in [(&P384, &P256), (&P256, &P384), (&P256, &P256)] {
            let (root, chain, key) = issue(root_curve, leaf_curve);
            let lax = server(&chain, &key, false);
            try_negotiate(client(&root), lax.clone()).unwrap_err();
            try_negotiate(foreign_client(&root, &TLS13, kx_group::SECP384R1), lax).unwrap();
        }
    }

    #[test]
    fn a_server_builder_names_what_is_missing() {
        assert!(ServerTls::builder().build().is_err());
        assert!(
            ServerTls::builder()
                .certificate(tls_fixture("csms.pem"), tls_fixture("csms.key"))
                .unwrap()
                .allow_missing_client_certificate()
                .build()
                .is_err()
        );
        let error = ServerTls::new(tls_fixture("README.md"), tls_fixture("csms.key"));
        assert!(error.unwrap_err().to_string().contains("README.md"));
    }

    fn der(pem: &[u8]) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(pem).unwrap()
    }

    fn verifier(allow_wildcards: bool) -> Arc<rustls::ClientConfig> {
        let mut builder = ClientTls::builder().root_pem(CA).unwrap();
        if allow_wildcards {
            builder = builder.allow_wildcard_server_certificates();
        }
        builder.build().unwrap().attempt(false).config
    }

    /// Settling is by identity, so an attempt can only ever settle the candidate it saw.
    #[test]
    fn a_renewal_settles_only_the_candidate_that_was_tried() {
        let config = |tls: &ClientTls| tls.identities.borrow().current.clone();
        let build = || ClientTls::with_root_file(tls_fixture("ca.pem")).unwrap();
        let (tls, second, third) = (build(), build(), build());
        let first = config(&tls);

        // Nothing staged: nothing to settle.
        assert_eq!(tls.settle(&tls.attempt(false)), None);

        // Tried and connected.
        tls.renew(&second);
        let attempt = tls.attempt(false);
        assert!(Arc::ptr_eq(&attempt.config, &config(&second)));
        assert!(Arc::ptr_eq(&tls.attempt(true).config, &first));
        // A newer renewal arrives while that attempt is still connecting.
        tls.renew(&third);
        assert_eq!(tls.settle(&attempt), None);
        assert!(Arc::ptr_eq(&config(&tls), &config(&second)));
        assert!(Arc::ptr_eq(&tls.attempt(false).config, &config(&third)));

        // The old one connects: the renewal is discarded, on every clone.
        let clone = tls.clone();
        assert_eq!(clone.settle(&clone.attempt(true)), Some(Settled::Discarded));
        assert!(!tls.attempt(false).is_renewal());
        assert!(Arc::ptr_eq(&config(&tls), &config(&second)));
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
                provider(Curves::Any),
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
