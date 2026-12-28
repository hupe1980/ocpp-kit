//! Security profiles 2 and 3 with P-384 alone (OCA-SecAdv-2026-001), and the life of a
//! station's certificate over OCPP: installed, signed, renewed, refused.
//!
//! Every key and certificate is made for the run by an authority of the test's own.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ocpp_kit::engine::{Backoff, IncomingRequest};
use ocpp_kit::rpc::CallError;
use ocpp_kit::transport::{
    Auth, AuthOutcome, BasicAuthPassword, BoxFuture, ClientTls, Credentials, Csms, CsmsHandle, Ctx,
    DisconnectReason, Event, Events, Handle, Handler, SecurityProfile, ServerTls, Station,
};
use ocpp_kit::types::{DateTime, Identity};
use ocpp_kit::{RawValue, Version, v2_1};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType, IsCa, Issuer,
    KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, SignatureAlgorithm,
};
use tokio::net::TcpListener;

const STATION: &str = "CS-384";
const WAIT: Duration = Duration::from_secs(10);

type Algorithm = &'static SignatureAlgorithm;
const P384: Algorithm = &PKCS_ECDSA_P384_SHA384;
const P256: Algorithm = &PKCS_ECDSA_P256_SHA256;

/// A certificate authority.
struct Ca {
    issuer: Issuer<'static, KeyPair>,
    pem: String,
}

/// A certificate and its key, as PEM.
struct Leaf {
    chain: String,
    key: String,
}

fn named(name: &str) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Test CSO");
    params
}

impl Ca {
    fn new(name: &str, algorithm: Algorithm) -> Self {
        let key = KeyPair::generate_for(algorithm).unwrap();
        let mut params = named(name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let pem = params.self_signed(&key).unwrap().pem();
        Self {
            issuer: Issuer::new(params, key),
            pem,
        }
    }

    fn issue(&self, params: &CertificateParams, algorithm: Algorithm) -> Leaf {
        let key = KeyPair::generate_for(algorithm).unwrap();
        Leaf {
            chain: params.signed_by(&key, &self.issuer).unwrap().pem(),
            key: key.serialize_pem(),
        }
    }

    fn csms(&self, algorithm: Algorithm) -> Leaf {
        let mut params = named("csms");
        params.subject_alt_names = vec![rcgen::SanType::IpAddress([127, 0, 0, 1].into())];
        self.issue(&params, algorithm)
    }

    fn station(&self, algorithm: Algorithm) -> Leaf {
        self.issue(&named(STATION), algorithm)
    }

    /// What the certificate authority behind the CSMS does with a CSR (A02.FR.04).
    fn sign(&self, csr: &str) -> String {
        CertificateSigningRequestParams::from_pem(csr)
            .unwrap()
            .signed_by(&self.issuer)
            .unwrap()
            .pem()
    }
}

fn server(leaf: &Leaf, client_roots: Option<&str>) -> ServerTls {
    let mut builder = ServerTls::builder()
        .certificate_pem(leaf.chain.as_bytes(), leaf.key.as_bytes())
        .unwrap()
        .p384_only();
    if let Some(roots) = client_roots {
        builder = builder.client_roots_pem(roots.as_bytes()).unwrap();
    }
    builder.build().unwrap()
}

fn client(roots: &str, leaf: Option<&Leaf>) -> ClientTls {
    let mut builder = ClientTls::builder()
        .root_pem(roots.as_bytes())
        .unwrap()
        .p384_only();
    if let Some(leaf) = leaf {
        builder = builder
            .client_certificate_pem(leaf.chain.as_bytes(), leaf.key.as_bytes())
            .unwrap();
    }
    builder.build().unwrap()
}

/// What the CSMS saw of its stations.
#[derive(Default)]
struct Seen {
    boots: AtomicUsize,
    transaction_events: AtomicUsize,
    /// The certificate each accepted connection presented; `None` on profile 2.
    certificates: Mutex<Vec<Option<Vec<u8>>>>,
}

struct CsmsSide {
    seen: Arc<Seen>,
    /// Signs what stations ask for.
    ca: Arc<Ca>,
}

impl Handler for CsmsSide {
    fn on_request(
        &self,
        ctx: Ctx,
        request: IncomingRequest,
    ) -> BoxFuture<'_, Result<Box<RawValue>, CallError>> {
        Box::pin(async move {
            match ctx.decode::<v2_1::CsRequest>(&request)? {
                v2_1::CsRequest::BootNotification(_) => {
                    self.seen.boots.fetch_add(1, Ordering::SeqCst);
                    ctx.reply(&v2_1::BootNotificationResponse::new(
                        DateTime::now(),
                        300,
                        v2_1::RegistrationStatus::Accepted,
                    ))
                }
                v2_1::CsRequest::TransactionEvent(_) => {
                    self.seen.transaction_events.fetch_add(1, Ordering::SeqCst);
                    ctx.reply(&v2_1::TransactionEventResponse::new())
                }
                v2_1::CsRequest::SignCertificate(sign) => {
                    let signed = v2_1::CertificateSignedRequest::new(self.ca.sign(&sign.csr));
                    let handle = ctx.handle();
                    tokio::spawn(async move { handle.call(signed).await });
                    ctx.reply(&v2_1::SignCertificateResponse::new(
                        v2_1::GenericStatus::Accepted,
                    ))
                }
                other => Err(CallError::not_supported(other.action().as_str())),
            }
        })
    }
}

/// A station that keeps its certificates the way the site shows.
struct StationSide {
    tls: ClientTls,
    /// The CSMS roots it trusts; `InstallCertificate` adds to them.
    roots: Mutex<String>,
    /// The operator's root, which a renewed certificate must chain to.
    cso_root: String,
    /// The key of the outstanding CSR.
    key: Mutex<Option<KeyPair>>,
}

impl StationSide {
    fn csr(&self) -> String {
        let key = KeyPair::generate_for(P384).unwrap();
        let csr = named(STATION).serialize_request(&key).unwrap();
        *self.key.lock().unwrap() = Some(key);
        csr.pem().unwrap()
    }

    fn adopt(&self, chain: &str) -> Result<(), Box<dyn std::error::Error>> {
        let key = self
            .key
            .lock()
            .unwrap()
            .take()
            .ok_or("no CSR outstanding")?;
        self.tls
            .verify_station_certificate(chain.as_bytes(), self.cso_root.as_bytes())?;
        let next = ClientTls::builder()
            .root_pem(self.roots.lock().unwrap().as_bytes())?
            .client_certificate_pem(chain.as_bytes(), key.serialize_pem().as_bytes())?
            .p384_only()
            .build()?;
        self.tls.renew(&next);
        Ok(())
    }
}

struct Shared<H>(Arc<H>);

impl Handler for Shared<StationSide> {
    fn on_request(
        &self,
        ctx: Ctx,
        request: IncomingRequest,
    ) -> BoxFuture<'_, Result<Box<RawValue>, CallError>> {
        Box::pin(async move {
            match ctx.decode::<v2_1::CsmsRequest>(&request)? {
                v2_1::CsmsRequest::InstallCertificate(install) => {
                    self.0.roots.lock().unwrap().push_str(&install.certificate);
                    ctx.reply(&v2_1::InstallCertificateResponse::new(
                        v2_1::InstallCertificateStatus::Accepted,
                    ))
                }
                v2_1::CsmsRequest::CertificateSigned(signed) => {
                    let status = match self.0.adopt(&signed.certificate_chain) {
                        Ok(()) => v2_1::CertificateSignedStatus::Accepted,
                        Err(_) => v2_1::CertificateSignedStatus::Rejected,
                    };
                    // The switch waits for this answer, however long it takes.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    ctx.reply(&v2_1::CertificateSignedResponse::new(status))
                }
                other => Err(CallError::not_supported(other.action().as_str())),
            }
        })
    }
}

async fn start(tls: ServerTls, ca: Arc<Ca>) -> (u16, CsmsHandle, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let recorder = seen.clone();
    let csms = Csms::builder()
        .bind(address)
        .versions([Version::V2_1])
        .tls(tls)
        .authenticate(move |auth: Auth| {
            let certificate = match auth.credentials {
                Credentials::ClientCertificate { der } => Some(der),
                _ => None,
            };
            recorder.certificates.lock().unwrap().push(certificate);
            std::future::ready(AuthOutcome::accept())
        })
        .handler(CsmsSide {
            seen: seen.clone(),
            ca,
        })
        .build()
        .unwrap();
    let handle = csms.handle();
    tokio::spawn(csms.serve_on(listener));
    (address.port(), handle, seen)
}

fn station(port: u16, tls: &ClientTls, handler: impl Handler, profile: SecurityProfile) -> Handle {
    let mut builder = Station::builder()
        .identity(STATION)
        .unwrap()
        .url(format!("wss://127.0.0.1:{port}/ocpp"))
        .versions([Version::V2_1])
        .security_profile(profile)
        .tls(tls.clone())
        .backoff(Backoff::immediate())
        .handler(handler);
    if profile == SecurityProfile::TlsBasicAuth {
        builder = builder.password(BasicAuthPassword::utf8("0123456789abcdef").unwrap());
    }
    builder.build().unwrap().spawn().unwrap()
}

async fn boot(station: &Handle) {
    station
        .call(v2_1::BootNotificationRequest::new(
            v2_1::ChargingStation::new("Model-1", "ACME"),
            v2_1::BootReason::PowerUp,
        ))
        .await
        .unwrap();
}

async fn wait_for(events: &mut Events<Event>, wanted: fn(&Event) -> bool) -> Event {
    tokio::time::timeout(WAIT, async {
        loop {
            let event = events.recv().await.unwrap();
            if wanted(&event) {
                return event;
            }
        }
    })
    .await
    .expect("the event never came")
}

fn session(csms: &CsmsHandle) -> Handle {
    let identity: Identity = STATION.parse().unwrap();
    csms.session(&identity).expect("the station is connected")
}

fn der(pem: &str) -> Vec<u8> {
    use rustls::pki_types::pem::PemObject as _;
    rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes())
        .unwrap()
        .to_vec()
}

#[tokio::test]
async fn profiles_2_and_3_run_on_p384_alone() {
    let ca = Arc::new(Ca::new("root", P384));
    let leaf = ca.station(P384);
    for (profile, roots, identity, presented) in [
        (SecurityProfile::TlsBasicAuth, None, None, None),
        (
            SecurityProfile::TlsClientCertificate,
            Some(ca.pem.as_str()),
            Some(&leaf),
            Some(der(&leaf.chain)),
        ),
    ] {
        let (port, _csms, seen) = start(server(&ca.csms(P384), roots), ca.clone()).await;
        let tls = client(&ca.pem, identity);
        let station = station(port, &tls, ocpp_kit::transport::NotImplemented, profile);
        tokio::time::timeout(WAIT, boot(&station)).await.unwrap();
        assert_eq!(*seen.certificates.lock().unwrap(), [presented]);
    }
}

/// Install, sign, renew: the CSMS moves to a certificate under a new root, the station to a
/// new certificate, and no message or registration is lost.
#[tokio::test]
async fn a_certificate_is_installed_signed_and_renewed_over_ocpp() {
    let ca = Arc::new(Ca::new("root", P384));
    let next_root = Ca::new("next root", P384);
    let server_tls = server(&ca.csms(P384), Some(&ca.pem));
    let (port, csms, seen) = start(server_tls.clone(), ca.clone()).await;

    let first = ca.station(P384);
    let tls = client(&ca.pem, Some(&first));
    let side = Arc::new(StationSide {
        tls: tls.clone(),
        roots: Mutex::new(ca.pem.clone()),
        cso_root: ca.pem.clone(),
        key: Mutex::new(None),
    });
    let station = station(
        port,
        &tls,
        Shared(side.clone()),
        SecurityProfile::TlsClientCertificate,
    );
    let mut events = station.events();
    boot(&station).await;

    let installed = session(&csms)
        .call(v2_1::InstallCertificateRequest::new(
            v2_1::InstallCertificateUse::CSMSRootCertificate,
            next_root.pem.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(installed.status, v2_1::InstallCertificateStatus::Accepted);

    // The CSMS changes its own certificate without a restart; the open session goes on.
    server_tls.renew(&server(&next_root.csms(P384), Some(&ca.pem)));
    let signed = station
        .call(v2_1::SignCertificateRequest::new(side.csr()))
        .await
        .unwrap();
    assert_eq!(signed.status, v2_1::GenericStatus::Accepted);

    // Transaction messages sent across the switch all arrive.
    let traffic = {
        let station = station.clone();
        tokio::spawn(async move {
            for seq_no in 0..50 {
                let event = v2_1::TransactionEventRequest::new(
                    v2_1::TransactionEventEnum::Updated,
                    DateTime::now(),
                    v2_1::TriggerReason::MeterValuePeriodic,
                    seq_no,
                    v2_1::Transaction::new("tx-1"),
                );
                station.call(event).await.unwrap();
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
    };

    let left = wait_for(&mut events, |event| {
        matches!(event, Event::Disconnected { .. })
    })
    .await;
    assert!(matches!(
        left,
        Event::Disconnected {
            reason: DisconnectReason::CertificateRenewal
        }
    ));
    wait_for(&mut events, |event| {
        matches!(event, Event::CertificateRenewed)
    })
    .await;
    tokio::time::timeout(WAIT, traffic).await.unwrap().unwrap();

    let certificates = seen.certificates.lock().unwrap().clone();
    assert_eq!(certificates.len(), 2, "one connection per certificate");
    assert_eq!(certificates[0], Some(der(&first.chain)));
    assert_ne!(certificates[1], certificates[0]);
    assert_eq!(seen.boots.load(Ordering::SeqCst), 1, "no second boot");
    assert!(seen.transaction_events.load(Ordering::SeqCst) >= 50);
}

/// A02.FR.28/.10/.29: a renewed certificate the CSMS does not accept must not strand the
/// station.
#[tokio::test]
async fn a_station_falls_back_when_the_csms_refuses_the_new_certificate() {
    let ca = Arc::new(Ca::new("root", P384));
    // Signs what the station asks for, but the CSMS's listener does not trust it.
    let unknown = Arc::new(Ca::new("unknown root", P384));
    let (port, csms, seen) = start(server(&ca.csms(P384), Some(&ca.pem)), unknown.clone()).await;

    let first = ca.station(P384);
    let tls = client(&ca.pem, Some(&first));
    let side = Arc::new(StationSide {
        tls: tls.clone(),
        roots: Mutex::new(ca.pem.clone()),
        cso_root: unknown.pem.clone(),
        key: Mutex::new(None),
    });
    let station = station(
        port,
        &tls,
        Shared(side.clone()),
        SecurityProfile::TlsClientCertificate,
    );
    let mut events = station.events();
    boot(&station).await;
    station
        .call(v2_1::SignCertificateRequest::new(side.csr()))
        .await
        .unwrap();

    let mut refused = 0;
    tokio::time::timeout(WAIT, async {
        loop {
            match events.recv().await.unwrap() {
                Event::ConnectFailed { .. } => refused += 1,
                Event::RenewalDiscarded => break,
                Event::CertificateRenewed => panic!("the CSMS does not trust it"),
                _ => {}
            }
        }
    })
    .await
    .expect("the station never came back");
    assert_eq!(refused, 3, "one pass: NetworkProfileConnectionAttempts");
    let certificates = seen.certificates.lock().unwrap().clone();
    assert_eq!(certificates, vec![Some(der(&first.chain)); 2]);

    // Connected and registered, as before.
    wait_for(&mut events, |event| {
        matches!(event, Event::Connected { .. })
    })
    .await;
    assert!(station.wait_ready().await.is_ok());
    assert_eq!(seen.boots.load(Ordering::SeqCst), 1);
    drop(csms);
}

/// A02.FR.06: what a station can find wrong before it answers `Accepted`.
#[test]
fn a_bad_certificate_is_refused_before_it_is_used() {
    let ca = Ca::new("root", P384);
    let good = ca.station(P384);
    let tls = client(&ca.pem, Some(&good));
    let check = |leaf: &Leaf, root: &Ca| {
        tls.verify_station_certificate(leaf.chain.as_bytes(), root.pem.as_bytes())
    };
    check(&good, &ca).unwrap();

    let mut expired = named(STATION);
    expired.not_before = rcgen::date_time_ymd(2020, 1, 1);
    expired.not_after = rcgen::date_time_ymd(2021, 1, 1);
    assert!(check(&ca.issue(&expired, P384), &ca).is_err());

    let mut early = named(STATION);
    early.not_before = rcgen::date_time_ymd(4000, 1, 1);
    early.not_after = rcgen::date_time_ymd(4001, 1, 1);
    assert!(check(&ca.issue(&early, P384), &ca).is_err());

    assert!(check(&good, &Ca::new("another root", P384)).is_err());

    // Under a P-256 authority: refused by the policy, not by the hierarchy.
    let weak = Ca::new("weak root", P256);
    let leaf = weak.station(P384);
    assert!(check(&leaf, &weak).is_err());
    ClientTls::with_webpki_roots()
        .unwrap()
        .verify_station_certificate(leaf.chain.as_bytes(), weak.pem.as_bytes())
        .unwrap();

    // Somebody else's certificate does not match the station's key.
    let other = ca.station(P384);
    assert!(
        ClientTls::builder()
            .root_pem(ca.pem.as_bytes())
            .unwrap()
            .client_certificate_pem(other.chain.as_bytes(), good.key.as_bytes())
            .unwrap()
            .build()
            .is_err()
    );
    assert!(
        tls.verify_station_certificate(b"not PEM", ca.pem.as_bytes())
            .is_err()
    );
}

/// The policy covers our own key too.
#[test]
fn a_p256_key_is_refused_when_building() {
    let ca = Ca::new("root", P384);
    let csms = ca.csms(P256);
    let station = ca.station(P256);
    let server = |p384: bool| {
        let builder = ServerTls::builder()
            .certificate_pem(csms.chain.as_bytes(), csms.key.as_bytes())
            .unwrap();
        if p384 { builder.p384_only() } else { builder }.build()
    };
    assert!(server(false).is_ok());
    assert!(server(true).unwrap_err().to_string().contains("P-384"));
    let client = |p384: bool| {
        let builder = ClientTls::builder()
            .root_pem(ca.pem.as_bytes())
            .unwrap()
            .client_certificate_pem(station.chain.as_bytes(), station.key.as_bytes())
            .unwrap();
        if p384 { builder.p384_only() } else { builder }.build()
    };
    assert!(client(false).is_ok());
    assert!(client(true).unwrap_err().to_string().contains("P-384"));
}
