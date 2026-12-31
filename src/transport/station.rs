//! The Charging Station side of the transport.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use http::Uri;
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc, watch};

use crate::decode::DecodeOptions;
use crate::engine::{
    Backoff, BootState, CallFailure, Engine, EngineConfig, Jitter, MemStore, MessageStore, Role,
};
use crate::types::Identity;
use crate::version::{Subprotocol, Version};

use super::TransportError;
use super::connection::{
    DisconnectReason, Driver, EndGuard, Ended, Event, Handle, Handler, Keepalive, SessionState,
    Shared,
};
use super::network_profile::{NetworkProfile, NetworkProfiles, ProfileCycler};
use super::security::{BasicAuthPassword, SecurityProfile, basic_auth_header};
use super::stream::MaybeTls;
#[cfg(feature = "rustls")]
use super::tls::{Attempt, Settled};
use super::ws::handshake::{ClientRequest, client_handshake, percent_encode};
use super::ws::{Config as WsConfig, Role as WsRole, WebSocket, WsCodec};

/// Builds a [`Station`].
pub struct StationBuilder<S: MessageStore = MemStore> {
    identity: Option<Identity>,
    url: Option<String>,
    versions: Subprotocol,
    profile: SecurityProfile,
    password: Option<BasicAuthPassword>,
    #[cfg(feature = "rustls")]
    tls: Option<super::tls::ClientTls>,
    keepalive: Keepalive,
    backoff: Backoff,
    connect_timeout: Duration,
    reconnect: bool,
    decode: DecodeOptions,
    engine: Option<EngineConfig>,
    handler: Option<Arc<dyn Handler>>,
    store: S,
    store_poll: Option<Duration>,
    ws_config: WsConfig,
    #[cfg(feature = "compression")]
    compression: bool,
    profiles: Option<NetworkProfiles>,
}

impl Default for StationBuilder<MemStore> {
    fn default() -> Self {
        Self {
            identity: None,
            url: None,
            versions: Subprotocol::default(),
            profile: SecurityProfile::BasicAuth,
            password: None,
            #[cfg(feature = "rustls")]
            tls: None,
            keepalive: Keepalive::default(),
            backoff: Backoff::default(),
            connect_timeout: Duration::from_secs(30),
            reconnect: true,
            decode: DecodeOptions::strict(),
            engine: None,
            handler: None,
            store: MemStore::new(),
            store_poll: None,
            ws_config: WsConfig::default(),
            // Part 4 §3.4 Table 2: optional for a Charging Station, but recommended — it is
            // the cheapest way to cut a fleet's mobile data bill.
            #[cfg(feature = "compression")]
            compression: true,
            profiles: None,
        }
    }
}

impl<S: MessageStore + Send + 'static> StationBuilder<S> {
    /// The Charging Station identity. It becomes the last path segment of the WebSocket URL
    /// and, under profiles 1 and 2, the HTTP Basic user name.
    pub fn identity(mut self, identity: &str) -> Result<Self, TransportError> {
        self.identity = Some(
            Identity::new(identity)
                .map_err(|error| TransportError::Configuration(error.to_string()))?,
        );
        Ok(self)
    }

    /// The CSMS endpoint *without* the identity, e.g. `wss://csms.example.com/ocpp`.
    ///
    /// The identity is appended, percent-encoded, as Part 4 §3.1 prescribes.
    #[must_use]
    pub fn url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    /// The versions to offer, most preferred first.
    ///
    /// Part 4 §3.2 recommends that a 2.1 station also offer 2.0.1, which the default does.
    #[must_use]
    pub fn versions(mut self, versions: impl IntoIterator<Item = Version>) -> Self {
        self.versions = Subprotocol::new(versions);
        self
    }

    /// The security profile to use.
    #[must_use]
    pub fn security_profile(mut self, profile: SecurityProfile) -> Self {
        self.profile = profile;
        self
    }

    /// The HTTP Basic password, for profiles 1 and 2. With
    /// [`network_profiles`](Self::network_profiles), it is the password of every profile that
    /// does not set its own (B09.FR.16).
    #[must_use]
    pub fn password(mut self, password: BasicAuthPassword) -> Self {
        self.password = Some(password);
        self
    }

    /// The TLS configuration, for profiles 2 and 3.
    #[cfg(feature = "rustls")]
    #[must_use]
    pub fn tls(mut self, tls: super::tls::ClientTls) -> Self {
        self.tls = Some(tls);
        self
    }

    /// How often to send a WebSocket ping — the `WebSocketPingInterval` variable.
    ///
    /// Part 4 §5.3: ping/pong keeps the connection alive and can stand in for most
    /// `Heartbeat`s, but not for the clock synchronisation the `Heartbeat` response carries,
    /// so the engine keeps sending real heartbeats on their own interval.
    ///
    /// A ping that is never answered ends the session after
    /// [`Keepalive::timeout`](super::Keepalive::timeout), which is what turns a mobile
    /// network's silently dropped connection into a reconnect instead of a hang. Use
    /// [`keepalive`](Self::keepalive) to change that timeout.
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

    /// The reconnect schedule (Part 4 §5.4).
    #[must_use]
    pub fn backoff(mut self, backoff: Backoff) -> Self {
        self.backoff = backoff;
        self
    }

    /// How long one attempt to connect may take: TCP, TLS and the WebSocket handshake
    /// together. 30 s by default.
    ///
    /// An attempt that runs out counts as failed, so the station backs off and moves on to its
    /// next network configuration slot like after any other failure.
    #[must_use]
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Whether to reconnect at all. On by default.
    #[must_use]
    pub fn reconnect(mut self, reconnect: bool) -> Self {
        self.reconnect = reconnect;
        self
    }

    /// How forgiving to be about payloads the CSMS sends.
    ///
    /// [`DecodeOptions::max_payload_size`] is carried down to the WebSocket layer too, so an
    /// oversized message is refused as it arrives rather than after it has been buffered — and
    /// a compressed one is measured as it inflates. A station talks to one CSMS, so unlike a
    /// server it has no reason to keep the two limits apart.
    #[must_use]
    pub fn decode_options(mut self, options: DecodeOptions) -> Self {
        self.ws_config.max_message_size = options.max_payload_size;
        self.ws_config.max_frame_size = options.max_payload_size;
        self.decode = options;
        self
    }

    /// Whether to offer RFC 7692 `permessage-deflate`.
    ///
    /// On by default with the `compression` feature. Part 4 §3.4 makes it optional for a
    /// Charging Station and recommends it; §3.4 also says a station must **not** close the
    /// connection when the CSMS declines, and this implementation does not.
    #[cfg(feature = "compression")]
    #[must_use]
    pub fn compression(mut self, enabled: bool) -> Self {
        self.compression = enabled;
        self
    }

    /// Overrides the engine configuration. The role and version are set by the builder.
    #[must_use]
    pub fn engine_config(mut self, config: EngineConfig) -> Self {
        self.engine = Some(config);
        self
    }

    /// The handler for requests the CSMS sends.
    #[must_use]
    pub fn handler(mut self, handler: impl Handler) -> Self {
        self.handler = Some(Arc::new(handler));
        self
    }

    /// The station's network configuration slots, in priority order.
    ///
    /// This is the 2.x model: numbered slots, a `NetworkConfigurationPriority` order and a
    /// `NetworkProfileConnectionAttempts` budget per slot. Use it instead of
    /// [`url`](Self::url) when the station has a fallback CSMS — which is what makes
    /// migrating to a new CSMS (use case B10) a configuration change rather than a
    /// reflash.
    #[must_use]
    pub fn network_profiles(mut self, profiles: NetworkProfiles) -> Self {
        self.profiles = Some(profiles);
        self
    }

    /// A durable message store, so queued `TransactionEvent`s survive a power cut.
    pub fn store<T: MessageStore + Send + 'static>(self, store: T) -> StationBuilder<T> {
        StationBuilder {
            identity: self.identity,
            url: self.url,
            versions: self.versions,
            profile: self.profile,
            password: self.password,
            #[cfg(feature = "rustls")]
            tls: self.tls,
            keepalive: self.keepalive,
            backoff: self.backoff,
            connect_timeout: self.connect_timeout,
            reconnect: self.reconnect,
            decode: self.decode,
            engine: self.engine,
            handler: self.handler,
            store,
            store_poll: self.store_poll,
            ws_config: self.ws_config,
            #[cfg(feature = "compression")]
            compression: self.compression,
            profiles: self.profiles,
        }
    }

    /// Picks up messages another process adds to the store while the station runs.
    ///
    /// For a store shared between processes — a station and a metering daemon on one
    /// database. While connected, the station calls
    /// [`Engine::adopt_pending`](crate::engine::Engine::adopt_pending) on connect and then
    /// every `interval`, so a message the other process pushed leaves within one interval
    /// instead of at the next start. A store failure is reported as
    /// [`Event::Violation`](super::Event::Violation). Off by default: with a store only this
    /// station writes, there is nothing to pick up.
    #[must_use]
    pub fn store_poll(mut self, interval: Duration) -> Self {
        self.store_poll = Some(interval);
        self
    }

    /// Builds the station.
    pub fn build(self) -> Result<Station<S>, TransportError> {
        let identity = self
            .identity
            .ok_or_else(|| TransportError::Configuration("identity is required".into()))?;

        // A station configured with a single URL is just a one-slot network configuration, so
        // there is one code path for both.
        let profiles = if let Some(mut profiles) = self.profiles {
            // B09.FR.16 (2.1): a profile that sets no BasicAuthPassword of its own uses the
            // station's (`SecurityCtrlr.BasicAuthPassword`); one that sets it uses its own
            // (B09.FR.18). 2.0.1 does not say, and failing the build is no better a reading.
            if let Some(password) = &self.password {
                profiles.default_password(password);
            }
            profiles
        } else {
            {
                let url = self.url.ok_or_else(|| {
                    TransportError::Configuration(
                        "either `url` or `network_profiles` is required".into(),
                    )
                })?;
                let mut profile = NetworkProfile::new(0, url).security_profile(self.profile);
                if let Some(password) = self.password {
                    profile = profile.password(password);
                }
                #[cfg(feature = "rustls")]
                if let Some(tls) = self.tls {
                    profile = profile.tls(tls);
                }
                NetworkProfiles::new([profile])
            }
        };

        let preferred = *self.versions.offered().first().ok_or_else(|| {
            TransportError::Configuration("at least one version must be offered".into())
        })?;

        // Every slot is validated now, not when the station first fails over to it — a
        // fallback profile that turns out to be unusable is worse than no fallback at all.
        let mut endpoints = Vec::with_capacity(profiles.configured_slots().len());
        for slot in profiles.configured_slots() {
            let profile = profiles.get(slot).expect("configured");
            endpoints.push(Endpoint::for_profile(profile, &identity, &self.versions)?);
        }

        let mut engine_config = self
            .engine
            .unwrap_or_else(|| EngineConfig::new(Role::ChargingStation, preferred));
        engine_config.role = Role::ChargingStation;
        engine_config.version = preferred;
        engine_config.backoff = self.backoff;

        Ok(Station {
            connector: Connector {
                identity,
                versions: self.versions,
                profiles,
                endpoints: endpoints.into_iter().map(|e| (e.slot, e)).collect(),
                ws_config: self.ws_config,
                #[cfg(feature = "compression")]
                compression: self.compression,
            },
            keepalive: self.keepalive,
            backoff: self.backoff,
            connect_timeout: self.connect_timeout,
            reconnect: self.reconnect,
            decode: self.decode,
            engine_config,
            handler: self
                .handler
                .unwrap_or_else(|| Arc::new(super::connection::NotImplemented)),
            store: self.store,
            store_poll: self.store_poll,
        })
    }
}

/// Everything needed to open one connection, separate from the session state so the
/// reconnect loop can own it while the engine owns the store.
struct Connector {
    identity: Identity,
    versions: Subprotocol,
    profiles: NetworkProfiles,
    /// One validated endpoint per configuration slot.
    endpoints: BTreeMap<i32, Endpoint>,
    ws_config: WsConfig,
    #[cfg(feature = "compression")]
    compression: bool,
}

/// A Charging Station client.
pub struct Station<S: MessageStore = MemStore> {
    connector: Connector,
    keepalive: Keepalive,
    backoff: Backoff,
    connect_timeout: Duration,
    reconnect: bool,
    decode: DecodeOptions,
    engine_config: EngineConfig,
    handler: Arc<dyn Handler>,
    store: S,
    store_poll: Option<Duration>,
}

impl Station<MemStore> {
    /// Starts building a station.
    #[must_use]
    pub fn builder() -> StationBuilder<MemStore> {
        StationBuilder::default()
    }
}

impl<S: MessageStore + Send + 'static> Station<S> {
    /// Runs the station on the current task until it stops, and says why.
    ///
    /// The engine — and therefore the offline queue and the boot state — survives every
    /// reconnect, which is what Part 4 §5.4 requires: a station does not repeat
    /// `BootNotification` on a mere reconnect.
    ///
    /// # Errors
    ///
    /// Only when the station cannot start (its store failed). Why a running station stopped
    /// — a refused connection with reconnect off, a lost session, a drain — is the [`Ended`].
    pub async fn run(self) -> Result<Ended, TransportError> {
        let (handle, task) = self.into_parts()?;
        drop(handle);
        Ok(task.await)
    }

    /// Spawns the station and returns a handle for calling the CSMS.
    ///
    /// The handle says why the station stopped: [`Handle::closed`], or
    /// [`Handle::wait_ready`]'s error; each failed attempt is also an
    /// [`Event::ConnectFailed`].
    pub fn spawn(self) -> Result<Handle, TransportError> {
        let (handle, task) = self.into_parts()?;
        tokio::spawn(async move {
            let ended = task.await;
            #[cfg(feature = "tracing")]
            if ended.is_requested() {
                tracing::info!(%ended, "charging station stopped");
            } else {
                tracing::error!(%ended, "charging station stopped");
            }
            let _ = ended;
        });
        Ok(handle)
    }

    #[allow(clippy::too_many_lines)]
    fn into_parts(
        self,
    ) -> Result<(Handle, impl std::future::Future<Output = Ended>), TransportError> {
        let (commands_tx, mut commands_rx) = mpsc::channel(64);
        let (events_tx, _) = broadcast::channel(256);
        let (state_tx, state_rx) = watch::channel(SessionState {
            connected: false,
            version: self.engine_config.version,
            boot: BootState::Idle,
            queued: 0,
        });
        let shared = Arc::new(Shared {
            session_id: std::sync::OnceLock::new(),
            // A station has no authenticator to resolve anything about itself.
            session: super::connection::SessionContext::empty(),
            identity: self.connector.identity.clone(),
            remote: None,
            decode: self.decode.clone(),
            commands: commands_tx,
            calls: std::sync::atomic::AtomicU64::new(0),
            events: events_tx,
            state: state_rx,
            ended: watch::channel(None).0,
        });
        let handle = Handle::new(shared.clone());

        let engine = Engine::with_store(self.engine_config, self.store)?;
        let mut driver = Driver::new(engine, shared.clone(), self.handler, state_tx);
        driver.store_poll = self.store_poll;
        let mut connector = self.connector;
        let keepalive = self.keepalive;
        let backoff = self.backoff;
        let connect_timeout = self.connect_timeout;
        // The configured default, restored whenever the active profile does not override it
        // (Part 4 §4.1.1: `NetworkConnectionProfile.messageTimeout`) — otherwise one slot's
        // timeout would leak into every slot the station later fails over to.
        let default_call_timeout = driver.engine.config().call_timeout;
        let reconnect = self.reconnect;

        let task = async move {
            // Aborted or panicked: the handle still learns that the station stopped.
            let _guard = EndGuard(shared.clone());
            let mut attempt = 0u32;
            let mut cycler = ProfileCycler::new(&connector.profiles);
            let mut announced = None;
            // The slot the last session ran on: B10.FR.10 re-boots after a switch.
            let mut last_connected: Option<i32> = None;
            #[cfg(feature = "rustls")]
            let mut fallback = Fallback::new(&connector.profiles);

            loop {
                let (profile, _) = connector.profile_at(cycler.index());
                let slot = profile.slot();
                // `OCPPCommCtrlr.ActiveNetworkProfile` — report the slot the station is on,
                // once per change rather than once per attempt.
                if announced != Some(slot) {
                    announced = Some(slot);
                    let _ = shared.events.send(Event::NetworkProfileSelected {
                        configuration_slot: slot,
                        url: profile.url().to_owned(),
                    });
                }
                // Part 4 §4.1.1: `NetworkConnectionProfile.messageTimeout` overrides the
                // default while this profile is active.
                let message_timeout = profile.message_timeout;

                #[cfg(feature = "rustls")]
                let tls = profile.tls.clone();
                #[cfg(feature = "rustls")]
                let identity = tls.as_ref().map(|tls| tls.attempt(fallback.previous));

                let connecting = tokio::time::timeout(
                    connect_timeout,
                    connector.connect(
                        cycler.index(),
                        #[cfg(feature = "rustls")]
                        identity.as_ref(),
                    ),
                );
                let connected = match driver.offline(&mut commands_rx, connecting).await {
                    Ok(connected) => connected.unwrap_or(Err(TransportError::Timeout {
                        waiting_for: "the CSMS to accept the connection",
                    })),
                    Err(closed) => return stop(&mut driver, Ended::Disconnected(closed)),
                };
                match connected {
                    Ok((socket, version)) => {
                        // A02.FR.10: connected with one identity, so the other goes.
                        #[cfg(feature = "rustls")]
                        {
                            fallback.reset();
                            let settled = tls
                                .as_ref()
                                .zip(identity.as_ref())
                                .and_then(|(tls, identity)| tls.settle(identity));
                            if let Some(settled) = settled {
                                let _ = shared.events.send(match settled {
                                    Settled::Renewed => Event::CertificateRenewed,
                                    Settled::Discarded => Event::RenewalDiscarded,
                                });
                            }
                        }
                        attempt = 0;
                        let removed = connector.profiles.secured_by(slot);
                        cycler.succeeded(&connector.profiles, slot);
                        if !removed.is_empty() {
                            let _ = shared.events.send(Event::NetworkProfilesRemoved {
                                configuration_slots: removed,
                            });
                        }
                        // B10.FR.10: connected after switching NetworkConnectionProfile, so
                        // register again even without a reboot.
                        if last_connected.is_some_and(|previous| previous != slot) {
                            let now = driver.now();
                            driver.engine.require_boot(now);
                        }
                        last_connected = Some(slot);
                        driver
                            .engine
                            .set_call_timeout(message_timeout.unwrap_or(default_call_timeout));
                        // A write that failed, a peer that broke the WebSocket protocol, a
                        // clean close: these all end the *connection*, not the station.
                        // Part 4 §5.4 says to reconnect when the connection is lost and does
                        // not carve out the ways in which it can be lost — so only a drain
                        // the application asked for stops the loop.
                        #[cfg(feature = "rustls")]
                        let renewal = async {
                            match &tls {
                                Some(tls) => tls.renewal().await,
                                None => std::future::pending().await,
                            }
                        };
                        #[cfg(not(feature = "rustls"))]
                        let renewal = std::future::pending();
                        let ended = driver
                            .run(socket, &mut commands_rx, version, keepalive, renewal)
                            .await;
                        // A02.FR.08: a switch of identity, not a lost connection — nothing to
                        // back off from, and wanted even with reconnect off.
                        if ended == DisconnectReason::CertificateRenewal {
                            continue;
                        }
                        if ended.is_requested() || !reconnect {
                            return stop(&mut driver, Ended::Disconnected(ended));
                        }
                        #[cfg(feature = "tracing")]
                        tracing::info!(reason = %ended, slot, "the session ended; reconnecting");
                    }
                    Err(error) => {
                        let error = Arc::new(error);
                        let _ = shared.events.send(Event::ConnectFailed {
                            attempt,
                            configuration_slot: slot,
                            error: error.clone(),
                        });
                        if !reconnect {
                            return stop(&mut driver, Ended::ConnectFailed(error));
                        }
                        #[cfg(feature = "tracing")]
                        tracing::warn!(%error, attempt, slot, "connection to the CSMS failed");
                        // `NetworkProfileConnectionAttempts`: after this profile's share of
                        // failures, move to the next slot in NetworkConfigurationPriority.
                        cycler.failed();
                        #[cfg(feature = "rustls")]
                        fallback.failed(identity.is_some_and(|identity| identity.is_renewal()));
                    }
                }

                let delay = backoff.delay(attempt, jitter());
                let _ = shared.events.send(Event::Reconnecting { attempt, delay });
                attempt = attempt.saturating_add(1);
                let waited = driver.offline(&mut commands_rx, tokio::time::sleep(delay));
                if let Err(closed) = waited.await {
                    return stop(&mut driver, Ended::Disconnected(closed));
                }
            }
        };
        Ok((handle, task))
    }
}

/// Ends the station: every caller still waiting is told, and so is every handle.
fn stop<S: MessageStore>(driver: &mut Driver<S>, ended: Ended) -> Ended {
    driver.abandon(&CallFailure::Disconnected);
    driver.shared.end(ended.clone());
    ended
}

/// Which identity to try while a certificate renewal is unsettled (A02.FR.28): the new one for
/// a full pass over `NetworkConfigurationPriority`, then the previous one, and so on.
#[cfg(feature = "rustls")]
struct Fallback {
    previous: bool,
    failures: u32,
    pass: u32,
}

#[cfg(feature = "rustls")]
impl Fallback {
    fn new(profiles: &NetworkProfiles) -> Self {
        let entries = u32::try_from(profiles.len()).unwrap_or(u32::MAX);
        Self {
            previous: false,
            failures: 0,
            pass: entries.saturating_mul(profiles.attempts_per_profile()),
        }
    }

    fn reset(&mut self) {
        self.previous = false;
        self.failures = 0;
    }

    /// Counts a failed attempt; only those made while a renewal is unsettled matter.
    fn failed(&mut self, renewing: bool) {
        if !renewing {
            self.reset();
            return;
        }
        self.failures += 1;
        if self.failures >= self.pass {
            self.failures = 0;
            self.previous = !self.previous;
        }
    }
}

impl Connector {
    /// The profile at `index` of the priority list.
    fn profile_at(&self, index: usize) -> (&NetworkProfile, &Endpoint) {
        let profile = self.profiles.at(index);
        let endpoint = self
            .endpoints
            .get(&profile.slot)
            .expect("validated at build time");
        (profile, endpoint)
    }

    /// Opens one connection over the profile at `index` and performs the OCPP-J handshake.
    async fn connect(
        &self,
        index: usize,
        #[cfg(feature = "rustls")] identity: Option<&Attempt>,
    ) -> Result<(WebSocket<MaybeTls>, Version), TransportError> {
        let (profile, endpoint) = self.profile_at(index);
        let versions = profile.versions.as_ref().unwrap_or(&self.versions);

        let tcp = TcpStream::connect((endpoint.host.as_str(), endpoint.port)).await?;
        tcp.set_nodelay(true)?;

        let mut stream = if endpoint.secure {
            #[cfg(feature = "rustls")]
            {
                let tls = identity.expect("checked by the builder");
                let name = super::tls::ClientTls::server_name(&endpoint.host)
                    .map_err(|error| TransportError::Configuration(error.to_string()))?;
                MaybeTls::ClientTls(Box::new(tls.connector().connect(name, tcp).await?))
            }
            #[cfg(not(feature = "rustls"))]
            {
                return Err(TransportError::Configuration(
                    "TLS needs the `rustls` feature".into(),
                ));
            }
        } else {
            MaybeTls::Plain(tcp)
        };

        let authorization = if profile.security.uses_basic_auth() {
            let password = profile.password.as_ref().expect("checked by the builder");
            Some(basic_auth_header(&endpoint.identity, password))
        } else {
            None
        };
        #[allow(unused_mut)]
        let mut extensions: Option<String> = None;
        #[cfg(feature = "compression")]
        if self.compression {
            extensions = Some(super::ws::deflate::DeflateParams::default().client_offer());
        }

        let handshake = client_handshake(
            &mut stream,
            &ClientRequest {
                host: &endpoint.authority,
                path: &endpoint.path,
                subprotocols: &versions.header_value(),
                authorization: authorization.as_deref(),
                extensions: extensions.as_deref(),
            },
        )
        .await?;

        // Part 4 §3.1.2 — the server selects exactly one of the offered subprotocols, and a
        // handshake without the header is a negotiation failure, not a 1.6 fallback.
        let version = versions.accept(handshake.subprotocol.as_deref())?;

        #[allow(unused_mut)]
        let mut codec = WsCodec::new(WsRole::Client, self.ws_config);
        #[cfg(feature = "compression")]
        if extensions.is_some() {
            // §3.4: a CSMS that declines compression is served uncompressed, and the station
            // must not close the connection over it.
            match super::ws::deflate::accept_response(handshake.extensions.as_deref()) {
                Ok(Some(params)) => codec = codec.with_deflate(params),
                Ok(None) => {}
                Err(error) => {
                    return Err(TransportError::Handshake(format!(
                        "permessage-deflate: {error}"
                    )));
                }
            }
        }

        Ok((super::ws::attach(stream, codec, &handshake.rest), version))
    }
}

/// Where to connect, and under which identity.
#[derive(Clone, Debug)]
struct Endpoint {
    /// The configuration slot this endpoint belongs to.
    slot: i32,
    host: String,
    port: u16,
    secure: bool,
    /// The `Host` header value: host, plus the port when it is not the default.
    authority: String,
    /// The request target, including the identity path segment.
    path: String,
    /// The full URL, which is what a configuration error quotes back.
    url: String,
    /// The identity this slot connects under: the profile's own, else the station's.
    identity: Identity,
}

impl Endpoint {
    /// Validates one configuration slot: the URL, and that its credentials match its
    /// security profile.
    fn for_profile(
        profile: &NetworkProfile,
        identity: &Identity,
        default_versions: &Subprotocol,
    ) -> Result<Self, TransportError> {
        let identity = profile.identity.as_ref().unwrap_or(identity);
        let endpoint = Self::parse(profile.slot, &profile.url, identity)?;
        let slot = profile.slot;
        let security = profile.security;

        if endpoint.secure != security.is_transport_encrypted() {
            return Err(TransportError::Configuration(format!(
                "configuration slot {slot}: {security} and the URL {} disagree about TLS",
                endpoint.url
            )));
        }
        let offered = profile
            .versions
            .as_ref()
            .unwrap_or(default_versions)
            .offered();
        if security == SecurityProfile::Unsecured
            && offered.iter().any(|v| *v != crate::version::Version::V1_6)
        {
            return Err(TransportError::Configuration(format!(
                "configuration slot {slot}: {security} is OCPP 1.6 only — 2.x requires HTTP \
                 Basic at least (A00.FR.202); offer only 1.6, or use profile 1"
            )));
        }
        if security.uses_basic_auth() && profile.password.is_none() {
            return Err(TransportError::Configuration(format!(
                "configuration slot {slot}: {security} needs a password"
            )));
        }
        #[cfg(feature = "rustls")]
        if security.is_transport_encrypted() && profile.tls.is_none() {
            return Err(TransportError::Configuration(format!(
                "configuration slot {slot}: {security} needs a TLS configuration"
            )));
        }
        #[cfg(not(feature = "rustls"))]
        if security.is_transport_encrypted() {
            return Err(TransportError::Configuration(
                "TLS needs the `rustls` feature".into(),
            ));
        }
        if profile
            .versions
            .as_ref()
            .unwrap_or(default_versions)
            .offered()
            .is_empty()
        {
            return Err(TransportError::Configuration(format!(
                "configuration slot {slot}: at least one version must be offered"
            )));
        }
        Ok(endpoint)
    }

    /// Splits a `ws://` / `wss://` base URL and appends the identity.
    fn parse(slot: i32, base: &str, identity: &Identity) -> Result<Self, TransportError> {
        let uri: Uri = base
            .parse()
            .map_err(|_| TransportError::Url(base.to_owned()))?;
        // `wss://id:secret@host/` would be parsed, the secret silently ignored and the URL
        // echoed in events and errors. The password has its own place.
        if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
            return Err(TransportError::Configuration(format!(
                "configuration slot {slot}: the URL carries credentials; set them with \
                 NetworkProfile::password, not in the URL"
            )));
        }
        let scheme = uri.scheme_str().unwrap_or("ws");
        let secure = match scheme {
            "ws" | "http" => false,
            "wss" | "https" => true,
            _ => return Err(TransportError::Url(base.to_owned())),
        };
        let host = uri
            .host()
            .ok_or_else(|| TransportError::Url(base.to_owned()))?;
        if uri.query().is_some() {
            return Err(TransportError::Configuration(format!(
                "configuration slot {slot}: the URL has a query string, which the identity \
                 cannot be appended to (Part 4 §3.1.1)"
            )));
        }
        let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
        // Part 4 §3.1: the identity is the last path segment.
        let path = format!(
            "{}/{}",
            uri.path().trim_end_matches('/'),
            percent_encode(identity.as_str())
        );
        let authority = if uri.port().is_some() {
            format!("{host}:{port}")
        } else {
            host.to_owned()
        };
        let url = format!("{}://{authority}{path}", if secure { "wss" } else { "ws" });
        Ok(Self {
            slot,
            host: super::stream::bare_host(host).to_owned(),
            port,
            secure,
            authority,
            path,
            url,
            identity: identity.clone(),
        })
    }
}

/// A jitter value for the reconnect back-off (Part 4 §5.4).
///
/// Drawn from the operating system rather than the clock. The whole point of §5.4's random
/// range is that a fleet coming back after a CSMS restart does not arrive together — and a
/// fleet is exactly the population whose clocks are synchronised to the same NTP source, so
/// clock-derived "randomness" is correlated precisely when it must not be.
fn jitter() -> Jitter {
    let mut bytes = [0u8; 4];
    if getrandom::fill(&mut bytes).is_err() {
        return Jitter::from_ratio(1, 2);
    }
    Jitter::from_random_u32(u32::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_identity_becomes_the_last_path_segment() {
        let identity = Identity::new("CS-0001").unwrap();
        let endpoint = Endpoint::parse(0, "wss://csms.example.com/ocpp", &identity).unwrap();
        assert_eq!(endpoint.url, "wss://csms.example.com/ocpp/CS-0001");
        assert_eq!(endpoint.port, 443);
        assert!(endpoint.secure);

        let endpoint = Endpoint::parse(0, "ws://localhost:9000/", &identity).unwrap();
        assert_eq!(endpoint.url, "ws://localhost:9000/CS-0001");
        assert_eq!(endpoint.port, 9000);
        assert!(!endpoint.secure);
    }

    #[test]
    fn a_url_with_credentials_is_refused_without_echoing_them() {
        let identity = Identity::new("CS-0001").unwrap();
        let Err(error) = Endpoint::parse(2, "wss://CS-0001:s3cret@csms.example/ocpp", &identity)
        else {
            panic!("userinfo must be refused");
        };
        let text = error.to_string();
        assert!(matches!(error, TransportError::Configuration(_)), "{text}");
        assert!(!text.contains("s3cret"), "{text}");
        assert!(text.contains("NetworkProfile::password"), "{text}");
    }

    #[test]
    fn identities_that_need_escaping_still_produce_one_segment() {
        let identity = Identity::new("station/one").unwrap();
        let endpoint = Endpoint::parse(0, "ws://host/ocpp", &identity).unwrap();
        assert_eq!(endpoint.url, "ws://host/ocpp/station%2Fone");
    }

    #[test]
    fn the_builder_refuses_contradictory_security_settings() {
        let error = Station::builder()
            .identity("CS-0001")
            .unwrap()
            .url("ws://host/ocpp")
            .security_profile(SecurityProfile::TlsBasicAuth)
            .build()
            .err()
            .expect("a TLS profile on a ws:// URL is a contradiction");
        assert!(matches!(error, TransportError::Configuration(_)), "{error}");

        let error = Station::builder()
            .identity("CS-0001")
            .unwrap()
            .url("ws://host/ocpp")
            .security_profile(SecurityProfile::BasicAuth)
            .build()
            .err()
            .expect("profile 1 needs a password");
        assert!(error.to_string().contains("needs a password"), "{error}");
    }

    /// B09.FR.18: a profile with its own identity connects under it — path and Basic-auth
    /// user — and one without uses the station's.
    #[test]
    fn a_profile_can_connect_under_its_own_identity() {
        use super::super::network_profile::{NetworkProfile, NetworkProfiles};

        let password = || BasicAuthPassword::utf8("0123456789abcdef").unwrap();
        let station = Station::builder()
            .identity("CS-0001")
            .unwrap()
            .network_profiles(NetworkProfiles::new([
                NetworkProfile::new(0, "ws://primary/ocpp").password(password()),
                NetworkProfile::new(1, "ws://other-csms/ocpp")
                    .identity(Identity::new("OTHER-7").unwrap())
                    .password(password()),
            ]))
            .build()
            .unwrap();
        let endpoints = &station.connector.endpoints;
        assert_eq!(endpoints[&0].path, "/ocpp/CS-0001");
        assert_eq!(endpoints[&1].path, "/ocpp/OTHER-7");
        assert_eq!(endpoints[&1].identity.as_str(), "OTHER-7");
    }

    /// B09.FR.16: a profile without its own password uses the station's; B09.FR.18: one
    /// with its own keeps it.
    #[test]
    fn a_profile_without_a_password_uses_the_stations() {
        use super::super::network_profile::{NetworkProfile, NetworkProfiles};

        let own = BasicAuthPassword::utf8("ffffffffffffffff").unwrap();
        let station = Station::builder()
            .identity("CS-0001")
            .unwrap()
            .password(BasicAuthPassword::utf8("0123456789abcdef").unwrap())
            .network_profiles(NetworkProfiles::new([
                NetworkProfile::new(0, "ws://fallback/ocpp")
                    .security_profile(SecurityProfile::BasicAuth),
                NetworkProfile::new(1, "ws://primary/ocpp")
                    .security_profile(SecurityProfile::BasicAuth)
                    .password(own.clone()),
            ]))
            .build()
            .expect("slot 0 falls back to the station password");
        let profiles = &station.connector.profiles;
        assert!(profiles.get(0).unwrap().password.is_some());
        assert_eq!(
            profiles
                .get(1)
                .unwrap()
                .password
                .as_ref()
                .map(BasicAuthPassword::as_bytes),
            Some(own.as_bytes())
        );
    }

    #[test]
    fn every_configuration_slot_is_validated_at_build_time() {
        use super::super::network_profile::{NetworkProfile, NetworkProfiles};

        // The *fallback* slot is misconfigured. Discovering that only when the primary CSMS
        // goes down would be the worst possible moment.
        let error = Station::builder()
            .identity("CS-0001")
            .unwrap()
            .network_profiles(
                NetworkProfiles::new([
                    NetworkProfile::new(0, "ws://fallback/ocpp")
                        .security_profile(SecurityProfile::BasicAuth),
                    NetworkProfile::new(1, "ws://primary/ocpp")
                        .security_profile(SecurityProfile::BasicAuth)
                        .password(BasicAuthPassword::utf8("0123456789abcdef").unwrap()),
                ])
                .priority([1, 0])
                .unwrap(),
            )
            .build()
            .err()
            .expect("slot 0 has no password");
        assert!(
            error.to_string().contains("configuration slot 0"),
            "{error}"
        );
    }
}
