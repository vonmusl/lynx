//! # The endpoint — bind, dial, accept, close (spec 004, FR-001, FR-007, FR-013, FR-015, FR-021, FR-022).
//!
//! One endpoint per node, on one IP address and port: it dials and accepts there, by UDP and by TCP
//! (`super::path`). Its QUIC takes lynx's TLS profile and the instance's generator (`super::quic`,
//! [`crate::tls`]), the fixed bit never greased, and the transport the options give.
//!
//! The endpoint accepts on a task of its own: each connection that arrives takes a place of the ceiling —
//! or is refused before its handshake — and opens on a task of its own, within the opening time, so a slow
//! peer holds up no other. Every connection gets its path's keep-alive interval when it opens, and the
//! keep-alive learns from how it ends. What happens is published as events.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use quinn::{ConnectError, TokioRuntime, VarInt};
use rustls::crypto::CryptoProvider;
use tokio::sync::{broadcast, mpsc, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::confirm::{self, Admission, Check};
use super::keepalive::Keepalive;
use super::path::{self, Carrier, Timing};
use super::{quic, At, Connection, Ended, Error, Event, Events, Places, Side, DONE, EVENTS};
use crate::config::{KeepAlive, Options};
use crate::identity::NodeId;
use crate::lists::Lists;
use crate::random::SharedRandom;
use crate::tls::{self, Asked, Credentials};

/// The connections opened and not yet taken by the application, before the endpoint waits.
const WAITING: usize = 64;

/// The dials refused for the ceiling that the accepting task remembers, so each is reported once.
const REMEMBERED: usize = 256;

/// A bounded, endpoint-local estimate of a peer's round-trip time on one path (FR-022).
struct Estimate {
    /// The peer.
    peer: NodeId,
    /// Its address and port.
    remote: SocketAddr,
    /// The way packets went.
    path: (path::Via, Option<u64>),
    /// The last measured round-trip time.
    measured: Option<Duration>,
    /// The connection, while it lives.
    live: Weak<super::Live>,
}

/// A real round-trip sample, rather than QUIC's unmeasured initial estimate.
fn measured(live: &super::Live) -> Option<Duration> {
    super::sampled_rtt(live.link.quic.stats()).filter(|sample| !sample.is_zero())
}

/// What the endpoint and its tasks share.
struct Shared {
    /// The admission of peers.
    admission: Admission,
    /// The options.
    options: Options,
    /// The places of the ceiling.
    places: Arc<Places>,
    /// The bound address.
    local: SocketAddr,
    /// The carrier of packets.
    carrier: Arc<Carrier>,
    /// The instance's generator.
    random: SharedRandom,
    /// The TLS provider.
    provider: Arc<CryptoProvider>,
    /// The credentials.
    credentials: Credentials,
    /// The adaptive keep-alive of the paths.
    keepalive: Mutex<Keepalive>,
    /// Where the events go.
    events: broadcast::Sender<Event>,
}

impl Shared {
    /// The keep-alive interval a connection to `remote` takes: the options', or — adaptive — its path's,
    /// with a draw from the generator.
    fn keep_alive(&self, remote: SocketAddr) -> Option<Duration> {
        match self.options.keep_alive {
            KeepAlive::Off => None,
            KeepAlive::Fixed(interval) => Some(interval),
            KeepAlive::Adaptive => {
                let mut draw = [0u8; 8];
                let draw = self.random.fill(&mut draw).ok().map(|()| u64::from_le_bytes(draw));
                let mut keepalive = self.keepalive.lock().unwrap_or_else(PoisonError::into_inner);
                Some(keepalive.wait(remote, Instant::now(), draw))
            }
        }
    }

    /// Records that a connection opened to `remote`, publishes it, and spawns the watch that records and
    /// publishes how it ends.
    fn opened(self: &Arc<Self>, connection: &Connection) {
        let remote = connection.remote();
        let peer = connection.peer().clone();
        self.keepalive.lock().unwrap_or_else(PoisonError::into_inner).opened(remote, Instant::now());
        connection.live.link.judged.publish(self.events.clone(), peer.id());
        let _ = self.events.send(Event::Opened { peer: peer.clone(), remote });
        let (shared, link) = (Arc::clone(self), Arc::clone(&connection.live.link));
        tokio::spawn(async move {
            let error = link.quic.closed().await;
            let ended: Ended = link.ended(&error);
            shared.keepalive.lock().unwrap_or_else(PoisonError::into_inner).ended(remote, ended, Instant::now());
            let _ = shared.events.send(Event::Ended { id: peer.id(), ended });
        });
    }

    /// The QUIC server configuration of a connection from `remote`: lynx's TLS, the options' transport and
    /// the path's keep-alive.
    fn server(&self, remote: SocketAddr) -> Result<Arc<quinn::ServerConfig>, Error> {
        let setup = |reason: String| Error::Setup { address: self.local, reason };
        let tls = tls::server_config(Arc::clone(&self.provider), &self.credentials, &self.admission.lists, &self.admission.alpn).map_err(|error| setup(error.to_string()))?;
        let streams = u32::from(self.options.streams) + 1;
        let transport = quic::transport(&self.options, streams, self.keep_alive(remote), None);
        quic::server(tls, transport, &self.random).map(Arc::new).map_err(setup)
    }
}

/// Opens one connection that arrived, on its place, within the opening time.
async fn open_accepted(shared: Arc<Shared>, at: At, incoming: quinn::Incoming, place: super::Place) -> Result<Connection, Error> {
    let options = &shared.options;
    let using = shared.carrier.using(at.remote);
    let server = shared.server(at.remote)?;
    match timeout(options.opening, confirm::accepted(&at, &shared.admission, &options.versions, incoming, server)).await {
        Ok(Ok(opened)) => {
            let connection = Connection::new(opened, at, options.message, options.opening, place, None, using);
            shared.opened(&connection);
            Ok(connection)
        }
        Ok(Err(error)) => Err(error),
        Err(_) => Err(Error::Timeout { at, limit: options.opening }),
    }
}

/// Takes every connection that arrives on `quic`: on a place of the ceiling, opened on a task of its own
/// and handed to `waiting`; with no place left, refused before its handshake, and the refusal published —
/// once per dial: the opening of a dial can come in several packets, each arriving as a connection of
/// its own once the first is refused, and all of them name the identifier the dialing end chose.
async fn accept_all(quic: quinn::Endpoint, shared: Arc<Shared>, waiting: mpsc::Sender<Result<Connection, Error>>) {
    let mut refused = VecDeque::with_capacity(REMEMBERED);
    while let Some(incoming) = quic.accept().await {
        let remote = incoming.remote_address();
        let remote = SocketAddr::new(remote.ip().to_canonical(), remote.port());
        let at = At { local: shared.local, remote, side: Side::Accepting };
        match shared.places.take() {
            Some(place) => {
                let (shared, waiting) = (Arc::clone(&shared), waiting.clone());
                tokio::spawn(async move {
                    let _ = waiting.send(open_accepted(shared, at, incoming, place).await).await;
                });
            }
            None => {
                let dial = incoming.orig_dst_cid();
                incoming.refuse();
                if refused.contains(&dial) {
                    continue;
                }
                if refused.len() == REMEMBERED {
                    refused.pop_front();
                }
                refused.push_back(dial);
                let _ = shared.events.send(Event::Refused { remote });
                if waiting.send(Err(Error::Full { at, limit: shared.options.connections })).await.is_err() {
                    break;
                }
            }
        }
    }
}

/// Publishes every destination-unreachable hint the carrier reads, until the endpoint closes.
async fn hints(mut unreachable: mpsc::Receiver<super::Unreachable>, events: broadcast::Sender<Event>) {
    while let Some(hint) = unreachable.recv().await {
        let _ = events.send(Event::Unreachable { destination: hint.destination() });
    }
}

/// A node's endpoint: one IP address and port, both ways, by UDP and TCP.
pub struct Endpoint {
    /// The QUIC endpoint.
    quic: quinn::Endpoint,
    /// What the endpoint and its tasks share.
    shared: Arc<Shared>,
    /// The connections accepted and not yet taken.
    waiting: AsyncMutex<mpsc::Receiver<Result<Connection, Error>>>,
    /// The endpoint's tasks.
    tasks: Vec<JoinHandle<()>>,
    /// The round-trip estimates of recent peers.
    estimates: Mutex<VecDeque<Estimate>>,
}

impl std::fmt::Debug for Endpoint {
    /// The bound address.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint").field("local", &self.shared.local).finish_non_exhaustive()
    }
}

impl Endpoint {
    /// An endpoint on `options.listen` — every IPv6 and IPv4 address of the host when it is unspecified —,
    /// presenting `credentials`, admitting peers by `lists` and, when given, `check`, drawing from
    /// `random`. Runs on the current tokio runtime.
    pub fn bind(options: Options, credentials: Credentials, lists: Lists, random: SharedRandom, check: Option<Check>) -> Result<Endpoint, Error> {
        options.validate()?;
        let address = options.listen;
        let (udp, tcp) = path::bind(address)?;
        let local = udp.local_addr().map_err(|source| Error::Bind { address, tcp: false, source })?;
        let places = Arc::new(Places::new(options.connections));
        let timing = Timing { fallback: options.fallback, probe: options.probe, opening: options.opening, idle: options.idle };
        let (carrier, listener, unreachable) = Carrier::new(udp, tcp, local, Arc::clone(&places), timing)?;
        let provider = tls::provider(&random, options.group);
        let config = quic::endpoint_config(&random)?;
        let admission = Admission { lists, alpn: options.alpn.clone(), check };
        let (events, _) = broadcast::channel(EVENTS);
        let shared = Arc::new(Shared {
            admission,
            options,
            places,
            local,
            carrier: Arc::clone(&carrier),
            random,
            provider,
            credentials,
            keepalive: Mutex::new(Keepalive::new()),
            events: events.clone(),
        });
        let server = shared.server(local)?;
        let quic = quinn::Endpoint::new_with_abstract_socket(config, Some((*server).clone()), carrier.clone(), Arc::new(TokioRuntime))
            .map_err(|source| Error::Start { address: local, source })?;
        let (sender, waiting) = mpsc::channel(WAITING);
        let tasks = vec![
            tokio::spawn(Arc::clone(&carrier).errors()),
            tokio::spawn(path::listen(carrier, listener)),
            tokio::spawn(accept_all(quic.clone(), Arc::clone(&shared), sender)),
            tokio::spawn(hints(unreachable, events)),
        ];
        Ok(Endpoint { quic, shared, waiting: AsyncMutex::new(waiting), tasks, estimates: Mutex::new(VecDeque::new()) })
    }

    /// The IP address and port the endpoint is bound to.
    pub fn local(&self) -> SocketAddr {
        self.shared.local
    }

    /// A subscription to the endpoint's events, from now on.
    pub fn events(&self) -> Events {
        Events(self.shared.events.subscribe())
    }

    /// Keeps only the newest estimate for one peer and path, under the endpoint's connection ceiling.
    fn remember(&self, connection: &Connection) {
        let peer = connection.peer().id();
        let remote = connection.live.link.at.remote;
        let path = self.shared.carrier.fingerprint(remote);
        let mut estimates = self.estimates.lock().unwrap_or_else(PoisonError::into_inner);
        estimates.retain(|held| (held.peer, held.remote, held.path) != (peer, remote, path));
        estimates.push_back(Estimate { peer, remote, path, measured: measured(&connection.live), live: Arc::downgrade(&connection.live) });
        while estimates.len() > self.shared.options.connections {
            estimates.pop_front();
        }
    }

    /// The last measured round-trip time to `peer` at `remote` on the path packets take now.
    fn estimate(&self, remote: SocketAddr, peer: NodeId) -> Option<Duration> {
        let remote = SocketAddr::new(remote.ip().to_canonical(), remote.port());
        let path = self.shared.carrier.fingerprint(remote);
        let mut estimates = self.estimates.lock().unwrap_or_else(PoisonError::into_inner);
        let held = estimates.iter_mut().rev().find(|held| held.peer == peer && held.remote == remote && held.path == path)?;
        if let Some(live) = held.live.upgrade() {
            if live.link.quic.remote_address() != self.shared.carrier.outward(remote) {
                return None;
            }
            if let Some(sample) = measured(&live) {
                held.measured = Some(sample);
            }
        }
        held.measured
    }

    /// The QUIC client configuration of a dial to `remote`: lynx's TLS — asking for `asked` when given —,
    /// the options' transport, the path's keep-alive and, for a redial, the measured round trip.
    fn client(&self, remote: SocketAddr, asked: Option<Asked>, initial: Option<Duration>) -> Result<quinn::ClientConfig, Error> {
        let shared = &self.shared;
        let setup = |reason: String| Error::Setup { address: shared.local, reason };
        let tls = tls::client_config(Arc::clone(&shared.provider), &shared.credentials, &shared.admission.lists, &shared.admission.alpn, asked).map_err(|error| setup(error.to_string()))?;
        let transport = quic::transport(&shared.options, u32::from(shared.options.streams), shared.keep_alive(remote), initial);
        quic::client(tls, transport, &shared.random).map_err(setup)
    }

    /// Opens a connection to `remote`: the handshake, each end's checks, the negotiation of the version,
    /// within the opening time — offering `offered` as the bytes of the offer.
    async fn open(&self, remote: SocketAddr, asked: Option<Asked>, initial: Option<Duration>, offered: &[u8]) -> Result<Connection, Error> {
        let shared = &self.shared;
        let plain = SocketAddr::new(remote.ip().to_canonical(), remote.port());
        let at = At { local: shared.local, remote: plain, side: Side::Dialing };
        let place = shared.places.take().ok_or(Error::Full { at, limit: shared.options.connections })?;
        let client = self.client(plain, asked.clone(), initial)?;
        let quic_remote = shared.carrier.outward(plain);
        let using = shared.carrier.using(plain);
        let dialing = shared.carrier.dialing(quic_remote);
        let connecting = self.quic.connect_with(client, quic_remote, "lynx").map_err(|error| match error {
            ConnectError::EndpointStopping => Error::Closed { address: shared.local },
            other => Error::Dial { at, reason: other.to_string() },
        })?;
        let versions = &shared.options.versions;
        match timeout(shared.options.opening, confirm::dialed(&at, &shared.admission, asked.as_ref(), versions, offered, connecting)).await {
            Ok(Ok(opened)) => {
                let connection = Connection::new(opened, at, shared.options.message, shared.options.opening, place, Some(dialing), using);
                shared.opened(&connection);
                self.remember(&connection);
                Ok(connection)
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(Error::Timeout { at, limit: shared.options.opening }),
        }
    }

    /// Dials the peer at `remote` — an IP address and a port —: the handshake, each end's checks, the
    /// negotiation of the version, within the opening time.
    pub async fn dial(&self, remote: SocketAddr) -> Result<Connection, Error> {
        self.open(remote, None, None, &confirm::offered(&self.shared.options.versions)).await
    }

    /// Dials the node `id` at `remote` (FR-007): as [`dial`](Self::dial), and the handshake itself also
    /// refuses an accepting end whose key does not give `id`, so no connection to another node exists.
    pub async fn dial_id(&self, remote: SocketAddr, id: NodeId) -> Result<Connection, Error> {
        self.open(remote, Some(Asked::new(id)), None, &confirm::offered(&self.shared.options.versions)).await
    }

    /// Dials the node `id` at `remote` again, starting from the round-trip time measured on the last
    /// connection to it on the same path (FR-022); the handshake, admission and negotiation stay full and
    /// new.
    pub async fn redial(&self, remote: SocketAddr, id: NodeId) -> Result<Connection, Error> {
        let initial = self.estimate(remote, id);
        self.open(remote, Some(Asked::new(id)), initial, &confirm::offered(&self.shared.options.versions)).await
    }

    /// Dials `remote` offering `offered` as the bytes of the offer — for the tests alone, which offer what
    /// no endpoint would.
    #[cfg(test)]
    pub(super) async fn dial_offering(&self, remote: SocketAddr, offered: &[u8]) -> Result<Connection, Error> {
        self.open(remote, None, None, offered).await
    }

    /// The next connection a peer opened — proven, checked and with its version agreed — or the error of
    /// one that was refused or failed to open; `None` once the endpoint is closed.
    pub async fn accept(&self) -> Option<Result<Connection, Error>> {
        let result = self.waiting.lock().await.recv().await;
        if let Some(Ok(connection)) = &result {
            self.remember(connection);
        }
        result
    }

    /// Closes the endpoint: every connection ends, the TCP port closes, and nothing more is dialed or
    /// accepted.
    pub fn close(&self) {
        self.shared.carrier.close_hints();
        self.quic.close(VarInt::from_u32(DONE), &[]);
        for task in &self.tasks {
            task.abort();
        }
    }

    /// Hints dropped because the bounded queue of hints was full.
    pub fn unreachable_dropped(&self) -> u64 {
        self.shared.carrier.dropped_hints()
    }

    /// The carrier, for the tests that block UDP and look at the way packets go.
    #[cfg(test)]
    pub(super) fn carrier(&self) -> &Carrier {
        &self.shared.carrier
    }

    /// The places in use — for the tests alone.
    #[cfg(test)]
    pub(super) fn places_used(&self) -> usize {
        self.shared.places.used()
    }

    /// The selected estimate, for the tests alone.
    #[cfg(test)]
    pub(super) fn estimate_for_test(&self, remote: SocketAddr, peer: NodeId) -> Option<Duration> {
        self.estimate(remote, peer)
    }

    /// The estimates kept, for the ceiling test alone.
    #[cfg(test)]
    pub(super) fn estimates_for_test(&self) -> usize {
        self.estimates.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

impl Drop for Endpoint {
    /// The endpoint gone, it closes.
    fn drop(&mut self) {
        self.close();
    }
}
