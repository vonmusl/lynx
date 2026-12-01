//! # The endpoint — bind, dial, accept, close (spec 004, FR-001, FR-007, FR-013, FR-021, FR-025, FR-027).
//!
//! One endpoint per node, on one UDP port, speaking iroh's protocol: it dials peers by their key and
//! accepts them there. Its TLS is lynx's narrowed provider ([`crate::tls`]) under the identity's key,
//! with no session ever resumed and no relay; its ALPNs are the application protocol's name with each
//! version spoken (`name/version`). With the `table` feature and the option on, it publishes its
//! addresses in the Mainline table and looks there for a peer dialed with none; with the `portmapper`
//! feature and the option on, it asks the local router to map its port.
//!
//! The endpoint accepts on a task of its own: each connection that arrives takes a place of the ceiling
//! — or is refused before its handshake — and opens on a task of its own, within the opening time, so a
//! slow peer holds up no other. Only admitted connections are handed to the application; every refusal
//! is published as an event, as is every connection that opens or ends.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use iroh::endpoint::{presets, ConnectOptions, ConnectWithOptsError, IdleTimeout, IncomingAddr, QuicTransportConfig, ServerConfig, ValidationTokenConfig, VarInt};
use iroh::{EndpointAddr, EndpointId, RelayMode, SecretKey};
use tokio::sync::{broadcast, mpsc, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::admit::{self, Admission, Check};
use super::{At, Connection, Ended, Error, Event, Events, Places, Side, EVENTS};
use crate::config::Options;
use crate::identity::PublicKey;
use crate::lists::Lists;
use crate::random::SharedRandom;
use crate::tls::{self, Credentials};

/// The connections opened and not yet taken by the application, before the endpoint waits.
const WAITING: usize = 64;

/// What the endpoint and its tasks share.
struct Shared {
    /// The admission of peers.
    admission: Admission,
    /// The options.
    options: Options,
    /// The places of the ceiling.
    places: Arc<Places>,
    /// The server configuration every accepted connection takes.
    server: Arc<ServerConfig>,
    /// Where the events go.
    events: broadcast::Sender<Event>,
}

impl Shared {
    /// Publishes that `connection` opened, and spawns the watch that publishes how it ends.
    fn opened(self: &Arc<Self>, connection: &Connection) {
        let peer = connection.peer().clone();
        connection.live.link.judged.publish(self.events.clone(), peer.id());
        let _ = self.events.send(Event::Opened { peer: peer.clone(), remote: connection.remote() });
        let (shared, link) = (Arc::clone(self), Arc::clone(&connection.live.link));
        tokio::spawn(async move {
            let error = link.quic.closed().await;
            let ended: Ended = link.ended(&error);
            let _ = shared.events.send(Event::Ended { id: peer.id(), ended });
        });
    }

    /// Publishes that the opening of `at` failed with `error`, when it was a refusal either way.
    fn refused(&self, error: &Error, at: At) {
        let refusal = error.refusal();
        if refusal.is_some() || matches!(error, Error::RefusedBy { .. }) {
            let _ = self.events.send(Event::NotAdmitted { at, refusal });
        }
    }
}

/// The plain form of `remote`: an IPv4 address mapped into IPv6 written as IPv4.
fn plain(remote: SocketAddr) -> SocketAddr {
    SocketAddr::new(remote.ip().to_canonical(), remote.port())
}

/// The connection `quic` of `at`, whose handshake has ended, admitted; the caller bounds it by the
/// opening time.
async fn open(shared: &Arc<Shared>, at: At, quic: iroh::endpoint::Connection) -> Result<(super::admit::Opened, At), Error> {
    let mut at = at;
    let opened = admit::open(&mut at, &shared.admission, quic).await?;
    at.remote = super::selected(&opened.quic).or(at.remote);
    Ok((opened, at))
}

/// Opens one connection that arrived, on its place, within the opening time, and hands it to `waiting`
/// once admitted.
async fn open_accepted(shared: Arc<Shared>, at: At, incoming: iroh::endpoint::Incoming, place: super::Place, waiting: mpsc::Sender<Connection>) {
    let options = &shared.options;
    let opening = async {
        let accepting = incoming.accept_with(Arc::clone(&shared.server)).map_err(|error| Error::Handshake { at, refusal: None, by_peer: false, reason: error.to_string() })?;
        let quic = accepting.await.map_err(|error| admit::handshake_failed(&at, error, &options.versions))?;
        open(&shared, at, quic).await
    };
    let result = match timeout(options.opening, opening).await {
        Ok(result) => result,
        Err(_) => Err(Error::Timeout { at, limit: options.opening }),
    };
    match result {
        Ok((opened, at)) => {
            let connection = Connection::new(opened, at, options.message, options.opening, place);
            shared.opened(&connection);
            let _ = waiting.send(connection).await;
        }
        Err(error) => shared.refused(&error, at),
    }
}

/// Takes every connection that arrives on `iroh`: on a place of the ceiling, opened on a task of its
/// own and handed to `waiting` once admitted; with no place left, refused before its handshake, and the
/// refusal published.
async fn accept_all(iroh: iroh::Endpoint, shared: Arc<Shared>, waiting: mpsc::Sender<Connection>) {
    while let Some(incoming) = iroh.accept().await {
        let remote = match incoming.remote_addr() {
            IncomingAddr::Ip(remote) => Some(plain(remote)),
            _ => None,
        };
        let at = At { peer: None, remote, side: Side::Accepting };
        match shared.places.take() {
            Some(place) => {
                tokio::spawn(open_accepted(Arc::clone(&shared), at, incoming, place, waiting.clone()));
            }
            None => {
                incoming.refuse();
                let _ = shared.events.send(Event::Refused { remote });
            }
        }
    }
}

/// The QUIC transport every connection of `options` takes: the stream cap — the application's and one
/// for admission —, no stream of one direction, the idle time, the windows, and what is held of
/// datagrams; keep-alive is the transport's own heartbeat (FR-015).
fn transport(options: &Options) -> Result<QuicTransportConfig, Error> {
    let idle = IdleTimeout::try_from(options.idle).map_err(|_| Error::Bind { address: options.listen, reason: format!("an idle time of {:?} is too long", options.idle) })?;
    Ok(QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(u32::from(options.streams) + 1))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .max_idle_timeout(Some(idle))
        .stream_receive_window(VarInt::from_u32(options.window.stream))
        .receive_window(VarInt::from_u32(options.window.connection))
        .datagram_receive_buffer_size(Some(options.datagrams))
        .build())
}

/// The addresses the endpoint binds for `listen`: an unspecified IPv6 address means every IPv6 and IPv4
/// address of the host, on the same port.
fn binds(listen: SocketAddr) -> Vec<SocketAddr> {
    match listen.ip() {
        IpAddr::V6(ip) if ip.is_unspecified() => vec![SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), listen.port()), listen],
        _ => vec![listen],
    }
}

/// The transport's builder for `options`, proving `credentials` and drawing from `random`: lynx's
/// provider, the ALPNs of every version, no relay, the transport of `options`, no session resumed and no
/// ticket kept, the bind addresses, and the port mapping and the table as `options` say.
fn builder(options: &Options, credentials: &Credentials, random: &SharedRandom) -> Result<iroh::endpoint::Builder, Error> {
    let address = options.listen;
    let failed = |reason: String| Error::Bind { address, reason };
    let alpns: Vec<Vec<u8>> = options.versions.iter().map(|version| admit::alpn(&options.alpn, *version)).collect();
    let mut builder = iroh::Endpoint::builder(presets::Empty)
        .secret_key(SecretKey::from_bytes(&credentials.seed()))
        .crypto_provider(tls::provider(random, options.group))
        .alpns(alpns)
        .relay_mode(RelayMode::Disabled)
        .transport_config(transport(options)?)
        .session_resumption(false)
        .max_tls_tickets(0)
        .clear_ip_transports();
    for bind in binds(address) {
        builder = builder.bind_addr(bind).map_err(|error| failed(error.to_string()))?;
    }
    if !options.port_mapping {
        builder = builder.portmapper_config(iroh::endpoint::PortmapperConfig::Disabled);
    }
    #[cfg(feature = "table")]
    if options.table.enabled {
        builder = builder.address_lookup(super::table::lookup(&options.table).map_err(failed)?);
    }
    Ok(builder)
}

/// The transport's endpoint as lynx builds it, with session resumption as `resumes` says — for the tests
/// alone, which show that lynx's setting leaves no session to resume.
#[cfg(test)]
pub(super) async fn raw(options: &Options, credentials: &Credentials, resumes: bool) -> iroh::Endpoint {
    let random: SharedRandom = std::sync::Arc::new(crate::random::OsRandom);
    let tickets = if resumes { 256 } else { 0 };
    builder(options, credentials, &random).unwrap().session_resumption(resumes).max_tls_tickets(tickets).bind().await.unwrap()
}

/// A node's endpoint: one UDP port, both ways.
pub struct Endpoint {
    /// The transport's endpoint.
    iroh: iroh::Endpoint,
    /// What the endpoint and its tasks share.
    shared: Arc<Shared>,
    /// The connections accepted, admitted and not yet taken.
    waiting: AsyncMutex<mpsc::Receiver<Connection>>,
    /// The accepting task.
    task: JoinHandle<()>,
}

impl std::fmt::Debug for Endpoint {
    /// The node and where it listens.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint").field("id", &self.id()).field("local", &self.local()).finish_non_exhaustive()
    }
}

impl Endpoint {
    /// An endpoint on `options.listen` — every IPv6 and IPv4 address of the host when it is an
    /// unspecified IPv6 address —, proving `credentials`, admitting peers by `lists` and, when given,
    /// `check`, drawing every TLS random byte from `random`. Runs on the current tokio runtime.
    pub async fn bind(options: Options, credentials: Credentials, lists: Lists, random: SharedRandom, check: Option<Check>) -> Result<Endpoint, Error> {
        options.validate()?;
        let address = options.listen;
        let alpns: Vec<Vec<u8>> = options.versions.iter().map(|version| admit::alpn(&options.alpn, *version)).collect();
        let transport = transport(&options)?;
        let iroh = builder(&options, &credentials, &random)?.bind().await.map_err(|error| Error::Bind { address, reason: error.to_string() })?;
        let mut tokens = ValidationTokenConfig::default();
        tokens.sent(0);
        let server = Arc::new(iroh.create_server_config_builder(alpns).set_transport_config(transport).set_validation_token_config(tokens).build());
        let own = admit::message(credentials.chain()).into();
        let admission = Admission { lists, alpn: options.alpn.clone(), versions: options.versions.clone(), check, own, prefix: options.prefix };
        let (events, _) = broadcast::channel(EVENTS);
        let places = Arc::new(Places::new(options.connections));
        let shared = Arc::new(Shared { admission, options, places, server, events });
        let (sender, waiting) = mpsc::channel(WAITING);
        let task = tokio::spawn(accept_all(iroh.clone(), Arc::clone(&shared), sender));
        Ok(Endpoint { iroh, shared, waiting: AsyncMutex::new(waiting), task })
    }

    /// The identifier of the node the endpoint proves.
    pub fn id(&self) -> crate::identity::NodeId {
        PublicKey::from_bytes(*self.iroh.id().as_bytes()).id()
    }

    /// The IP addresses and ports the endpoint is bound to.
    pub fn local(&self) -> Vec<SocketAddr> {
        self.iroh.bound_sockets()
    }

    /// The IP addresses and ports a peer can reach the endpoint at, as far as it knows them now: those of
    /// the host's interfaces, and the router's mapping when there is one.
    pub fn locators(&self) -> Vec<SocketAddr> {
        self.iroh.addr().ip_addrs().copied().collect()
    }

    /// A subscription to the endpoint's events, from now on.
    pub fn events(&self) -> Events {
        Events(self.shared.events.subscribe())
    }

    /// Dials the node whose key is `key` (FR-001, FR-007): at `locators` — IP addresses and ports, always
    /// both — or, with none given, at those the public table finds. The handshake ends with no connection
    /// when the node there proves another key; admission follows; all within the opening time.
    pub async fn dial(&self, key: PublicKey, locators: &[SocketAddr]) -> Result<Connection, Error> {
        let shared = &self.shared;
        let at = At { peer: Some(key.id()), remote: locators.first().copied().map(plain), side: Side::Dialing };
        let place = shared.places.take().ok_or(Error::Full { at, limit: shared.options.connections })?;
        let id = EndpointId::from_bytes(&key.to_bytes()).map_err(|error| Error::Dial { at, reason: error.to_string() })?;
        let address = locators.iter().fold(EndpointAddr::new(id), |address, locator| address.with_ip_addr(*locator));
        let alpns: Vec<Vec<u8>> = shared.options.versions.iter().map(|version| admit::alpn(&shared.options.alpn, *version)).collect();
        let options = ConnectOptions::new().with_additional_alpns(alpns[1..].to_vec());
        let opening = async {
            let connecting = self.iroh.connect_with_opts(address, &alpns[0], options).await.map_err(|error| match error {
                ConnectWithOptsError::EndpointClosed { .. } => Error::Closed,
                other => Error::Dial { at, reason: other.to_string() },
            })?;
            let quic = connecting.await.map_err(|error| admit::handshake_failed(&at, error, &shared.options.versions))?;
            open(shared, at, quic).await
        };
        let result = match timeout(shared.options.opening, opening).await {
            Ok(result) => result,
            Err(_) => Err(Error::Timeout { at, limit: shared.options.opening }),
        };
        match result {
            Ok((opened, at)) => {
                let connection = Connection::new(opened, at, shared.options.message, shared.options.opening, place);
                shared.opened(&connection);
                Ok(connection)
            }
            Err(error) => {
                shared.refused(&error, at);
                Err(error)
            }
        }
    }

    /// The next connection a peer opened — proven and admitted —; `None` once the endpoint is closed.
    /// What was refused on the way is published as events.
    pub async fn accept(&self) -> Option<Connection> {
        self.waiting.lock().await.recv().await
    }

    /// Closes the endpoint: every connection ends, and nothing more is dialed or accepted.
    pub async fn close(&self) {
        self.task.abort();
        self.iroh.close().await;
    }

    /// The places in use — for the tests alone.
    #[cfg(test)]
    pub(super) fn places_used(&self) -> usize {
        self.shared.places.used()
    }
}

impl Drop for Endpoint {
    /// The endpoint gone, its accepting task stops and the transport closes, on the runtime when one is
    /// there to run it.
    fn drop(&mut self) {
        self.task.abort();
        if !self.iroh.is_closed()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let iroh = self.iroh.clone();
            runtime.spawn(async move { iroh.close().await });
        }
    }
}
