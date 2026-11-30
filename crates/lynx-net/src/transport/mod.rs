//! # The transport — one endpoint, connections proven both ways, streams and datagrams (spec 004).
//!
//! A node has one [`Endpoint`]: one IP address and port, UDP and TCP, from which it both dials and
//! accepts. Every [`Connection`] is QUIC whose handshake is mutual TLS 1.3 with lynx's profile
//! ([`crate::tls`]); once the handshake has ended, each end judges the other by its lists and its own
//! check, the two agree a protocol version on an internal stream, and only then is the connection handed
//! to the application. It carries tagged [`Stream`]s of whole messages and unreliable datagrams, until
//! silence, a close or a revocation ends it — and the application learns which ([`Ended`]). A peer is
//! always dialed at an IP address and a port, never an address alone.
//!
//! The endpoint publishes what happens as [`Event`]s, and judges every open connection again when the
//! lists change: the one no longer admitted is closed as revoked.

mod confirm;
mod endpoint;
mod error;
mod keepalive;
mod path;
mod quic;
mod stream;
mod unreachable;
#[cfg(test)]
mod tests;

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use quinn::{ConnectionError, VarInt};
use tokio::sync::{broadcast, watch};

pub use crate::tls::{Credentials, Side};
pub use confirm::Check;
pub use endpoint::Endpoint;
pub use error::{At, Error, Garbled, Op, Refusal};
pub use stream::{Receiver, Sender, Stream};
pub use unreachable::Unreachable;

use crate::cert::Certificate;
use crate::identity::{NodeId, PublicKey};
use crate::lists::{GroupName, Refused, Verdict, Watched};

pub(crate) use crate::config::VERSIONS;

/// The code a connection is closed with when the application's handles are all gone without closing
/// it: a normal end.
const DONE: u32 = 0;

/// The codes of the closes the endpoint makes itself, above every code an application can give
/// ([`Connection::close`] takes a `u32`), so the two never meet: this side refused the proven peer; the
/// two ends speak no version in common; a message of the negotiation was not one; a message was longer
/// than the ceiling; the lists no longer admit the peer.
const REFUSED: u64 = (1 << 32) + 1;
/// The two ends speak no version in common.
const NO_VERSION: u64 = (1 << 32) + 2;
/// A message of the negotiation was not one.
const GARBLED: u64 = (1 << 32) + 3;
/// A message was longer than the ceiling.
const TOO_LONG: u64 = (1 << 32) + 4;
/// The lists no longer admit the peer.
const BLOCKED: u64 = (1 << 32) + 5;

/// How many events the subscription keeps for a slow subscriber before it skips the oldest.
const EVENTS: usize = 256;

/// The other end of a connection, as its handshake proved it: the identity an application authorizes
/// with, and the only one (FR-009).
#[derive(Clone, Debug)]
pub struct Peer {
    /// The chain it proved, its own certificate first.
    chain: Vec<Certificate>,
    /// The group the lists admitted it in when it opened.
    group: GroupName,
}

impl Peer {
    /// The peer of the proven `chain`, admitted in `group`.
    pub(crate) fn new(chain: Vec<Certificate>, group: GroupName) -> Peer {
        Peer { chain, group }
    }

    /// Its certificate.
    pub fn certificate(&self) -> &Certificate {
        &self.chain[0]
    }

    /// The authorities it presented above its certificate, in the order sent.
    pub fn authorities(&self) -> &[Certificate] {
        &self.chain[1..]
    }

    /// Its key.
    pub fn public_key(&self) -> PublicKey {
        self.chain[0].public_key()
    }

    /// Its identifier.
    pub fn id(&self) -> NodeId {
        self.public_key().id()
    }

    /// Its fd00::/8 address.
    pub fn address(&self) -> Ipv6Addr {
        self.id().address()
    }

    /// The group the lists admitted it in when the connection opened ([`Connection::groups`] follows
    /// later changes).
    pub fn group(&self) -> GroupName {
        self.group
    }
}

/// How a connection ended (FR-014).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// Nothing arrived for the idle time.
    Silent,
    /// Closed with `code` — by the peer when `by_peer`, by this end otherwise.
    Closed {
        /// The code.
        code: u32,
        /// Whether the peer closed it.
        by_peer: bool,
    },
    /// The handshake, the path or the protocol failed, or the endpoint closed it for a fault of its own.
    Failed,
    /// Closed by this end because the lists, changed, no longer admit the peer, for this reason.
    Revoked {
        /// Why.
        refused: Refused,
    },
}

/// What happened on an endpoint (FR-021).
#[derive(Clone, Debug)]
pub enum Event {
    /// A connection opened, to or from this peer.
    Opened {
        /// The peer.
        peer: Peer,
        /// Its address and port.
        remote: SocketAddr,
    },
    /// A connection ended.
    Ended {
        /// The peer it was with.
        id: NodeId,
        /// How it ended.
        ended: Ended,
    },
    /// The lists moved a connected peer to another group.
    GroupChanged {
        /// The peer.
        id: NodeId,
        /// Its new group.
        group: GroupName,
    },
    /// A dial from this address was refused because the endpoint was full.
    Refused {
        /// The address and port it came from.
        remote: SocketAddr,
    },
    /// The host reported a datagram's destination unreachable.
    Unreachable {
        /// The address and port the datagram was sent to.
        destination: SocketAddr,
    },
}

/// A subscription to an endpoint's events.
pub struct Events(broadcast::Receiver<Event>);

impl Events {
    /// The next event; `None` once the endpoint is gone. A subscriber that falls more than 256 events
    /// behind skips the oldest.
    pub async fn next(&mut self) -> Option<Event> {
        loop {
            match self.0.recv().await {
                Ok(event) => return Some(event),
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }

    /// The subscription as a stream of events (feature `stream`).
    #[cfg(feature = "stream")]
    pub fn into_stream(self) -> impl futures_util::Stream<Item = Event> + Send {
        futures_util::stream::unfold(self, |mut events| async move { events.next().await.map(|event| (event, events)) })
    }
}

/// What the lists said of one connection since it opened: the group its peer is in now, and — once they
/// no longer admit it — why, the connection then closed with the endpoint's code for a revocation.
pub(crate) struct Judged {
    /// The group, followed.
    group: watch::Sender<GroupName>,
    /// Why the lists revoked it, when they did.
    revoked: Mutex<Option<Refused>>,
    /// The connection.
    quic: quinn::Connection,
    /// Where the events go, and the peer's identifier.
    events: Mutex<Option<(broadcast::Sender<Event>, NodeId)>>,
}

impl Judged {
    /// What `quic`, whose peer the lists admitted in `group`, is told.
    pub(crate) fn new(group: GroupName, quic: quinn::Connection) -> Judged {
        Judged { group: watch::Sender::new(group), revoked: Mutex::new(None), quic, events: Mutex::new(None) }
    }

    /// Takes in a verdict of the lists: a new group, said to whoever follows the connection's groups; or
    /// a revocation, which closes the connection unless it ended already.
    pub(crate) fn hear(&self, verdict: Verdict) {
        match verdict {
            Verdict::Regrouped(group) => {
                self.group.send_replace(group);
                if let Some((events, id)) = self.events.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
                    let _ = events.send(Event::GroupChanged { id: *id, group });
                }
            }
            Verdict::Revoked(refused) => {
                if self.quic.close_reason().is_none() {
                    *self.revoked.lock().unwrap_or_else(PoisonError::into_inner) = Some(refused);
                    self.quic.close(VarInt::from_u64(BLOCKED).unwrap_or(VarInt::MAX), &[]);
                }
            }
        }
    }

    /// Why the lists revoked the connection, when they did.
    fn revoked(&self) -> Option<Refused> {
        *self.revoked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sends the connection's group changes, from now on, to `events`, naming the peer `id`.
    fn publish(&self, events: broadcast::Sender<Event>, id: NodeId) {
        *self.events.lock().unwrap_or_else(PoisonError::into_inner) = Some((events, id));
    }
}

/// The group a connection's peer is in, followed as the lists change it.
pub struct Groups(watch::Receiver<GroupName>);

impl Groups {
    /// The group the peer is in now.
    pub fn now(&self) -> GroupName {
        *self.0.borrow()
    }

    /// Waits until the lists move the peer to another group, and says which; once the connection has
    /// gone, waits for ever.
    pub async fn changed(&mut self) -> GroupName {
        match self.0.changed().await {
            Ok(()) => *self.0.borrow_and_update(),
            Err(_) => std::future::pending().await,
        }
    }
}

/// The places of an endpoint: how many connections it holds — those open, those opening, and the TCP
/// connections of the path — against its ceiling (FR-013). Each is held by a [`Place`] and given back
/// when it goes, so the count can be neither lost nor doubled.
pub(crate) struct Places {
    /// The ceiling.
    limit: usize,
    /// The places in use.
    used: AtomicUsize,
}

impl Places {
    /// No place used yet, `limit` in all.
    fn new(limit: usize) -> Places {
        Places { limit, used: AtomicUsize::new(0) }
    }

    /// A place, while one is left.
    fn take(self: &Arc<Self>) -> Option<Place> {
        let mut used = self.used.load(Ordering::Acquire);
        loop {
            if used >= self.limit {
                return None;
            }
            match self.used.compare_exchange_weak(used, used + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Place(Arc::clone(self))),
                Err(now) => used = now,
            }
        }
    }

    /// The places in use.
    #[cfg(test)]
    fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }
}

/// One place of an endpoint, given back when it is dropped.
pub(crate) struct Place(Arc<Places>);

impl Drop for Place {
    /// Gives the place back.
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Who closed a connection on this end, and why.
#[derive(Clone, Copy)]
enum Closing {
    /// The application, with its code.
    Application(u32),
    /// The endpoint, for a fault of its own.
    Own,
}

/// A connection as its handles and its streams share it: the QUIC connection, where it is, and who
/// closed it on this end.
struct Link {
    /// The QUIC connection.
    quic: quinn::Connection,
    /// Where it is.
    at: At,
    /// Who closed it on this end.
    closing: Mutex<Option<Closing>>,
    /// What the lists said of it.
    judged: Arc<Judged>,
}

impl Link {
    /// Whether the connection has ended already, by either end or by silence.
    fn over(&self) -> bool {
        self.quic.close_reason().is_some()
    }

    /// Closes the connection with `code`, the application's, unless it was closed already.
    fn close(&self, code: u32) {
        if self.over() {
            return;
        }
        let mut closing = self.closing.lock().unwrap_or_else(PoisonError::into_inner);
        if closing.is_none() {
            *closing = Some(Closing::Application(code));
        }
        self.quic.close(VarInt::from_u32(code), &[]);
    }

    /// Closes the connection with `code`, one of the endpoint's own, unless it ended already.
    fn fail(&self, code: u64) {
        if self.over() {
            return;
        }
        *self.closing.lock().unwrap_or_else(PoisonError::into_inner) = Some(Closing::Own);
        self.quic.close(VarInt::from_u64(code).unwrap_or(VarInt::MAX), &[]);
    }
}

/// How a connection ended, from the error QUIC ended it with and what this end did.
fn ended(error: &ConnectionError, closing: Option<Closing>, revoked: Option<Refused>) -> Ended {
    match error {
        ConnectionError::TimedOut => Ended::Silent,
        ConnectionError::ApplicationClosed(close) => match u32::try_from(close.error_code.into_inner()) {
            Ok(code) => Ended::Closed { code, by_peer: true },
            Err(_) => Ended::Failed,
        },
        ConnectionError::LocallyClosed => match (closing, revoked) {
            (Some(Closing::Application(code)), _) => Ended::Closed { code, by_peer: false },
            (Some(Closing::Own), _) => Ended::Failed,
            (None, Some(refused)) => Ended::Revoked { refused },
            (None, None) => Ended::Closed { code: DONE, by_peer: false },
        },
        _ => Ended::Failed,
    }
}

impl Link {
    /// How the connection ended.
    fn ended(&self, error: &ConnectionError) -> Ended {
        let closing = *self.closing.lock().unwrap_or_else(PoisonError::into_inner);
        ended(error, closing, self.judged.revoked())
    }
}

/// What a connection holds for as long as one of its handles lives.
struct Live {
    /// The shared connection.
    link: Arc<Link>,
    /// The proven peer.
    peer: Peer,
    /// The version agreed.
    version: u16,
    /// The ceiling of a message.
    message: usize,
    /// The opening deadline, for the tag of an accepted stream.
    opening: Duration,
    /// The internal stream of the negotiation, held open so it keeps its place among the peer's streams.
    _internal: (quinn::SendStream, quinn::RecvStream),
    /// The connection's place on the endpoint.
    _place: Place,
    /// The path's record of a dial.
    _dialing: Option<path::Dialing>,
    /// The path's record of the connection.
    _using: path::Using,
    /// The hold that keeps it judged by the lists.
    _watched: Watched,
}

impl Drop for Live {
    /// The application's handles are all gone: the connection closes, normally, unless it was closed
    /// already.
    fn drop(&mut self) {
        self.link.close(DONE);
    }
}

/// A connection of the endpoint, with the peer its handshake proved. Clones are handles of the one
/// connection.
#[derive(Clone)]
pub struct Connection {
    /// What the connection holds.
    live: Arc<Live>,
}

impl std::fmt::Debug for Connection {
    /// The peer and where.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection").field("peer", &self.live.peer.id()).field("at", &self.live.link.at).finish()
    }
}

/// A measured smoothed round-trip time, rather than QUIC's initial estimate: present only once an
/// acknowledgement arrived (FR-022).
fn sampled_rtt(stats: quinn::ConnectionStats) -> Option<Duration> {
    (stats.frame_rx.acks > 0).then_some(stats.path.rtt)
}

impl Connection {
    /// The connection `opened` as `at`, holding `place` and, for a dialed one, the path's record of the
    /// dial.
    fn new(opened: confirm::Opened, at: At, message: usize, opening: Duration, place: Place, dialing: Option<path::Dialing>, using: path::Using) -> Connection {
        let link = Arc::new(Link { quic: opened.quic, at, closing: Mutex::new(None), judged: opened.judged });
        let live = Live {
            link,
            peer: opened.peer,
            version: opened.version,
            message,
            opening,
            _internal: opened.internal,
            _place: place,
            _dialing: dialing,
            _using: using,
            _watched: opened.watched,
        };
        Connection { live: Arc::new(live) }
    }

    /// The group of the whitelist the peer is in now, and every change of it the lists make while the
    /// connection is open.
    pub fn groups(&self) -> Groups {
        Groups(self.live.link.judged.group.subscribe())
    }

    /// The peer the handshake proved.
    pub fn peer(&self) -> &Peer {
        &self.live.peer
    }

    /// The IP address and port the other end speaks from, in its plain form.
    pub fn remote(&self) -> SocketAddr {
        let remote = self.live.link.quic.remote_address();
        SocketAddr::new(remote.ip().to_canonical(), remote.port())
    }

    /// This connection's measured smoothed round-trip time; absent before the first measurement.
    pub fn rtt(&self) -> Option<Duration> {
        sampled_rtt(self.live.link.quic.stats())
    }

    /// The version the negotiation agreed: the newest both ends speak.
    pub fn version(&self) -> u16 {
        self.live.version
    }

    /// Opens a stream with `tag`, which the other end reads when it takes the stream. Waits while the
    /// peer allows no more streams.
    pub async fn open(&self, tag: u8) -> Result<Stream, Error> {
        let link = &self.live.link;
        let (mut send, recv) = link.quic.open_bi().await.map_err(|error| stream::failed(link, Op::Open, error))?;
        send.write_all(&[tag]).await.map_err(|error| stream::failed(link, Op::Open, error))?;
        Ok(Stream::new(send, recv, Arc::clone(link), self.live.message))
    }

    /// The next stream the other end opened, with its tag. A stream whose tag does not come within the
    /// opening time is closed, and the next one is waited for.
    pub async fn accept(&self) -> Result<(u8, Stream), Error> {
        let link = &self.live.link;
        loop {
            let (mut send, mut recv) = link.quic.accept_bi().await.map_err(|error| stream::failed(link, Op::Accept, error))?;
            let mut tag = [0u8; 1];
            match tokio::time::timeout(self.live.opening, recv.read_exact(&mut tag)).await {
                Ok(Ok(())) => return Ok((tag[0], Stream::new(send, recv, Arc::clone(link), self.live.message))),
                _ => {
                    let _ = recv.stop(VarInt::from_u32(DONE));
                    let _ = send.reset(VarInt::from_u32(DONE));
                }
            }
        }
    }

    /// The largest datagram the connection carries now, which changes with the path; `None` when the
    /// peer takes none (FR-012).
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.live.link.quic.max_datagram_size()
    }

    /// Sends `packet` as one unreliable datagram: delivered whole, or not at all. A datagram larger than
    /// the connection carries now is refused, naming the maximum.
    pub fn send_datagram(&self, packet: &[u8]) -> Result<(), Error> {
        let link = &self.live.link;
        let max = link.quic.max_datagram_size().unwrap_or(0);
        if packet.len() > max {
            return Err(Error::DatagramTooLarge { at: link.at, len: packet.len(), max });
        }
        link.quic.send_datagram(packet.to_vec().into()).map_err(|error| Error::Datagram { at: link.at, reason: error.to_string() })
    }

    /// The next datagram the other end sent.
    pub async fn read_datagram(&self) -> Result<Vec<u8>, Error> {
        let link = &self.live.link;
        let datagram = link.quic.read_datagram().await.map_err(|error| Error::Datagram { at: link.at, reason: error.to_string() })?;
        Ok(datagram.to_vec())
    }

    /// Closes the connection with `code`, which the other end reads in how it ended.
    pub fn close(&self, code: u32) {
        self.live.link.close(code);
    }

    /// Waits until the connection has ended, and says how.
    pub async fn closed(&self) -> Ended {
        let error = self.live.link.quic.closed().await;
        self.live.link.ended(&error)
    }
}
