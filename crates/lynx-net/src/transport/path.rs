//! # The path of a connection's packets — UDP, or the same packets over TCP (spec 004, FR-001, FR-016, FR-017, FR-019).
//!
//! The endpoint listens by UDP and by TCP on the same address and port, and QUIC sends and receives
//! through the [`Carrier`] here, as through a UDP socket. A connection is one QUIC connection; its
//! packets go by UDP, or — when UDP does not pass, as on a network that blocks it — by a TCP
//! connection to the same address, each packet after its length in 2 bytes, with no cipher of the
//! path's own (a **leg**). No application knows which.
//!
//! - **Who opens a leg.** The end that dialed: when no packet of the peer has come within the
//!   fallback time of the dial, it opens a leg to the peer's address and sends by both. Its first 2
//!   bytes on the leg are its own UDP port, so the accepting end files the leg's packets under the
//!   address its UDP packets would have — the same for QUIC whichever way they come.
//! - **Which way each packet goes.** Each end sends to a peer the way the last packet from it came.
//!   On a leg, the dialing end tries UDP once every probe interval: for the fallback time it sends
//!   by UDP alone, and if a packet of the peer comes back by UDP, the connection is back on UDP —
//!   the same connection, not made again; if none does, it goes on by the leg.
//! - **Who answers a try.** The packet a try begins with may be one QUIC expects no answer to — an
//!   acknowledgement alone, on a quiet connection. So an end that hears by UDP a peer it was hearing
//!   by its leg sends it back at once, by UDP, a copy of the last packet it sent it: the peer hears
//!   UDP within its try whatever began it, and its QUIC drops the copy as a packet it already has.
//!   At most once per fallback time, and only a packet no longer than every QUIC path carries.
//! - **What a leg must bring.** A TCP connection that brings no packet within the opening time, a
//!   length that is not a packet's, or a packet whose fixed bit is clear, is closed; a leg silent
//!   for the idle time is closed too. Every leg holds a place of the endpoint's ceiling.
//! - **The fixed bit.** QUIC's fixed bit is never greased by this endpoint (RFC 9287), so a UDP
//!   datagram with it clear is never QUIC: it is dropped here, and set aside for a later protocol of
//!   lynx — NAT traversal — to take as its own.
//!
//! What it does with a failure: a send that the network refuses is a packet lost, as UDP may lose
//! one — QUIC sends it again —, and a receive error that UDP's peers can cause is passed over, so no
//! stranger's ICMP ends the endpoint.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, SocketAddrV6, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use ::tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
use ::tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use ::tokio::net::{TcpListener, TcpStream, UdpSocket};
use ::tokio::runtime::Handle;
use ::tokio::sync::{mpsc, watch};
use ::tokio::time::timeout;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use super::{unreachable, Error, Place, Places, Unreachable};

/// QUIC's fixed bit, set in the first byte of every packet this endpoint sends (RFC 9000 §17).
const FIXED_BIT: u8 = 0x40;

/// The shortest packet a leg carries: a first byte and the 20 bytes QUIC's header protection
/// samples (RFC 9001 §5.4.2).
const SHORTEST: usize = 21;

/// The longest packet a leg carries: the longest UDP payload QUIC takes (quinn's default, 1472 bytes).
const LONGEST: usize = 1472;

/// The longest packet an end keeps to send back to a peer trying UDP: the least every QUIC path
/// carries (RFC 9000 §14).
const ECHO: usize = 1200;

/// The packets waiting to go down one leg; more are dropped, as a full network drops them.
const LEG_QUEUE: usize = 256;

/// The packets come up from the legs and not yet read by QUIC.
const ARRIVALS: usize = 256;

/// The most bytes a leg writes at once.
const BATCH: usize = 64 * 1024;

/// How long the TCP listener waits after an error of its own before it accepts again.
const PAUSE: Duration = Duration::from_millis(10);

/// The times the path keeps to.
#[derive(Clone, Copy)]
pub(super) struct Timing {
    /// With no packet of the peer this long after a dial, the packets go by a leg too.
    pub(super) fallback: Duration,
    /// On a leg, how often the dialing end tries UDP again.
    pub(super) probe: Duration,
    /// The time a new TCP connection has to bring its first packet, and a leg to connect.
    pub(super) opening: Duration,
    /// A leg silent this long is closed.
    pub(super) idle: Duration,
}

/// Which way the packets of a peer go.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Via {
    Udp,
    Tcp,
}

/// The instant `span` after `now`, or `now` when it cannot be represented.
fn after(now: Instant, span: Duration) -> Instant {
    now.checked_add(span).unwrap_or(now)
}

/// A leg to a peer: the queue of the packets for it, and its number, so an ended leg removes itself
/// and no other.
struct Leg {
    /// The generation that lets only this leg remove itself from the path.
    id: u64,
    /// The bounded queue of packets waiting for this TCP leg.
    out: mpsc::Sender<Vec<u8>>,
    /// Dropping the sender cancels this leg's asynchronous work.
    _stop: watch::Sender<()>,
    /// An inbound first packet is waiting for QUIC to acquire its connection's path reference.
    pending: bool,
}

/// A leg this end is opening: the queue of its packets, its number, the receiving end of the queue
/// for the task that connects it, and its place of the ceiling.
struct NewLeg {
    out: mpsc::Sender<Vec<u8>>,
    id: u64,
    queue: mpsc::Receiver<Vec<u8>>,
    place: Place,
    stop: watch::Receiver<()>,
}

/// What a dialing end keeps of a dial while its connection lives.
struct Dial {
    /// The connections dialed to this address and still alive.
    count: usize,
    /// When the dial began.
    since: Instant,
    /// Whether a packet of the peer has come since.
    answered: bool,
    /// On a leg, when the next try of UDP begins.
    probe_at: Option<Instant>,
    /// During a try of UDP, when it ends.
    trial: Option<Instant>,
    /// After a leg that failed, when another may be opened.
    retry_at: Option<Instant>,
}

/// How the next packet to a peer goes.
pub(super) struct Route {
    pub(super) udp: bool,
    pub(super) tcp: Option<mpsc::Sender<Vec<u8>>>,
    pub(super) open: bool,
}

/// What the carrier knows of one peer's address: the way its last packet came, its leg, the dial of
/// it when this end dialed it, and — while it has a leg — the last packet sent it that a copy may be
/// sent back of, and when a copy may go again.
pub(super) struct Path {
    via: Via,
    leg: Option<Leg>,
    dial: Option<Dial>,
    last: Vec<u8>,
    echo_after: Option<Instant>,
    users: usize,
}

impl Path {
    /// A peer heard of only now.
    pub(super) fn new() -> Path {
        Path { via: Via::Udp, leg: None, dial: None, last: Vec::new(), echo_after: None, users: 0 }
    }

    /// `packet` went to this peer: kept, while the peer has a leg, as the copy to send back when it
    /// tries UDP — unless it is longer than every QUIC path carries.
    fn keep(&mut self, packet: &[u8]) {
        if self.leg.is_some() && packet.len() <= ECHO {
            self.last.clear();
            self.last.extend_from_slice(packet);
        }
    }

    /// How the next packet to this peer goes, at `now` — and whether a leg must be opened for it.
    pub(super) fn route(&mut self, now: Instant, timing: &Timing) -> Route {
        let leg = self.leg.as_ref().map(|leg| leg.out.clone());
        let has_leg = leg.is_some();
        let Some(dial) = &mut self.dial else {
            return match (self.via, leg) {
                (Via::Tcp, Some(out)) => Route { udp: false, tcp: Some(out), open: false },
                _ => Route { udp: true, tcp: None, open: false },
            };
        };
        let may_open = !has_leg && dial.retry_at.is_none_or(|at| now >= at);
        if !dial.answered {
            let late = now.saturating_duration_since(dial.since) >= timing.fallback;
            return Route { udp: true, tcp: if late { leg } else { None }, open: late && may_open };
        }
        if self.via == Via::Udp {
            return Route { udp: true, tcp: None, open: false };
        }
        if dial.trial.is_some_and(|until| now >= until) {
            dial.trial = None;
            dial.probe_at = Some(after(now, timing.probe));
        }
        if dial.trial.is_some() {
            return Route { udp: true, tcp: None, open: false };
        }
        if dial.probe_at.is_some_and(|at| now >= at) {
            dial.trial = Some(after(now, timing.fallback));
            return Route { udp: true, tcp: None, open: false };
        }
        match leg {
            Some(out) => Route { udp: false, tcp: Some(out), open: false },
            None => Route { udp: true, tcp: None, open: may_open },
        }
    }

    /// A packet of this peer came, by `via`, at `now`. Gives the copy to send back by UDP when the
    /// peer, heard by its leg until now, is heard by UDP: its try of UDP then hears an answer even
    /// when the packet it began with asks for none. Not while this end tries UDP itself — the
    /// packet is the answer it waited for —, and at most once per fallback time.
    pub(super) fn arrived(&mut self, via: Via, now: Instant, timing: &Timing) -> Option<Vec<u8>> {
        let tried = via == Via::Udp && self.via == Via::Tcp && self.leg.is_some();
        if let Some(dial) = &mut self.dial {
            if !dial.answered {
                dial.answered = true;
            } else if dial.trial.is_some() {
                // A try of UDP: only a packet by UDP decides it.
                if via == Via::Udp {
                    dial.trial = None;
                    self.via = Via::Udp;
                }
                return None;
            }
            if via == Via::Tcp && self.via != Via::Tcp {
                dial.probe_at = Some(after(now, timing.probe));
            }
        }
        self.via = via;
        let due = self.echo_after.is_none_or(|at| now >= at);
        if !tried || !due || self.last.is_empty() {
            return None;
        }
        self.echo_after = Some(after(now, timing.fallback));
        Some(self.last.clone())
    }

    /// Whether nothing is left of this peer to keep.
    fn idle(&self) -> bool {
        self.users == 0 && self.dial.is_none() && self.leg.is_none()
    }

    /// A peer dialed at `since`, with a leg whose queue is `out` when one is given — for the tests of
    /// the routing alone.
    #[cfg(test)]
    pub(super) fn dialed(since: Instant, out: Option<mpsc::Sender<Vec<u8>>>) -> Path {
        let dial = Dial { count: 1, since, answered: false, probe_at: None, trial: None, retry_at: None };
        let leg = out.map(|out| Leg { id: 0, out, _stop: watch::channel(()).0, pending: false });
        Path { via: Via::Udp, leg, dial: Some(dial), last: Vec::new(), echo_after: None, users: 0 }
    }

    /// A peer that dialed this end and opened a leg, as the accepting end sees it — for the tests of
    /// the routing alone.
    #[cfg(test)]
    pub(super) fn accepted(out: mpsc::Sender<Vec<u8>>) -> Path {
        Path { leg: Some(Leg { id: 0, out, _stop: watch::channel(()).0, pending: false }), ..Path::new() }
    }

    /// `packet` went to this peer — for the tests of the routing alone.
    #[cfg(test)]
    pub(super) fn sent(&mut self, packet: &[u8]) {
        self.keep(packet);
    }

    /// The way the packets of this peer go — for the tests alone.
    #[cfg(test)]
    pub(super) fn via(&self) -> Via {
        self.via
    }
}

/// The address `address` in the form of a socket bound to `local`: an IPv4 address as an
/// IPv4-mapped IPv6 one on an IPv6 socket, as QUIC writes it there.
fn outward(local: &SocketAddr, address: SocketAddr) -> SocketAddr {
    match (local, address) {
        (SocketAddr::V6(_), SocketAddr::V4(v4)) => SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0)),
        _ => address,
    }
}

/// Whether a receive error is one a stranger can cause — an ICMP error, say — and so not the
/// socket's own.
pub(super) fn passing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::Interrupted
    ) || matches!(
        error.raw_os_error(),
        Some(libc::EACCES | libc::EPROTO | libc::ENOPROTOOPT | libc::EMSGSIZE | libc::EOPNOTSUPP | libc::EHOSTDOWN | libc::ENONET | libc::ETIMEDOUT)
    )
}

/// Binds the UDP socket and the TCP listener of an endpoint on `address`, on the same port. Port 0
/// takes UDP's port for TCP, and tries again when another program holds that port by TCP.
pub(super) fn bind(address: SocketAddr) -> Result<(StdUdpSocket, StdTcpListener), Error> {
    let tries = if address.port() == 0 { 16 } else { 1 };
    let mut tried = 0;
    loop {
        tried += 1;
        let udp = StdUdpSocket::bind(address).map_err(|source| Error::Bind { address, tcp: false, source })?;
        unreachable::enable(&udp, address.is_ipv6()).map_err(|source| Error::Bind { address, tcp: false, source })?;
        let bound = udp.local_addr().map_err(|source| Error::Bind { address, tcp: false, source })?;
        match StdTcpListener::bind(bound) {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(source) if tried >= tries || source.kind() != io::ErrorKind::AddrInUse => {
                return Err(Error::Bind { address: bound, tcp: true, source })
            }
            Err(_) => {}
        }
    }
}

/// The socket QUIC sends and receives through: UDP, and the legs.
pub(super) struct Carrier {
    /// The bounded error hints, kept apart from the path and its decisions.
    hints: unreachable::Hints,
    me: Weak<Carrier>,
    udp: Arc<UdpSocket>,
    local: SocketAddr,
    paths: Mutex<BTreeMap<SocketAddr, Path>>,
    arrivals: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    arrived: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    places: Arc<Places>,
    timing: Timing,
    legs: AtomicU64,
    runtime: Handle,
    /// For the tests alone: UDP dropped both ways, as a network that blocks it.
    #[cfg(test)]
    blocked: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    lose_initial: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    initials_lost: AtomicU64,
}

impl fmt::Debug for Carrier {
    /// The bound address.
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "the path of the endpoint on {}", self.local)
    }
}

impl Carrier {
    /// The carrier over `udp`, bound to `local`, whose legs hold `places`; and the TCP listener of
    /// `tcp`, to hand to [`listen`]. Runs on the current tokio runtime.
    pub(super) fn new(
        udp: StdUdpSocket,
        tcp: StdTcpListener,
        local: SocketAddr,
        places: Arc<Places>,
        timing: Timing,
    ) -> Result<(Arc<Carrier>, TcpListener, mpsc::Receiver<Unreachable>), Error> {
        let unbound = |tcp| move |source| Error::Bind { address: local, tcp, source };
        udp.set_nonblocking(true).map_err(unbound(false))?;
        tcp.set_nonblocking(true).map_err(unbound(true))?;
        let udp = Arc::new(UdpSocket::from_std(udp).map_err(unbound(false))?);
        let tcp = TcpListener::from_std(tcp).map_err(unbound(true))?;
        let (arrivals, arrived) = mpsc::channel(ARRIVALS);
        let (hints, errors) = unreachable::Hints::new();
        let carrier = Arc::new_cyclic(|me| Carrier {
            hints,
            me: me.clone(),
            udp,
            local,
            paths: Mutex::new(BTreeMap::new()),
            arrivals,
            arrived: Mutex::new(arrived),
            places,
            timing,
            legs: AtomicU64::new(0),
            runtime: Handle::current(),
            #[cfg(test)]
            blocked: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            lose_initial: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            initials_lost: AtomicU64::new(0),
        });
        Ok((carrier, tcp, errors))
    }

    /// The paths, locked; a lock a panicking thread left is taken as it is.
    fn paths(&self) -> std::sync::MutexGuard<'_, BTreeMap<SocketAddr, Path>> {
        self.paths.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether UDP is dropped, as the tests ask.
    #[cfg(test)]
    fn blocked(&self) -> bool {
        self.blocked.load(Ordering::Relaxed)
    }

    /// Whether UDP is dropped: never, outside the tests.
    #[cfg(not(test))]
    fn blocked(&self) -> bool {
        false
    }

    /// The next number of a leg.
    fn next_leg(&self) -> u64 {
        self.legs.fetch_add(1, Ordering::Relaxed)
    }

    /// The address `address` in the form QUIC uses on this endpoint's socket.
    pub(super) fn outward(&self, address: SocketAddr) -> SocketAddr {
        outward(&self.local, address)
    }

    /// Identifies the carrier path without exporting it: a new TCP leg is a different path.
    pub(super) fn fingerprint(&self, remote: SocketAddr) -> (Via, Option<u64>) {
        self.paths().get(&self.outward(remote)).map_or((Via::Udp, None), |path| (path.via, path.leg.as_ref().map(|leg| leg.id)))
    }

    /// Holds the path for one opening or established QUIC connection, in either direction.
    pub(super) fn using(self: &Arc<Self>, remote: SocketAddr) -> Using {
        let key = self.outward(remote);
        let mut paths = self.paths();
        let path = paths.entry(key).or_insert_with(Path::new);
        path.users += 1;
        if let Some(leg) = &mut path.leg {
            leg.pending = false;
        }
        Using { carrier: self.clone(), key }
    }

    /// A leg opened by this end, under the lock of the paths: its queue put in `path`, the task that
    /// connects it to start once the lock is let go. `None` when no place is left.
    fn leg_for(&self, path: &mut Path) -> Option<NewLeg> {
        let place = self.places.take()?;
        let id = self.next_leg();
        let (out, queue) = mpsc::channel(LEG_QUEUE);
        let (cancel, stop) = watch::channel(());
        path.leg = Some(Leg { id, out: out.clone(), _stop: cancel, pending: false });
        Some(NewLeg { out, id, queue, place, stop })
    }

    /// A leg to `key` ended, or failed to open: it leaves its path, and a dial waits the fallback
    /// time before it opens another.
    fn leg_ended(&self, key: SocketAddr, id: u64) {
        let mut paths = self.paths();
        let Some(path) = paths.get_mut(&key) else { return };
        if path.leg.as_ref().is_some_and(|leg| leg.id == id) {
            path.leg = None;
            path.last = Vec::new();
            if let Some(dial) = &mut path.dial {
                dial.retry_at = Some(after(Instant::now(), self.timing.fallback));
            }
        }
        if path.idle() {
            paths.remove(&key);
        }
    }

    /// The leg a peer opened to this end, filed under `key`: it replaces another leg of the same
    /// address.
    fn leg_accepted(&self, key: SocketAddr, leg: Leg) {
        self.paths().entry(key).or_insert_with(Path::new).leg = Some(leg);
    }

    /// A packet came from `from` by `via`; the copy to send it back by UDP, when it tries UDP.
    fn arrived_from(&self, from: SocketAddr, via: Via) -> Option<Vec<u8>> {
        self.paths().get_mut(&from)?.arrived(via, Instant::now(), &self.timing)
    }

    /// Records a dial of `remote` (in QUIC's form): its packets go by UDP until the peer answers, and
    /// by a leg too if it does not answer within the fallback time. The record lasts as long as the
    /// [`Dialing`] it gives.
    pub(super) fn dialing(self: &Arc<Self>, remote: SocketAddr) -> Dialing {
        let mut paths = self.paths();
        let path = paths.entry(remote).or_insert_with(Path::new);
        match &mut path.dial {
            Some(dial) => dial.count += 1,
            None => {
                path.dial = Some(Dial {
                    count: 1,
                    since: Instant::now(),
                    answered: false,
                    probe_at: None,
                    trial: None,
                    retry_at: None,
                })
            }
        }
        Dialing { carrier: self.clone(), key: remote }
    }

    /// Whether the packets to `remote` go by a leg now — for the tests alone.
    #[cfg(test)]
    pub(super) fn on_tcp(&self, remote: SocketAddr) -> bool {
        self.paths().get(&self.outward(remote)).is_some_and(|path| path.via == Via::Tcp && path.leg.is_some())
    }

    /// Drops UDP both ways, or lets it pass again — for the tests alone.
    #[cfg(test)]
    pub(super) fn block(&self, blocked: bool) {
        self.blocked.store(blocked, Ordering::Relaxed);
    }

    /// Loses one Initial, rather than all traffic, in the RTT reuse test.
    #[cfg(test)]
    pub(super) fn lose_initial(&self) { self.lose_initial.store(true, Ordering::Relaxed); }

    /// The number of Initial datagrams the fault source actually discarded.
    #[cfg(test)]
    pub(super) fn initials_lost(&self) -> u64 { self.initials_lost.load(Ordering::Relaxed) }

    /// Stages the window between an inbound leg's first packet and QUIC accepting its connection.
    #[cfg(test)]
    pub(super) fn inbound_for_test(&self, remote: SocketAddr) -> watch::Receiver<()> {
        let (out, _queue) = mpsc::channel(LEG_QUEUE);
        let (cancel, stop) = watch::channel(());
        self.leg_accepted(self.outward(remote), Leg { id: self.next_leg(), out, _stop: cancel, pending: true });
        stop
    }

    /// End the hint stream even when QUIC or a connection retains the carrier.
    pub(super) fn close_hints(&self) {
        self.hints.close();
    }

    /// The event queue's overflow count, independent of every transport decision.
    pub(super) fn dropped_hints(&self) -> u64 {
        self.hints.dropped()
    }

    /// Wait only on error readiness; neither a timer nor the QUIC receive loop scans the queue.
    pub(super) async fn errors(self: Arc<Self>) {
        loop {
            let result = self.udp.async_io(::tokio::io::Interest::ERROR, || unreachable::receive(&self.udp, &self.hints)).await;
            if result.is_err() {
                self.close_hints();
                return;
            }
        }
    }

    /// Submit a real UDP packet without starting a handshake, for deterministic error-queue tests.
    #[cfg(test)]
    pub(super) async fn send_for_test(&self, destination: SocketAddr, bytes: &[u8]) {
        loop {
            self.udp.writable().await.unwrap();
            match self.hints.send(&self.udp, self.outward(destination), bytes) {
                Ok(_) => return,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => panic!("UDP send failed: {error}"),
            }
        }
    }

    /// The next packet up from a leg, when one is waiting.
    fn next_arrival(&self, cx: &mut Context) -> Option<(SocketAddr, Vec<u8>)> {
        let mut arrived = self.arrived.lock().unwrap_or_else(PoisonError::into_inner);
        match arrived.poll_recv(cx) {
            Poll::Ready(arrival) => arrival,
            Poll::Pending => None,
        }
    }
}

/// A dial's record in the path, kept while its connection lives; when the last one of an address
/// goes, the dial's state goes, and a leg left lives on until it falls silent — so the closing
/// packets still find their way.
pub(super) struct Dialing {
    carrier: Arc<Carrier>,
    key: SocketAddr,
}

/// A path's connection reference, including an opening that can be cancelled.
pub(super) struct Using {
    /// The carrier retained while this connection or attempt uses its path.
    carrier: Arc<Carrier>,
    /// The canonical key of the path this reference releases.
    key: SocketAddr,
}

impl Drop for Using {
    /// With no connection using this path, abort its unused TCP work immediately.
    fn drop(&mut self) {
        let mut paths = self.carrier.paths();
        if let Some(path) = paths.get_mut(&self.key) {
            path.users = path.users.saturating_sub(1);
            if path.users == 0 && path.leg.as_ref().is_some_and(|leg| !leg.pending) {
                path.leg = None;
            }
            if path.idle() {
                paths.remove(&self.key);
            }
        }
    }
}

impl Drop for Dialing {
    /// One dial of the address fewer.
    fn drop(&mut self) {
        let mut paths = self.carrier.paths();
        let Some(path) = paths.get_mut(&self.key) else { return };
        if let Some(dial) = &mut path.dial {
            dial.count = dial.count.saturating_sub(1);
            if dial.count == 0 {
                path.dial = None;
            }
        }
        if path.idle() {
            paths.remove(&self.key);
        }
    }
}

/// Reads one packet of a leg: its length in 2 bytes, then the packet, which must be of a packet's
/// length and carry QUIC's fixed bit.
async fn read_packet(read: &mut OwnedReadHalf) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    read.read_exact(&mut len).await?;
    let len = usize::from(u16::from_be_bytes(len));
    if !(SHORTEST..=LONGEST).contains(&len) {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let mut packet = vec![0u8; len];
    read.read_exact(&mut packet).await?;
    match packet.first().is_some_and(|first| first & FIXED_BIT != 0) {
        true => Ok(packet),
        false => Err(io::Error::from(io::ErrorKind::InvalidData)),
    }
}

/// Appends `packet` to `frames`, after its length in 2 bytes.
fn frame(frames: &mut Vec<u8>, packet: &[u8]) {
    frames.extend_from_slice(&u16::try_from(packet.len()).unwrap_or(u16::MAX).to_be_bytes());
    frames.extend_from_slice(packet);
}

/// Writes the packets queued for a leg, each after its length, as many at once as are waiting; ends
/// when the leg leaves its path or the peer goes.
async fn write_leg(mut write: OwnedWriteHalf, mut queue: mpsc::Receiver<Vec<u8>>, _place: Arc<Place>) {
    let mut frames = Vec::new();
    while let Some(packet) = queue.recv().await {
        frames.clear();
        frame(&mut frames, &packet);
        while frames.len() < BATCH {
            match queue.try_recv() {
                Ok(packet) => frame(&mut frames, &packet),
                Err(_) => break,
            }
        }
        if write.write_all(&frames).await.is_err() {
            break;
        }
    }
    let _ = write.shutdown().await;
}

/// Reads the packets of a leg filed under `key` and hands them to QUIC, until the leg falls silent
/// for the idle time, brings something that is not a packet, or ends; then the leg leaves its path.
async fn read_leg(carrier: Arc<Carrier>, key: SocketAddr, id: u64, mut read: OwnedReadHalf, place: Arc<Place>) {
    while let Ok(Ok(packet)) = timeout(carrier.timing.idle, read_packet(&mut read)).await {
        if carrier.arrivals.send((key, packet)).await.is_err() {
            break;
        }
    }
    carrier.leg_ended(key, id);
    drop(place);
}

/// Connects a leg this end opened to `key`: the connection within the opening time, the endpoint's
/// UDP port first, then the packets both ways.
async fn dial_leg(carrier: Arc<Carrier>, key: SocketAddr, id: u64, queue: mpsc::Receiver<Vec<u8>>, place: Place, mut stop: watch::Receiver<()>) {
    let work = async {
    let connected = match timeout(carrier.timing.opening, TcpStream::connect(key)).await {
        Ok(Ok(stream)) => stream,
        _ => return carrier.leg_ended(key, id),
    };
    let _ = connected.set_nodelay(true);
    let (read, mut write) = connected.into_split();
    if write.write_all(&carrier.local.port().to_be_bytes()).await.is_err() {
        return carrier.leg_ended(key, id);
    }
    let place = Arc::new(place);
    ::tokio::select! {
        _ = read_leg(carrier.clone(), key, id, read, place.clone()) => {},
        _ = write_leg(write, queue, place) => {},
    }
    };
    ::tokio::select! { _ = work => {}, _ = stop.changed() => {} }
    carrier.leg_ended(key, id);
}

/// Takes a leg a peer opened from `from`: its UDP port and its first packet within the opening time,
/// or the connection is closed; then the leg is filed under the peer's UDP address, and its packets
/// go both ways.
async fn accept_leg(carrier: Arc<Carrier>, stream: TcpStream, from: SocketAddr, place: Place) {
    let _ = stream.set_nodelay(true);
    let (mut read, write) = stream.into_split();
    let opened = timeout(carrier.timing.opening, async {
        let mut port = [0u8; 2];
        read.read_exact(&mut port).await?;
        let first = read_packet(&mut read).await?;
        Ok::<_, io::Error>((u16::from_be_bytes(port), first))
    })
    .await;
    let Ok(Ok((port, first))) = opened else { return };
    let key = SocketAddr::new(from.ip(), port);
    let id = carrier.next_leg();
    let (out, queue) = mpsc::channel(LEG_QUEUE);
    let (cancel, mut stop) = watch::channel(());
    carrier.leg_accepted(key, Leg { id, out, _stop: cancel, pending: true });
    let place = Arc::new(place);
    if carrier.arrivals.send((key, first)).await.is_err() {
        return carrier.leg_ended(key, id);
    }
    ::tokio::select! {
        _ = stop.changed() => {},
        _ = read_leg(carrier.clone(), key, id, read, place.clone()) => {},
        _ = write_leg(write, queue, place) => {},
    }
    carrier.leg_ended(key, id);
}

/// Accepts the legs peers open to the endpoint's TCP port, each on a place of the ceiling; a
/// connection with no place left is closed at once.
pub(super) async fn listen(carrier: Arc<Carrier>, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, from)) => match carrier.places.take() {
                Some(place) => {
                    carrier.runtime.spawn(accept_leg(carrier.clone(), stream, from, place));
                }
                None => drop(stream),
            },
            Err(_) => ::tokio::time::sleep(PAUSE).await,
        }
    }
}

impl AsyncUdpSocket for Carrier {
    /// A poller of the UDP socket's writability.
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller { socket: self.udp.clone(), wait: None })
    }

    /// Sends a packet the way its peer's last packet came, opening a leg when a dial needs one. A
    /// packet the network refuses is lost, as UDP may lose one.
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        #[cfg(test)]
        if transmit.contents.first().is_some_and(|first| first & 0xf0 == 0xc0) && self.lose_initial.swap(false, Ordering::Relaxed) {
            self.initials_lost.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let destination = self.outward(transmit.destination);
        let mut opened = None;
        let route = {
            let mut paths = self.paths();
            match paths.get_mut(&destination) {
                Some(path) => {
                    let mut route = path.route(Instant::now(), &self.timing);
                    if route.open {
                        if let Some(leg) = self.leg_for(path) {
                            route.tcp = Some(leg.out.clone());
                            opened = Some(leg);
                        }
                    }
                    path.keep(transmit.contents);
                    route
                }
                None => Route { udp: true, tcp: None, open: false },
            }
        };
        if let (Some(leg), Some(me)) = (opened, self.me.upgrade()) {
            self.runtime.spawn(dial_leg(me, destination, leg.id, leg.queue, leg.place, leg.stop));
        }
        let by_tcp = route.tcp.is_some();
        if let Some(out) = route.tcp {
            // A full queue drops the packet, as a full network would.
            let _ = out.try_send(transmit.contents.to_vec());
        }
        if !route.udp || self.blocked() {
            return Ok(());
        }
        match self.hints.send(&self.udp, destination, transmit.contents) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && !by_tcp => Err(error),
            Err(_) => Ok(()),
        }
    }

    /// The next packet, from a leg or by UDP, recording the way it came; a UDP datagram that is not
    /// QUIC's is dropped.
    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let (Some(buf), Some(slot)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        while let Some((from, packet)) = self.next_arrival(cx) {
            if let Some(room) = buf.get_mut(..packet.len()) {
                room.copy_from_slice(&packet);
                self.arrived_from(from, Via::Tcp);
                *slot = RecvMeta { addr: from, len: packet.len(), stride: packet.len(), ecn: None, dst_ip: None };
                return Poll::Ready(Ok(1));
            }
        }
        loop {
            let mut read = ReadBuf::new(buf);
            let from = match self.udp.poll_recv_from(cx, &mut read) {
                Poll::Ready(Ok(from)) => from,
                Poll::Ready(Err(error)) if passing(&error) => continue,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            let len = read.filled().len();
            let quic = read.filled().first().is_some_and(|first| first & FIXED_BIT != 0);
            if !quic || self.blocked() {
                continue;
            }
            if let Some(echo) = self.arrived_from(from, Via::Udp) {
                // The peer tries UDP: it hears back by UDP now, whether or not QUIC has anything to
                // answer; lost, as UDP may lose it, the next try asks again.
                let _ = self.hints.send(&self.udp, from, &echo);
            }
            *slot = RecvMeta { addr: from, len, stride: len, ecn: None, dst_ip: None };
            return Poll::Ready(Ok(1));
        }
    }

    /// The bound address.
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

/// Waits, for any number of connections at once, until the UDP socket can be written.
struct Poller {
    socket: Arc<UdpSocket>,
    wait: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl fmt::Debug for Poller {
    /// A fixed text.
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a poller of the endpoint's UDP socket")
    }
}

impl UdpPoller for Poller {
    /// Ready once the socket can be written; a new wait after each.
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.wait.is_none() {
            let socket = this.socket.clone();
            this.wait = Some(Box::pin(async move { socket.writable().await }));
        }
        let ready = this.wait.as_mut().map_or(Poll::Ready(Ok(())), |wait| wait.as_mut().poll(cx));
        if ready.is_ready() {
            this.wait = None;
        }
        ready
    }
}
