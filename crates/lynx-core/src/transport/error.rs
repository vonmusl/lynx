//! # How the transport fails (spec 004, FR-024).
//!
//! Every failure is a variant of [`Error`]: what was being done — binding, dialing, accepting, the
//! handshake, the checks, the negotiation, a stream, a datagram —, where (the endpoint's address, or
//! the connection's [`At`]), the limit or value involved, and the cause. A cause the QUIC or TLS
//! machinery gave is carried as its text, so no type of those crates appears in lynx's API.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use crate::identity::NodeId;
use crate::lists::Refused;
use crate::tls::Side;

/// Which connection an error is about: this end's address, the other end's, and the end this side is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct At {
    /// The address the endpoint is bound to.
    pub local: SocketAddr,
    /// The address and port the other end speaks from.
    pub remote: SocketAddr,
    /// The end this side is.
    pub side: Side,
}

impl fmt::Display for At {
    /// The connection in words.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.side {
            Side::Dialing => write!(f, "the connection from {} to {}", self.local, self.remote),
            Side::Accepting => write!(f, "the connection from {} accepted on {}", self.remote, self.local),
        }
    }
}

/// Why a message of the version negotiation is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Garbled {
    /// An offer that does not begin with the byte of an offer.
    #[error("the offer begins with the byte {byte:#04x}, which is not an offer's")]
    Opening {
        /// The byte read.
        byte: u8,
    },
    /// A count of versions outside what an offer or a refusal carries.
    #[error("it names {count} versions, and it carries from 1 to 16")]
    Count {
        /// The count read.
        count: u8,
    },
    /// An offer or an answer cut short.
    #[error("it ended before it was whole")]
    Cut,
    /// An answer that is neither a choice nor a refusal.
    #[error("the answer begins with the byte {byte:#04x}, which is neither a choice nor a refusal")]
    Answer {
        /// The byte read.
        byte: u8,
    },
    /// A choice of a version this end did not offer.
    #[error("the answer chose the version {version}, which was not offered")]
    Unoffered {
        /// The version chosen.
        version: u16,
    },
}

/// Why this end refused the other, or the other refused this one: what an application counts refusals
/// by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The peer's chain fits no group, or is not there.
    Certificate,
    /// The peer does not speak the application protocol.
    Protocol,
    /// The lists do not admit the proven peer.
    Barred,
    /// The application's own check refused the peer.
    Check,
    /// The dialing end asked for another node.
    WrongPeer,
}

/// What a stream was doing when it failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Opening it.
    Open,
    /// Accepting it.
    Accept,
    /// Sending on it.
    Send,
    /// Receiving on it.
    Receive,
    /// Finishing it.
    Finish,
}

impl fmt::Display for Op {
    /// The operation in words.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Op::Open => "opening a stream",
            Op::Accept => "accepting a stream",
            Op::Send => "sending on a stream",
            Op::Receive => "receiving on a stream",
            Op::Finish => "finishing a stream",
        })
    }
}

/// What went wrong in the transport.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The options cannot be used.
    #[error("binding the endpoint failed: {0}")]
    Options(#[from] crate::config::Error),
    /// The address is taken, by UDP or by TCP.
    #[error("binding the endpoint to {address} by {} failed: {source}", if *.tcp { "TCP" } else { "UDP" })]
    Bind {
        /// The address asked for.
        address: SocketAddr,
        /// Whether TCP failed (UDP otherwise).
        tcp: bool,
        /// The system's reason.
        source: io::Error,
    },
    /// The TLS or QUIC configuration could not be made.
    #[error("setting up the endpoint on {address} failed: {reason}")]
    Setup {
        /// The endpoint's address.
        address: SocketAddr,
        /// Why.
        reason: String,
    },
    /// QUIC could not start on the endpoint's sockets.
    #[error("starting QUIC on {address} failed: {source}")]
    Start {
        /// The endpoint's address.
        address: SocketAddr,
        /// The reason.
        source: io::Error,
    },
    /// The endpoint is closed.
    #[error("the endpoint on {address} is closed")]
    Closed {
        /// The endpoint's address.
        address: SocketAddr,
    },
    /// The dial could not start.
    #[error("dialing {at} failed: {reason}")]
    Dial {
        /// The connection.
        at: At,
        /// Why.
        reason: String,
    },
    /// The endpoint holds as many connections as it may.
    #[error("{at} is refused: the endpoint holds its {limit} connections already")]
    Full {
        /// The connection.
        at: At,
        /// The ceiling.
        limit: usize,
    },
    /// The handshake, the checks and the negotiation did not end in time.
    #[error("opening {at} did not end within {limit:?}")]
    Timeout {
        /// The connection.
        at: At,
        /// The deadline.
        limit: Duration,
    },
    /// The handshake failed.
    #[error("the handshake of {at} failed{}: {reason}", match (.refusal, .by_peer) { (Some(_), true) => " (refused by the peer)", (Some(_), false) => " (refused here)", _ => "" })]
    Handshake {
        /// The connection.
        at: At,
        /// What refused it, when an alert says.
        refusal: Option<Refusal>,
        /// Whether the peer sent the alert.
        by_peer: bool,
        /// The reason.
        reason: String,
    },
    /// The dialing end asked for one node and another answered.
    #[error("{at} reached node {presented}, not node {asked} as asked")]
    WrongPeer {
        /// The connection.
        at: At,
        /// The node asked for.
        asked: NodeId,
        /// The node the key gave.
        presented: NodeId,
    },
    /// The peer named another application protocol, or none.
    #[error("{at} is refused: the peer names {}, and {expected} is required", .named.as_deref().unwrap_or("no protocol"))]
    Protocol {
        /// The connection.
        at: At,
        /// The protocol required.
        expected: String,
        /// The protocol the peer named.
        named: Option<String>,
    },
    /// The handshake ended without a proven chain.
    #[error("{at} is refused: the peer proved no chain")]
    Unproven {
        /// The connection.
        at: At,
    },
    /// The lists do not admit the proven peer.
    #[error("{at} is refused: {refused}")]
    Barred {
        /// The connection.
        at: At,
        /// Why.
        refused: Refused,
    },
    /// The application's check refused the peer.
    #[error("{at} is refused by the application's check: {reason}")]
    Rejected {
        /// The connection.
        at: At,
        /// The check's reason.
        reason: String,
    },
    /// The peer refused this end after the handshake.
    #[error("{at} was refused by the peer{}", .reason.as_deref().map(|reason| format!(": {reason}")).unwrap_or_default())]
    RefusedBy {
        /// The connection.
        at: At,
        /// The cause, when known.
        reason: Option<String>,
    },
    /// The two ends speak no version in common.
    #[error("{at} has no version in common: this end speaks {ours:?}, the peer {theirs:?}")]
    Versions {
        /// The connection.
        at: At,
        /// This end's versions.
        ours: Vec<u16>,
        /// The peer's versions.
        theirs: Vec<u16>,
    },
    /// A message of the negotiation was not one.
    #[error("the version negotiation of {at} failed: {why}")]
    Negotiation {
        /// The connection.
        at: At,
        /// Why.
        why: Garbled,
    },
    /// A stream failed.
    #[error("{op} of {at} failed: {reason}")]
    Stream {
        /// The connection.
        at: At,
        /// What the stream was doing.
        op: Op,
        /// Why.
        reason: String,
    },
    /// A message is longer than the ceiling.
    #[error("a message of {len} bytes on {at} is over the ceiling of {limit}")]
    TooLong {
        /// The connection.
        at: At,
        /// The message's length.
        len: usize,
        /// The ceiling.
        limit: usize,
    },
    /// A stream ended in the middle of a message.
    #[error("a stream of {at} ended in the middle of a message")]
    Cut {
        /// The connection.
        at: At,
    },
    /// A datagram is larger than the connection carries now.
    #[error("a datagram of {len} bytes on {at} is larger than the {max} bytes the path carries now")]
    DatagramTooLarge {
        /// The connection.
        at: At,
        /// The datagram's length.
        len: usize,
        /// The largest the connection carries now.
        max: usize,
    },
    /// A datagram could not be sent or received.
    #[error("a datagram on {at} failed: {reason}")]
    Datagram {
        /// The connection.
        at: At,
        /// Why.
        reason: String,
    },
    /// The generator failed.
    #[error("setting up the endpoint failed: {0}")]
    Random(#[from] crate::random::RandomError),
}

impl Error {
    /// What refused the connection, when a refusal ended it.
    pub fn refusal(&self) -> Option<Refusal> {
        match self {
            Error::Handshake { refusal, .. } => *refusal,
            Error::WrongPeer { .. } => Some(Refusal::WrongPeer),
            Error::Protocol { .. } => Some(Refusal::Protocol),
            Error::Unproven { .. } => Some(Refusal::Certificate),
            Error::Barred { .. } => Some(Refusal::Barred),
            Error::Rejected { .. } => Some(Refusal::Check),
            _ => None,
        }
    }
}
