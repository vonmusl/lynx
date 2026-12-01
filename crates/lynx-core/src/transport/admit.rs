//! # Opening a connection — proven, then admitted, only then the data (spec 004, FR-004, FR-005,
//! FR-007).
//!
//! **Proven.** The transport's handshake is TLS 1.3 with raw public keys: each end proves its Ed25519
//! key, the dialing end gets exactly the key it dialed or no connection, and the two agree a version of
//! the application protocol in the ALPN — `name/version`, the dialing end's newest first — or fail.
//!
//! **Admitted.** Right after the handshake, before any application data, each end sends its chain on
//! the connection's first stream, which the dialing end opens: one admission message — the byte `0x01`,
//! a count of 0 to 4 links and the links, leaf first, 128 bytes each (`crate::chain`) — then the end of
//! its half. Each end reads the other's, bounded by the message ceiling, and
//! admits the peer only when the chain's leaf carries the key the handshake proved, the lists admit the
//! chain, and the application's own check passes; then it sends its **verdict** — the byte `0x02`,
//! admitted — and ends its half, and waits for the peer's. A refusing end sends no verdict: it closes the
//! connection with the refusal's code. So neither application learns of a connection until both ends
//! have admitted each other.
//!
//! **Then the data**: only now does the dial or the accept give the connection.

use std::sync::{Arc, Mutex, PoisonError};

use iroh::endpoint::{ConnectingError, Connection as Quic, ConnectionError, ReadError, ReadExactError, RecvStream, SendStream, VarInt, WriteError};

use super::{At, Error, Garbled, Judged, Peer, Refusal, Side};
use crate::chain::{Chain, Link, LINK, MAX_CHAIN};
use crate::identity::{Prefix, PublicKey};
use crate::lists::{Lists, OnVerdict, Watched};

/// The first byte of an admission message.
const ADMISSION: u8 = 0x01;

/// The verdict an end sends once it has admitted the other.
const ADMITTED: u8 = 0x02;


/// The TLS alert a dialing end ends the handshake with when the accepting end proves another key than
/// the one dialed: the transport's verifier calls it an unknown issuer.
const UNKNOWN_CA_ALERT: u8 = 48;

/// The TLS alert that says no application protocol was in common (RFC 7301 §3.2).
const PROTOCOL_ALERT: u8 = 120;

/// The application's own check of a proven peer, run after the lists admitted it: `Err` refuses it with
/// the application's code.
pub type Check = Arc<dyn Fn(&Peer) -> Result<(), u32> + Send + Sync>;

/// What one end admits a peer by, and what it presents.
#[derive(Clone)]
pub(crate) struct Admission {
    /// The lists.
    pub(crate) lists: Lists,
    /// The application protocol's name.
    pub(crate) alpn: Vec<u8>,
    /// The versions this end speaks, newest first.
    pub(crate) versions: Vec<u16>,
    /// The application's check, if any.
    pub(crate) check: Option<Check>,
    /// This end's admission message.
    pub(crate) own: Arc<[u8]>,
    /// The octet the endpoint names its peers' addresses and subnets under.
    pub(crate) prefix: Prefix,
}

/// A connection that has opened: the transport's connection, the peer it proved, the version agreed,
/// and its standing under the lists.
pub(super) struct Opened {
    /// The transport's connection.
    pub(super) quic: Quic,
    /// The proven, admitted peer.
    pub(super) peer: Peer,
    /// The version agreed.
    pub(super) version: u16,
    /// The hold that keeps the connection judged at every change of the lists.
    pub(super) watched: Watched,
    /// What the lists said of it since it opened.
    pub(super) judged: Arc<Judged>,
}

/// The ALPN of `version` of the application protocol `name`: `name/version`.
pub(super) fn alpn(name: &[u8], version: u16) -> Vec<u8> {
    let mut alpn = name.to_vec();
    alpn.push(b'/');
    alpn.extend_from_slice(version.to_string().as_bytes());
    alpn
}

/// The version an ALPN names, when it is `name/version` with a version of `ours`.
fn version_of(name: &[u8], alpn: &[u8], ours: &[u16]) -> Option<u16> {
    let rest = alpn.strip_prefix(name)?.strip_prefix(b"/")?;
    let version = std::str::from_utf8(rest).ok()?.parse::<u16>().ok()?;
    ours.contains(&version).then_some(version)
}

/// The admission message of `chain`.
pub(crate) fn message(chain: &Chain) -> Vec<u8> {
    let mut bytes = vec![ADMISSION, u8::try_from(chain.links().len()).unwrap_or(u8::MAX)];
    for link in chain.links() {
        bytes.extend_from_slice(&link.to_bytes());
    }
    bytes
}

/// The chain an admission message holds, read whole and bounded.
fn chain_of(bytes: &[u8]) -> Result<Chain, Garbled> {
    let [kind, count, rest @ ..] = bytes else {
        return Err(Garbled::Cut);
    };
    if *kind != ADMISSION {
        return Err(Garbled::Kind { byte: *kind });
    }
    if usize::from(*count) > MAX_CHAIN {
        return Err(Garbled::Count { count: *count });
    }
    if rest.len() != usize::from(*count) * LINK {
        return Err(Garbled::Cut);
    }
    let links = rest.chunks_exact(LINK).enumerate().map(|(place, bytes)| Link::from_slice(bytes).map_err(|_| Garbled::Link { place })).collect::<Result<Vec<_>, _>>()?;
    Chain::new(links).map_err(|_| Garbled::Unlinked)
}

/// Closes `quic` with the code of `refusal`.
fn close(quic: &Quic, refusal: Refusal) {
    if let Some(code) = refusal.code() {
        quic.close(VarInt::from_u64(code).unwrap_or(VarInt::MAX), &[]);
    }
}

/// The TLS alert a connection error carries, and whether the peer sent it.
fn alert(error: &ConnectionError) -> (Option<u8>, bool) {
    let crypto = |code: u64| code.checked_sub(0x100).and_then(|alert| u8::try_from(alert).ok());
    match error {
        ConnectionError::TransportError(error) => (crypto(u64::from(error.code)), false),
        ConnectionError::ConnectionClosed(close) => (crypto(u64::from(close.error_code)), true),
        _ => (None, false),
    }
}

/// The error of a connection of `at` lost while opening: the peer's refusal when its close code says
/// one, a failed handshake when an alert says so, and otherwise the cause.
fn lost(at: &At, error: ConnectionError, alerted: Option<bool>) -> Error {
    match (&error, alerted) {
        (ConnectionError::ApplicationClosed(close), _) => {
            Error::RefusedBy { at: *at, refusal: Refusal::of_code(close.error_code.into_inner()), reason: error.to_string() }
        }
        (_, Some(by_peer)) => Error::Handshake { at: *at, refusal: None, by_peer, reason: error.to_string() },
        _ => Error::RefusedBy { at: *at, refusal: None, reason: error.to_string() },
    }
}

/// The error of the handshake of `at` the transport ended with `error`: the dialed key not proven, no
/// version in common, or the cause.
pub(super) fn handshake_failed(at: &At, error: ConnectingError, ours: &[u16]) -> Error {
    let ConnectingError::ConnectionError { source, .. } = &error else {
        return Error::Handshake { at: *at, refusal: None, by_peer: false, reason: error.to_string() };
    };
    match (alert(source), at.side, at.peer) {
        ((Some(PROTOCOL_ALERT), _), _, _) => Error::Versions { at: *at, ours: ours.to_vec() },
        ((Some(UNKNOWN_CA_ALERT), false), Side::Dialing, Some(asked)) => Error::WrongPeer { at: *at, asked },
        ((alert, by_peer), _, _) => lost(at, source.clone(), alert.is_some().then_some(by_peer)),
    }
}


/// The error of a read of the admission stream at `at` that came short: the stream ended, or the
/// connection was lost — the peer's refusal when its close code says one.
fn short(at: &At, quic: &Quic, error: ReadExactError) -> Error {
    match error {
        ReadExactError::ReadError(ReadError::ConnectionLost(error)) => lost(at, error, None),
        ReadExactError::FinishedEarly(_) => {
            close(quic, Refusal::Garbled);
            Error::Garbled { at: *at, why: Garbled::Cut }
        }
        other => Error::RefusedBy { at: *at, refusal: None, reason: other.to_string() },
    }
}

/// The error of a write of the admission stream at `at`: the peer's refusal when the connection was
/// lost to its close code.
fn written(at: &At, error: WriteError) -> Error {
    match error {
        WriteError::ConnectionLost(error) => lost(at, error, None),
        other => Error::RefusedBy { at: *at, refusal: None, reason: other.to_string() },
    }
}

/// The admission messages exchanged on the first stream: this end's sent, the peer's read whole — its
/// two first bytes, then as many links as they announce, never more than four.
async fn exchange(at: &At, admission: &Admission, quic: &Quic) -> Result<(SendStream, RecvStream, Vec<u8>), Error> {
    let streams = match at.side {
        Side::Dialing => quic.open_bi().await,
        Side::Accepting => quic.accept_bi().await,
    };
    let (mut send, mut recv) = streams.map_err(|error| lost(at, error, None))?;
    send.write_all(&admission.own).await.map_err(|error| written(at, error))?;
    let mut bytes = vec![0u8; 2];
    recv.read_exact(&mut bytes).await.map_err(|error| short(at, quic, error))?;
    let count = usize::from(bytes[1]);
    if bytes[0] != ADMISSION || count > MAX_CHAIN {
        return Ok((send, recv, bytes));
    }
    bytes.resize(2 + count * LINK, 0);
    recv.read_exact(&mut bytes[2..]).await.map_err(|error| short(at, quic, error))?;
    Ok((send, recv, bytes))
}

/// This end's verdict sent, then the peer's read: the byte of an admission and the end of its half; the
/// peer's refusal when it closed the connection instead.
async fn verdicts(at: &At, quic: &Quic, send: &mut SendStream, recv: &mut RecvStream) -> Result<(), Error> {
    send.write_all(&[ADMITTED]).await.map_err(|error| written(at, error))?;
    let _ = send.finish();
    let mut verdict = [0u8; 1];
    recv.read_exact(&mut verdict).await.map_err(|error| short(at, quic, error))?;
    if verdict[0] != ADMITTED {
        close(quic, Refusal::Garbled);
        return Err(Error::Garbled { at: *at, why: Garbled::Kind { byte: verdict[0] } });
    }
    Ok(())
}

/// The peer that presented `chain`, on `quic` whose handshake proved `proven`, admitted by `admission` —
/// its leaf, when it has one, the proven key, the lists fitting it, the application's check passing it —
/// and watched by the lists from now on, every verdict going to `on`; a refused peer has its connection
/// closed with the refusal's code.
fn admitted(at: &At, admission: &Admission, quic: &Quic, chain: Chain, proven: PublicKey, on: OnVerdict) -> Result<(Peer, Watched), Error> {
    if let Some(leaf) = chain.leaf()
        && leaf != proven
    {
        close(quic, Refusal::LeafNotProven);
        return Err(Error::LeafNotProven { at: *at, leaf: leaf.id(), proven: proven.id() });
    }
    let (watched, group) = admission.lists.watch(proven, chain.clone(), on).map_err(|refused| {
        close(quic, Refusal::of_refused(&refused));
        Error::Barred { at: *at, refused }
    })?;
    let peer = Peer::new(proven, chain, group, admission.prefix);
    if let Some(check) = &admission.check {
        check(&peer).map_err(|code| {
            close(quic, Refusal::Check);
            Error::Rejected { at: *at, code }
        })?;
    }
    Ok((peer, watched))
}

/// The peer that presented `chain` on `quic`, admitted ([`admitted`]) and watched by the lists from now
/// on, with what the lists say of it since.
fn watched(at: &At, admission: &Admission, quic: &Quic, chain: Chain, proven: PublicKey) -> Result<(Peer, Watched, Arc<Judged>), Error> {
    let slot: Arc<Mutex<Option<Arc<Judged>>>> = Arc::new(Mutex::new(None));
    let heard = Arc::clone(&slot);
    // A verdict cannot come before the judged state is in place: the lists judge the connection only
    // once it is watched, and a verdict waits for the lock held here until it is put in.
    let on: OnVerdict = Box::new(move |verdict| {
        if let Some(judged) = heard.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            judged.hear(verdict);
        }
    });
    let mut placed = slot.lock().unwrap_or_else(PoisonError::into_inner);
    let (peer, watched) = admitted(at, admission, quic, chain, proven, on)?;
    let judged = Arc::new(Judged::new(peer.group(), quic.clone()));
    *placed = Some(Arc::clone(&judged));
    Ok((peer, watched, judged))
}

/// Opens the connection `quic`, whose handshake has ended: the version its ALPN names, the admission
/// messages exchanged, the peer admitted and watched under the lists.
pub(super) async fn open(at: &mut At, admission: &Admission, quic: Quic) -> Result<Opened, Error> {
    let proven = PublicKey::from_bytes(*quic.remote_id().as_bytes());
    at.peer = Some(proven.id());
    let Some(version) = version_of(&admission.alpn, quic.alpn(), &admission.versions) else {
        quic.close(VarInt::from_u32(0), &[]);
        return Err(Error::Versions { at: *at, ours: admission.versions.clone() });
    };
    let (mut send, mut recv, bytes) = exchange(at, admission, &quic).await?;
    let chain = chain_of(&bytes).map_err(|why| {
        close(&quic, Refusal::Garbled);
        Error::Garbled { at: *at, why }
    })?;

    let (peer, watched, judged) = watched(at, admission, &quic, chain, proven)?;
    verdicts(at, &quic, &mut send, &mut recv).await?;
    Ok(Opened { quic, peer, version, watched, judged })
}

#[cfg(test)]
mod tests {
    use super::{alpn, chain_of, version_of, Garbled, ADMISSION, LINK};

    /// An ALPN names its version, and only one this end speaks counts.
    #[test]
    fn versions_from_the_alpn() {
        assert_eq!(alpn(b"lynx", 12), b"lynx/12".to_vec());
        assert_eq!(version_of(b"lynx", b"lynx/2", &[2, 1]), Some(2));
        assert_eq!(version_of(b"lynx", b"lynx/3", &[2, 1]), None);
        assert_eq!(version_of(b"lynx", b"other/2", &[2, 1]), None);
        assert_eq!(version_of(b"lynx", b"lynx2", &[2, 1]), None);
    }

    /// A message that is not one admission is refused, saying why.
    #[test]
    fn garbled_admissions() {
        assert_eq!(chain_of(&[]).err(), Some(Garbled::Cut));
        assert_eq!(chain_of(&[0x02, 1]).err(), Some(Garbled::Kind { byte: 0x02 }));
        assert!(chain_of(&[ADMISSION, 0]).is_ok_and(|chain| chain.links().is_empty()));
        assert_eq!(chain_of(&[ADMISSION, 5]).err(), Some(Garbled::Count { count: 5 }));
        assert_eq!(chain_of(&[ADMISSION, 1, 0, 0]).err(), Some(Garbled::Cut));
        let mut zeros = vec![ADMISSION, 1];
        zeros.extend_from_slice(&[0u8; LINK]);
        assert_eq!(chain_of(&zeros).err(), Some(Garbled::Link { place: 0 }));
    }
}
