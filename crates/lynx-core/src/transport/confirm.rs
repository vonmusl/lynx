//! # Opening a connection — prove, agree a version, only then the data (spec 004, FR-004, FR-005,
//! FR-007, FR-008).
//!
//! **Prove.** QUIC's handshake is TLS 1.3 with lynx's profile; once it has ended, each end checks the
//! other: the application protocol named, the chain the peer proved — now that it has shown it holds
//! its key —, judged by the lists (whitelist and blacklist), and the application's own check. A peer
//! refused here has its connection closed with the endpoint's code for a refusal, before any stream.
//!
//! **Agree.** On an internal stream the dialing end opens, the version is negotiated by messages that
//! never change: the dialing end's **offer** is the byte `0x05`, a count from 1 to 16 and each version
//! in 2 bytes, network order, newest first; the accepting end answers with its **choice** — the byte
//! `0x06` and the first version of its own list the offer holds — or with its **refusal** — the byte
//! `0x15`, a count and the versions it speaks — and the connection closes. Any other message closes the
//! connection too. The internal stream stays open for the connection's life.
//!
//! **Then the data**: only now does the dial or the accept give the connection.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use quinn::crypto::rustls::HandshakeData;
use quinn::{ConnectionError, ReadExactError, RecvStream, SendStream, VarInt};
use rustls::pki_types::CertificateDer;

use super::{At, Error, Garbled, Judged, Peer, Refusal, GARBLED, NO_VERSION, REFUSED, VERSIONS};
use crate::cert::Certificate;
use crate::lists::{Lists, OnVerdict, Watched};
use crate::tls::Asked;

/// The first byte of an offer: ASCII's enquiry.
const OFFER: u8 = 0x05;

/// The first byte of a choice: ASCII's acknowledge.
const CHOICE: u8 = 0x06;

/// The first byte of a refusal: ASCII's negative acknowledge.
const REFUSAL: u8 = 0x15;

/// How long an accepting end that refused for want of a version waits for the dialing end to read the
/// refusal and close, before it closes itself.
const GRACE: Duration = Duration::from_secs(2);

/// The TLS alerts that say a certificate was refused (RFC 8446 §6.2).
const CERTIFICATE_ALERTS: [u8; 6] = [43, 44, 45, 46, 48, 116];

/// The TLS alert a dialing end ends the handshake with when the accepting end's key does not give the
/// identifier it asked for: `bad_certificate`, the alert of a certificate that is not for the name
/// asked.
const WRONG_PEER_ALERT: u8 = 42;

/// The TLS alert that says no application protocol was in common (RFC 7301 §3.2).
const PROTOCOL_ALERT: u8 = 120;

/// The application's own check of a proven peer, run after the handshake and before the negotiation.
pub type Check = Arc<dyn Fn(&Peer) -> Result<(), String> + Send + Sync>;

/// What one end admits a peer by: its lists, its application protocol, its check.
#[derive(Clone)]
pub(crate) struct Admission {
    /// The lists.
    pub(crate) lists: Lists,
    /// The application protocol both ends must name.
    pub(crate) alpn: Vec<u8>,
    /// The application's check, if any.
    pub(crate) check: Option<Check>,
}

/// A connection that has opened: the QUIC connection, the peer it proved, the version agreed, the
/// internal stream of the negotiation, and its standing under the lists.
pub(super) struct Opened {
    /// The QUIC connection.
    pub(super) quic: quinn::Connection,
    /// The proven peer.
    pub(super) peer: Peer,
    /// The version agreed.
    pub(super) version: u16,
    /// The internal stream, held open.
    pub(super) internal: (SendStream, RecvStream),
    /// The hold that keeps the connection judged at every change of the lists.
    pub(super) watched: Watched,
    /// What the lists said of it since it opened.
    pub(super) judged: Arc<Judged>,
}

/// Why a read of the internal stream did not give its bytes: the stream ended first, or the
/// connection did.
enum Short {
    /// The stream ended.
    Ended,
    /// The connection was lost.
    Lost(ConnectionError),
}

/// `code`, one of the endpoint's own closing codes, as QUIC takes it.
fn own(code: u64) -> VarInt {
    VarInt::from_u64(code).unwrap_or(VarInt::MAX)
}

/// The TLS alert a QUIC connection error carries, and whether the peer sent it.
fn alert(error: &ConnectionError) -> (Option<u8>, bool) {
    let crypto = |code: u64| code.checked_sub(0x100).and_then(|alert| u8::try_from(alert).ok());
    match error {
        ConnectionError::TransportError(error) => (crypto(u64::from(error.code)), false),
        ConnectionError::ConnectionClosed(close) => (crypto(u64::from(close.error_code)), true),
        ConnectionError::ApplicationClosed(_) => (None, true),
        _ => (None, false),
    }
}

/// The error of a handshake at `at` that QUIC ended with `error`, with what refused it when an alert
/// says.
fn handshake_failed(at: &At, error: ConnectionError) -> Error {
    let (alert, by_peer) = alert(&error);
    let refusal = alert.and_then(|alert| match alert {
        PROTOCOL_ALERT => Some(Refusal::Protocol),
        WRONG_PEER_ALERT => Some(Refusal::WrongPeer),
        alert if CERTIFICATE_ALERTS.contains(&alert) => Some(Refusal::Certificate),
        _ => None,
    });
    Error::Handshake { at: *at, refusal, by_peer, reason: error.to_string() }
}

/// The error of a connection at `at` lost during the negotiation: a refusal of the handshake when an
/// alert says so, and otherwise the peer's refusal with the cause.
fn lost(at: &At, error: ConnectionError) -> Error {
    match (&error, alert(&error)) {
        (ConnectionError::ConnectionClosed(_), (Some(_), true)) => handshake_failed(at, error),
        _ => Error::RefusedBy { at: *at, reason: Some(error.to_string()) },
    }
}

/// That the peer named the application protocol `alpn`, or the refusal of a peer that named another or
/// none (FR-005).
fn named(at: &At, alpn: &[u8], quic: &quinn::Connection) -> Result<(), Error> {
    let protocol = quic.handshake_data().and_then(|data| data.downcast::<HandshakeData>().ok()).and_then(|data| data.protocol);
    match protocol {
        Some(named) if named == alpn => Ok(()),
        named => Err(Error::Protocol {
            at: *at,
            expected: String::from_utf8_lossy(alpn).into_owned(),
            named: named.map(|named| String::from_utf8_lossy(&named).into_owned()),
        }),
    }
}

/// The chain the handshake proved, as lynx reads it.
fn proven_chain(at: &At, quic: &quinn::Connection) -> Result<Vec<Certificate>, Error> {
    let chain = quic.peer_identity().and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok()).ok_or(Error::Unproven { at: *at })?;
    chain.iter().map(|der| Certificate::from_der(der.as_ref())).collect::<Result<_, _>>().map_err(|_| Error::Unproven { at: *at })
}

/// The peer `quic`'s handshake proved, admitted by `admission`'s lists, watched under them from now on —
/// every verdict going to `on` —, once the application's check has passed it: run here, after the
/// handshake, never on a certificate whose key no one has shown to hold (FR-004).
fn admitted(at: &At, admission: &Admission, quic: &quinn::Connection, on: OnVerdict) -> Result<(Peer, Watched), Error> {
    named(at, &admission.alpn, quic)?;
    let chain = proven_chain(at, quic)?;
    let (watched, group) = admission.lists.watch(chain.clone(), on).map_err(|refused| Error::Barred { at: *at, refused })?;
    let peer = Peer::new(chain, group);
    if let Some(check) = &admission.check {
        check(&peer).map_err(|reason| Error::Rejected { at: *at, reason })?;
    }
    Ok((peer, watched))
}

/// The peer `quic`'s handshake proved and admitted, with the hold that keeps it judged at every change
/// of the lists and what the lists said of it since; a refused peer has its connection closed with the
/// endpoint's code for a refusal.
fn authenticated(at: &At, admission: &Admission, quic: &quinn::Connection) -> Result<(Peer, Watched, Arc<Judged>), Error> {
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
    let (peer, watched) = admitted(at, admission, quic, on).inspect_err(|_| quic.close(own(REFUSED), &[]))?;
    let judged = Arc::new(Judged::new(peer.group(), quic.clone()));
    *placed = Some(Arc::clone(&judged));
    Ok((peer, watched, judged))
}

/// Fills `buf` from `recv`.
async fn read(recv: &mut RecvStream, buf: &mut [u8]) -> Result<(), Short> {
    recv.read_exact(buf).await.map_err(|error| match error {
        ReadExactError::FinishedEarly(_) => Short::Ended,
        ReadExactError::ReadError(quinn::ReadError::ConnectionLost(error)) => Short::Lost(error),
        ReadExactError::ReadError(_) => Short::Ended,
    })
}

/// The bytes of an offer, or of a refusal when `first` is the refusal's byte: `first`, the count, then
/// each version in 2 bytes, network order.
fn listing(first: u8, versions: &[u16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + 2 * versions.len());
    bytes.push(first);
    bytes.push(u8::try_from(versions.len()).unwrap_or(u8::MAX));
    for version in versions {
        bytes.extend_from_slice(&version.to_be_bytes());
    }
    bytes
}

/// A count of versions and the versions after it, read from `recv`.
async fn versions(recv: &mut RecvStream) -> Result<Result<Vec<u16>, Garbled>, Short> {
    let mut count = [0u8; 1];
    read(recv, &mut count).await?;
    if count[0] == 0 || usize::from(count[0]) > VERSIONS {
        return Ok(Err(Garbled::Count { count: count[0] }));
    }
    let mut listed = vec![0u8; 2 * usize::from(count[0])];
    read(recv, &mut listed).await?;
    Ok(Ok(listed.chunks_exact(2).map(|pair| u16::from_be_bytes([pair[0], pair[1]])).collect()))
}

/// The error of a negotiation message at `at` that is not one, its connection closed.
fn garbled(at: &At, quic: &quinn::Connection, why: Garbled) -> Error {
    quic.close(own(GARBLED), &[]);
    Error::Negotiation { at: *at, why }
}

/// The error of a read of the internal stream at `at` that came short.
fn short(at: &At, quic: &quinn::Connection, short: Short) -> Error {
    match short {
        Short::Ended => garbled(at, quic, Garbled::Cut),
        Short::Lost(error) => lost(at, error),
    }
}

/// The error of a write of the internal stream at `at`.
fn written(at: &At, error: quinn::WriteError) -> Error {
    match error {
        quinn::WriteError::ConnectionLost(error) => lost(at, error),
        other => Error::RefusedBy { at: *at, reason: Some(other.to_string()) },
    }
}

/// The dialing end's side of the negotiation: the offer of `ours`, then the accepting end's answer read
/// and judged.
async fn offer(at: &At, quic: &quinn::Connection, ours: &[u16], offered: &[u8]) -> Result<(u16, SendStream, RecvStream), Error> {
    let (mut send, mut recv) = quic.open_bi().await.map_err(|error| lost(at, error))?;
    send.write_all(offered).await.map_err(|error| written(at, error))?;
    let mut first = [0u8; 1];
    read(&mut recv, &mut first).await.map_err(|error| short(at, quic, error))?;
    match first[0] {
        CHOICE => {
            let mut chosen = [0u8; 2];
            read(&mut recv, &mut chosen).await.map_err(|error| short(at, quic, error))?;
            let version = u16::from_be_bytes(chosen);
            if ours.contains(&version) { Ok((version, send, recv)) } else { Err(garbled(at, quic, Garbled::Unoffered { version })) }
        }
        REFUSAL => match versions(&mut recv).await.map_err(|error| short(at, quic, error))? {
            Ok(theirs) => {
                quic.close(own(NO_VERSION), &[]);
                Err(Error::Versions { at: *at, ours: ours.to_vec(), theirs })
            }
            Err(why) => Err(garbled(at, quic, why)),
        },
        byte => Err(garbled(at, quic, Garbled::Answer { byte })),
    }
}

/// The bytes a dialing end that speaks `versions` offers.
pub(super) fn offered(versions: &[u16]) -> Vec<u8> {
    listing(OFFER, versions)
}

/// Opens a dialed connection: the handshake `connecting` runs, the accepting end's checks, the offer of
/// `ours` as the bytes `offered` say, and the accepting end's answer.
pub(super) async fn dialed(at: &At, admission: &Admission, asked: Option<&Asked>, ours: &[u16], offered: &[u8], connecting: quinn::Connecting) -> Result<Opened, Error> {
    // A key that does not give the identifier asked for ended the handshake inside it; the verifier left
    // which key answered.
    let quic = connecting.await.map_err(|error| match asked.and_then(|asked| asked.mismatch().map(|presented| (asked.id, presented))) {
        Some((asked, presented)) => Error::WrongPeer { at: *at, asked, presented },
        None => handshake_failed(at, error),
    })?;
    let (peer, watched, judged) = authenticated(at, admission, &quic)?;
    let (version, send, recv) = offer(at, &quic, ours, offered).await?;
    Ok(Opened { quic, peer, version, internal: (send, recv), watched, judged })
}

/// The accepting end's side of the negotiation: the offer read, then the choice of the newest version
/// of `ours` it holds, or the refusal and the close.
async fn answer(at: &At, quic: &quinn::Connection, ours: &[u16]) -> Result<(u16, SendStream, RecvStream), Error> {
    let (mut send, mut recv) = quic.accept_bi().await.map_err(|error| lost(at, error))?;
    let mut first = [0u8; 1];
    read(&mut recv, &mut first).await.map_err(|error| short(at, quic, error))?;
    if first[0] != OFFER {
        return Err(garbled(at, quic, Garbled::Opening { byte: first[0] }));
    }
    let theirs = match versions(&mut recv).await.map_err(|error| short(at, quic, error))? {
        Ok(theirs) => theirs,
        Err(why) => return Err(garbled(at, quic, why)),
    };
    if let Some(&version) = ours.iter().find(|version| theirs.contains(version)) {
        let [high, low] = version.to_be_bytes();
        send.write_all(&[CHOICE, high, low]).await.map_err(|error| written(at, error))?;
        return Ok((version, send, recv));
    }
    send.write_all(&listing(REFUSAL, ours)).await.map_err(|error| written(at, error))?;
    let _ = send.finish();
    let _ = tokio::time::timeout(GRACE, quic.closed()).await;
    quic.close(own(NO_VERSION), &[]);
    Err(Error::Versions { at: *at, ours: ours.to_vec(), theirs })
}

/// Opens an accepted connection: the handshake of `incoming` under `server`, the dialing end's checks,
/// its offer read and answered from `ours`.
pub(super) async fn accepted(at: &At, admission: &Admission, ours: &[u16], incoming: quinn::Incoming, server: Arc<quinn::ServerConfig>) -> Result<Opened, Error> {
    let connecting = incoming.accept_with(server).map_err(|error| handshake_failed(at, error))?;
    let quic = connecting.await.map_err(|error| handshake_failed(at, error))?;
    let (peer, watched, judged) = authenticated(at, admission, &quic)?;
    let (version, send, recv) = answer(at, &quic, ours).await?;
    Ok(Opened { quic, peer, version, internal: (send, recv), watched, judged })
}

