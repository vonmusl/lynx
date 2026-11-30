//! The tests of the TLS profile: real TLS 1.3 handshakes over a pair of connected sockets, with the
//! credentials of the throwaway chains `scripts/certs.sh testset` makes.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use rustls::{ClientConnection, NamedGroup, ServerConnection, StreamOwned};

use super::*;
use crate::cert::tests::{certs_dir, load, one};
use crate::cert::ValidityCheck;
use crate::lists::{Blacklist, Group, GroupName, Whitelist};
use crate::random::{Random, RandomError};


/// The application protocol of the tests.
pub(crate) const ALPN: &[u8] = b"lynx-test";

/// A generator for the tests: the operating system's, counting what is drawn from it.
pub(crate) struct Counting(pub(crate) AtomicUsize);

impl Random for Counting {
    /// Fills from the operating system and counts.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        self.0.fetch_add(dest.len(), Ordering::SeqCst);
        crate::random::OsRandom.fill(dest)
    }
}

/// A fresh counting generator.
pub(crate) fn counting() -> Arc<Counting> {
    Arc::new(Counting(AtomicUsize::new(0)))
}

/// The credentials of the throwaway identity `name`: its chain and its key.
pub(crate) fn credentials(name: &str) -> Credentials {
    let key = std::fs::read_to_string(certs_dir().join(format!("{name}.key.pem"))).unwrap();
    Credentials::new(load(&format!("{name}.chain.pem")), IdentityKey::from_pkcs8_pem(&key).unwrap()).unwrap()
}

/// The lists of the tests: the nodes under the root, to depth 2, as group 0.
pub(crate) fn lists() -> Lists {
    Lists::new(Whitelist::new(vec![Group::new(one("root.pem"), 2, GroupName(0))]), Blacklist::default(), ValidityCheck::HostClock)
}

/// How each end of one handshake ended: the group it agreed on, or why it failed.
struct Ended {
    /// The dialing end.
    client: Result<Option<NamedGroup>, String>,
    /// The accepting end.
    server: Result<Option<NamedGroup>, String>,
}

/// Runs one handshake between `client` and `server`, over a socket pair, each end on a thread. The
/// server writes two bytes once its handshake is done and the client reads them, so each end has seen
/// the other accept it.
fn handshake(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> Ended {
    let (near, far) = UnixStream::pair().unwrap();
    for socket in [&near, &far] {
        socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        socket.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    }
    let served = thread::spawn(move || -> Result<Option<NamedGroup>, String> {
        let connection = ServerConnection::new(server).map_err(|error| error.to_string())?;
        let mut tls = StreamOwned::new(connection, far);
        tls.write_all(b"ok").and_then(|()| tls.flush()).map_err(|error| error.to_string())?;
        Ok(tls.conn.negotiated_key_exchange_group().map(|group| group.name()))
    });
    let client = (|| -> Result<Option<NamedGroup>, String> {
        let connection = ClientConnection::new(client, dial_name()).map_err(|error| error.to_string())?;
        let mut tls = StreamOwned::new(connection, near);
        let mut answer = [0u8; 2];
        tls.read_exact(&mut answer).map_err(|error| error.to_string())?;
        Ok(tls.conn.negotiated_key_exchange_group().map(|group| group.name()))
    })();
    Ended { client, server: served.join().unwrap() }
}

/// A dialing end of `name` on `provider`, asking for `asked`.
fn client(name: &str, provider: Arc<CryptoProvider>, asked: Option<NodeId>) -> Arc<ClientConfig> {
    client_config(provider, &credentials(name), &lists(), ALPN, asked.map(Asked::new)).unwrap()
}

/// An accepting end of `name` on `provider`.
fn server(name: &str, provider: Arc<CryptoProvider>) -> Arc<ServerConfig> {
    server_config(provider, &credentials(name), &lists(), ALPN).unwrap()
}

/// FR-002: two ends agree their keys in the hybrid group, under the default number, and say so.
#[test]
fn the_ends_agree_on_the_hybrid_group() {
    let random: SharedRandom = counting();
    let provider = provider(&random, DEFAULT_GROUP);
    let ended = handshake(client("node-a", provider.clone(), None), server("node-b", provider));
    assert_eq!(ended.client, Ok(Some(NamedGroup::Unknown(DEFAULT_GROUP))));
    assert_eq!(ended.server, Ok(Some(NamedGroup::Unknown(DEFAULT_GROUP))));
}

/// FR-002: the group number is the instance's; two ends of different numbers find none in common.
#[test]
fn the_group_number_is_configurable() {
    let random: SharedRandom = counting();
    let ended = handshake(client("node-a", provider(&random, 0xFE42), None), server("node-b", provider(&random, 0xFE42)));
    assert_eq!(ended.client, Ok(Some(NamedGroup::Unknown(0xFE42))));
    let ended = handshake(client("node-a", provider(&random, 0xFE42), None), server("node-b", provider(&random, DEFAULT_GROUP)));
    assert!(ended.client.is_err() && ended.server.is_err());
}

/// FR-002: a client offering only X25519 finds no group in common: refused on both sides.
#[test]
fn a_client_without_the_hybrid_is_refused() {
    let random: SharedRandom = counting();
    let x25519_only = Arc::new(CryptoProvider { kx_groups: vec![rustls::crypto::ring::kx_group::X25519], ..(*provider(&random, DEFAULT_GROUP)).clone() });
    let ended = handshake(client("node-a", x25519_only, None), server("node-b", provider(&random, DEFAULT_GROUP)));
    assert!(ended.client.is_err(), "the client connected: {:?}", ended.client);
    assert!(ended.server.is_err(), "the server connected: {:?}", ended.server);
}

/// FR-002: the provider offers one suite, ChaCha20-Poly1305, and one group, the hybrid.
#[test]
fn the_provider_is_narrowed() {
    let random: SharedRandom = counting();
    let provider = provider(&random, DEFAULT_GROUP);
    assert_eq!(provider.cipher_suites.len(), 1);
    assert_eq!(provider.cipher_suites[0].suite(), rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    assert_eq!(provider.kx_groups.len(), 1);
    assert_eq!(provider.signature_verification_algorithms.supported_schemes(), vec![SignatureScheme::ED25519]);
}

/// FR-006: no ticket, no early data, no session kept, no server name sent; FR-005: the protocol named.
#[test]
fn nothing_is_resumed_and_no_name_is_sent() {
    let random: SharedRandom = counting();
    let provider = provider(&random, DEFAULT_GROUP);
    let server = server("node-b", provider.clone());
    assert_eq!(server.send_tls13_tickets, 0);
    assert_eq!(server.max_early_data_size, 0);
    assert_eq!(server.alpn_protocols, vec![ALPN.to_vec()]);
    let client = client("node-a", provider, None);
    assert!(!client.enable_sni);
    assert!(!client.enable_early_data);
    assert_eq!(client.alpn_protocols, vec![ALPN.to_vec()]);
}

/// FR-007: a dialing end that asks for an identifier the accepting end's key does not give ends the
/// handshake; asking for the right one connects.
#[test]
fn the_identifier_asked_for_is_checked_in_the_handshake() {
    let random: SharedRandom = counting();
    let provider = provider(&random, DEFAULT_GROUP);
    let wanted = credentials("node-b").id();
    let ended = handshake(client("node-a", provider.clone(), Some(wanted)), server("node-b", provider.clone()));
    assert!(ended.client.is_ok(), "{:?}", ended.client);
    let other = credentials("node-c").id();
    let ended = handshake(client("node-a", provider.clone(), Some(other)), server("node-b", provider));
    assert!(ended.client.unwrap_err().contains("NotValidForName"));
}

/// FR-004: a peer whose chain fits no group is refused in the handshake.
#[test]
fn a_stranger_is_refused_in_the_handshake() {
    let random: SharedRandom = counting();
    let provider = provider(&random, DEFAULT_GROUP);
    let ended = handshake(client("stranger", provider.clone(), None), server("node-b", provider));
    assert!(ended.server.is_err() && ended.client.is_err());
}

/// FR-003: credentials whose key is not the one the chain certifies are refused.
#[test]
fn credentials_must_hold_their_certificates_key() {
    let key = std::fs::read_to_string(certs_dir().join("node-b.key.pem")).unwrap();
    let mismatched = Credentials::new(load("node-a.chain.pem"), IdentityKey::from_pkcs8_pem(&key).unwrap());
    assert!(matches!(mismatched, Err(Error::Credentials { .. })));
    assert!(matches!(Credentials::new(Vec::new(), IdentityKey::from_seed([1; 32])), Err(Error::Credentials { .. })));
}

/// 001 FR-001: the handshake draws its randoms from the instance's generator.
#[test]
fn the_handshake_draws_from_the_instances_generator() {
    let counted = counting();
    let random: SharedRandom = counted.clone();
    let provider = provider(&random, DEFAULT_GROUP);
    let ended = handshake(client("node-a", provider.clone(), None), server("node-b", provider));
    assert!(ended.client.is_ok());
    assert!(counted.0.load(Ordering::SeqCst) >= 4 * 32, "too few bytes drawn: {}", counted.0.load(Ordering::SeqCst));
}
