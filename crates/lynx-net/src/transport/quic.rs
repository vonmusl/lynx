//! # QUIC as lynx configures it (spec 004, FR-012, FR-018, FR-019, FR-022; AD-04).
//!
//! QUIC runs the TLS 1.3 handshake inside itself (RFC 9001), so the TLS profile of [`crate::tls`] is the
//! one QUIC's handshake takes, unchanged: every packet under a handshake key is ChaCha20-Poly1305, and
//! only the Initial and Retry packets are AES-128-GCM, under keys anyone derives from public values,
//! as QUIC fixes them (RFC 9001 §5.2, §5.8).
//!
//! Every random value of QUIC comes from the instance's generator: the seed of the endpoint's own
//! generator, the connection IDs — the first one a dialing end sends too —, and the keys of stateless
//! resets and tokens, kept under BLAKE3 and ChaCha20-Poly1305 rather than the library's HMAC and AES.
//! No address-validation token is issued and no Retry is sent, and the fixed bit is never greased, so a
//! datagram with it clear is never QUIC.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key as AeadKeyBytes, Nonce, Tag};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{IdleTimeout, TransportConfig, VarInt};
use quinn_proto::crypto::{AeadKey, CryptoError, HandshakeTokenKey, HmacKey};
use quinn_proto::{ConnectionId, ConnectionIdGenerator, EndpointConfig};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::config::Options;
use crate::random::{RandomError, SharedRandom};

/// The length of the connection IDs an endpoint gives (RFC 9000 §5.1).
const CID_LEN: usize = 8;

/// The length of the connection ID a dialing end puts in its first packet, which RFC 9000 §7.2 asks to
/// be unpredictable and at least 8 bytes long.
const INITIAL_CID_LEN: usize = 16;

/// What an accepting end holds of one connection still on its way in — packets that came before it was
/// accepted —, and of all of them together. No early data is ever taken, so a little is room enough.
const INCOMING_BUFFER: u64 = 64 * 1024;
/// What an accepting end holds of all the connections still on their way in.
const INCOMING_BUFFER_TOTAL: u64 = 1024 * 1024;

/// 32 bytes of `random`, wiped when they go.
pub(crate) fn drawn(random: &SharedRandom) -> Result<Zeroizing<[u8; 32]>, RandomError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    random.fill(&mut bytes[..])?;
    Ok(bytes)
}

/// The key of stateless resets: BLAKE3 keyed with 32 bytes drawn when the endpoint is made (RFC 9000
/// §10.3).
struct ResetKey(Zeroizing<[u8; 32]>);

impl HmacKey for ResetKey {
    /// The keyed hash of `data`, cut to the length asked.
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let hash = blake3::keyed_hash(&self.0, data);
        let len = signature_out.len().min(32);
        signature_out[..len].copy_from_slice(&hash.as_bytes()[..len]);
    }

    /// 32 bytes, BLAKE3's whole output.
    fn signature_len(&self) -> usize {
        32
    }

    /// Whether `signature` is `data`'s, compared in a time that does not depend on where it differs.
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let hash = blake3::keyed_hash(&self.0, data);
        if signature.len() == 32 && bool::from(hash.as_bytes()[..].ct_eq(signature)) { Ok(()) } else { Err(CryptoError) }
    }
}

/// One token's key: ChaCha20-Poly1305 under a key no other token shares, so its nonce is zero.
struct TokenAead(Zeroizing<[u8; 32]>);

impl TokenAead {
    /// The cipher of this token's key.
    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(AeadKeyBytes::from_slice(&self.0[..]))
    }
}

impl AeadKey for TokenAead {
    /// Seals `data` in place, its tag appended.
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), CryptoError> {
        self.cipher().encrypt_in_place(&Nonce::default(), additional_data, data).map_err(|_| CryptoError)
    }

    /// Opens `data` in place, its tag at the end, and gives the plaintext.
    fn open<'a>(&self, data: &'a mut [u8], additional_data: &[u8]) -> Result<&'a mut [u8], CryptoError> {
        let len = data.len().checked_sub(16).ok_or(CryptoError)?;
        let (message, tag) = data.split_at_mut(len);
        let tag = Tag::clone_from_slice(tag);
        self.cipher().decrypt_in_place_detached(&Nonce::default(), additional_data, message, &tag).map_err(|_| CryptoError)?;
        Ok(message)
    }
}

/// The key tokens are sealed under: each token's own key is BLAKE3 keyed with 32 bytes drawn when the
/// endpoint is made, over the token's random bytes. No token is issued, so this key opens only what it
/// would have sealed, and never AES under a secret.
struct TokenKey(Zeroizing<[u8; 32]>);

impl HandshakeTokenKey for TokenKey {
    /// The key of the token whose random bytes are `random_bytes`.
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn AeadKey> {
        Box::new(TokenAead(Zeroizing::new(*blake3::keyed_hash(&self.0, random_bytes).as_bytes())))
    }
}

/// The connection IDs of an endpoint: BLAKE3 keyed with 32 bytes drawn when the endpoint is made, over a
/// counter — unpredictable to anyone without the key, never repeated by the endpoint.
struct CidStream {
    /// The key.
    key: Zeroizing<[u8; 32]>,
    /// The IDs given so far.
    counter: u64,
}

impl ConnectionIdGenerator for CidStream {
    /// The next ID.
    fn generate_cid(&mut self) -> ConnectionId {
        self.counter = self.counter.wrapping_add(1);
        let hash = blake3::keyed_hash(&self.key, &self.counter.to_le_bytes());
        ConnectionId::new(&hash.as_bytes()[..CID_LEN])
    }

    /// Every ID is 8 bytes.
    fn cid_len(&self) -> usize {
        CID_LEN
    }

    /// An ID lives as long as its connection.
    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// The configuration of an endpoint: its stateless-reset key, its connection IDs and the seed of its
/// own generator, all from `random`; the fixed bit never greased.
pub(crate) fn endpoint_config(random: &SharedRandom) -> Result<EndpointConfig, RandomError> {
    let mut config = EndpointConfig::new(Arc::new(ResetKey(drawn(random)?)));
    let cid_key = drawn(random)?;
    config.cid_generator(move || -> Box<dyn ConnectionIdGenerator> { Box::new(CidStream { key: cid_key.clone(), counter: 0 }) });
    config.rng_seed(Some(*drawn(random)?));
    config.grease_quic_bit(false);
    Ok(config)
}

/// The transport of a connection: `streams` the peer may open, none one-way, datagrams up to the
/// options' buffer, the windows, the idle time, the keep-alive `keep_alive`, and — for a redial — the
/// round-trip time measured before.
pub(crate) fn transport(options: &Options, streams: u32, keep_alive: Option<Duration>, initial: Option<Duration>) -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(streams))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .datagram_receive_buffer_size(Some(options.datagrams))
        .datagram_send_buffer_size(options.datagrams)
        .stream_receive_window(VarInt::from_u32(options.window.stream))
        .receive_window(VarInt::from_u32(options.window.connection))
        .send_window(u64::from(options.window.connection))
        .max_idle_timeout(IdleTimeout::try_from(options.idle).ok())
        .keep_alive_interval(keep_alive);
    if let Some(initial) = initial {
        transport.initial_rtt(initial);
    }
    Arc::new(transport)
}

/// The suite QUIC fixes for its Initial packets, under keys of public values: AES-128-GCM (RFC 9001
/// §5.2). Kept apart from the TLS configuration, whose one suite is ChaCha20-Poly1305.
fn initial_suite() -> Option<rustls::quic::Suite> {
    rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256.tls13().and_then(|suite| suite.quic_suite())
}

/// The first connection IDs a dialing end sends: BLAKE3 keyed with `key` over a counter, like the
/// endpoint's own, 16 bytes long.
fn initial_cids(key: Zeroizing<[u8; 32]>) -> Arc<dyn Fn() -> ConnectionId + Send + Sync> {
    let counter = AtomicU64::new(0);
    Arc::new(move || {
        let count = counter.fetch_add(1, Ordering::Relaxed);
        ConnectionId::new(&blake3::keyed_hash(&key, &count.to_le_bytes()).as_bytes()[..INITIAL_CID_LEN])
    })
}

/// The QUIC server configuration over `tls`: the transport given, no token, no Retry, a bounded hold on
/// connections still on their way in, the token key from `random`.
pub(crate) fn server(tls: Arc<rustls::ServerConfig>, transport: Arc<TransportConfig>, random: &SharedRandom) -> Result<quinn::ServerConfig, String> {
    let suite = initial_suite().ok_or("QUIC's Initial suite is not available")?;
    let crypto = QuicServerConfig::with_initial(tls, suite).map_err(|error| error.to_string())?;
    let token_key = TokenKey(drawn(random).map_err(|error| error.to_string())?);
    let mut config = quinn::ServerConfig::new(Arc::new(crypto), Arc::new(token_key));
    config.transport_config(transport);
    config.validation_token.sent(0);
    config.max_incoming(64).incoming_buffer_size(INCOMING_BUFFER).incoming_buffer_size_total(INCOMING_BUFFER_TOTAL);
    Ok(config)
}

/// The QUIC client configuration over `tls`: the transport given, the first connection IDs from
/// `random`.
pub(crate) fn client(tls: Arc<rustls::ClientConfig>, transport: Arc<TransportConfig>, random: &SharedRandom) -> Result<quinn::ClientConfig, String> {
    let suite = initial_suite().ok_or("QUIC's Initial suite is not available")?;
    let crypto = QuicClientConfig::with_initial(tls, suite).map_err(|error| error.to_string())?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(transport);
    config.initial_dst_cid_provider(initial_cids(drawn(random).map_err(|error| error.to_string())?));
    Ok(config)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::tls::tests::counting;

    /// FR-018: the first connection IDs of a dialing end are 16 bytes, and differ.
    #[test]
    fn first_connection_ids_are_long_and_distinct() {
        let random: SharedRandom = counting();
        let cids = initial_cids(drawn(&random).unwrap());
        let (first, second) = (cids(), cids());
        assert_eq!(first.len(), INITIAL_CID_LEN);
        assert_ne!(first, second);
    }

    /// AD-04: the reset key signs and verifies; another tag is refused.
    #[test]
    fn the_reset_key_signs_and_verifies() {
        let key = ResetKey(Zeroizing::new([3u8; 32]));
        let mut tag = [0u8; 32];
        key.sign(b"connection", &mut tag);
        assert!(key.verify(b"connection", &tag).is_ok());
        assert!(key.verify(b"another", &tag).is_err());
        assert!(key.verify(b"connection", &tag[..16]).is_err());
    }

    /// AD-04: a token opens only under its own key.
    #[test]
    fn a_token_opens_only_under_its_own_key() {
        let key = TokenKey(Zeroizing::new([5u8; 32]));
        let mut sealed = b"token".to_vec();
        key.aead_from_hkdf(b"one").seal(&mut sealed, b"").unwrap();
        let mut copy = sealed.clone();
        assert!(key.aead_from_hkdf(b"two").open(&mut copy, b"").is_err());
        assert_eq!(key.aead_from_hkdf(b"one").open(&mut sealed, b"").unwrap(), b"token");
    }

    /// FR-018: a thousand connection IDs never repeat.
    #[test]
    fn connection_ids_never_repeat() {
        let mut stream = CidStream { key: Zeroizing::new([9u8; 32]), counter: 0 };
        let ids: HashSet<Vec<u8>> = (0..1000).map(|_| stream.generate_cid().to_vec()).collect();
        assert_eq!(ids.len(), 1000);
    }

    /// FR-018: QUIC's keys are drawn from the instance's generator.
    #[test]
    fn quic_draws_from_the_instances_generator() {
        let counted = counting();
        let random: SharedRandom = counted.clone();
        endpoint_config(&random).unwrap();
        assert_eq!(counted.0.load(Ordering::SeqCst), 3 * 32);
    }

    /// FR-002: only the Initial packets use AES, under QUIC's fixed suite.
    #[test]
    fn only_initial_packets_use_aes() {
        let suite = initial_suite().unwrap();
        assert_eq!(suite.suite.common.suite, rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    }
}
