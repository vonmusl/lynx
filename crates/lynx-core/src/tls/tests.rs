//! The tests of the TLS profile and the credentials, with the throwaway keys and chains
//! `scripts/chain.sh testset` makes. Real handshakes, over the transport, are in `crate::transport`'s
//! socket suite.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::chain::tests::{chain, chains_dir, key};
use crate::random::{Random, RandomError};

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

/// The identity key of the throwaway node `name`.
pub(crate) fn identity(name: &str) -> IdentityKey {
    let text = std::fs::read_to_string(chains_dir().join(format!("{name}.key.pem"))).unwrap();
    IdentityKey::from_pkcs8_pem(&text).unwrap()
}

/// The credentials of the throwaway node `name`: its chain and its key.
pub(crate) fn credentials(name: &str) -> Credentials {
    Credentials::new(chain(name), identity(name)).unwrap()
}

/// FR-002: the provider offers one suite, ChaCha20-Poly1305, one group, the hybrid under the number
/// given, and checks Ed25519 alone.
#[test]
fn the_provider_is_narrowed() {
    let random: SharedRandom = counting();
    let provider = provider(&random, 0xFE42);
    assert_eq!(provider.cipher_suites.len(), 1);
    assert_eq!(provider.cipher_suites[0].suite(), rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    assert_eq!(provider.kx_groups.len(), 1);
    assert_eq!(u16::from(provider.kx_groups[0].name()), 0xFE42);
    assert_eq!(provider.signature_verification_algorithms.supported_schemes(), vec![SignatureScheme::ED25519]);
}

/// FR-018: what TLS draws comes from the instance's generator.
#[test]
fn the_provider_draws_from_the_instances_generator() {
    let generator = counting();
    let random: SharedRandom = generator.clone();
    let provider = provider(&random, DEFAULT_GROUP);
    let mut buf = [0u8; 32];
    provider.secure_random.fill(&mut buf).unwrap();
    assert_eq!(generator.0.load(Ordering::SeqCst), 32);
}

/// FR-003: credentials must hold their chain's leaf key; a node whose key is an authority presents an
/// empty chain.
#[test]
fn credentials_must_hold_their_chains_key() {
    assert!(matches!(Credentials::new(chain("node-a"), identity("node-b")), Err(Error::Credentials { .. })));
    assert_eq!(credentials("node-a").public_key(), key("node-a"));
    assert!(Credentials::new(Chain::empty(), identity("root")).is_ok());
}

/// FR-003: debug formatting shows the identifier and never the key.
#[test]
fn debug_never_shows_the_key() {
    let text = format!("{:?}", credentials("node-a"));
    assert!(text.contains(&key("node-a").id().to_string()), "{text}");
    assert!(!text.contains("PRIVATE"));
}
