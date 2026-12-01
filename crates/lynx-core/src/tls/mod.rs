//! # The TLS profile — what every connection speaks (spec 004, FR-002, FR-003, FR-018).
//!
//! One narrowed provider on ring's primitives, which the transport takes for every TLS it speaks: the
//! `TLS13_CHACHA20_POLY1305_SHA256` suite alone, the sntrup761 + X25519 hybrid alone ([`kx`]), Ed25519
//! alone to check a signature, and the application's generator for every random byte. The transport's
//! handshake proves each end's Ed25519 key as a raw public key; who a proven key is, and whether it is
//! admitted, is decided right after it, from the chain each end presents (`crate::transport`).
//!
//! An end's [`Credentials`] are its identity key and its chain. TLS takes the provider's random source
//! and its key-exchange groups as `'static`; since both depend on the instance — its generator, its
//! group number —, each distinct pair is made once and kept for the life of the process ([`provider`]).

pub(crate) mod kx;

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use rustls::crypto::{CryptoProvider, GetRandomFailed, SecureRandom, WebPkiSupportedAlgorithms};
use rustls::pki_types::{alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};
use rustls::SignatureScheme;
use zeroize::Zeroizing;

use crate::chain::Chain;
use crate::identity::{IdentityKey, NodeId, PublicKey};
use crate::random::SharedRandom;

pub use kx::DEFAULT_GROUP;

/// Which end of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The end that dialed.
    Dialing,
    /// The end that accepted.
    Accepting,
}

impl fmt::Display for Side {
    /// The side in words.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Side::Dialing => "the dialing end",
            Side::Accepting => "the accepting end",
        })
    }
}

/// What went wrong setting up TLS.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The credentials do not hold together.
    #[error("making the credentials failed: {reason}")]
    Credentials {
        /// Why.
        reason: String,
    },
}

/// Ed25519, checked strictly by lynx's own key (RFC 8032 §5.1.7), as the provider's one algorithm.
#[derive(Debug)]
struct Ed25519;

impl SignatureVerificationAlgorithm for Ed25519 {
    /// Whether `signature` is `public_key`'s Ed25519 signature of `message`.
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        let key: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let signature: [u8; 64] = signature.try_into().map_err(|_| InvalidSignature)?;
        if PublicKey::from_bytes(key).verifies(message, &signature) { Ok(()) } else { Err(InvalidSignature) }
    }

    /// Ed25519's identifier, for the key.
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    /// Ed25519's identifier, for the signature.
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
}

/// The one algorithm, as TLS names it.
static ED25519: Ed25519 = Ed25519;

/// The signatures the provider checks: Ed25519 alone.
static ED25519_ONLY: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms { all: &[&ED25519], mapping: &[(SignatureScheme::ED25519, &[&ED25519])] };

/// What TLS draws — the randoms of every handshake, and anything else it asks for — taken from the
/// application's generator.
struct Source(SharedRandom);

impl fmt::Debug for Source {
    /// A fixed text: a generator's state is never shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the application's generator")
    }
}

impl SecureRandom for Source {
    /// `buf` filled by the generator; a draw that fails fails the handshake.
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        self.0.fill(buf).map_err(|_| GetRandomFailed)
    }
}

/// One generator and one group number, made `'static` once for TLS.
struct Kept {
    /// The address of the generator's data, to recognize it; only compared, never followed.
    random: usize,
    /// The group number.
    group: u16,
    /// The provider's random source over it.
    source: &'static Source,
    /// The hybrid group over it.
    hybrid: &'static kx::Hybrid,
}

/// Every generator and group number made `'static` so far.
static KEPT: Mutex<Vec<Kept>> = Mutex::new(Vec::new());

/// The `'static` random source and hybrid group of `random` and `group`, made on first use and kept:
/// TLS holds them for as long as any configuration made from them lives, which the process cannot
/// tell, so they are never freed — one pair per distinct generator and group, not per connection.
fn kept(random: &SharedRandom, group: u16) -> (&'static Source, &'static kx::Hybrid) {
    let pointer = Arc::as_ptr(random) as *const () as usize;
    let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(found) = kept.iter().find(|entry| entry.random == pointer && entry.group == group) {
        return (found.source, found.hybrid);
    }
    let source: &'static Source = Box::leak(Box::new(Source(Arc::clone(random))));
    let hybrid: &'static kx::Hybrid = Box::leak(Box::new(kx::Hybrid::new(group, Arc::clone(random))));
    kept.push(Kept { random: pointer, group, source, hybrid });
    (source, hybrid)
}

/// The narrowed provider of an instance (FR-002, FR-018): ring's suite of ChaCha20-Poly1305 alone, the
/// hybrid group under `group` alone, Ed25519 alone to check a signature, and `random` for every draw.
/// The transport takes the Initial packets' AES-128-GCM apart from it (lynx's patch, 004 AD-05).
pub(crate) fn provider(random: &SharedRandom, group: u16) -> Arc<CryptoProvider> {
    use rustls::crypto::ring;
    let (source, hybrid) = kept(random, group);
    Arc::new(CryptoProvider {
        cipher_suites: vec![ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256],
        kx_groups: vec![hybrid],
        signature_verification_algorithms: ED25519_ONLY,
        secure_random: source,
        ..ring::default_provider()
    })
}

/// An end's credentials: its identity key, and the chain it presents (FR-003). Clones share the one
/// key, which wipes itself when the last of them goes.
#[derive(Clone)]
pub struct Credentials {
    /// The chain, the end's own link first; empty when its key is an authority.
    chain: Chain,
    /// The identity key.
    key: Arc<IdentityKey>,
}

impl Credentials {
    /// The credentials of `chain` and `key`, refusing a chain whose leaf is not `key`'s public half.
    pub fn new(chain: Chain, key: IdentityKey) -> Result<Credentials, Error> {
        if let Some(leaf) = chain.leaf()
            && leaf != key.public_key()
        {
            return Err(Error::Credentials { reason: format!("the chain's leaf is node {}, and the key is node {}", leaf.id(), key.public_key().id()) });
        }
        Ok(Credentials { chain, key: Arc::new(key) })
    }

    /// Credentials whose chain is not their key's — for the tests alone, which show such a peer refused.
    #[cfg(test)]
    pub(crate) fn forged(chain: Chain, key: IdentityKey) -> Credentials {
        Credentials { chain, key: Arc::new(key) }
    }

    /// The chain presented.
    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    /// The public key these credentials prove.
    pub fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    /// The identifier these credentials prove.
    pub fn id(&self) -> NodeId {
        self.public_key().id()
    }

    /// The identity key's seed, for the transport's own key; wiped when dropped.
    pub(crate) fn seed(&self) -> Zeroizing<[u8; 32]> {
        self.key.seed()
    }

    /// The identity key's signature of `message`, a statement the node makes about itself
    /// ([`IdentityKey::sign`]).
    #[cfg(feature = "lookup")]
    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.key.sign(message)
    }
}

impl fmt::Debug for Credentials {
    /// The identifier and the chain's length; never the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials").field("id", &self.id()).field("chain", &self.chain.links().len()).finish()
    }
}

/// PEM text, read (RFC 7468): the identity key reaches lynx as text more often than as DER — what
/// openssl writes, what a TOML configuration holds —, read here through the TLS library's own reader,
/// so that no other module names it.
pub(crate) mod pem {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::PrivatePkcs8KeyDer;

    /// The DER of the one PKCS #8 private key in `text`, held so that it is wiped when dropped.
    pub(crate) fn private_key(text: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        let key = PrivatePkcs8KeyDer::from_pem_slice(text.as_bytes()).map_err(|error| format!("the text holds no PRIVATE KEY block: {error}"))?;
        Ok(zeroize::Zeroizing::new(key.secret_pkcs8_der().to_vec()))
    }
}

#[cfg(test)]
pub(crate) mod tests;
