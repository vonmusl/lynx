//! # Certificates, read and validated — never made (spec 002).
//!
//! A peer proves its key with a chain: its certificate, then the authorities above it, ending at an
//! authority the application trusts. lynx reads certificates in DER or PEM, and validates a chain
//! against one authority within a depth, by signatures alone: the path is built by who signed whom,
//! never by the order presented; Ed25519 is the only signature taken; basic constraints, path lengths
//! and key usage are checked; validity is checked against the host's clock or at a fixed instant, as
//! the instance is configured. Nothing a certificate declares — a name, a role, a usage beyond the
//! profile — decides who a peer is (FR-007). lynx generates no certificate and signs none (FR-008):
//! every one it reads is made externally.
//!
//! The profile validated:
//!
//! | Field | Authority | Leaf |
//! |---|---|---|
//! | Key and signature | Ed25519 | Ed25519 |
//! | Basic constraints | CA, with its path length | not a CA |
//! | Key usage | keyCertSign | digitalSignature |

pub(crate) mod der;
pub(crate) mod pem;

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use webpki::{EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter};

use crate::identity::PublicKey;

/// The longest chain a peer may present: its certificate and three authorities above it (FR-004).
pub const MAX_CHAIN: usize = 4;

/// The one signature algorithm a chain is checked with.
pub(crate) static ED25519_ONLY: &[&dyn SignatureVerificationAlgorithm] = &[webpki::ring::ED25519];

/// How the validity period of each certificate is checked (FR-006).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ValidityCheck {
    /// Against the host's clock: a certificate not yet or no longer valid is refused. The default.
    #[default]
    HostClock,
    /// At a fixed instant the instance gives, whatever the host's clock says.
    Fixed(SystemTime),
}

/// Where in a chain a certificate sits, for errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The peer's own certificate.
    Leaf,
    /// The authority at this position above the leaf, 1 being the first.
    Authority(usize),
    /// The trusted authority the chain is validated against.
    Trusted,
}

impl fmt::Display for Place {
    /// The place in words.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Place::Leaf => f.write_str("the leaf"),
            Place::Authority(position) => write!(f, "the authority {position} above the leaf"),
            Place::Trusted => f.write_str("the trusted authority"),
        }
    }
}

/// What went wrong reading or validating a certificate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bytes do not form a certificate.
    #[error("reading a certificate failed: {reason}")]
    Malformed {
        /// Why.
        reason: String,
    },
    /// The certificate's key is not Ed25519.
    #[error("reading a certificate failed: its key is not Ed25519, the only algorithm lynx takes")]
    KeyAlgorithm,
    /// The chain is empty or longer than the limit.
    #[error("validating a chain failed: {len} certificates, where 1 to {limit} are taken")]
    Length {
        /// The chain's length.
        len: usize,
        /// The limit.
        limit: usize,
    },
    /// The trusted authority's certificate cannot end a chain.
    #[error("validating a chain failed: the trusted authority cannot end a chain: {reason}")]
    Authority {
        /// Why.
        reason: String,
    },
    /// No path of at most `depth` signatures leads from the leaf to the trusted authority.
    #[error("validating a chain failed: it does not reach the trusted authority within depth {depth}: {reason}")]
    Unfit {
        /// The depth asked for.
        depth: u8,
        /// The validator's reason: a bad signature, a path too long, a certificate expired.
        reason: String,
    },
    /// A certificate does not declare the key usage its place needs.
    #[error("validating a chain failed: {place} does not declare the key usage {expected}")]
    KeyUsage {
        /// Which certificate.
        place: Place,
        /// The usage its place needs.
        expected: &'static str,
    },
}

/// A certificate, as DER known to parse with an Ed25519 key. Clones share the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Certificate {
    /// The DER.
    der: Arc<[u8]>,
    /// The certified key.
    key: PublicKey,
}

/// The parsed form of `der`, or the error of bytes that do not form a certificate.
fn parsed<'a>(der: &'a CertificateDer<'a>) -> Result<EndEntityCert<'a>, Error> {
    EndEntityCert::try_from(der).map_err(|error| Error::Malformed { reason: error.to_string() })
}

impl Certificate {
    /// A certificate from its DER, refusing bytes that do not form one and a key that is not Ed25519
    /// (FR-001).
    pub fn from_der(der: &[u8]) -> Result<Certificate, Error> {
        let encoded = CertificateDer::from(der);
        let spki = parsed(&encoded)?.subject_public_key_info();
        let key = der::ed25519_key(spki.as_ref())
            .or_else(|| der::ed25519_key(&[&[0x30, 0x2a][..], spki.as_ref()].concat()))
            .ok_or(Error::KeyAlgorithm)?;
        Ok(Certificate { der: der.into(), key: PublicKey::from_bytes(key) })
    }

    /// Every certificate of a PEM text, in order (FR-001).
    pub fn from_pem(text: &str) -> Result<Vec<Certificate>, Error> {
        let ders = pem::certificates(text).map_err(|reason| Error::Malformed { reason })?;
        ders.iter().map(|der| Certificate::from_der(der)).collect()
    }

    /// The DER, as TLS sends it.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The certified Ed25519 key.
    pub fn public_key(&self) -> PublicKey {
        self.key
    }
}

impl fmt::Debug for Certificate {
    /// The key it certifies and its length: the bytes are no reading.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate").field("key", &self.key).field("bytes", &self.der.len()).finish()
    }
}

/// A chain that passed: the keys of its path, the leaf's first and the trusted authority's last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPath {
    /// The keys on the path, leaf first.
    keys: Vec<PublicKey>,
}

impl ValidatedPath {
    /// The key the chain proves: the leaf's.
    pub fn leaf(&self) -> PublicKey {
        self.keys[0]
    }

    /// Every key on the path, from the leaf to the trusted authority.
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }
}

/// Any extended key usage: what a certificate declares it is for decides nothing (FR-007).
struct AnyUse;

impl ExtendedKeyUsageValidator for AnyUse {
    /// Every certificate, whatever usages it names, or none.
    fn validate(&self, _usages: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        Ok(())
    }
}

/// The instant a validity is checked at, as the validator takes it.
fn instant(validity: &ValidityCheck) -> UnixTime {
    let at = match validity {
        ValidityCheck::HostClock => SystemTime::now(),
        ValidityCheck::Fixed(at) => *at,
    };
    UnixTime::since_unix_epoch(at.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO))
}

/// Whether the certificate `der` at `place` declares the key usage its place needs: `keyCertSign` for
/// an authority, `digitalSignature` for the leaf. A certificate that declares no key usage at all is
/// refused too: the profile asks for it.
fn usage_fits(der: &[u8], place: Place) -> Result<(), Error> {
    let (needed, name) = match place {
        Place::Leaf => (der::DIGITAL_SIGNATURE, "digitalSignature"),
        Place::Authority(_) | Place::Trusted => (der::KEY_CERT_SIGN, "keyCertSign"),
    };
    match der::key_usage(der) {
        Some(usage) if usage & needed != 0 => Ok(()),
        _ => Err(Error::KeyUsage { place, expected: name }),
    }
}

/// The path by which `chain` — the leaf first, then the authorities its holder sent, in any order —
/// reaches `authority` in at most `depth` signatures (FR-002, FR-003): found by the signatures, never by
/// the order sent; Ed25519 alone; basic constraints and path lengths kept; each certificate's validity
/// checked as `validity` says; the key usage of every certificate on the path checked. `authority`'s
/// own certificate presented as the leaf fits at every depth, 0 included.
pub fn validate(chain: &[Certificate], authority: &Certificate, depth: u8, validity: &ValidityCheck) -> Result<ValidatedPath, Error> {
    let (first, rest) = match chain.split_first() {
        Some(split) if chain.len() <= MAX_CHAIN => split,
        _ => return Err(Error::Length { len: chain.len(), limit: MAX_CHAIN }),
    };
    if first.der() == authority.der() {
        return Ok(ValidatedPath { keys: vec![authority.public_key()] });
    }
    if depth == 0 {
        return Err(Error::Unfit { depth, reason: "only the authority itself fits depth 0".to_string() });
    }
    let trusted_der = CertificateDer::from(authority.der());
    let anchor = webpki::anchor_from_trusted_cert(&trusted_der).map_err(|error| Error::Authority { reason: error.to_string() })?;
    let leaf_der = CertificateDer::from(first.der());
    let leaf = parsed(&leaf_der)?;
    let intermediates: Vec<CertificateDer<'_>> = rest.iter().map(|cert| CertificateDer::from(cert.der())).collect();
    // A path of more signatures than the depth is turned down here, and path building goes on to
    // another the holder's authorities give.
    let within = |path: &webpki::VerifiedPath<'_>| {
        if path.intermediate_certificates().count() < usize::from(depth) {
            Ok(())
        } else {
            Err(webpki::Error::MaximumPathDepthExceeded)
        }
    };
    let anchors = [anchor];
    let path = leaf
        .verify_for_usage(ED25519_ONLY, &anchors, &intermediates, instant(validity), AnyUse, None, Some(&within))
        .map_err(|error| Error::Unfit { depth, reason: format!("{error:?}") })?;
    usage_fits(first.der(), Place::Leaf)?;
    let mut keys = vec![first.public_key()];
    for (position, intermediate) in path.intermediate_certificates().enumerate() {
        let der = intermediate.der();
        usage_fits(der.as_ref(), Place::Authority(position + 1))?;
        keys.push(Certificate::from_der(der.as_ref())?.public_key());
    }
    usage_fits(authority.der(), Place::Trusted)?;
    keys.push(authority.public_key());
    Ok(ValidatedPath { keys })
}

#[cfg(test)]
pub(crate) mod tests;
