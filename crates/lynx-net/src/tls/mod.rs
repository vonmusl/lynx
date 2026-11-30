//! # The TLS profile — what every connection speaks, and how each end proves itself (spec 004, FR-002
//! to FR-007).
//!
//! One narrowed provider on ring's primitives: TLS 1.3 alone, the `TLS13_CHACHA20_POLY1305_SHA256`
//! suite alone, the sntrup761 + X25519 hybrid alone ([`kx`]), Ed25519 alone to check a signature, and
//! the application's generator for every random byte. Each end presents its [`Credentials`] — its
//! chain and a signer in place of its key's bytes — and checks the other's chain against the
//! whitelist: the chain must fit a group, by signatures, under the configured validity check; the
//! operating system's certificates are never consulted. When the dialing end asked for a node by its
//! identifier, the accepting end's key must give it, or the handshake ends with the alert of a
//! certificate that is not for the name asked. The blacklist is not read here: the proven peer is
//! judged once the handshake has ended, when it has shown it holds its key (`transport`).
//!
//! No session is resumed (FR-006): no ticket is issued or kept, no early data is sent, and no server
//! name travels. Both ends name the application protocol of their use (FR-005).
//!
//! TLS takes the provider's random source and its key-exchange groups as `'static`; since both depend
//! on the instance — its generator, its group number —, each distinct pair is made once and kept for
//! the life of the process ([`provider`]).

pub(crate) mod kx;

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, GetRandomFailed, SecureRandom, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::NoServerSessionStorage;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError, OtherError, ServerConfig,
    SignatureAlgorithm, SignatureScheme,
};

use crate::cert::{self, Certificate};
use crate::identity::{IdentityKey, NodeId};
use crate::lists::Lists;
use crate::random::SharedRandom;

pub use kx::DEFAULT_GROUP;

/// The DER header of an Ed25519 SubjectPublicKeyInfo; the 32 bytes of the key follow.
const ED25519_SPKI: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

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
    /// The TLS library refused the configuration of one side.
    #[error("configuring TLS for {side} failed: {reason}")]
    Config {
        /// Which side.
        side: Side,
        /// The library's reason.
        reason: String,
    },
}

/// The signatures a connection checks — of a certificate and of a handshake: Ed25519 alone.
pub(crate) static ED25519_ONLY: WebPkiSupportedAlgorithms =
    WebPkiSupportedAlgorithms { all: cert::ED25519_ONLY, mapping: &[(SignatureScheme::ED25519, cert::ED25519_ONLY)] };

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

/// The narrowed provider of an instance: ring's suite of ChaCha20-Poly1305 and its key provider kept;
/// the hybrid group under `group`, the Ed25519 checks and `random` in place of ring's.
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

/// A private key handed to TLS in place of its bytes (FR-003). Clones share the one key, which wipes
/// itself when the last of them goes.
#[derive(Clone)]
struct Signing {
    /// The identity key.
    key: Arc<IdentityKey>,
    /// The key's public half as a SubjectPublicKeyInfo, which TLS compares the certificate's with.
    spki: Vec<u8>,
}

impl fmt::Debug for Signing {
    /// A fixed text: a signer never shows its key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a private key, not shown")
    }
}

impl rustls::sign::SigningKey for Signing {
    /// This signer, when the peer accepts Ed25519.
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        offered.contains(&SignatureScheme::ED25519).then(|| Box::new(self.clone()) as Box<dyn rustls::sign::Signer>)
    }

    /// The public key, so TLS can check it against the certificate it is presented with.
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    /// Ed25519, as TLS names it.
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

impl rustls::sign::Signer for Signing {
    /// Signs a handshake: the 64 bytes of an Ed25519 signature, which is deterministic.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, TlsError> {
        Ok(self.key.sign(message).to_vec())
    }

    /// Ed25519, as TLS names it.
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// An end's credentials: its certificate, the authorities above it the peer does not hold, and its key.
#[derive(Clone)]
pub struct Credentials {
    /// The chain, the end's own certificate first.
    chain: Vec<Certificate>,
    /// The signer of the key.
    signing: Signing,
}

impl Credentials {
    /// The credentials of `chain` — the end's certificate first, then the authorities above it the peer
    /// does not hold — and `key`, which must be the key the first certificate certifies.
    pub fn new(chain: Vec<Certificate>, key: IdentityKey) -> Result<Credentials, Error> {
        let first = chain.first().ok_or_else(|| Error::Credentials { reason: "the chain is empty".to_string() })?;
        if first.public_key() != key.public_key() {
            return Err(Error::Credentials { reason: "the key is not the one the chain's first certificate certifies".to_string() });
        }
        let spki = [&ED25519_SPKI[..], &key.public_key().to_bytes()[..]].concat();
        Ok(Credentials { chain, signing: Signing { key: Arc::new(key), spki } })
    }

    /// The chain presented.
    pub fn chain(&self) -> &[Certificate] {
        &self.chain
    }

    /// The identifier these credentials prove.
    pub fn id(&self) -> NodeId {
        self.signing.key.public_key().id()
    }
}

impl fmt::Debug for Credentials {
    /// The identifier and the chain's length; never the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials").field("id", &self.id()).field("chain", &self.chain.len()).finish()
    }
}

/// A refusal handed to TLS: a bad certificate, whose reason is `error`.
fn refusal(error: impl std::error::Error + Send + Sync + 'static) -> TlsError {
    TlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(error))))
}

/// The certificates of a presented chain, as lynx reads them.
fn presented(end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>]) -> Result<Vec<Certificate>, TlsError> {
    std::iter::once(end_entity)
        .chain(intermediates)
        .map(|der| Certificate::from_der(der.as_ref()).map_err(refusal))
        .collect()
}

/// The identifier a dialing end asks for, and where the handshake leaves the one the accepting end's
/// key gave when it is another.
#[derive(Clone, Debug)]
pub(crate) struct Asked {
    /// The identifier asked for.
    pub(crate) id: NodeId,
    /// The identifier the accepting end's key gave, when it was not the one asked for.
    pub(crate) presented: Arc<Mutex<Option<NodeId>>>,
}

impl Asked {
    /// Asking for `id`.
    pub(crate) fn new(id: NodeId) -> Asked {
        Asked { id, presented: Arc::new(Mutex::new(None)) }
    }

    /// The identifier the accepting end's key gave, when the handshake refused it for not being `id`.
    pub(crate) fn mismatch(&self) -> Option<NodeId> {
        *self.presented.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The check of the peer's certificate, by this end's lists.
struct Verifier {
    /// The lists this end trusts.
    lists: Lists,
    /// The identifier the dialing end asked for, if it asked for one.
    asked: Option<Asked>,
}

impl Verifier {
    /// The peer's chain fitting a group of the whitelist, signed with Ed25519 alone; and, for the
    /// accepting end's chain when the dialing end asked for an identifier, a key that gives it (FR-007).
    /// Nothing the certificates declare is read. The identifier's check runs here, inside the handshake.
    fn verify(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], side: Side) -> Result<(), TlsError> {
        let chain = presented(end_entity, intermediates)?;
        self.lists.fits(&chain).map_err(refusal)?;
        match (side, &self.asked) {
            (Side::Accepting, Some(asked)) if chain[0].public_key().id() != asked.id => {
                *asked.presented.lock().unwrap_or_else(PoisonError::into_inner) = Some(chain[0].public_key().id());
                Err(TlsError::InvalidCertificate(CertificateError::NotValidForName))
            }
            _ => Ok(()),
        }
    }

    /// No TLS 1.2: lynx speaks 1.3 alone.
    fn tls12() -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 is not spoken".to_string()))
    }
}

impl fmt::Debug for Verifier {
    /// The identifier asked for, if any.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier").field("asked", &self.asked).finish_non_exhaustive()
    }
}

impl ServerCertVerifier for Verifier {
    /// The accepting end's chain; TLS's own name and clock are not used (the lists hold the validity
    /// check).
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.verify(end_entity, intermediates, Side::Accepting)?;
        Ok(ServerCertVerified::assertion())
    }

    /// Refused: no TLS 1.2.
    fn verify_tls12_signature(&self, _message: &[u8], _cert: &CertificateDer<'_>, _dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        Verifier::tls12()
    }

    /// The handshake's signature, Ed25519 alone.
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &ED25519_ONLY)
    }

    /// Ed25519 alone.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ED25519_ONLY.supported_schemes()
    }
}

impl ClientCertVerifier for Verifier {
    /// No hint: the dialing end knows which credentials it has.
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    /// The dialing end's chain; the clock TLS gives is not used.
    fn verify_client_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], _now: UnixTime) -> Result<ClientCertVerified, TlsError> {
        self.verify(end_entity, intermediates, Side::Dialing)?;
        Ok(ClientCertVerified::assertion())
    }

    /// Refused: no TLS 1.2.
    fn verify_tls12_signature(&self, _message: &[u8], _cert: &CertificateDer<'_>, _dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        Verifier::tls12()
    }

    /// The handshake's signature, Ed25519 alone.
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &ED25519_ONLY)
    }

    /// Ed25519 alone.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ED25519_ONLY.supported_schemes()
    }
}

/// The credentials as TLS presents them, checked by TLS too to hold the key their first certificate
/// certifies.
fn certified(side: Side, credentials: &Credentials) -> Result<Arc<SingleCertAndKey>, Error> {
    let chain = credentials.chain.iter().map(|cert| CertificateDer::from(cert.der().to_vec())).collect();
    let certified = CertifiedKey::new(chain, Arc::new(credentials.signing.clone()));
    certified.keys_match().map_err(|error| Error::Config { side, reason: error.to_string() })?;
    Ok(Arc::new(SingleCertAndKey::from(certified)))
}

/// The TLS configuration of an accepting end: present `credentials`, require a dialing end `lists`
/// admit by its chain, name `alpn`, keep and issue no session.
pub(crate) fn server_config(provider: Arc<CryptoProvider>, credentials: &Credentials, lists: &Lists, alpn: &[u8]) -> Result<Arc<ServerConfig>, Error> {
    let refused = |error: TlsError| Error::Config { side: Side::Accepting, reason: error.to_string() };
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(refused)?
        .with_client_cert_verifier(Arc::new(Verifier { lists: lists.clone(), asked: None }))
        .with_cert_resolver(certified(Side::Accepting, credentials)?);
    config.alpn_protocols = vec![alpn.to_vec()];
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// The TLS configuration of a dialing end: present `credentials`, accept an accepting end `lists` admit
/// by its chain and, when `asked`, whose key gives that identifier; name `alpn`, resume nothing and
/// send no server name.
pub(crate) fn client_config(
    provider: Arc<CryptoProvider>,
    credentials: &Credentials,
    lists: &Lists,
    alpn: &[u8],
    asked: Option<Asked>,
) -> Result<Arc<ClientConfig>, Error> {
    let refused = |error: TlsError| Error::Config { side: Side::Dialing, reason: error.to_string() };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(refused)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Verifier { lists: lists.clone(), asked }))
        .with_client_cert_resolver(certified(Side::Dialing, credentials)?);
    config.alpn_protocols = vec![alpn.to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_sni = false;
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

/// The name a dialing end hands TLS in the tests: the unspecified address. It is never sent — the
/// dialing end sends no server name — and checked by no one: no name a certificate declares decides
/// anything.
#[cfg(test)]
pub(crate) fn dial_name() -> ServerName<'static> {
    ServerName::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED).into())
}

#[cfg(test)]
pub(crate) mod tests;
