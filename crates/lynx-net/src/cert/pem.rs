//! # PEM text, read (RFC 7468).
//!
//! Certificates and keys reach lynx as text more often than as DER: what openssl writes, what a TOML
//! configuration holds. This module turns that text into DER, through the TLS library's own reader, so
//! that no other module names it.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

/// The DER of every certificate in `text`, in order; an error when there is none or the text does not
/// read.
pub(crate) fn certificates(text: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut found = Vec::new();
    for certificate in CertificateDer::pem_slice_iter(text.as_bytes()) {
        let certificate = certificate.map_err(|error| format!("the PEM text does not read: {error}"))?;
        found.push(certificate.as_ref().to_vec());
    }
    if found.is_empty() {
        return Err("the text holds no CERTIFICATE block".to_string());
    }
    Ok(found)
}

/// The DER of the one PKCS #8 private key in `text`, held so that it is wiped when dropped.
pub(crate) fn private_key(text: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let key = PrivatePkcs8KeyDer::from_pem_slice(text.as_bytes()).map_err(|error| format!("the text holds no PRIVATE KEY block: {error}"))?;
    Ok(zeroize::Zeroizing::new(key.secret_pkcs8_der().to_vec()))
}
