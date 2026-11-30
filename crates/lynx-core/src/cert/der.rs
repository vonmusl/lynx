//! # The few things lynx reads in a certificate's DER by itself.
//!
//! The chain validator checks signatures, basic constraints, path lengths and validity, but not the key
//! usage a certificate declares, and gives a certificate's key only as its encoded SubjectPublicKeyInfo.
//! This module reads those two things and nothing else: the Ed25519 key of an SPKI (RFC 8410 §4), and
//! the key usage bits of a certificate (RFC 5280 §4.2.1.3) — walking only the outer structure of the
//! TBSCertificate, with every length bounded by the bytes at hand.

/// The DER header of an Ed25519 SubjectPublicKeyInfo: `SEQUENCE { SEQUENCE { OID 1.3.101.112 },
/// BIT STRING (33 bytes, 0 unused bits) }`; the 32 bytes of the key follow.
const ED25519_SPKI: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

/// The OID of the key usage extension, 2.5.29.15, as its DER content.
const KEY_USAGE_OID: [u8; 3] = [0x55, 0x1d, 0x0f];

/// The key usage bit `digitalSignature` (RFC 5280 §4.2.1.3, bit 0).
pub(crate) const DIGITAL_SIGNATURE: u16 = 1 << 0;

/// The key usage bit `keyCertSign` (RFC 5280 §4.2.1.3, bit 5).
pub(crate) const KEY_CERT_SIGN: u16 = 1 << 5;

/// One DER element at the start of `input`: its tag, its content, and what follows it; `None` when
/// the bytes do not hold a whole element. Lengths of up to four bytes are read, which bounds an
/// element to the bytes at hand.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let length = rest[..count].iter().fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
        (length, &rest[count..])
    };
    if rest.len() < length {
        return None;
    }
    Some((tag, &rest[..length], &rest[length..]))
}

/// The Ed25519 key of a SubjectPublicKeyInfo, or `None` for a key of any other algorithm.
pub(crate) fn ed25519_key(spki: &[u8]) -> Option<[u8; 32]> {
    let key = spki.strip_prefix(&ED25519_SPKI[..])?;
    key.try_into().ok()
}

/// The extensions of a certificate — the content of TBSCertificate's `[3]` — or `None` when it has
/// none or does not read.
fn extensions(certificate: &[u8]) -> Option<&[u8]> {
    let (_, certificate, _) = element(certificate)?;
    let (_, tbs, _) = element(certificate)?;
    let mut fields = tbs;
    while !fields.is_empty() {
        let (tag, content, rest) = element(fields)?;
        if tag == 0xa3 {
            let (_, list, _) = element(content)?;
            return Some(list);
        }
        fields = rest;
    }
    None
}

/// The key usage bits a certificate declares — bit 0 `digitalSignature` to bit 8 `decipherOnly` —, or
/// `None` when it declares none.
pub(crate) fn key_usage(certificate: &[u8]) -> Option<u16> {
    let mut list = extensions(certificate)?;
    while !list.is_empty() {
        let (_, extension, rest) = element(list)?;
        list = rest;
        let (_, oid, mut fields) = element(extension)?;
        if oid != KEY_USAGE_OID {
            continue;
        }
        let (mut tag, mut value, after) = element(fields)?;
        if tag == 0x01 {
            fields = after;
            (tag, value, _) = element(fields)?;
        }
        if tag != 0x04 {
            return None;
        }
        let (bit_tag, bits, _) = element(value)?;
        if bit_tag != 0x03 || bits.is_empty() {
            return None;
        }
        // RFC 5280 numbers the bits from the most significant of the first byte: bit n of the usage is
        // bit (7 - n % 8) of byte n / 8.
        let mut usage = 0u16;
        for (index, byte) in bits[1..].iter().take(2).enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    usage |= 1 << (index * 8 + bit);
                }
            }
        }
        return Some(usage);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A short and a long DER length both read, and a length past the bytes is refused.
    #[test]
    fn lengths_read_and_are_bounded() {
        assert_eq!(element(&[0x04, 0x02, 0xaa, 0xbb, 0xcc]), Some((0x04, &[0xaa, 0xbb][..], &[0xcc][..])));
        let long = [&[0x04, 0x81, 0x80][..], &[0u8; 128][..]].concat();
        assert_eq!(element(&long).map(|(_, content, _)| content.len()), Some(128));
        assert_eq!(element(&[0x04, 0x05, 0x00]), None);
        assert_eq!(element(&[0x04, 0x85, 1, 2, 3, 4, 5]), None);
    }

    /// An Ed25519 SPKI gives its key; any other prefix gives none.
    #[test]
    fn an_ed25519_spki_gives_its_key() {
        let spki = [&ED25519_SPKI[..], &[7u8; 32][..]].concat();
        assert_eq!(ed25519_key(&spki), Some([7u8; 32]));
        let mut other = spki.clone();
        other[8] = 0x71;
        assert_eq!(ed25519_key(&other), None);
        assert_eq!(ed25519_key(&spki[..40]), None);
    }
}
