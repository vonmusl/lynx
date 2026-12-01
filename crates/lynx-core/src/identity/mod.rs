//! # The three names of a node (spec 001, FR-005 to FR-009).
//!
//! A node is its Ed25519 key. From the key comes its **identifier**: the first 120 bits of the BLAKE3
//! hash of the key's 32 bytes, in key-derivation mode under lynx's own context, so that no other use of
//! BLAKE3 on the same key gives the same bits. The identifier is the node's **IPv6 address** once the
//! octet `fd` is put in front — the Unique Local range, `fd00::/8` (RFC 4193) — and its **UUID** once
//! its bits are laid around the version and variant bits of a version 8 UUID (RFC 9562), the two spare
//! bits left at zero. The three convert into one another without loss.
//!
//! An identifier is a name, never a proof: whoever claims one proves it with the key, in the handshake.

mod key;

use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;

pub use key::{IdentityKey, PublicKey};

/// The context the identifier is derived under (BLAKE3 §2.6): fixed forever, since changing it
/// renames every node.
const CONTEXT: &str = "lynx 2026-11-30 node identifier";

/// The length of an identifier: 120 bits.
const ID: usize = 15;

/// The octet every lynx address begins with: the Unique Local prefix with its L bit set.
const PREFIX: u8 = 0xfd;

/// The version nibble of a version 8 UUID.
const VERSION: u128 = 0x8;

/// The two variant bits of an RFC 9562 UUID: `10`.
const VARIANT: u128 = 0b10;

/// A mask of the `bits` lowest bits.
const fn mask(bits: u32) -> u128 {
    (1u128 << bits) - 1
}

/// What went wrong reading a key or a name.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The key is not an Ed25519 PKCS #8 key.
    #[error("reading the identity key failed: it is not an Ed25519 key in PKCS #8")]
    KeyAlgorithm,
    /// The key has the length of no Ed25519 PKCS #8 key.
    #[error("reading the identity key failed: {found} bytes where an Ed25519 PKCS #8 key has {expected}")]
    KeyLength {
        /// The key's length.
        found: usize,
        /// The length its version has.
        expected: usize,
    },
    /// The key's structure is inconsistent.
    #[error("reading the identity key failed: {reason}")]
    KeyMalformed {
        /// What is inconsistent.
        reason: &'static str,
    },
    /// The key's PEM text could not be read.
    #[error("reading the identity key's PEM failed: {reason}")]
    KeyPem {
        /// Why.
        reason: String,
    },
    /// The address is not in `fd00::/8`, so it names no lynx node.
    #[error("reading a lynx address failed: {address} is outside fd00::/8")]
    NotLynxAddress {
        /// The address given.
        address: Ipv6Addr,
    },
    /// The UUID is not one a lynx identifier gives.
    #[error("reading a lynx UUID failed: {reason}")]
    NotLynxUuid {
        /// Which of the UUID's fixed bits is wrong.
        reason: &'static str,
    },
    /// A text form could not be read.
    #[error("reading the {form} {text:?} failed: {reason}")]
    Text {
        /// Which form: identifier, UUID.
        form: &'static str,
        /// The text given.
        text: String,
        /// Why it was refused.
        reason: &'static str,
    },
}

/// A node's identifier: 120 bits derived from its public key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId([u8; ID]);

/// The identifier as a 120-bit number, its first bit the most significant.
fn as_number(id: &[u8; ID]) -> u128 {
    id.iter().fold(0u128, |number, byte| (number << 8) | u128::from(*byte))
}

/// The identifier of a 120-bit number.
fn from_number(number: u128) -> [u8; ID] {
    let mut id = [0u8; ID];
    for (place, byte) in id.iter_mut().enumerate() {
        *byte = (number >> (8 * (ID - 1 - place))) as u8;
    }
    id
}

/// The bits `start..end` of an identifier, counted from its most significant bit.
fn bits(id: u128, start: u32, end: u32) -> u128 {
    (id >> (120 - end)) & mask(end - start)
}

/// One hexadecimal digit's value, or `None`.
fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// The bytes of a text of hexadecimal digits, two per byte, or `None`.
pub(crate) fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes().chunks(2).map(|pair| Some((hex_digit(pair[0])? << 4) | hex_digit(pair[1])?)).collect()
}

impl NodeId {
    /// The identifier of a public key: `BLAKE3-derive_key(CONTEXT, key)`, its first 15 bytes.
    pub fn of(key: &PublicKey) -> NodeId {
        let hash = blake3::derive_key(CONTEXT, &key.0);
        let mut id = [0u8; ID];
        id.copy_from_slice(&hash[..ID]);
        NodeId(id)
    }

    /// The identifier's 15 bytes.
    pub fn to_bytes(&self) -> [u8; ID] {
        self.0
    }

    /// The identifier of its 15 bytes.
    pub fn from_bytes(bytes: [u8; ID]) -> NodeId {
        NodeId(bytes)
    }

    /// The node's IPv6 address: `fd` followed by the identifier (FR-006).
    pub fn address(&self) -> Ipv6Addr {
        let mut octets = [0u8; 16];
        octets[0] = PREFIX;
        octets[1..].copy_from_slice(&self.0);
        Ipv6Addr::from(octets)
    }

    /// The identifier an address in `fd00::/8` carries; any other address names no lynx node.
    pub fn from_address(address: Ipv6Addr) -> Result<NodeId, Error> {
        let octets = address.octets();
        if octets[0] != PREFIX {
            return Err(Error::NotLynxAddress { address });
        }
        let mut id = [0u8; ID];
        id.copy_from_slice(&octets[1..]);
        Ok(NodeId(id))
    }

    /// The node's UUID (FR-007): identifier bits 0–47, version `1000`, bits 48–59, variant `10`, bits
    /// 60–119, then `00`.
    pub fn uuid(&self) -> [u8; 16] {
        let id = as_number(&self.0);
        let uuid = (bits(id, 0, 48) << 80)
            | (VERSION << 76)
            | (bits(id, 48, 60) << 64)
            | (VARIANT << 62)
            | (bits(id, 60, 120) << 2);
        uuid.to_be_bytes()
    }

    /// The identifier a lynx UUID carries; a UUID of another version or variant, or whose two spare
    /// bits are not zero, carries none.
    pub fn from_uuid(uuid: [u8; 16]) -> Result<NodeId, Error> {
        let uuid = u128::from_be_bytes(uuid);
        if (uuid >> 76) & mask(4) != VERSION {
            return Err(Error::NotLynxUuid { reason: "its version is not 8" });
        }
        if (uuid >> 62) & mask(2) != VARIANT {
            return Err(Error::NotLynxUuid { reason: "its variant is not RFC 9562's" });
        }
        if uuid & mask(2) != 0 {
            return Err(Error::NotLynxUuid { reason: "its two last bits are not zero" });
        }
        let id = (((uuid >> 80) & mask(48)) << 72) | (((uuid >> 64) & mask(12)) << 60) | ((uuid >> 2) & mask(60));
        Ok(NodeId(from_number(id)))
    }

    /// The UUID as lowercase hyphenated text (RFC 9562 §4).
    pub fn uuid_text(&self) -> String {
        let hex: String = self.uuid().iter().map(|byte| format!("{byte:02x}")).collect();
        format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32])
    }

    /// The UUID as a URN: `urn:uuid:` followed by its text.
    pub fn urn(&self) -> String {
        format!("urn:uuid:{}", self.uuid_text())
    }

    /// The identifier a UUID's text — hyphenated, or as a `urn:uuid:` — carries.
    pub fn from_uuid_text(text: &str) -> Result<NodeId, Error> {
        let bare = text.strip_prefix("urn:uuid:").unwrap_or(text);
        let refused = |reason| Error::Text { form: "UUID", text: text.to_string(), reason };
        let groups: Vec<&str> = bare.split('-').collect();
        if groups.iter().map(|group| group.len()).collect::<Vec<_>>() != [8, 4, 4, 4, 12] {
            return Err(refused("it is not five groups of 8, 4, 4, 4 and 12 digits"));
        }
        let bytes = hex_bytes(&groups.concat()).ok_or_else(|| refused("it holds a character that is not a hexadecimal digit"))?;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&bytes);
        NodeId::from_uuid(uuid)
    }
}

impl PublicKey {
    /// The identifier this key gives (FR-005).
    pub fn id(&self) -> NodeId {
        NodeId::of(self)
    }
}

impl fmt::Display for NodeId {
    /// The identifier as 30 lowercase hexadecimal digits (FR-008).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for NodeId {
    /// The identifier's digits, named.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({self})")
    }
}

impl FromStr for NodeId {
    type Err = Error;

    /// The identifier of 30 hexadecimal digits.
    fn from_str(text: &str) -> Result<NodeId, Error> {
        let refused = |reason| Error::Text { form: "identifier", text: text.to_string(), reason };
        if text.len() != 2 * ID {
            return Err(refused("it is not 30 hexadecimal digits"));
        }
        let bytes = hex_bytes(text).ok_or_else(|| refused("it holds a character that is not a hexadecimal digit"))?;
        let mut id = [0u8; ID];
        id.copy_from_slice(&bytes);
        Ok(NodeId(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The public key of RFC 8032 §7.1, test 1.
    const PUBLIC: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3,
        0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    ];

    /// A deterministic stream of identifiers for the round trips: BLAKE3 of a counter.
    fn identifiers(count: u64) -> impl Iterator<Item = NodeId> {
        (0..count).map(|n| NodeId::of(&PublicKey(*blake3::hash(&n.to_le_bytes()).as_bytes())))
    }

    /// FR-005: the identifier is the first 15 bytes of BLAKE3-derive_key under lynx's context.
    #[test]
    fn the_identifier_is_the_derived_hash() {
        let expected = blake3::derive_key(CONTEXT, &PUBLIC);
        assert_eq!(NodeId::of(&PublicKey(PUBLIC)).to_bytes(), expected[..15]);
        assert_eq!(PublicKey(PUBLIC).id(), NodeId::of(&PublicKey(PUBLIC)));
    }

    /// FR-006: the address is `fd` followed by the identifier, and gives it back.
    #[test]
    fn the_address_carries_the_identifier() {
        let id = NodeId::of(&PublicKey(PUBLIC));
        let address = id.address();
        assert_eq!(address.octets()[0], 0xfd);
        assert_eq!(address.octets()[1..], id.to_bytes());
        assert_eq!(NodeId::from_address(address).unwrap(), id);
    }

    /// FR-006: an address outside fd00::/8 is refused.
    #[test]
    fn an_address_outside_the_range_is_refused() {
        let foreign: Ipv6Addr = "fc00::1".parse().unwrap();
        assert!(matches!(NodeId::from_address(foreign), Err(Error::NotLynxAddress { .. })));
    }

    /// FR-007: the UUID is version 8, RFC 9562 variant, with the two spare bits at zero.
    #[test]
    fn the_uuid_has_the_fixed_bits() {
        for id in identifiers(1000) {
            let uuid = id.uuid();
            assert_eq!(uuid[6] >> 4, 0x8);
            assert_eq!(uuid[8] >> 6, 0b10);
            assert_eq!(uuid[15] & 0b11, 0);
        }
    }

    /// FR-007, FR-008, SC-001: identifier ↔ address ↔ UUID round trips, for many identifiers.
    #[test]
    fn every_form_converts_back_without_loss() {
        for id in identifiers(100_000) {
            assert_eq!(NodeId::from_address(id.address()).unwrap(), id);
            assert_eq!(NodeId::from_uuid(id.uuid()).unwrap(), id);
            assert_eq!(NodeId::from_uuid_text(&id.uuid_text()).unwrap(), id);
            assert_eq!(NodeId::from_uuid_text(&id.urn()).unwrap(), id);
            assert_eq!(id.to_string().parse::<NodeId>().unwrap(), id);
        }
    }

    /// FR-007: a UUID of another version, variant, or with spare bits set, is refused.
    #[test]
    fn foreign_uuids_are_refused() {
        let good = NodeId::of(&PublicKey(PUBLIC)).uuid();
        let mut v4 = good;
        v4[6] = (v4[6] & 0x0f) | 0x40;
        assert!(matches!(NodeId::from_uuid(v4), Err(Error::NotLynxUuid { .. })));
        let mut variant = good;
        variant[8] &= 0x3f;
        assert!(matches!(NodeId::from_uuid(variant), Err(Error::NotLynxUuid { .. })));
        let mut spare = good;
        spare[15] |= 0b01;
        assert!(matches!(NodeId::from_uuid(spare), Err(Error::NotLynxUuid { .. })));
    }

    /// FR-008: the text forms are 30 hex digits, and the hyphenated UUID.
    #[test]
    fn the_text_forms() {
        let id = NodeId::of(&PublicKey(PUBLIC));
        assert_eq!(id.to_string().len(), 30);
        let text = id.uuid_text();
        assert_eq!(text.len(), 36);
        assert_eq!(&text[14..15], "8");
        assert!(id.urn().starts_with("urn:uuid:"));
        assert!("xyz".parse::<NodeId>().is_err());
        assert!(NodeId::from_uuid_text("not-a-uuid").is_err());
    }
}
