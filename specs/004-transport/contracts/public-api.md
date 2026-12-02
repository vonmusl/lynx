# Public API: Pluggable cryptography

## `tls`

```rust
pub enum KeyExchange {
    X25519MlKem768,            // the default's first; 0x11EC
    Secp256r1MlKem768, MlKem768, MlKem1024,
    X25519,                    // the default's second
    Secp256r1, Secp384r1,
    Sntrup761X25519,           // lynx's own, under Options::group (0xFE31 by default)
    Custom(Arc<dyn CustomKeyExchange>),
}

pub enum CipherSuite {
    ChaCha20Poly1305,          // the default's first
    Aes256Gcm,                 // the default's second
    Aes128Gcm,                 // in no default
    Custom(Arc<dyn CustomCipherSuite>),
}

pub struct CryptoError;        // new(reason), reason()

pub trait CustomKeyExchange: Send + Sync + Debug {
    fn group(&self) -> u16;
    fn start(&self) -> Result<Box<dyn PendingExchange>, CryptoError>;
    fn respond(&self, peer: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>; // default: start + complete
}

// KeyExchange and CipherSuite: from_word(&str), word() -> Option<&str>, number(); equal when the
// same built-in or the very same Arc.

pub trait PendingExchange: Send + Sync {
    fn share(&self) -> &[u8];
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
}

pub enum Hash { Sha256, Sha384 }

pub trait CustomCipherSuite: Send + Sync + Debug {
    fn suite(&self) -> u16;
    fn hash(&self) -> Hash;
    fn key_len(&self) -> usize;
    fn seal(&self, key: &[u8], nonce: &[u8; 12], aad: &[u8], payload: &mut [u8]) -> Result<[u8; 16], CryptoError>; // the tag
    fn open(&self, key: &[u8], nonce: &[u8; 12], aad: &[u8], payload: &mut [u8], tag: &[u8; 16]) -> Result<(), CryptoError>;
    fn header_mask(&self, key: &[u8], sample: &[u8; 16]) -> Result<[u8; 5], CryptoError>;
    fn confidentiality_limit(&self) -> u64; // default: 2^23
    fn integrity_limit(&self) -> u64;       // default: 2^36
}
```

## `tls` — profiles

```rust
pub struct Profile {
    pub key_exchanges: Vec<KeyExchange>,   // in order of preference
    pub cipher_suites: Vec<CipherSuite>,   // in order of preference
}

impl Profile {
    /// Between peers: X25519MLKEM768, X25519; ChaCha20-Poly1305, AES-256-GCM.
    pub fn peers() -> Profile;
    /// Toward the transport's servers: X25519MLKEM768, X25519, secp256r1, secp384r1;
    /// ChaCha20-Poly1305, AES-256-GCM — the backend's standard less AES-128-GCM, post-quantum first.
    pub fn servers() -> Profile;
}
```

## `config`

```rust
pub struct Options {
    // …
    pub peers: Profile,     // Profile::peers() by default
    pub servers: Profile,   // Profile::servers() by default
    pub group: u16,         // lynx's sntrup761 + X25519 group number; 0xFE31
}
```

```toml
[endpoint.crypto]                     # between peers
key-exchanges = ["x25519-mlkem768", "x25519"]
cipher-suites = ["chacha20-poly1305", "aes-256-gcm"]

[endpoint.crypto.servers]             # toward relays, their address discovery, DNS over HTTPS
key-exchanges = ["x25519-mlkem768", "x25519", "secp256r1", "secp384r1"]
cipher-suites = ["chacha20-poly1305", "aes-256-gcm"]

# key exchanges: x25519-mlkem768, secp256r1-mlkem768, mlkem768, mlkem1024, x25519, secp256r1,
#                secp384r1, sntrup761-x25519; suites: chacha20-poly1305, aes-256-gcm, aes-128-gcm
```

An application's own key exchange or suite goes in the structures: `KeyExchange::Custom(Arc::new(…))`.
