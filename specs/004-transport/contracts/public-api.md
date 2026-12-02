# Public API: Pluggable cryptography

## `tls`

```rust
pub enum KeyExchange {
    X25519MlKem768,            // the default; 0x11EC
    Secp256r1MlKem768, MlKem768, MlKem1024,
    X25519, Secp256r1, Secp384r1,
    Sntrup761X25519,           // lynx's own, under Options::group (0xFE31 by default)
    Custom(Arc<dyn CustomKeyExchange>),
}

pub enum CipherSuite {
    ChaCha20Poly1305,          // the default
    Aes256Gcm, Aes128Gcm,
    Custom(Arc<dyn CustomCipherSuite>),
}

pub struct CryptoError;        // new(reason), reason()

pub trait CustomKeyExchange: Send + Sync + Debug {
    fn group(&self) -> u16;
    fn start(&self) -> Result<Box<dyn PendingExchange>, CryptoError>;
    fn respond(&self, peer: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>; // default: start + complete
}

pub trait PendingExchange: Send {
    fn share(&self) -> &[u8];
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
}

pub enum Hash { Sha256, Sha384 }

pub trait CustomCipherSuite: Send + Sync + Debug {
    fn suite(&self) -> u16;
    fn hash(&self) -> Hash;
    fn key_len(&self) -> usize;
    fn tag_len(&self) -> usize;
    fn seal(&self, key: &[u8], nonce: &[u8; 12], aad: &[u8], payload: &mut [u8]) -> Result<Vec<u8>, CryptoError>; // the tag
    fn open(&self, key: &[u8], nonce: &[u8; 12], aad: &[u8], payload: &mut [u8], tag: &[u8]) -> Result<(), CryptoError>;
    fn header_mask(&self, key: &[u8], sample: &[u8; 16]) -> Result<[u8; 5], CryptoError>;
    fn confidentiality_limit(&self) -> u64; // default: 2^23
    fn integrity_limit(&self) -> u64;       // default: 2^36
}
```

## `config`

```rust
pub struct Options {
    // …
    pub key_exchanges: Vec<KeyExchange>,   // in order of preference; [X25519MlKem768] by default
    pub cipher_suites: Vec<CipherSuite>,   // in order of preference; [ChaCha20Poly1305] by default
    pub group: u16,                        // lynx's sntrup761 + X25519 group number; 0xFE31
}
```

```toml
[endpoint.crypto]
key-exchanges = ["x25519-mlkem768"]   # also: secp256r1-mlkem768, mlkem768, mlkem1024, x25519, secp256r1, secp384r1, sntrup761-x25519
cipher-suites = ["chacha20-poly1305"] # also: aes-256-gcm, aes-128-gcm
```
