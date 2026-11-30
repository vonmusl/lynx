//! # lynx-net — the transfer layer of lynx.
//!
//! lynx proves who a peer is, admits or refuses it, and carries bytes and packets between peers under
//! one end-to-end cipher. A node is its key: the key gives a 120-bit identifier, an IPv6 address in
//! `fd00::/8` and a UUID, all three convertible into one another ([`identity`]). A peer proves its key
//! with a chain of certificates validated against a root ([`cert`]), and is admitted by a whitelist of
//! groups and refused by a blacklist of keys ([`lists`]). Connections are QUIC whose handshake is
//! mutual TLS 1.3 with ChaCha20-Poly1305 and the sntrup761 + X25519 hybrid ([`tls`], [`transport`]).
//!
//! lynx persists nothing and generates no certificate: the application hands it its configuration
//! ([`config`]), its keys and its chains, made externally, and the generator every random byte comes
//! from ([`random`]).

pub mod cert;
pub mod config;
pub mod identity;
pub mod lists;
pub mod random;
pub mod tls;
pub mod transport;
