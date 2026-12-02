# Research: Pluggable cryptography, ML-KEM by default

## R1 — The post-quantum news of 2026-11-30

**What was published**: four papers by Anthropic, with formal proofs, on a quantum algorithm —
"galactic", quasi-polynomial — against certain ring and module lattice problems (Ring-LWE and
Module-LWE variants). Its advantage grows with the ring's degree; ML-KEM and ML-DSA keep the degree at
256 and raise the module's rank instead, so it does not reach them directly. No classical attack on a
mainstream lattice scheme improved. Chris Peikert: a "galaxy-sized computer" would be needed; Daniele
Micciancio: no imminent collapse; the CIRG review panel: far short of compromising the standards, and
NIST should prioritise standards on other mathematical foundations. Anthropic and the panel still
recommend ML-KEM and ML-DSA, ideally in hybrids. sntrup761 is a structured lattice too (degree 761,
non-cyclotomic); no source names it.

**Sources**: the WSJ report the maintainer named could not be fetched; read instead were Al Jazeera,
Inside AI, Quantum Zeitgeist, The Hacker News and Hive Security's blog (2026-12-01).

**Decision**: X25519MLKEM768 stays the default. The result is theoretical and quantum-only, and the
X25519 half keeps the session secret against any classical attacker even if ML-KEM fell. The news
argues for pluggability — a network can move to another family when one is standardized — and that
is what this feature delivers.

## R2 — The backend

**Decision**: rustls and iroh on aws-lc-rs (`aws_lc_rs` and `tls-aws-lc-rs` features) instead of ring.
rustls 0.23.46 offers on it the TLS 1.3 groups X25519MLKEM768, SecP256r1MLKEM768, MLKEM768,
MLKEM1024, X25519, secp256r1, secp384r1, and the suites AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305.
aws-lc-sys builds with a C compiler on aarch64-musl, from pre-generated bindings; the build image's
`build-base` has one. lynx's patch for the Initial packets already takes AES-128-GCM from whichever
backend is built.

**Rationale**: the maintainer's choice, as the most audited: AWS-LC's ML-KEM comes from mlkem-native,
formally verified, and its module holds a FIPS 140-3 validation (CMVP 5314).

## R3 — The interfaces of an application's own

**Decision**: two traits in `tls/`, speaking lynx's types only.

- **`CustomKeyExchange`**: the TLS group number; `start` gives a pending exchange with this end's
  share, which `complete`s with the peer's share into a secret; `respond`, by default start then
  complete, lets a key encapsulation answer the client's share at once.
- **`CustomCipherSuite`**: the TLS suite number and the hash of its key schedule (SHA-256 or SHA-384);
  key and tag lengths; `seal` and `open` a payload in place under a key, a 12-byte nonce and the
  associated data; `header_mask` from a key and a 16-byte sample; the limits of confidentiality and
  integrity.

Adapters in `tls/custom.rs` make them rustls's: a key exchange group, and a TLS 1.3 suite whose QUIC
packet key computes the nonce from the IV and the packet number and whose header protection applies
the mask as RFC 9001 §5.4.1 says; the hash and HKDF come from the backend's suite of the same hash.
QUIC never protects TLS records, so the suite's record encrypter and decrypter refuse to be used.

**Rationale**: rustls's own traits cannot appear in lynx's API (constitution, Principle IX); lynx's
are small enough to implement with any library.

## R4 — The options

**Decision**: `Options::peers` and `Options::servers`, each a `Profile` of two lists in order of
preference — `key_exchanges: Vec<KeyExchange>` and `cipher_suites: Vec<CipherSuite>` —, by default
`Profile::peers()` and `Profile::servers()`; `Options::group` stays, the number of lynx's sntrup761 +
X25519 when a profile names it. Each enum has a variant per built-in and a `Custom` one holding the
application's `Arc`. TOML: `[endpoint.crypto]` and `[endpoint.crypto.servers]`, each with
`key-exchanges` and `cipher-suites`; the application's own are set in the structures only. A list is
refused empty or with two entries under one number, and an application's suite with a key the TLS
library cannot hold (more than 32 bytes, or none).

## R5 — Randomness

**Decision**: the provider's random source stays the randomness interface — the handshake's random
fields —, and so does lynx's sntrup761 group. The backend's groups generate their keys from AWS-LC's
generator (AD-07). An application's own key exchange draws from whatever it chooses.

## R6 — Stock iroh relays, and the servers' profile

**Facts**: iroh takes one crypto provider for everything: its peer-to-peer TLS, its token key, and the
Web PKI client it speaks to relays (over HTTPS and WebSocket), to their QUIC address discovery, and to
DNS over HTTPS (`CaTlsConfig::client_config`). Stock iroh and iroh-relay build on ring by default: TLS
1.3 suites AES-256-GCM, AES-128-GCM and ChaCha20-Poly1305 — ChaCha20-Poly1305 is supported —, and key
exchanges X25519, secp256r1 and secp384r1 only: no ML-KEM. Built with `tls-aws-lc-rs`, iroh offers
X25519MLKEM768 too, ranked last unless rustls's `prefer-post-quantum` is on. A relay's certificate is
an ordinary Web PKI one, ECDSA or RSA.

**Decision**: two profiles. Between peers, lynx's: X25519MLKEM768 then X25519, ChaCha20-Poly1305 then
AES-256-GCM, Ed25519 alone to check a peer. Toward the transport's servers, a profile
apart: by default the backend's standard lists, X25519MLKEM768 first, then X25519, secp256r1,
secp384r1, and ChaCha20-Poly1305 then AES-256-GCM, with every signature scheme the backend
checks for the Web PKI — compatible with relays on ring and on aws-lc-rs. A third patch to iroh adds
`Builder::ca_crypto_provider`, which the Web PKI client takes when given, the endpoint's provider
otherwise. The randomness interface stays the source of both providers' handshake randoms. Relays
themselves stay off until their own feature; the servers' profile is in place for them.

**Rationale**: the maintainer's requirement — stock iroh relays work by default, and an application
may narrow the servers' profile at the cost of that compatibility. Negotiation is safe: TLS 1.3's
signed transcript keeps anyone in between from steering it lower.

**Who chooses**: in TLS 1.3 the accepting end chooses. rustls 0.23.46's server takes the dialer's
order for the key exchange always, and for the suite unless `ignore_client_order` is set; a dialer
ranking X25519 first would get X25519 from a lynx node even though the node ranks X25519MLKEM768 first.
The maintainer's requirement: an accepting lynx node serves ML-KEM first, X25519 after. So two patches
more: one to rustls, extending `ignore_client_order` to the key exchange group — the server agrees the
first group in its own order that the client offered, a HelloRetryRequest when the client sent no
share for it —, and one to iroh, setting `ignore_client_order` on the endpoint's server side. A dialing
lynx node sends shares for X25519MLKEM768 and X25519 at once, so between lynx nodes no retry is needed.

## R7 — A refusal the dialer learns late

**Facts**: found by the tests of this feature. When the accepting end refuses in the handshake — no key
exchange or suite in common, or no version in common (FR-005) — the dialer learns it from the alert at
once if its ClientHello fits one Initial packet, and only at its opening deadline if the ClientHello
spans two. X25519MLKEM768's share (1216 bytes) always makes it span two, as sntrup761's did. Two live
endpoints sharing one key, which the tests set up once, can also see one handshake's two packets sent
to both, so that neither completes; real nodes never share a key.

**Decision**: the accepting end still refuses in the handshake, and no connection opens; the dialer's
error is a timeout instead of the alert. The tests accept either where the ClientHello spans two
packets. The cause lies in the transport, to be raised upstream with the version case found in 007.
