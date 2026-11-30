# Research: The transfer layer of lynx-net

Each decision records what was chosen, why, and what else was weighed. The maintainer's answers to the
planning questionnaire are cited as Q-numbers.

## R1 — Workspace and edition

- **Decision**: a Cargo workspace at the root, members under `crates/`; `lynx-net` first, `lynx-vpn`
  with feature 002. Rust 1.97.0 (the build image's), edition 2024. `Cargo.lock` tracked.
- **Rationale**: a library and an application with separate dependency sets (maintainer, Q10).
- **Alternatives**: one package with a `bin` behind a feature — rejected by the maintainer.

## R2 — The identifier

- **Decision**: `NodeId` = the first 15 bytes of `blake3::derive_key("lynx 2026-11-30 node identifier", key)`,
  where `key` is the 32-byte Ed25519 public key.
- **Rationale**: key-derivation mode separates lynx's identifiers from every other use of BLAKE3 on the
  same key; 120 bits fill fd00::/8 exactly.
- **Alternatives**: the plain hash of the key — no domain separation; hashing the SPKI — ties the name to
  an encoding instead of the key.

## R3 — The address and the UUID

- **Decision**: address = `0xfd ‖ id[0..15]`. UUID = id bits 0–47, version `1000`, id bits 48–59,
  variant `10`, id bits 60–119, then `00` (001 FR-007, the table in 001's spec).
- **Rationale**: both forms carry exactly the 120 bits; conversions are bit moves, lossless both ways.
- **Alternatives**: spare bits right after the variant — equivalent; the chosen layout keeps the
  identifier's bits contiguous after the variant.

## R4 — The hybrid's group number

- **Decision**: configurable `u16`, default `0xFE31` (private-use, RFC 8446 §4.2.7).
- **Rationale**: no number is registered for sntrup761 + X25519; a registered number of another group
  would mislabel the exchange (Q16, Q16b).

## R5 — Validity of certificates

- **Decision**: `ValidityCheck::HostClock` (default) validates at the host's current time;
  `ValidityCheck::Fixed(instant)` validates at the instant the instance gives (Q14).
- **Rationale**: standard behaviour by default, with a deterministic choice for hosts without a clock.

## R6 — Chain validation

- **Decision**: rustls-webpki's end-entity path building, with the group's authority as the only trust
  anchor and the presented authorities as intermediates; Ed25519 as the only signature algorithm; the
  depth checked on the path found; any extended key usage accepted, since declared usage decides
  nothing (002 FR-007); a chain of more than four certificates refused before any signature.
- **Rationale**: an audited validator, constrained to lynx's profile; the same construction the source
  transfer layer used.

## R7 — Defaults (Q17, and "good recommended defaults whenever possible")

| Option | Default |
|---|---|
| listen address | `[::]:7523` (UDP and TCP; port chosen by the maintainer, IANA-unassigned) |
| application protocol (ALPN) | `lynx` |
| versions | `[1]` |
| key-exchange group number | `0xFE31` |
| validity check | host clock |
| message cap | 4 MiB |
| opening deadline (handshake, checks, negotiation) | 10 s |
| idle timeout | 30 s |
| connections | 64 |
| streams per connection | 16 |
| windows | 1 MiB per connection, 256 KiB per stream |
| keep-alive | adaptive, 25 s → 15 s (004 FR-015) |
| TCP fallback wait | 1 s |
| UDP probe while on TCP | 60 s |
| datagrams held unread | 1 MiB |

Required, with no default: the identity key, its chain, the whitelist.

**The port is a default, not a rule** (maintainer): every endpoint's listen address and every peer's
address an application dials override it, so any port can serve as a convention. The documentation
recommends that each project built on lynx — or each lynx-vpn node — pick a random port as its own
convention, rather than rely on 7523.

## R8 — Randomness

- **Decision**: `trait Random: Send + Sync { fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError>; }`,
  handed to the endpoint as `Arc<dyn Random>`. `OsRandom` (feature `os-random`) wraps `getrandom`. The
  trait feeds rustls's `SecureRandom`, the kx seeds and X25519 keys, quinn's endpoint seed, connection
  IDs, reset and token keys, and keep-alive jitter.
- **Rationale**: the application chooses its generator (maintainer); every draw goes through one door.

## R9 — Identity key input

- **Decision**: PKCS #8 v1 and v2 for Ed25519 (the forms openssl writes), in DER or PEM, read by their
  fixed structure; or the bare 32-byte seed. The key becomes an `ed25519-dalek` signing key, wrapped as a
  rustls signer, zeroized on drop.
- **Rationale**: no ASN.1 dependency for one fixed structure; openssl's output is accepted as is.

## R10 — Wire formats

- **Decision**: keep the source transfer layer's formats — version negotiation, stream tag, message
  framing, TCP path framing — as written in [contracts/wire.md](contracts/wire.md).
- **Rationale**: they are tested; nothing in lynx's decisions changes them.

## R11 — Datagrams

- **Decision**: enable QUIC datagrams once the version is agreed; expose `send_datagram`,
  `read_datagram` and `max_datagram_size`; bound the receive buffer (R7).
- **Rationale**: the tunnel of feature 002 carries packets without retransmission (004 FR-012).

## R12 — Certificates for tests and operators

- **Decision**: `scripts/certs.sh` (POSIX sh, openssl): `root`, `anchor`, `leaf` and `inspect`
  subcommands, Ed25519 throughout, writing PEM files at the paths it is given and never overwriting one.
  `tests/native.sh` runs it in the build image to make the test chains — good ones and each broken
  variant — into `.build/test/certs`, and points the tests at them with `LYNX_TEST_CERTS` (Q19).
- **Rationale**: certificates are external (constitution, Principle V); one script serves operators and
  tests.

## R13 — Feature flags

- **Decision**: `default = ["os-random", "toml", "stream"]`; each optional dependency behind its own
  flag (Q20).

## R14 — What is not ported

The Unix and TCP stream sockets and the blocking half; links; the device's built-in identity, sealed
anchors and every build-secret mechanism; issuance of certificates; the signed blacklist entries, the
authorship envelope and their order (replaced by plain lists, Q15); literal obfuscation and the custom
derives; the overlay above the transport.
