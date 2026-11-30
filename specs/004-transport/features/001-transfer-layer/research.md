# Research: the transfer layer on iroh

Each decision names what was chosen, why, and what else was weighed. The maintainer's answers to the
design questionnaire are cited as Q1 to Q9 of this rework.

## R1 — The transport: iroh 1.5.0

- **Decision**: iroh 1.5.0 with its QUIC stack noq 1.5, built `default-features = false` with
  `tls-ring`, and `portmapper` behind lynx's own feature. Relays disabled (Q1); no local-network
  discovery (Q2); no preset of iroh's operator.
- **Rationale**: the maintainer chose iroh; it dials by key, finds paths, migrates them, and is
  stable on its 1.x wire.
- **Alternatives**: the quinn endpoint built first (a hand-made UDP + TCP carrier, keep-alive and
  version negotiation, all of which iroh replaces).

## R2 — Two patches, applied to the crates.io release

- **Decision**: `patches/iroh-1.5.0/` and `patches/iroh-relay-1.5.0/` hold the release's SHA-256 (the
  `cksum` crates.io's index gives) and the patches; `scripts/patched.sh` downloads each `.crate` from
  `static.crates.io`, refuses a checksum that differs, unpacks it into `.build/patched/<name>-<version>`
  and applies the patches with `git apply`, refusing one that does not apply; the workspace's
  `[patch.crates-io]` points `iroh` and `iroh-relay` at those folders. `tests/native.sh` runs the script
  in its networked step, before `cargo fetch`.
  - `0001-quic-initial-suite` (both crates): the Initial packets' suite is taken from the provider when
    it offers AES-128-GCM, otherwise from ring's, through noq's `with_initial`; the provider can thus
    offer ChaCha20-Poly1305 alone.
  - `0002-session-resumption` (`iroh`): `Builder::session_resumption(false)` — no ticket kept or issued,
    no early data sent or accepted.
- **Rationale**: constitution Principle XI (amended): crates.io only, patches in the open; the
  maintainer keeps the patches in lynx for now rather than upstream.
- **Alternatives**: a git dependency on a fork (forbidden by Principle XI); vendoring the whole patched
  sources (thousands of lines under review instead of two hundred); AES-128-GCM offered after
  ChaCha20-Poly1305 (the deviation the patches close).

## R3 — The narrowed provider

- **Decision**: one `rustls` provider per (generator, group number) pair, made once and kept, as
  built: `TLS13_CHACHA20_POLY1305_SHA256` alone, the hybrid alone, Ed25519 alone in its verification
  table, the application's generator as `secure_random`. iroh takes it with `Builder::crypto_provider`;
  iroh's own verifiers check the raw public keys.
- **Rationale**: FR-002, FR-018; the provider is the one place TLS draws its random bytes.

## R4 — Credentials and iroh's key

- **Decision**: iroh's secret key is built from the identity key's 32-byte seed, and wiped with it.
  `curve25519-dalek` 5 and `ed25519-dalek` 3, the versions iroh uses.
- **Rationale**: one identity per node (FR-003); one version of each curve crate in the lock.

## R5 — Admission right after the handshake, in lynx's own dial and accept

- **Decision**: once the handshake has ended, lynx's dial and accept run admission before returning:
  the dialing end opens the first bidirectional stream; each end writes one admission message — its
  chain — and finishes its half; each reads the other's, bounded and within the opening deadline,
  validates it, checks that the leaf's key is the key the handshake proved (`remote_id`), and judges it
  against the lists and the application's check. A refusal closes the connection with the refusal's
  code; the application never holds a connection that was not admitted.
- **Rationale**: FR-004; constitution Principle VI, "Admission comes before the application". lynx owns
  every accept and every dial, so nothing else can reach the connection first.
- **Alternatives**: iroh's after-handshake hook (the same guarantee, with the admitted peer to be handed
  across by the connection's identity); certificates in the handshake (iroh speaks raw public keys
  only).

## R6 — The version in the ALPN

- **Decision**: the accepting end lists `name/v` for each version it speaks, newest first; the
  dialing end offers its versions newest first — the first as the dial's ALPN, the rest through
  `ConnectOptions::with_additional_alpns`; the agreed version is read from `Connection::alpn`.
- **Rationale**: FR-005 (Q5); TLS refuses a disjoint offer before any stream.
- **Observed**: the accepting end refuses with TLS's `no_application_protocol` alert, but the
  transport does not always pass that alert on to the dialing end, which then learns of the refusal
  only at its opening deadline. The accepting end's refusal is what the tests hold; the dialing end's
  late answer is a behaviour of the transport to raise upstream.

## R7 — Limits

- **Decision**: lynx accepts each `Incoming` itself: over the connection cap — open plus opening, dials
  included — it is refused (`Incoming::refuse`) before the handshake and the event published; otherwise
  it is accepted with lynx's server configuration (`accept_with`): QUIC's stream cap at the
  application's plus one for admission, the idle timeout, the datagram receive buffer, and no
  address-validation token (`ValidationTokenConfig::sent(0)`); no Retry is ever asked. The opening
  deadline bounds handshake and admission together.
- **Rationale**: FR-010, FR-012, FR-013, FR-014, FR-018.

## R8 — Keep-alive

- **Decision**: iroh's own heartbeat, every 5 s on the connection and on each path; no option.
- **Rationale**: FR-015. iroh's multipath keeps a path only while it hears from it — a path's idle
  timeout is at most 15 s and its keep-alive at most 5 s, a larger value being ignored with a warning —
  so the 15 s interval and the "off" setting first planned (Q5) cannot hold; the requirement follows the
  transport.

## R9 — The Mainline table

- **Decision**: `iroh-mainline-address-lookup`, behind lynx's feature `table` (on by default), added to
  the endpoint when the instance enables the table: publishing the endpoint's IP addresses and ports
  only, looking up a key dialed with no address. Its entry nodes are the table's customary ones, or
  those the configuration names; tests name a table of three nodes run on loopback
  (`n0_mainline::Testnet`).
- **Rationale**: FR-025, FR-026 (Q4); the table is the public distributed table of Principle VIII.
- **Note**: the crate's own smoke test is marked flaky; a loopback table needs a few seconds to settle,
  hence SC-002's 30 s.

## R10 — Port mapping

- **Decision**: iroh's port mapper (`portmapper` feature of iroh) behind lynx's feature `portmapper`,
  on by default; turned off per instance with `PortmapperConfig::Disabled`.
- **Rationale**: FR-027 (Q3).

## R11 — What the application sees

- **Decision**: the public API keeps its shape — `Endpoint`, `Connection`, `Peer`, `Stream`,
  `Sender`, `Receiver`, `Events`, `Event`, `Ended`, `Groups`, `Error` — with dials by `PublicKey`
  and `Locator`s; no iroh, noq, rustls or table type is named in a public signature.
- **Rationale**: FR-020; Principle IX.

## R13 — Chains of Ed25519 keys

- **Decision**: a link is a key, the key above it, and the Ed25519 signature of the key above over
  `lynx-chain-v1`, a zero byte, the key above and the key (spec 002): naming both ends under a context
  of its own, a link cannot be forged, moved under another key, or made by a signature meant for
  anything else (maintainer). A chain is up to four links, leaf first, each one's key above the next
  one's key; validation walks up from the leaf until the link whose key above is the group's authority,
  each signature checked with `ed25519-dalek`'s strict verification. The admission message carries the
  links as they are, 128 bytes each. Keys and links are
  hexadecimal text in the configuration; the identity key stays PKCS #8 PEM, as openssl writes it.
  `scripts/chain.sh` makes keys with `openssl genpkey` and signs links with `openssl pkeyutl -rawin`.
- **Rationale**: the maintainer's decision: the transport proves raw Ed25519 keys, so the chain need be
  nothing more. X.509 parsing, `rustls-webpki` and the SHA-256 of key identifiers leave with it.
- **Alternatives**: X.509 certificates (the first design); an expiry in each link (validity left to
  revocation through the blacklist, Assumptions of 002); ring's Ed25519, faster but not strict.
- **Measured**: a chain of four links validates in about 1.3 ms on a Raspberry Pi 4 — some 330 µs per
  strict verification, in pure Rust —, once per connection, beside a hybrid handshake that costs far
  more; 002 SC-002 holds it under two milliseconds.

## R12 — Dependencies and the lock

- **Decision**: the closed list of the plan; the ceiling raised to the lock's new count, measured
  when the lock is written.
- **Rationale**: Q8.
