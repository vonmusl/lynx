# Implementation Plan: The transfer layer of lynx-net

**Branch**: `feature/001-transfer-layer` | **Specification**: [004-transport](spec.md), with [001-keys-and-identity](../001-keys-and-identity/spec.md), [002-certificates](../002-certificates/spec.md), [003-membership](../003-membership/spec.md), [005-configuration](../005-configuration/spec.md)

**Input**: every `[pending]` requirement of the five domains above — the whole of `specs/deviations.md`

## Summary

Create the Cargo workspace and its first crate, `lynx-net`: the randomness interface and the three
names of a node; reading certificates and validating chains against a root, by the configured
validity method; the whitelist and the blacklist, judged live; the transport — one QUIC endpoint on
one port, UDP and TCP, whose handshake is mutual TLS 1.3 with ChaCha20-Poly1305 and the
sntrup761 + X25519 hybrid under a configurable group number —, version negotiation, tagged streams,
datagrams, adaptive keep-alive; and the configuration structures with recommended defaults, read from
TOML text. The design follows an existing, tested transfer layer, rewritten to lynx's constitution:
nothing persisted, no certificate generated, randomness pluggable, no literal obfuscation.
Certificates for tests and for operators come from one openssl script.

## Technical Context

**Crates affected**: new workspace at the root; new crate `crates/lynx-net`. `lynx-vpn` arrives with
feature 002.

**Language**: Rust 1.97.0, edition 2024, async on tokio.

**New dependencies** (closed list, held by `tests/contracts/cargo-deps.sh`):

| Crate | For | Reason | Public audit |
|---|---|---|---|
| `quinn` 0.11, `quinn-proto` ≥ 0.11.19, `quinn-udp` ≥ 0.5.16 | QUIC | reliability: a mature QUIC stack | none — 004 AD-03 |
| `rustls` 0.23.46 (`std`, `ring`), `ring` | TLS 1.3 and its primitives | reliability | Cure53, 2020 |
| `rustls-webpki` 0.103 (`ring`) | chain validation | reliability | Cure53, 2020 (as webpki) |
| `sntrup761` =0.4.0 (`kgen`, `ecap`, `dcap`) | the post-quantum half | the only available implementation | none — 004 AD-01 |
| `curve25519-dalek` 4.1 | X25519 | reliability | Quarkslab, 2019 |
| `ed25519-dalek` 2 (`zeroize`) | the identity key as a TLS signer | reliability | Quarkslab, 2019 (partial) |
| `blake3` 1.5 | identifiers, QUIC keys | the constitution's hash | none — 001 AD-01 |
| `chacha20poly1305` 0.10 | the QUIC token AEAD | the constitution's cipher | NCC Group, 2020 |
| `zeroize` 1.9, `subtle` 2.6 | wiping, constant-time comparison | simplicity | — |
| `tokio` 1.48 | the async runtime | reliability | — |
| `libc` 0.2 | socket options, the error queue | simplicity | — |
| `thiserror` 2 | typed errors | simplicity | — |
| `toml`, `serde` — feature `toml` | TOML into the structures | simplicity | — |
| `getrandom` — feature `os-random` | the shipped generator | simplicity: the OS's generator, no algorithm of its own | — |
| `futures-util` — feature `stream` | the event subscription as a stream | simplicity | — |

The three optional crates are each behind a feature flag, all on by default, so a user can opt out
(maintainer, Q20).

**Wire and disk formats**: QUIC version 1 carrying TLS 1.3; the hybrid's group number configurable,
0xFE31 by default; ALPN `lynx` by default; the version negotiation, the stream tag, the message framing
and the TCP path's framing as in [contracts/wire.md](contracts/wire.md). Nothing goes to disk.

**Cryptography**: the closed list of the constitution, implemented as the table above says; the
unaudited parts are Accepted Deviations 001 AD-01 and 004 AD-01 to AD-04, accepted by the maintainer.

**Hosts and networks**: the TCP path on networks that really block UDP, keep-alive against real NAT
binding timeouts, ICMP hints from real routers — `checklists/field.md` of 004.

**Tests**: unit tests in each module; socket suites in `crates/lynx-net/tests/`; the spec-format twin
as a test target of `lynx-net`; certificates made by `scripts/certs.sh` (openssl) in the test
container before `cargo test`, into `.build/test/certs`; the sntrup761 known answers in
`tests/fixtures/sntrup761/`; everything in the build image with no network.

**Performance goals**: those of the specifications' success criteria.

**Constraints**: Linux first — the ICMP hints read Linux's error queue and are compiled only there;
x86_64 test builds need AVX2 for sntrup761's vector code.

## Standards Consulted

`LYNX_STANDARDS_DIR` is not set on this host, so no clause was checked against its full text: every
citation carries `(clause not verified)`. The maintainer can point the variable at the texts to have
the clauses verified in a later pass.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| RFC-8446 | §4.2.7, §4.4 | no — clause not verified | private-use groups; mutual authentication |
| RFC-9000 | §5, §10, §17.2 | no — clause not verified | connection IDs, idle, reset, fixed bit |
| RFC-9001 | §5 | no — clause not verified | Initial and Retry protection |
| RFC-9221 | §5 | no — clause not verified | datagrams |
| RFC-5280 | §6.1 | no — clause not verified | path validation |
| RFC-9562 | §5.8 | no — clause not verified | the UUID layout |
| RFC-4193 | §3.1 | no — clause not verified | the address layout |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| I Transfer Only, hard rule 3 | pass — `lynx-net` writes no file, opens no file (the TOML reader takes text), reads no environment variable, generates no key or certificate; tests and operators make certificates with openssl |
| II Fail Closed | pass — a configuration is validated whole; a failed draw fails the operation |
| III Bernstein cryptography | pass — the closed list only; SHA-256 only inside TLS's key schedule; AES only in QUIC's Initial and Retry |
| IV Audited First | pass with accepted deviations — 001 AD-01, 004 AD-01 to AD-04, accepted by the maintainer |
| V Independent authorities | pass — roots and everything under them are made externally; lynx holds the root's certificate only |
| VI Every wire encrypted | pass — no clear path; every input bounded |
| VII The address is the key | pass — identifier, address and UUID from the key; the dialed identifier checked in the handshake |
| VIII P2P First | pass — direct connections; relays are a later domain |
| IX Opaque library | pass — quinn, rustls, webpki, sntrup761 and the curves named only in their modules (`tests/contracts/wrapped-libraries.sh`) |
| X Explicit errors | pass — one `thiserror` enum per module |
| XI Distrust of packages | pass — the closed list above, held by `tests/contracts/cargo-deps.sh` with a lock ceiling |
| XIII Event-driven | pass — the endpoint publishes its events; timers only for keep-alive, idle and retry |
| Hard rules 5–9 (code structure, `///`) | to be held in review |
| Hard rule 22–23 (one image, incremental) | pass — `image/Containerfile` unchanged but for openssl, already there |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| `specs/001-keys-and-identity/spec.md` to `specs/005-configuration/spec.md` | all 53 rows of `specs/deviations.md` | nothing: the crate does not exist | yes — they are this feature's requirements |

## Standards Deviations Found

| Standard | What the standard asks | What the design does | Maintainer's decision |
|---|---|---|---|
| RFC-8446 §4.2.7 | a group number names one registered group, or a private-use one | the hybrid has no registered number; private-use 0xFE31 by default, configurable | keep — configurable, private-use default (Q16, Q16b) |

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `specs/001-keys-and-identity/spec.md` | FR-001 to FR-009 | `[pending]` → `[implemented]` |
| `specs/002-certificates/spec.md` | FR-001 to FR-009 | `[pending]` → `[implemented]` |
| `specs/003-membership/spec.md` | FR-001 to FR-005 | `[pending]` → `[implemented]` |
| `specs/004-transport/spec.md` | FR-001 to FR-024 | `[pending]` → `[implemented]`; FR-016, FR-015, FR-023 also `[field validation]` items in `checklists/field.md` where only a real network confirms |
| `specs/005-configuration/spec.md` | FR-001 to FR-006 | `[pending]` → `[implemented]` |

## Project Structure

### Documents of this feature

```text
specs/004-transport/
├── spec.md
├── checklists/          # requirements.md, field.md
├── plan.md              # this file
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/           # public-api.md, wire.md, config.md
└── tasks.md
```

### Source code

```text
Cargo.toml                                 # the workspace
Cargo.lock
crates/lynx-net/Cargo.toml
crates/lynx-net/src/lib.rs
crates/lynx-net/src/random/mod.rs          # the Random trait; OsRandom (os-random)
crates/lynx-net/src/identity/mod.rs        # NodeId, its address and UUID, text forms
crates/lynx-net/src/identity/key.rs        # IdentityKey: PKCS #8 or seed, wiped
crates/lynx-net/src/cert/mod.rs            # Certificate, validation, ValidityCheck
crates/lynx-net/src/cert/der.rs            # the minimal DER reading lynx needs
crates/lynx-net/src/lists/mod.rs           # Group, Whitelist, Blacklist, judging, live changes
crates/lynx-net/src/tls/mod.rs             # the narrowed provider, the signer, the verifier
crates/lynx-net/src/tls/kx.rs              # the sntrup761 + X25519 group
crates/lynx-net/src/transport/mod.rs       # Endpoint, Connection, Ended, Event
crates/lynx-net/src/transport/endpoint.rs
crates/lynx-net/src/transport/quic.rs      # QUIC configs, CIDs, reset and token keys
crates/lynx-net/src/transport/path.rs      # the UDP + TCP carrier
crates/lynx-net/src/transport/confirm.rs   # admission and version negotiation
crates/lynx-net/src/transport/stream.rs
crates/lynx-net/src/transport/datagram.rs
crates/lynx-net/src/transport/keepalive.rs
crates/lynx-net/src/transport/unreachable.rs  # Linux only
crates/lynx-net/src/transport/error.rs
crates/lynx-net/src/config/mod.rs          # Config, Options, defaults, validation
crates/lynx-net/src/config/toml.rs         # the TOML reader (toml)
crates/lynx-net/tests/transport.rs         # socket suites
scripts/certs.sh                           # openssl: root, anchor, leaf, inspect
tests/contracts/cargo-deps.sh              # the closed dependency list
tests/contracts/wrapped-libraries.sh       # each wrapped crate in its module
tests/fixtures/sntrup761/                  # known answers
docs/random.md docs/identity.md docs/cert.md docs/membership.md docs/tls.md docs/transport.md docs/config.md docs/certs.md
```

**Structure decision**: one library crate with one module per domain concept, so that each wrapped
crate is named in one module (Principle IX) and each module has its document.

## Complexity Tracking

> Not needed: no violation to justify.
