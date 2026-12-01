# Implementation Plan: The transfer layer of lynx-core, on iroh

**Branch**: `feature/001-transfer-layer` | **Specification**: [004-transport](../../spec.md), with [001-keys-and-identity](../../../001-keys-and-identity/spec.md), [002-chains](../../../002-chains/spec.md), [003-membership](../../../003-membership/spec.md), [005-configuration](../../../005-configuration/spec.md)

**Input**: every `[pending]` requirement of the five domains above — the whole of `specs/deviations.md`

## Summary

Finish the first crate of the workspace, renamed from `lynx-net` to `lynx-core`, with its transport
moved from a hand-built quinn endpoint onto iroh 1.5.0, and its chains from X.509 certificates to chains
of Ed25519 keys, each signed by the key above it, as iroh's identities are. The randomness interface,
the three names of a node and the lists stay as they are built; the configuration follows. The
transport becomes a thin, opaque wrapper around iroh: one endpoint on one UDP port, dialing by key,
mutual TLS 1.3 with raw public keys under lynx's narrowed provider — ChaCha20-Poly1305 alone, the
sntrup761 + X25519 hybrid alone, every TLS draw from the application's generator —, the chains of
keys exchanged and judged right after the handshake, before the dial or the accept returns, the version carried in the ALPN, tagged
streams of whole messages, datagrams, limits, events, the Mainline table and the router's port mapping.
iroh is built from its crates.io release with two patches of lynx's own (`patches/`, 004 AD-05).

## Technical Context

**Crates affected**: `crates/lynx-net` renamed `crates/lynx-core` (`git mv`); its `transport/` module
rewritten; `tls/` reduced to the provider and the hybrid. `lynx-vpn` arrives with feature 002.

**Language**: Rust 1.97.0, edition 2024, async on tokio.

**Dependencies** (closed list, held by `tests/contracts/cargo-deps.sh`):

| Crate | For | Reason | Public audit |
|---|---|---|---|
| `iroh` 1.5.0, patched (`tls-ring`; `portmapper` behind lynx's feature `portmapper`) | the transport, with `noq` 1.5 as its QUIC | reliability: a maintained peer-to-peer transport — 004 AD-03 | none — 004 AD-03 |
| `iroh-relay` 1.5.0, patched | iroh's own TLS helpers, where patch 0001 lives | carried by `iroh` | none — 004 AD-03 |
| `iroh-mainline-address-lookup` 0.6 — feature `table` | the Mainline table | simplicity: iroh's own record format and lookup | none — 004 AD-03 |
| `n0-mainline` 0.7 — feature `table` | the table's node, to name its entry nodes | carried by the lookup; named to configure it | none — 004 AD-03 |
| `rustls` 0.23.46 (`std`, `ring`) | the narrowed provider | reliability | Cure53, 2020 |
| `sntrup761` =0.4.0 | the post-quantum half | the only available implementation | none — 004 AD-01 |
| `curve25519-dalek` 5 | X25519 | reliability; the version iroh uses | Quarkslab, 2019 |
| `ed25519-dalek` 3 (`zeroize`) | the identity key, and iroh's | reliability; the version iroh uses | Quarkslab, 2019 (partial) |
| `blake3` 1.5 | identifiers | the constitution's hash | none — 001 AD-01 |
| `zeroize` 1.9, `subtle` 2.6 | wiping, constant-time comparison | simplicity | — |
| `tokio` 1.48 | the async runtime | reliability | — |
| `thiserror` 2 | typed errors | simplicity | — |
| `toml`, `serde` — feature `toml` | TOML into the structures | simplicity | — |
| `getrandom` — feature `os-random` | the shipped generator | simplicity | — |
| `futures-util` — feature `stream` | the event subscription as a stream | simplicity | — |

Leaving: `quinn`, `quinn-proto`, `chacha20poly1305` (the token AEAD iroh's QUIC builds itself),
`libc` (the error queue's hints and the TCP leg are gone) and `rustls-webpki` (no X.509 left: a link
is checked with `ed25519-dalek`'s strict verification, in `identity/`). `curve25519-dalek` and `ed25519-dalek` move
to the major versions iroh uses, so each is locked once.

**Wire and disk formats**: iroh's protocol — QUIC version 1 with TLS 1.3 and raw public keys; the
ALPN `name/version`; the admission message, the stream tag and the message framing as in
[contracts/wire.md](contracts/wire.md); the Mainline record is iroh's. Nothing goes to disk.

**Cryptography**: the closed list of the constitution, through the narrowed provider; AES-128-GCM only
for QUIC's Initial packets (patch 0001). Unaudited parts: 001 AD-01, 004 AD-01 to AD-03, accepted by
the maintainer; the transport's own draws, 004 AD-06; the patches, 004 AD-05.

**Hosts and networks**: port mapping against real routers and the public table on the real Internet
are field items of 004 (`checklists/field.md`); the tests run the table on loopback.

**Tests**: unit tests in each module; the socket suites in `crates/lynx-core/src/transport/tests.rs`; keys and chains by
`scripts/chain.sh` (openssl) in the test container; everything in the build image with no network,
iroh's patched sources prepared beforehand by `scripts/patched.sh` with the network.

**Performance goals**: those of the specifications' success criteria.

**Constraints**: the patched sources must exist before any cargo command (`[patch.crates-io]` points
at them); `tests/native.sh` prepares them in its networked step.

## Standards Consulted

`LYNX_STANDARDS_DIR` is not set on this host, so no clause was checked against its full text: every
citation carries `(clause not verified)`.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| RFC-8446 | §2.2, §4.2.7, §4.4 | no — clause not verified | no resumption; private-use groups; mutual authentication |
| RFC-7250 | §4.1 | no — clause not verified | raw public keys |
| RFC-9001 | §5.2 | no — clause not verified | the Initial packets' cipher, apart from the suites |
| RFC-9000 | §8.1, §10.1 | no — clause not verified | address validation, idle |
| RFC-9221 | §5 | no — clause not verified | datagrams |
| RFC-7301 | §3.2 | no — clause not verified | the version in the protocol name |
| BEP-0044 | — | no — clause not verified | signed records in the table |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| I Transfer Only, hard rule 3 | pass — no file, no environment variable, no key made and no link signed; iroh's secret key is built from the application's identity key |
| II Fail Closed | pass — an unknown version, a bad chain, a mismatched leaf, a blocked key or a timeout closes before the application |
| V Independent authorities | pass — keys and links made externally (openssl in the repository's tooling); lynx holds authorities' public keys only |
| III Bernstein cryptography | pass — ChaCha20-Poly1305 alone, the hybrid alone, Ed25519, BLAKE3; AES only in Initial packets (patch 0001) |
| IV Audited First | pass with accepted deviations — 001 AD-01, 004 AD-01 to AD-03, AD-05, AD-06 |
| VI Every wire encrypted | pass — raw public keys in the handshake, chains right after it, no resumption or early data on either end (patch 0002), no server name, no address-validation token |
| VII The address is the key | pass — a dial names the key; the proven key gives identifier, address and UUID |
| VIII P2P First | pass — direct paths, the Mainline table with its customary entry nodes, port mapping; no relay and no server of iroh's operator |
| IX Opaque library | pass — iroh, its QUIC types and the table crates named only in `transport/`; rustls only in `tls/`; `tests/contracts/wrapped-libraries.sh` |
| X Explicit errors | pass — one `thiserror` enum per module |
| XI Distrust of packages | pass — the closed list above; the lock ceiling raised to the new count; two patches under `patches/`, each release verified by its crates.io checksum |
| XIII Event-driven | pass — events published as they happen; timers only for keep-alive, idle and deadlines |
| Hard rules 5–9 | to be held in review |
| Hard rules 22–23 | pass — the image unchanged; patched sources and downloads under `.build/` |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| 001 to 005 | all 50 rows of `specs/deviations.md` | 001, 002, 003, 005: written, not yet converged; 004: built on quinn | yes — they are this feature's requirements |

## Standards Deviations Found

| Standard | What the standard asks | What the design does | Maintainer's decision |
|---|---|---|---|
| RFC-8446 §4.2.7 | a group number names one registered group, or a private-use one | private-use 0xFE31 by default, configurable | keep (Q16) |

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| 001, 003, 005 | every FR | `[pending]` → `[implemented]`, with their code and test paths under `crates/lynx-core` |
| 002 | every FR | `[pending]` → `[implemented]`: `cert/` replaced by `chain/` |
| 004 | FR-001 to FR-027 | `[pending]` → `[implemented]`; FR-025 and FR-027 also field items in `checklists/field.md` |
| 004 | SC-002 | the table's delay bound raised to 30 s, what a loopback table really takes |
| 004 | AD-05 | the safeguard names lynx's own tests of both patches |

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
Cargo.toml                                 # the workspace; [patch.crates-io] → .build/patched/
patches/iroh-1.5.0/                        # SHA256 of the release, 0001-*.patch, 0002-*.patch
patches/iroh-relay-1.5.0/                  # SHA256, 0001-*.patch
scripts/patched.sh                         # download, verify, unpack and patch into .build/patched/
scripts/chain.sh                           # openssl: keys, links, chains, inspect (replaces certs.sh)
crates/lynx-core/Cargo.toml
crates/lynx-core/src/lib.rs
crates/lynx-core/src/random/mod.rs
crates/lynx-core/src/identity/{mod,key}.rs
crates/lynx-core/src/chain/mod.rs           # Link, Chain, validation (replaces cert/)
crates/lynx-core/src/lists/mod.rs
crates/lynx-core/src/tls/mod.rs            # the narrowed provider, Credentials
crates/lynx-core/src/tls/kx.rs             # the sntrup761 + X25519 group
crates/lynx-core/src/transport/mod.rs      # Peer, Ended, Event, Events, Groups, Connection
crates/lynx-core/src/transport/endpoint.rs # Endpoint: bind, dial, accept, cap, close
crates/lynx-core/src/transport/admit.rs    # chains exchanged and judged, the version taken
crates/lynx-core/src/transport/stream.rs   # tagged streams of whole messages
crates/lynx-core/src/transport/table.rs    # the Mainline table (feature table)
crates/lynx-core/src/transport/error.rs
crates/lynx-core/src/config/{mod,toml}.rs
crates/lynx-core/src/transport/tests.rs    # socket suites
tests/contracts/cargo-deps.sh              # the closed list, the ceiling, the patched packages
tests/contracts/wrapped-libraries.sh
docs/transport.md docs/tls.md docs/chain.md docs/patches.md docs/organization.md
```

**Structure decision**: unchanged — one library crate, one module per domain concept, each wrapped
crate named in one module.

## Complexity Tracking

> Not needed: no violation to justify.
