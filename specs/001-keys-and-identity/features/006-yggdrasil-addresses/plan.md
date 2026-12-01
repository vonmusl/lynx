# Implementation Plan: Yggdrasil-derived addresses

**Branch**: `feature/006-yggdrasil-addresses` | **Specification**: [001-keys-and-identity](../../spec.md), with [002-chains](../../../002-chains/spec.md), [004-transport](../../../004-transport/spec.md), [005-configuration](../../../005-configuration/spec.md)

**Input**: the twelve `[pending]` requirements of `specs/deviations.md` — 001 FR-005 to FR-008 and FR-010 to FR-013, 002 FR-001, 004 FR-009, 005 FR-001 and FR-003

## Summary

A node's names stop being a BLAKE3 hash of its key and carry the key's own leading bits, derived as
Yggdrasil derives its addresses: a lynx address is Yggdrasil's for the same key, with the first octet
`02` replaced by lynx's prefix octet, `fd` by default and configurable. Each name gives back a partial
key that a whole key, found elsewhere, is matched against; each node also has a /64 subnet. The
derivation is a fresh Rust implementation of the layout the specification states — bit-identical to
Yggdrasil's, tested against Yggdrasil's own vectors — written with whole-word operations on `u128`
rather than translated from the Go. The prefix becomes an option of the endpoint; a peer's address
and subnet follow it. `blake3` leaves `lynx-core`.

## Design Questionnaire

Asked of the maintainer before this plan, and answered.

| # | Question | Answer |
|---|---|---|
| Q1 | The prefix: `fd00::/8` with the subnet bit at the top of the count's octet, or Yggdrasil's `200::/7` verbatim? | `fd` by default, and configurable — so that subnets, and later other uses, can lay out their own ranges |
| Q2 | A line-by-line translation of `address.go` (LGPLv3 notice, lynx in effect LGPL-3.0-only) or a fresh implementation, bit-identical? | A fresh implementation; lynx stays LGPL-3.0-or-later, Yggdrasil cited as the design |
| Q3 | The subnet form now, routed later? | Now |
| Q4 | 2^113 key generations, at the least, to take over an address, against 2^120 today? | Accepted |
| — | Where the lookup overlay goes in the roadmap | Before the VPN, so the VPN's first version has it |

Settled in this plan, within those answers (research R2, R4):
- The octets a prefix may not take: `00`, `01`, `20`–`3f`, `fe`, `ff`.
- The prefix is `[endpoint] prefix` in TOML.

## Technical Context

**Crates affected**: `lynx-core` only — `identity/`, `chain/` (the key refusal), `transport/` (the
peer's address and subnet), `config/` (the option).

**New dependencies**: none. `blake3` leaves `lynx-core`'s manifest; it stays in the lock, where `iroh`
and `iroh-relay` use it. `rustls-webpki`, declared but unused since chains of keys, leaves too.

**Wire and disk formats**: nothing on the wire changes — identifiers, addresses and UUIDs are names
computed locally, and never sent. Every node's address, subnet and UUID change; there is no earlier
release to stay compatible with.

**Cryptography**: none is added; the identifier takes bits of the key instead of a hash. 001 AD-01
(BLAKE3 without an audit) leaves with BLAKE3's use.

**Hosts and networks**: nothing only a real network confirms.

**Tests**: unit tests in `identity/mod.rs` (Yggdrasil's vectors, a bitwise oracle written from the
rule, round trips, every count, the partial key, the prefix, the refusals), `identity/key.rs`,
`chain/tests.rs`, `config/tests.rs`, and the socket suite in `transport/tests.rs` for the peer's names
under a configured prefix; all in the container with no network.

**Performance goals**: none fixed; a derivation is a few word operations.

**Constraints**: the identifier stays 120 bits and the UUID layout stays, so `NodeId`'s size and its
uses in errors do not change.

## Standards Consulted

`LYNX_STANDARDS_DIR` is not set on this host: every citation carries `(clause not verified)`.
Yggdrasil's `address.go` was read at commit `2c7f050`, outside the repository, for the derivation and
its vectors; none of its text is copied.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| LIT-YGGDRASIL-ADDRESS | `AddrForKey`, `SubnetForKey`, `GetKey`, the tests' vectors | yes — the source, read | the layout, the octet mapping, the partial key, the test vectors |
| RFC-4193 | §3.1 | no — clause not verified | `fd` as the default prefix |
| RFC-4291 | §2.2, §2.3, §2.4 | no — clause not verified | text forms, the /64 notation, the ranges a prefix may not take |
| RFC-9562 | §5.8 | no — clause not verified | the UUID layout, unchanged |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| I Transfer Only, hard rule 3 | pass — names are computed, nothing is stored or signed |
| II Fail Closed | pass — a refused octet, a node name with its subnet bit set, a key that names no node: each refused with its reason |
| III Bernstein cryptography | pass — no primitive added; the identifier no longer uses one |
| IV Audited First | pass — an unaudited implementation (BLAKE3) leaves lynx's own code |
| VII The address is the key | pass — the principle as amended in 3.0.0: the key's leading bits, the configurable octet, the subnet, the partial key, the refusal |
| IX Opaque library | pass — no new crate; `Prefix`, `Subnet` and `PartialKey` are lynx's own types |
| X Explicit errors | pass — new variants of `identity::Error` and `chain::Error`, each naming the value and the reason |
| XI Distrust of packages | pass — one direct dependency fewer |
| XII Standards | pass with AD-02 of 001 — a prefix outside the Unique Local range only on the operator's choice |
| Hard rules 5–9 | to be held in review |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| 001, 002, 004, 005 | the twelve rows of `specs/deviations.md` | the BLAKE3 identifier, the fixed `fd`, no subnet or partial key, no refusal of a key that names no node | yes — they are this feature's requirements |

## Standards Deviations Found

| Standard | What the standard asks | What the design does | Maintainer's decision |
|---|---|---|---|
| RFC-4193 §3.1, RFC-4291 §2.4 | local addresses in `fd00::/8` | `fd` by default; another octet when the operator configures one, refusing the ranges with an assigned meaning | keep — the maintainer asked for a configurable prefix (Q1): 001 AD-02 |

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `specs/001-keys-and-identity/spec.md` | FR-005 to FR-008, FR-010 to FR-013 | `[pending]` → `[implemented]` |
| `specs/002-chains/spec.md` | FR-001 | `[pending]` → `[implemented]` |
| `specs/004-transport/spec.md` | FR-009 | `[pending]` → `[implemented]` |
| `specs/005-configuration/spec.md` | FR-001, FR-003 | `[pending]` → `[implemented]` |

## Project Structure

### Documents of this feature

```text
specs/001-keys-and-identity/
├── spec.md
├── checklists/requirements.md
├── plan.md              # this file
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/public-api.md
└── tasks.md
```

### Source code

```text
Cargo.toml                                  # the blake3 profile entry goes
crates/lynx-core/Cargo.toml                 # blake3 goes
crates/lynx-core/src/identity/mod.rs        # Prefix, NodeId, Subnet, PartialKey; the derivation
crates/lynx-core/src/identity/key.rs        # PublicKey::refusal: not a point, small order, names no node
crates/lynx-core/src/chain/mod.rs           # Error::Key carries the reason
crates/lynx-core/src/chain/tests.rs
crates/lynx-core/src/transport/mod.rs       # Peer: prefix, address(), subnet()
crates/lynx-core/src/transport/admit.rs     # Admission carries the prefix
crates/lynx-core/src/transport/endpoint.rs
crates/lynx-core/src/transport/tests.rs
crates/lynx-core/src/config/mod.rs          # Options::prefix
crates/lynx-core/src/config/toml.rs         # [endpoint] prefix
crates/lynx-core/src/config/tests.rs
tests/contracts/cargo-deps.sh               # blake3 leaves the closed list
docs/identity.md docs/config.md docs/transport.md docs/chain.md README.md AGENTS.md
```

**Structure decision**: unchanged — the names stay in `identity/`, the one place that derives them.

## Complexity Tracking

> Not needed: no violation to justify.
