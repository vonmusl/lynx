# Implementation Plan: A lookup among linked nodes

**Branch**: `feature/007-lookup-overlay` | **Specification**: [007-lookup](../../spec.md), with [005-configuration](../../../005-configuration/spec.md) and [004-transport](../../../004-transport/spec.md)

**Input**: the sixteen `[pending]` requirements of `specs/deviations.md` — 007 FR-001 to FR-014, 005 FR-001 and FR-003

## Summary

A node finds the whole key behind an address, and that node's locators, by asking the nodes it is
linked to, as Yggdrasil does — without carrying any traffic. Each node keeps a few links: admitted
lynx connections under their own protocol name, `lynx-lookup/1`. Over them the nodes build a tree
rooted at the lowest key, which the root announces under its signature; each tree link carries a
filter of the subnets reachable through it. A lookup by address, subnet or key follows only the links
whose filter matches; the node sought answers with a record its key signs, back along the lookup's
path. The asker checks the record against what it sought, keeps it, and hands its locators to the
transport, whose dial by key alone now finds nodes through the links as well as the public table.

The design is ironwood's lookup — the tree, the filters, the lookup that follows them — reimplemented
from its design ([LIT-IRONWOOD]); ironwood's traffic routing, coordinates and path discovery are left
out, as the constitution forbids forwarding traffic.

## Design Questionnaire

Asked of the maintainer before this plan, and answered: every recommendation taken.

| # | Question | Answer |
|---|---|---|
| Q1 | One lookup per network, over admitted links, or one global open overlay as Yggdrasil's? | Per network: links are admitted connections |
| Q2 | Amend the constitution (MINOR): Principle I names the lookup, carrying lookups and never traffic; Principle VI lets a node's statement about itself — a record, a root announcement — travel past its neighbours? | Amended: 3.1.0 |
| Q3 | A module of `lynx-core` behind a feature, or a crate of its own? | A module, `lookup`, behind the default feature `lookup` |
| Q4 | Which links: the configured peers and admitted peers that link in, capped at 32, or also every peer the application connects to? | The configured peers and those that link in, capped at 32 |
| Q5 | Defences: root-signed announcements, loop-free paths of at most 32 hops, a rate per link, only signed answers that match — or also ironwood's signatures per hop, or roots the operator pins? | Root-signed announcements, loop-free bounded paths, a rate per link, checked answers |
| Q6 | Filters: 8 192 bits, 8 positions per entry by BLAKE3, fixed by the protocol's version, or configurable? | Fixed, BLAKE3 |
| Q7 | Relays: right after this feature and before the VPN, or after it? | Right after this feature, before the VPN |

Settled in this plan, within those answers (research):
- The record is lynx's own type, signed by the identity key, not the transport's DNS packet (R2).
- A lookup's answer goes back along the links the lookup came by, held under its identifier (R5).
- One rate for every message of a link — 64 per second —, a 10 s hold for a lookup passed on, a
  settling time for a subnet's lookup, a 300 s lifetime for a record (R5, R6, R9).
- Of two links with the same peer, the one the lower key dialed stays (R7).

## Technical Context

**Crates affected**: `lynx-core` — a new module `lookup/`; `transport/` (links routed by their
protocol, the dial of a link, the known peers, the transport's lookup hook in `transport/found.rs`);
`identity/key.rs` and `tls/mod.rs` (signing a statement about the node itself); `config/` (the
options). `scripts/chain.sh` makes eight more throwaway nodes for the tests.

**New dependencies**: `blake3`, back in `lynx-core` (in the lock already, through the transport:
the lock does not grow), behind the feature `lookup` with `futures-util`, which the transport's lookup
hook needs for the stream it returns. 007 AD-01.

**Wire formats**: a new protocol on its own links, `lynx-lookup/1`: four messages — announcement,
filter, lookup, answer — and the record, each a type of `lookup/wire.rs` (data-model.md). Nothing
changes on the application's connections.

**Cryptography**: Ed25519 signatures by the node's identity key on two statements about the node
itself — the root's announcement and the record —, each under its own context string; BLAKE3 for
filter positions (AD-01). No new primitive.

**Hosts and networks**: only a real network shows the lookup's latency between continents; the tests
run trees of up to eight nodes on loopback, in the container with no network.

**Tests**: unit tests of the wire, the filter, the record, the tree and the rate in `lookup/tests.rs`;
socket tests of trees of nodes on loopback in the same file, with short intervals; `config/tests.rs`
for the options.

**Performance goals**: SC-001 — a lookup across eight nodes on loopback in under 500 ms; a filter
union and test are word operations on 128 words.

**Constraints**: every message is at most 4 KiB; every table a peer can fill is bounded; the lookup
module never names the transport's crates (`tests/contracts/wrapped-libraries.sh`).

## Standards Consulted

`LYNX_STANDARDS_DIR` is not set on this host: every citation carries `(clause not verified)`.
ironwood's `network/` was read at commit `0712ecc`, outside the repository, for the design; none of
its text is copied.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| LIT-IRONWOOD | `router.go`, `bloomfilter.go`, `pathfinder.go` | yes — the source, read | the root at the lowest key, filters per tree link and their union, the lookup by matching filters, the filter's size and positions, sending a filter only when it changes and an empty one off the tree |
| LIT-YGGDRASIL | the lookup of an address's key | no — clause not verified | the subnet-form key in the filters, so an address and its subnet find the same node |
| LIT-PKARR | the signed record | no — clause not verified | a record of locators, signed under the node's key, with the time it was made |
| BLAKE3 | §2 | no — clause not verified | the filter positions |
| RFC-7301 | §3.2 | no — clause not verified | the protocol name and version of a link |
| NIST-800-53 | SC-5, SI-10, SI-11 | no — clause not verified | the bounds and the errors |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| I Transfer Only, hard rule 3 | pass — 3.1.0: the lookup is named; links carry lookups and never traffic; nothing is stored, no key made, no link of a chain signed |
| II Fail Closed | pass — an answer that does not match, a subnet two keys answer, a forged or stale announcement: each refused or ignored |
| III Bernstein cryptography | pass — Ed25519 and BLAKE3 only |
| IV Audited First | pass with 007 AD-01 — BLAKE3's implementation, unaudited, as for the transport |
| V One key per purpose | pass — the node's key signs only statements about the node itself, under their own contexts |
| VI Every wire encrypted and authenticated | pass — 3.1.0: every link is a connection with the handshake and admission; the record and the announcement are statements about their signer, never about who hands them on |
| VII The address is the key | pass — a key found is taken only when it gives back the address sought |
| VIII P2P first | pass — traffic stays on direct connections; the lookup is one more way to be found with no server |
| IX Opaque library, typed protocol | pass — the transport's lookup hook is in `transport/`; every message is a type of `lookup/wire.rs` with its version in the protocol name |
| X Explicit errors | pass — `lookup::Error`, each variant naming the operation, the peer or target, the cause and the limit |
| XI Distrust of packages | pass — no package enters the lock |
| XIII Events first | pass — announcements and filters are sent when they change; timers only to renew the root, expire what aged and redial |
| Hard rules 4–9 | to be held in review |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| 005, 007 | the sixteen rows of `specs/deviations.md` | no lookup among nodes, no options for it | yes — they are this feature's requirements |

## Standards Deviations Found

None: the lookup departs from no standard. 007 AD-01 is an implementation without an audit, decided
by the maintainer.

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `specs/007-lookup/spec.md` | FR-001 to FR-014 | `[pending]` → `[implemented]` |
| `specs/005-configuration/spec.md` | FR-001, FR-003 | `[pending]` → `[implemented]` |

## Project Structure

### Documents of this feature

```text
specs/007-lookup/
├── spec.md
├── checklists/requirements.md
└── features/007-lookup-overlay/
    ├── plan.md              # this file
    ├── research.md
    ├── data-model.md
    ├── quickstart.md
    ├── contracts/public-api.md
    └── tasks.md
```

### Source code

```text
crates/lynx-core/Cargo.toml                 # blake3; the feature lookup
Cargo.toml                                  # blake3 built optimized in the dev profile
crates/lynx-core/src/lib.rs                 # pub mod lookup
crates/lynx-core/src/lookup/mod.rs          # the public types: State, LinkInfo, Error; the commands
crates/lynx-core/src/lookup/wire.rs         # the messages and the record, encoded and decoded whole
crates/lynx-core/src/lookup/filter.rs       # the 8 192-bit filter: positions, union, sparse form
crates/lynx-core/src/lookup/tree.rs         # announcements, the root, the parent, the children
crates/lynx-core/src/lookup/node.rs         # the node's task: links, lookups, answers, the cache
crates/lynx-core/src/lookup/tests.rs        # unit tests and trees of nodes on loopback
crates/lynx-core/src/transport/found.rs     # the transport's lookup hook: own locators in, records out
crates/lynx-core/src/transport/endpoint.rs  # links by protocol name; link dials; lookup(), lookup_state()
crates/lynx-core/src/transport/mod.rs       # the known peers
crates/lynx-core/src/identity/key.rs        # IdentityKey::sign
crates/lynx-core/src/tls/mod.rs             # Credentials::sign
crates/lynx-core/src/config/mod.rs          # Options::lookup
crates/lynx-core/src/config/toml.rs         # [endpoint.lookup]
crates/lynx-core/src/config/tests.rs
scripts/chain.sh                            # testset: net-0 to net-7
tests/contracts/cargo-deps.sh               # blake3 on the closed list
tests/contracts/wrapped-libraries.sh        # futures_util also in transport/found.rs
docs/lookup.md docs/organization.md docs/transport.md docs/config.md README.md AGENTS.md
```

**Structure decision**: the lookup's logic is a module of its own, `lookup/`, that speaks only
lynx's types — connections, streams, keys —; what touches the transport's crate stays in
`transport/`, so the transport is still named in one module alone (Principle IX).

## Complexity Tracking

> Not needed: no violation to justify.
