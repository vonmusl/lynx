# Tasks: A lookup among linked nodes

**Input**: [plan.md](plan.md), [research.md](research.md), [data-model.md](data-model.md),
[contracts/](contracts/), and the specifications 007, 005 and 004. `[P]` marks a task that touches
files no other open task touches.

## Phase 1 — Setup

- [x] T001 `blake3` back in `crates/lynx-core/Cargo.toml` and on the closed list of `tests/contracts/cargo-deps.sh`, its dev profile entry in the workspace `Cargo.toml`; the feature `lookup` = `blake3` + `futures-util`, on by default; `futures_util` allowed in `transport/found.rs` by `tests/contracts/wrapped-libraries.sh`; the lock unchanged in size (research R4, R8)
- [x] T002 [P] `scripts/chain.sh testset`: eight more throwaway nodes, `net-0` to `net-7`, under the anchor (research R11)
- [x] T003 [P] `identity/key.rs`: `IdentityKey::sign`; `tls/mod.rs`: `Credentials::sign` — a node's statement about itself; `identity/mod.rs`: a subnet's bytes in and out, for the wire (research R2, R3)

## Phase 2 — Foundation: the protocol (US1, US4)

- [x] T004 `lookup/wire.rs`: the four messages and the record of data-model.md, encoded, and decoded whole and bounded, refusing what is out of range (FR-002, FR-011, FR-012)
- [x] T005 `lookup/wire.rs`: the record signed under `lynx-lookup-record-v1`, and checked — its signature under its key, the key matching what was sought (FR-007, FR-008)
- [x] T006 `lookup/filter.rs`: the 8 192-bit filter — the positions by BLAKE3, insert, test, union, the sparse form (FR-005, AD-01)
- [x] T007 `lookup/tree.rs`: announcements signed and checked; the root, the parent and its margin, the children, the node's own announcement; the lifetimes (FR-003, FR-004)
- [x] T008 [P] `lookup/tests.rs`: unit tests — every message round trip and refusal; the record's signature, a tampered record, another key, an older record; the filter's positions, union and sparse form; the tree's choices and every refused announcement (SC-004); the rate

## Phase 3 — The node (US1, US2, US3, US4)

- [x] T009 `lookup/mod.rs`: `State`, `LinkInfo`, `Watch`, `Error`; the commands the endpoint sends the node (FR-013, FR-014)
- [x] T010 `lookup/node.rs`: the node's task — links in and out, one per peer, the cap; each link's reading loop with its rate and its writing queue; the tree and the filters sent when they change; the root renewed; the state published (FR-001, FR-003, FR-005, FR-012, FR-013)
- [x] T011 `lookup/node.rs`: lookups — asked once per target, sent and passed on by filters, held and dropped as research R5 says; answers passed back; answers taken or ignored (FR-008); the settling time of a subnet (R6); the records kept; the deadlines (FR-006 to FR-009)

## Phase 4 — The endpoint (US1, US2, US3; 005 FR-001, FR-003)

- [x] T012 `config/mod.rs`: `Options::lookup` — `Lookup`, `LookupPeer`, the defaults, the bounds; the application's protocol may not be `lynx-lookup`; `config/toml.rs`: `[endpoint.lookup]` and `[[endpoint.lookup.peers]]`
- [x] T013 `transport/endpoint.rs`, `transport/admit.rs`: the lookup's protocol on the endpoint when on; accepted connections routed by protocol; a link's dial; a task per configured peer with its back-off; links kept out of `accept` and the events (FR-001, FR-002, research R7)
- [x] T014 `transport/mod.rs`: the known peers, changed in one place (FR-009, research R10)
- [x] T015 `transport/found.rs`: the transport's lookup hook — the node's locators in, a record's locators out for a dial by key alone (FR-010, research R8)
- [x] T016 `transport/endpoint.rs`: `Endpoint::lookup` and `Endpoint::lookup_state` (FR-013)

## Phase 5 — Tests on loopback

- [x] T017 `lookup/tests.rs`: a line of eight nodes — the tree settles on the lowest key; a lookup by address from one end, under 500 ms (SC-001); by an address in a subnet; an unknown address at the deadline
- [x] T018 `lookup/tests.rs`: the public table off, a node dialed by its key alone three links away (SC-002)
- [x] T019 `lookup/tests.rs`: a ring of five — one root and one parent each; the root stops; a new root and every node found again within the lifetime and 10 s (SC-003)
- [x] T020 `lookup/tests.rs`: a stranger cannot link; with the lookup off, no link opens; two nodes configured with each other keep one link
- [x] T021 [P] `config/tests.rs`: the lookup's defaults, its TOML form, every refused value

## Phase 6 — Polish

- [x] T022 `docs/lookup.md` new; `docs/organization.md`, `docs/transport.md`, `docs/config.md`, `README.md`, `AGENTS.md`
- [x] T023 Specifications: the sixteen requirements `[implemented]` with their code and test paths, their rows out of `specs/deviations.md`, in the same commit
- [x] T024 `mise run test`, `mise run lint`, `mise run clippy`; the leak check
