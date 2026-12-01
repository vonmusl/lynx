# Tasks: Yggdrasil-derived addresses

**Input**: [plan.md](plan.md), [research.md](research.md), [data-model.md](data-model.md),
[contracts/](contracts/), and the specifications 001, 002, 004 and 005. `[P]` marks a task that touches
files no other open task touches.

## Phase 1 — Setup

- [x] T001 Remove `blake3` from `crates/lynx-core/Cargo.toml`, its `[profile.dev.package.blake3]` entry from the workspace `Cargo.toml`, and from the closed list of `tests/contracts/cargo-deps.sh`; likewise `rustls-webpki`, unused since chains of keys (research R7)

## Phase 2 — Foundation: the names (US1, US2, US3)

- [x] T002 `identity/mod.rs`: `Prefix` — `DEFAULT`, `new` refusing `00`, `01`, `20`–`3f`, `fe`, `ff` with the range named, `octet`, `Default` (FR-012, research R4)
- [x] T003 `identity/mod.rs`: `NodeId::of` as the derivation of data-model.md — the count capped at 127, the 112 bits after the first one bit, inverted (FR-005, research R2, R3, R5)
- [x] T004 `identity/mod.rs`: `NodeId::address` and `from_address` under a `Prefix`, refusing another octet and the subnets' half; `from_bytes`, the text and the UUID refusing the first bit set (FR-006, FR-007, FR-008)
- [x] T005 `identity/mod.rs`: `Subnet` — `NodeId::subnet`, `network`, `from_address`, `text`, `from_text` (FR-008, FR-010)
- [x] T006 `identity/mod.rs`: `PartialKey` — `NodeId::partial_key`, `Subnet::partial_key`, `bits`, `known`, `matches` (FR-011, research R6)
- [x] T007 `identity/key.rs`: `PublicKey::refusal` — not a point, small order, or a key whose first 128 bits are zero; `from_text` refuses with it (FR-013)
- [x] T008 `chain/mod.rs`: `Error::Key` carries the reason; `Link::from_bytes` refuses with `PublicKey::refusal` (002 FR-001, FR-013)

## Phase 3 — Tests of the names

- [x] T009 [P] `identity/mod.rs` tests: Yggdrasil's vectors under `fd` and `02`, its partial keys compared in every known bit (SC-004); a bitwise oracle written from FR-005's wording against the derivation for many keys; every count from 0 to 127 (SC-005); round trips and partial keys of a hundred thousand keys (SC-001); every refused prefix, address, identifier, text and UUID; the capped key whose partial key does not match it
- [x] T010 [P] `identity/key.rs` and `chain/tests.rs`: a key whose first 128 bits are zero refused as text and in a link, with its reason

## Phase 4 — The endpoint's prefix (004 FR-009, 005 FR-001, FR-003)

- [x] T011 `config/mod.rs`: `Options::prefix`, `fd` by default; `config/toml.rs`: `[endpoint] prefix`, an integer, refused through `Prefix::new` naming `endpoint.prefix`
- [x] T012 `transport/admit.rs`, `transport/endpoint.rs`, `transport/mod.rs`: the admission carries the prefix; `Peer::address` and `Peer::subnet` under it
- [x] T013 [P] `config/tests.rs`: the default, a configured octet, a refused octet; `transport/tests.rs`: a peer's address and subnet under a configured prefix

## Phase 5 — Polish

- [x] T014 `docs/identity.md`, `docs/config.md`, `docs/transport.md`, `docs/chain.md`, `README.md`, `AGENTS.md`: the names as Yggdrasil's, the prefix, the subnet, the partial key; BLAKE3 no longer named for identifiers
- [x] T015 Specifications: the twelve requirements `[implemented]` with their code and test paths, their rows out of `specs/deviations.md`, in the same commit
- [x] T016 `mise run test`, `mise run lint`, `mise run clippy`; the leak check
