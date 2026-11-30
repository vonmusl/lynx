---

description: "Tasks of feature 001 — the transfer layer of lynx-net"
---

# Tasks: The transfer layer of lynx-net

**Input**: the design documents in `specs/004-transport/`, and the specifications of `specs/001-keys-and-identity`, `specs/002-certificates`, `specs/003-membership`, `specs/005-configuration`

**Prerequisites**: plan.md, spec.md (all five), research.md, data-model.md, contracts/

**Tests**: native tests in each module and in `crates/lynx-net/tests/`; contracts in `tests/contracts/`. A requirement ends `no test` only when its task says why.

**Organization**: by domain — each domain's stories are verifiable on their own once the foundation stands.

## Phase 1: Setup

**Purpose**: the workspace, the crate, the tooling the tests need

- [ ] T001 Create the workspace `Cargo.toml` (members `crates/*`, edition 2024, release profile defaults) and `crates/lynx-net/Cargo.toml` with the closed dependency list of plan.md and the features `os-random`, `toml`, `stream` (default on)
- [ ] T002 Create `crates/lynx-net/src/lib.rs` with the module tree of plan.md and the crate's `//!` documentation
- [ ] T003 [P] Write `scripts/certs.sh` (POSIX sh, openssl): `root`, `anchor`, `leaf`, `inspect`; Ed25519; never overwrites a file
- [ ] T004 [P] Port `tests/contracts/cargo-deps.sh` with its fixtures: the closed list per manifest section, no git or other registries, the exact pin of sntrup761, a ceiling on locked packages
- [ ] T005 [P] Port `tests/contracts/wrapped-libraries.sh` with its fixtures: quinn and quinn-proto only in `transport/`, rustls and webpki only in `tls/` and `cert/`, sntrup761 and curve25519-dalek only in `tls/kx.rs`, getrandom only in `random/`
- [ ] T006 Extend `tests/native.sh`: make the throwaway chains with `scripts/certs.sh` into `.build/test/certs` and export `LYNX_TEST_CERTS`; wire `tests/spec_format.rs` as a test target of `lynx-net`
- [ ] T007 Generate `Cargo.lock` in the build image and set the lock ceiling of `cargo-deps.sh`

---

## Phase 2: Foundation — keys and identity (001)

**Goal**: the randomness interface and the three names of a node

- [ ] T008 [P] [US-001] Tests first in `crates/lynx-net/src/random/mod.rs`: a counting generator sees every draw; a failing one fails the caller
- [ ] T009 [US-001] Implement `Random`, `RandomError`, `OsRandom` in `crates/lynx-net/src/random/mod.rs` (001 FR-001, FR-002)
- [ ] T010 [P] [US-001] Tests first in `crates/lynx-net/src/identity/key.rs`: PKCS #8 v1/v2 DER and PEM, seed, wrong algorithm and length refused, zeroized on drop, no Debug bytes
- [ ] T011 [US-001] Implement `IdentityKey`, `PublicKey` in `crates/lynx-net/src/identity/key.rs` (001 FR-003, FR-004)
- [ ] T012 [P] [US-001] Tests first in `crates/lynx-net/src/identity/mod.rs`: fixed vectors; round trips id ↔ address ↔ UUID for random keys; refusals of foreign addresses and UUIDs; text forms
- [ ] T013 [US-001] Implement `NodeId`, its address, UUID and text forms in `crates/lynx-net/src/identity/mod.rs` (001 FR-005 to FR-009)

**Checkpoint**: 001 verifiable on its own

---

## Phase 3: Certificates (002)

- [ ] T014 [P] [US-002] Tests first in `crates/lynx-net/src/cert/tests.rs`, over the chains of `LYNX_TEST_CERTS`: good chain, wrong root, too deep, not a CA, wrong algorithm, too long, presented out of order, expired and not yet valid under the host clock, the same at a fixed instant
- [ ] T015 [US-002] Implement `Certificate` and the DER reading in `crates/lynx-net/src/cert/mod.rs` and `crates/lynx-net/src/cert/der.rs` (002 FR-001)
- [ ] T016 [US-002] Implement `validate` and `ValidityCheck` in `crates/lynx-net/src/cert/mod.rs` (002 FR-002 to FR-009)

---

## Phase 4: Membership (003)

- [ ] T017 [P] [US-003] Tests first in `crates/lynx-net/src/lists/tests.rs`: first group that fits; no group refused; blocked leaf, blocked anchor, blocked group authority; live changes notify
- [ ] T018 [US-003] Implement `GroupName`, `Group`, `Whitelist`, `Blacklist`, `Lists`, `Refused` in `crates/lynx-net/src/lists/mod.rs` (003 FR-001 to FR-005)

---

## Phase 5: Transport (004) 🎯 the core

### Tests first

- [ ] T019 [P] [US-004] Port the key-exchange tests with the known answers to `crates/lynx-net/src/tls/kx/tests.rs`: agreement, share sizes, secret layout, damaged ciphertext, wrong lengths, RFC 7748 vectors, small-order keys, draws from `Random`, configurable group number
- [ ] T020 [P] [US-004] Port the QUIC key tests to `crates/lynx-net/src/transport/quic.rs`: CIDs unique, reset key, token key, draws from `Random`, only Initial uses AES
- [ ] T021 [P] [US-004] Port the endpoint suite to `crates/lynx-net/src/transport/tests.rs`: one port both ways, refusals (ALPN, root, group, blacklist, application check, identifier), versions, ceilings, silence and close codes, UDP blocked and back, echo, live revocation, redial, ICMP hints, datagrams
- [ ] T022 [P] [US-004] Port the keep-alive state-machine tests to `crates/lynx-net/src/transport/keepalive.rs`

### Implementation

- [ ] T023 [US-004] Implement the TLS profile — narrowed provider, signer, verifier, no resumption, ALPN — in `crates/lynx-net/src/tls/mod.rs` (004 FR-002 to FR-007)
- [ ] T024 [US-004] Implement the hybrid group with a configurable number in `crates/lynx-net/src/tls/kx.rs` (004 FR-002)
- [ ] T025 [US-004] Implement QUIC's configs, CIDs, reset and token keys in `crates/lynx-net/src/transport/quic.rs` (004 FR-018, FR-019, FR-022)
- [ ] T026 [US-004] Implement the UDP + TCP carrier in `crates/lynx-net/src/transport/path.rs` (004 FR-016, FR-017, FR-019)
- [ ] T027 [US-004] Implement admission and version negotiation in `crates/lynx-net/src/transport/confirm.rs` (004 FR-004, FR-007, FR-008)
- [ ] T028 [US-004] Implement streams in `crates/lynx-net/src/transport/stream.rs` and datagrams in `crates/lynx-net/src/transport/datagram.rs` (004 FR-010 to FR-012)
- [ ] T029 [US-004] Implement adaptive keep-alive in `crates/lynx-net/src/transport/keepalive.rs` (004 FR-015)
- [ ] T030 [US-004] Implement ICMP hints in `crates/lynx-net/src/transport/unreachable.rs` (004 FR-023)
- [ ] T031 [US-004] Implement `Endpoint`, `Connection`, `Peer`, `Ended`, `Event` and the errors in `crates/lynx-net/src/transport/mod.rs`, `endpoint.rs`, `error.rs` (004 FR-001, FR-009, FR-013, FR-014, FR-020, FR-021, FR-024)

**Checkpoint**: two endpoints talk on loopback, with every limit and refusal

---

## Phase 6: Configuration (005)

- [ ] T032 [P] [US-005] Tests first in `crates/lynx-net/src/config/tests.rs`: defaults, validation refusals with the path named, the TOML example equal to the configuration built in code, unknown keys refused
- [ ] T033 [US-005] Implement `Options` with its defaults and `Config` with validation in `crates/lynx-net/src/config/mod.rs` (005 FR-001 to FR-003, FR-005, FR-006)
- [ ] T034 [US-005] Implement the TOML reader in `crates/lynx-net/src/config/toml.rs` (005 FR-004)

---

## Phase N: Closing — the specification becomes the truth again

- [ ] T035 Update every requirement's state in the five specs (`[pending]` → `[implemented]` or `[field validation]`), filling **Code** and **Test** with the real paths
- [ ] T036 Remove every row from `specs/deviations.md` in the same commit as its state changes; the list ends empty
- [ ] T037 Write `specs/004-transport/checklists/field.md` with what only a real network confirms
- [ ] T038 [P] Write `docs/random.md`, `docs/identity.md`, `docs/cert.md`, `docs/membership.md`, `docs/tls.md`, `docs/transport.md`, `docs/config.md`, `docs/certs.md`, and the new lines of `docs/organization.md`; update `README.md`
- [ ] T039 Run `mise run test`, `mise run lint`, `mise run clippy` and `mise run spec-status`
- [ ] T040 Run `/speckit-converge` until nothing is left to add
- [ ] T041 Move plan.md, research.md, data-model.md, quickstart.md, contracts/ and this tasks.md to `specs/004-transport/features/001-transfer-layer/` (`git mv`) in the PR that closes the work

---

## Dependencies & Execution Order

- Setup → Foundation (001) → Certificates (002) → Membership (003) → Transport (004) → Configuration (005) → Closing.
- Transport depends on 001–003; configuration depends on every type it fills.
- Within each phase, the tests are written first and fail before the implementation.
