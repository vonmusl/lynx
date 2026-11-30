# Tasks: the transfer layer of lynx-core, on iroh

**Input**: [plan.md](plan.md), [research.md](research.md), [data-model.md](data-model.md),
[contracts/](contracts/), and the five specifications. `[P]` marks a task that touches files no
other open task touches.

## Phase 1 — Setup: the patched transport

- [ ] T001 Write `patches/iroh-1.5.0/{SHA256,0001-quic-initial-suite.patch,0002-session-resumption.patch}` and `patches/iroh-relay-1.5.0/{SHA256,0001-quic-initial-suite.patch}` from the reviewed commits (research R2)
- [ ] T002 Write `scripts/patched.sh`: download each release, refuse a checksum that differs, unpack into `.build/patched/`, apply the patches, refuse one that does not apply; idempotent
- [ ] T003 Run it from `tests/native.sh`'s networked step, before `cargo fetch`
- [ ] T004 Rename `crates/lynx-net` to `crates/lynx-core` (`git mv`), and every reference to it in the workspace, contracts, scripts and documents
- [ ] T005 Workspace `Cargo.toml`: member `crates/lynx-core`, `[patch.crates-io]` for `iroh` and `iroh-relay`
- [ ] T006 `crates/lynx-core/Cargo.toml`: add `iroh`, `iroh-mainline-address-lookup` and `n0-mainline` (feature `table`), `portmapper` feature; drop `quinn`, `quinn-proto`, `chacha20poly1305`, `libc`; `curve25519-dalek` 5, `ed25519-dalek` 3

## Phase 2 — Foundation

- [ ] T007 Port `identity/key.rs` and `tls/kx.rs` to `ed25519-dalek` 3 and `curve25519-dalek` 5; their tests pass unchanged
- [ ] T008 `tls/mod.rs`: keep the provider (ChaCha20-Poly1305 alone, the hybrid alone, the generator) and `Credentials`; drop the certificate signer, the verifiers and the QUIC configs; give iroh's secret key from the identity key's seed
- [ ] T009 `config/mod.rs` and `config/toml.rs`: `KeepAlive::{Every, Off}` (15 s), `Table { enabled, bootstrap }`, `port_mapping`; drop `fallback` and `probe`; defaults and validation; TOML as contracts/config.md

## Phase 3 — US1 and US2: dial by key, admit, then carry data (P1)

- [ ] T010 `transport/error.rs`: the error type of contracts and FR-024; refusals and their close codes (contracts/wire.md)
- [ ] T011 `transport/admit.rs`: the hook — the admission message, its bounds and deadline, validation, leaf key = proven key, lists and the application's check; the admitted peer kept for the connection
- [ ] T012 `transport/endpoint.rs`: bind (secret key, provider, ALPNs per version, no relay, keep-alive, idle, windows, stream cap, datagram buffer, session resumption off, port mapper, table), the accept loop with the cap and `accept_with` (no token), dial by key at locators with the versions offered, events, close
- [ ] T013 `transport/mod.rs`: `Peer`, `Connection` (version from the ALPN, live re-judgement on list changes, `Ended`), `Event`, `Events`, `Groups`
- [ ] T014 [P] Socket suite `crates/lynx-core/tests/transport.rs`: connect both ways on loopback; ChaCha20-Poly1305 only; a dial to one key answered by another; refusal by group, by leaf mismatch, by blacklist, by the application's check; versions agreed and refused; a blocked peer revoked live

## Phase 4 — US3: messages and datagrams (P1)

- [ ] T015 `transport/stream.rs` on iroh's streams: tag, priority, whole messages, cap
- [ ] T016 [P] Tests: messages whole and capped, the cap refused; datagrams whole, over-maximum refused

## Phase 5 — US4: found with no server (P2)

- [ ] T017 `transport/table.rs` (feature `table`): the lookup added when enabled, IP locators only, entry nodes from the configuration
- [ ] T018 [P] Test: two endpoints on a three-node loopback table, one dialed by key alone (SC-002)

## Phase 6 — US5: limits and endings (P2)

- [ ] T019 [P] Tests: a dial over the cap refused before the handshake and reported once; a silent peer ends as silent; a second connection gets no ticket and no 0-RTT

## Phase 7 — Polish and convergence

- [ ] T020 `tests/contracts/cargo-deps.sh`: the new closed list, the two patched packages allowed as path sources and only those, the ceiling at the new lock count
- [ ] T021 `tests/contracts/wrapped-libraries.sh`: iroh, noq and the table crates only in `transport/`; rustls only in `tls/`
- [ ] T022 Documents: `docs/transport.md`, `docs/tls.md`, `docs/patches.md`, `docs/organization.md`, `README.md`, `AGENTS.md`
- [ ] T023 `mise run test`, `mise run clippy`, `mise run lint`, all green
- [ ] T024 Every requirement of 001 to 005 to `[implemented]` with its code and test paths; FR-025 and FR-027 also in `checklists/field.md`; `specs/deviations.md` emptied; plan and tasks moved to `features/001-transfer-layer/`
