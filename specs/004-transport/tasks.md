# Tasks: Pluggable cryptography, ML-KEM by default

**Input**: [plan.md](plan.md), [research.md](research.md), [contracts/](contracts/), and the
specifications 004, 001 and 005. `[P]` marks a task that touches files no other open task touches.

## Phase 1 — The backend

- [X] T001 `crates/lynx-core/Cargo.toml`: rustls on `aws_lc_rs`, iroh on `tls-aws-lc-rs`; the lock regenerated; the build image builds aws-lc-sys; `tests/contracts/cargo-deps.sh` if the ceiling moves (R2)

## Phase 2 — The profile (004 FR-002, FR-018, FR-031; 001 FR-001)

- [X] T002 `tls/mod.rs`: `KeyExchange` and `CipherSuite`; the provider built from the lists, in order — the backend's groups and suites, lynx's hybrid under its number —, Ed25519 alone, the randomness interface as its source
- [X] T003 `tls/kx.rs`: the sntrup761 + X25519 hybrid as an option, unchanged in substance

## Phase 3 — The application's own (004 FR-032, FR-033)

- [X] T004 `tls/custom.rs`: `CryptoError`, `CustomKeyExchange`, `PendingExchange` and their adapter to a TLS group
- [X] T005 `tls/custom.rs`: `Hash`, `CustomCipherSuite` and its adapter to a TLS 1.3 suite with QUIC packet and header protection
- [X] T006 [P] `tls/tests.rs`: the providers of each profile; a test key exchange and a test suite

## Phase 4 — The options (005 FR-001, FR-003)

- [X] T007 `config/mod.rs`: `Options::peers`, `Options::servers`, the defaults, the refusals; `config/toml.rs`: `[endpoint.crypto]` and `[endpoint.crypto.servers]`; `config/tests.rs`
- [X] T008 `transport/endpoint.rs`: the peers' provider from the options, and the servers' provider (FR-034)
- [X] T008b `patches/iroh-1.5.0/0003-ca-crypto-provider.patch`: `Builder::ca_crypto_provider`, applied by `scripts/patched.sh`; the SHA256 file unchanged (R6)
- [X] T008c `patches/rustls-0.23.46/0001-server-group-order.patch` and `patches/iroh-1.5.0/0004-server-order.patch`: the accepting end's order decides the group and the suite; `[patch.crates-io]` takes rustls (R6)

## Phase 5 — Tests on loopback

- [ ] T009 `transport/tests.rs`: a connection under every built-in key exchange and every built-in suite; peers with no group or suite in common refused; the accepting end's first choice agreed over the dialer's; the test's own key exchange and suite carrying a connection; the handshake's randoms still drawn from the interface

## Phase 6 — Polish

- [X] T010 `docs/tls.md`, `docs/config.md`, `README.md`, `AGENTS.md`
- [ ] T011 Specifications: the eight requirements `[implemented]` with their code and test paths, their rows out of `specs/deviations.md`, in the same commit
- [ ] T012 `mise run test`, `mise run lint`, `mise run clippy`; the leak check; podman cleanup
