# Implementation Plan: Pluggable cryptography, ML-KEM by default

**Branch**: `feature/011-pluggable-crypto` | **Specification**: [004-transport](../../spec.md), with [001-keys-and-identity](../../../001-keys-and-identity/spec.md) and [005-configuration](../../../005-configuration/spec.md)

**Input**: the nine `[pending]` requirements of `specs/deviations.md` — 004 FR-002, FR-018,
FR-031 to FR-034; 001 FR-001; 005 FR-001, FR-003

## Summary

lynx's TLS stops being one fixed profile. The default becomes X25519MLKEM768 — ML-KEM-768 and X25519
together, then X25519 — with ChaCha20-Poly1305, then AES-256-GCM, all on AWS-LC through aws-lc-rs, which replaces ring as the TLS
backend. Every TLS 1.3 key exchange and cipher suite the backend implements, and lynx's own
sntrup761 + X25519 hybrid, become choices an endpoint lists in its order of preference, from the
option structures or TOML. And an application can plug in a key exchange and a cipher suite of its
own, through two lynx traits, with any code and any generator it trusts. The proof of identity —
Ed25519 raw public keys — stays fixed. The TLS spoken to the transport's servers gets a profile of its own,
by default the backend's standard one with the Web PKI, so that stock iroh relays work (a third patch
to iroh gives it its own provider).

## Philosophy and Goals

- **G7 — Secure and private by default**, through **T8**: the default stays the strongest lynx can
  stand behind — a post-quantum hybrid whose ML-KEM half is formally verified and validated, and
  whose X25519 half keeps the session secret against anyone without a quantum computer, even if the
  lattice half fell.
- **G5 — A foundation, not a product**, through **T4** and **T7**: the core holds the mechanisms and
  leaves the choices to whoever builds on it; a network that trusts another construction — a NIST
  curve, AES, a code-based KEM of tomorrow — chooses it, or plugs in its own, without forking lynx.
- **G2 — Straight to the other end**, through **T2**: trust in the default is earned in public — open
  cryptanalysis, a verified implementation — never by an institution's endorsement.

## Design Questionnaire

Asked of the maintainer, and answered.

| # | Question | Answer |
|---|---|---|
| Q1 | How is the cryptography chosen: from a list lynx offers, or also through an interface for the application's own? | Both: `lynx-vpn` takes from the list; any application may plug in its own code through `lynx-core` |
| Q2 | Which key exchanges? | X25519MLKEM768 by default; lynx's sntrup761 + X25519; and every TLS 1.3 group the backend offers, configurable in the structures and TOML |
| Q3 | Which cipher suites? | ChaCha20-Poly1305 by default; every TLS 1.3 suite the backend offers, configurable; and the application's own |
| Q4 | The backend draws its key shares from its own generator, not the randomness interface | Accepted for the default (004 AD-07); an application may plug in its own key exchange with its own generator |
| Q5 | Constitution: Principle III redefined | Yes — 5.0.0, with the answers above |
| — | Which backend for ML-KEM | aws-lc-rs (the maintainer: the most audited) |
| — | The default cipher suite | ChaCha20-Poly1305 |
| — | Stock iroh relays | Compatible by default — the TLS to the transport's servers has its own profile, overridable |
| — | Several suites and groups | The defaults list several, in order, post-quantum first; TLS agrees the best both ends support; the user overrides any list in the configuration |
| — | The accepting end's order | It decides: a lynx node serves ML-KEM first, X25519 after, whatever the dialer ranks first (patches to rustls and iroh) |
| — | AES-128-GCM | Out of every default — too weak to the maintainer's taste —, an explicit choice only; QUIC's Initial packets keep it, as RFC 9001 fixes |

## Technical Context

**Crates affected**: `lynx-core` — `tls/` (the provider from a profile, the built-in options, the two
traits and their adapters), `config/` (the options and their TOML), `transport/endpoint.rs` (the
profile into the provider). Manifests: `rustls` and `iroh` move from ring to aws-lc-rs.

**New dependencies**: aws-lc-rs and aws-lc-sys enter the lock through rustls and iroh's
`aws-lc-rs` features — the backend the maintainer chose (constitution, Principle IV: audited, FIPS
140-3 validated); no new direct dependency of `lynx-core`. ring leaves if nothing else needs it.

**Wire**: the default group becomes X25519MLKEM768 (0x11EC); lynx nodes of the old default
(sntrup761 + X25519 under 0xFE31) and the new one share no group and do not connect, unless one
lists the other's — there is no earlier release to stay compatible with.

**Cryptography**: no primitive of lynx's own is added. The default moves to the backend's audited
hybrid; lynx's sntrup761 + X25519 stays as an option, with its deviations (AD-01, AD-02).

**Tests**: the provider from each profile; two endpoints connecting under every built-in key exchange
and every built-in suite; peers with no group or suite in common refused; a key exchange and a cipher
suite of the test's own, plugged in through the traits, carrying a connection.

## Standards Consulted

`LYNX_STANDARDS_DIR` is not set on this host: every citation carries `(clause not verified)`.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| FIPS-203 | ML-KEM-768 | no — clause not verified | the post-quantum half of the default |
| TLS-MLKEM | X25519MLKEM768 | no — clause not verified | the group number and its share layout, through the backend |
| RFC-8446 | §4.2.7, §4.2.8, §5.2, §B.4 | no — clause not verified | groups, key shares, record protection, suite numbers |
| RFC-9001 | §5.2–§5.4 | no — clause not verified | QUIC packet and header protection of a suite of the application's own |
| LIT-AWS-LC | the backend and its validation | yes — its documentation, read | the default's implementation |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| III The strongest by default, the choice left to the application | pass — 5.0.0: the default profile, the options, the interfaces; identity fixed |
| IV Audited first | pass — the default's backend is audited and validated; the sntrup761 option keeps AD-01; the application's own is its own |
| VI Every wire encrypted and authenticated | pass — TLS 1.3, QUIC v1 and Ed25519 raw public keys are never pluggable |
| IX Opaque library | pass — the traits speak lynx's types only; rustls stays inside `tls/` |
| XI Distrust of packages | pass — the backend the maintainer chose; ring leaves where it can |
| Hard rule 1 | pass — 5.0.0's wording |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| 001, 004, 005 | the nine rows of `specs/deviations.md` | one fixed profile on ring | yes — they are this feature's requirements |

## Standards Deviations Found

004 AD-07: the backend's own generator for its key shares (maintainer's decision, Q4).

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `specs/004-transport/spec.md` | FR-002, FR-018, FR-031 to FR-034 | `[pending]` → `[implemented]` |
| `specs/001-keys-and-identity/spec.md` | FR-001 | `[pending]` → `[implemented]` |
| `specs/005-configuration/spec.md` | FR-001, FR-003 | `[pending]` → `[implemented]` |

## Project Structure

```text
Cargo.toml, crates/lynx-core/Cargo.toml        # rustls and iroh on aws-lc-rs
patches/iroh-1.5.0/0003-*, 0004-*, patches/rustls-0.23.46/   # the servers' provider; the accepting end's order
crates/lynx-core/src/tls/mod.rs                # the provider from a profile; KeyExchange, CipherSuite
crates/lynx-core/src/tls/custom.rs             # the traits of an application's own, and their adapters
crates/lynx-core/src/tls/kx.rs                 # lynx's sntrup761 + X25519, now an option
crates/lynx-core/src/tls/tests.rs              # the providers; a test key exchange and suite
crates/lynx-core/src/config/mod.rs, toml.rs, tests.rs   # the options and [endpoint.crypto]
crates/lynx-core/src/transport/endpoint.rs, tests.rs    # the profile into the endpoint; handshakes under each
tests/contracts/cargo-deps.sh                  # the lock's ceiling, if it moves
docs/tls.md docs/config.md README.md AGENTS.md
```

## Complexity Tracking

> Not needed: no violation to justify.
