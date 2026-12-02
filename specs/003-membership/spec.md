# Specification: Membership

**Domain**: `003-membership`

## Purpose and Scope

Who may connect is decided by the admission policy the application plugs in (`specs/004-transport`).
lynx ships one, its default, made of two plain lists the application gives: a **whitelist** of
groups, each an authority and a depth below it, and a **blacklist** of keys. A peer is admitted into
the first group its proven chain fits, and refused when any key on its proven path is blocked. Both
lists can change while connections are open, and every open connection is judged again at once. lynx
only holds and enforces the lists: sourcing them, and sourcing them securely, is the application's job.

**In scope**: the whitelist and its groups; the blacklist; judging a proven peer against both; judging
open connections again when either changes.

**Out of scope**: validating a chain (`specs/002-chains`); the handshake that proves a peer and
the closing of a connection (`specs/004-transport`); how the lists are given (`specs/005-configuration`);
where the lists come from, how they are signed, carried or stored — the application's (constitution,
Principle I).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `NIST-800-53` | Account and access management, error handling |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A peer belongs to the first group its chain fits (Priority: P1)

An application declares groups — for example the regular nodes under an anchor, the administrators
under their own root, the relays under theirs — and lynx admits a peer into the first group whose
authority its chain reaches within the group's depth.

**Why this priority**: groups are how an application tells a node from an administrator from a relay,
by signatures alone.

**Independent Test**: declare three groups; connect a peer of each; see each admitted into its own,
and a peer of no group refused.

**Acceptance Scenarios**:

1. **Given** a whitelist of groups, **When** a peer's chain fits the second group and not the first,
   **Then** it is admitted into the second
2. **Given** a peer whose chain fits no group, **When** it connects, **Then** it is refused

---

### User Story 2 - Blocking a key blocks everything under it, at once (Priority: P1)

The application adds a node's key, or an anchor's, to the blacklist; every open connection whose
proven path holds that key is closed with the reason, and every new one is refused.

**Why this priority**: revocation that waits for a reconnection is no revocation.

**Independent Test**: connect two peers issued by one anchor; block the anchor; see both connections
closed as revoked, and a new dial refused.

**Acceptance Scenarios**:

1. **Given** open connections, **When** the blacklist gains a key on a peer's proven path, **Then** that
   connection is closed at once and reported as revoked
2. **Given** an open connection, **When** the whitelist changes so the peer fits another group, **Then**
   the application is told the peer's new group

### Edge Cases

- A peer that fits a group but holds a blocked key on its path is refused: the blacklist always wins.
- An empty whitelist admits no one.
- A key on the blacklist that is on no open connection's path changes nothing until such a peer dials.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST take as a whitelist an ordered list of groups, each an authority's public key, the depth below it within which a chain fits it, and the group's name, and admit a proven peer into the first group whose authority its chain reaches within that depth; and refuse a peer whose chain fits no group.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/lists/mod.rs`
  - **Test**: `crates/lynx-core/src/lists/tests.rs`
- **FR-002** `[implemented]` — The system MUST take as a blacklist a plain list of Ed25519 public keys and refuse a proven peer whose path holds one of them — its own key, or the key of an authority that actually signed on its path, found by signature and not by the order presented —, so that blocking an authority refuses everything it issued and blocking a group's authority refuses the whole group.
  - **Standard**: [NIST-800-53] AC-2 (clause not verified)
  - **Code**: `crates/lynx-core/src/lists/mod.rs`
  - **Test**: `crates/lynx-core/src/lists/tests.rs`, `crates/lynx-core/src/transport/tests.rs`
- **FR-003** `[implemented]` — The system MUST accept a whitelist and a blacklist changed while connections are open and, on every change, judge again at once every open connection under them: close the one no longer admitted, giving the application the typed reason, and tell the application of every peer whose group changed.
  - **Standard**: [NIST-800-53] AC-2 (clause not verified)
  - **Code**: `crates/lynx-core/src/lists/mod.rs`, `crates/lynx-core/src/transport/mod.rs`
  - **Test**: `crates/lynx-core/src/lists/tests.rs`, `crates/lynx-core/src/transport/tests.rs`
- **FR-004** `[implemented]` — The system MUST NOT check, sign or order the lists it is given: the whitelist and the blacklist are taken as the application hands them, and their provenance is the application's to secure.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/lists/mod.rs`
  - **Test**: no test
- **FR-005** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — judge, change —, the peer and the reason, with the cause underneath.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/lynx-core/src/lists/mod.rs`
  - **Test**: `crates/lynx-core/src/lists/tests.rs`
- **FR-006** `[implemented]` — The system MUST offer the whitelist and the blacklist together as an admission policy (`specs/004-transport`, FR-028): judging a candidate as FR-001 and FR-002 say, whatever its use, refusing with code 1 a chain that fits no group and with code 2 a peer whose path holds a blocked key; and revoking or moving the peer of an open connection as FR-003 says.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/lists/mod.rs`
  - **Test**: `crates/lynx-core/src/lists/tests.rs`

### Key Entities

- **Group**: an authority's public key, a depth and a name; what a peer is admitted as.
- **Whitelist**: the ordered groups; a peer takes the first it fits.
- **Blacklist**: the plain list of blocked Ed25519 public keys.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A blocked key closes every open connection whose path holds it in under one second, on
  a node with 64 connections.
- **SC-002**: Every peer of the tests is admitted into exactly the group its chain fits first, or
  refused, in 100% of the cases.

## Assumptions

- The application sources both lists, and secures how it does so; lynx enforces what it is given.

## Related Documentation

- [`docs/membership.md`](../../docs/membership.md) — the whitelist, the blacklist and how a peer is judged
