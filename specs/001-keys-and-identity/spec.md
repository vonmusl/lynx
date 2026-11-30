# Specification: Keys and Identity

**Domain**: `001-keys-and-identity`

## Purpose and Scope

A lynx node is its key. This domain says where every random byte lynx draws comes from, how lynx
takes the private key of an identity from the application and keeps it while it lives, and how a
public key gives the three names of a node — a 120-bit identifier, an IPv6 address and a UUID —
that convert into one another without loss.

**In scope**: the randomness interface and the generator lynx ships; accepting and wiping an
identity's private key; the identifier, the address and the UUID a public key gives, their text
forms and the conversions between them.

**Out of scope**: chains (`specs/002-chains`); who is admitted
(`specs/003-membership`); connections (`specs/004-transport`); how configuration is given
(`specs/005-configuration`). lynx makes no key pair for an identity: the application gives it one,
made externally (constitution, Principle I).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `RFC-4086` | Where random bytes come from |
| `RFC-8032` | The Ed25519 keys an identity is |
| `RFC-5958` | The PKCS #8 form a private key is given in |
| `RFC-7468` | The PEM text form of a private key |
| `BLAKE3` | The hash an identifier is derived with |
| `RFC-4193` | The fd00::/8 range an address lives in |
| `RFC-4291` | The text form of an address |
| `RFC-9562` | The version 8 UUID and its `urn:uuid:` form |
| `NIST-800-57` | Wiping keys, one key per purpose |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A key names a node, three ways (Priority: P1)

An application holding a node's public key asks lynx for the node's identifier, its IPv6 address and
its UUID, and gets the same three on every machine; from any one of them it gets the other two back.

**Why this priority**: every other part of lynx — dialing, admission, the tunnel — names peers this
way.

**Independent Test**: derive the three forms from a fixed key, compare them with known values, and
convert each into the others and back.

**Acceptance Scenarios**:

1. **Given** an Ed25519 public key, **When** its identifier is derived on two machines, **Then** both
   give the same 120 bits
2. **Given** an identifier, **When** it is turned into an address and the address back into an
   identifier, **Then** the identifier is unchanged; and likewise through the UUID
3. **Given** an address outside fd00::/8, **When** it is read as a lynx address, **Then** it is refused

---

### User Story 2 - The application chooses the randomness (Priority: P1)

An application hands lynx the generator it trusts — the operating system's, or one of its own — and
every random byte lynx draws, in every module, comes from it.

**Why this priority**: the randomness under the keys and the connections is the root of their
secrecy; the application, not lynx, decides where it comes from.

**Independent Test**: give lynx a generator that counts its draws, open a connection, and see every
draw counted; give it one that fails, and see the operation that needed the bytes fail.

**Acceptance Scenarios**:

1. **Given** a generator supplied by the application, **When** lynx needs random bytes, **Then** it
   draws them from that generator and from no other source
2. **Given** a generator that fails, **When** lynx needs random bytes, **Then** the operation fails
   with an error and no bytes are invented

---

### User Story 3 - A private key lives only as long as it is used (Priority: P2)

An application gives lynx the private key of its node; lynx checks it, uses it, and wipes it from
memory when it is dropped, never printing it.

**Why this priority**: a key lynx holds is only as safe as lynx's handling of it in memory.

**Independent Test**: load a key, drop it, and check the memory it held is zero; format it for
display and debug, and see no key bytes.

**Acceptance Scenarios**:

1. **Given** a PKCS #8 Ed25519 private key, **When** lynx reads it, **Then** it accepts it and gives
   its public key and identifier
2. **Given** a key of another algorithm or a malformed one, **When** lynx reads it, **Then** it is
   refused with the reason

### Edge Cases

- A UUID of another version, of another variant, or whose two spare bits are not zero is not a lynx
  identifier, and is refused.
- An address in fd00::/8 always names a lynx identifier: every one of its 120 bits is meaningful.
- Two keys whose identifiers collide would be told apart only by the key itself: the identifier is a
  name, and admission always checks the key (`specs/004-transport`).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST draw every random byte its own modules and its TLS handshake use from the generator the application supplies through lynx's randomness interface, and from no other source — the transport's internal draws being the written exception of `specs/004-transport` (AD-06) —; and MUST ship an implementation of that interface over the operating system's generator.
  - **Standard**: [RFC-4086] §3 (clause not verified)
  - **Code**: `crates/lynx-core/src/random/mod.rs`, `crates/lynx-core/src/tls/mod.rs`, `crates/lynx-core/src/tls/kx.rs`
  - **Test**: `crates/lynx-core/src/random/mod.rs`, `crates/lynx-core/src/tls/tests.rs`, `crates/lynx-core/src/tls/kx/tests.rs`
- **FR-002** `[implemented]` — The system MUST fail the operation that needed random bytes, with an error, when the generator fails to provide them, and NEVER fall back to another source or invent bytes.
  - **Standard**: [RFC-4086] §3 (clause not verified)
  - **Code**: `crates/lynx-core/src/random/mod.rs`, `crates/lynx-core/src/tls/kx.rs`
  - **Test**: `crates/lynx-core/src/random/mod.rs`, `crates/lynx-core/src/tls/kx/tests.rs`
- **FR-003** `[implemented]` — The system MUST accept the private key of an identity from the application as an Ed25519 key in PKCS #8, in DER or in PEM, or as its 32-byte seed; refuse a key of any other algorithm, of another length or malformed, saying why; and give its public key.
  - **Standard**: [RFC-8032] §5.1.5 · [RFC-5958] §2 · [RFC-7468] §10 (clause not verified)
  - **Code**: `crates/lynx-core/src/identity/key.rs`, `crates/lynx-core/src/tls/mod.rs`
  - **Test**: `crates/lynx-core/src/identity/key.rs`
- **FR-004** `[implemented]` — The system MUST wipe from memory every private key and every seed it holds when they cease to exist, every copy included, and NEVER write them through display or debug formatting.
  - **Standard**: [NIST-800-57] §8.3.4 (clause not verified)
  - **Code**: `crates/lynx-core/src/identity/key.rs`, `crates/lynx-core/src/tls/mod.rs`
  - **Test**: `crates/lynx-core/src/identity/key.rs`
- **FR-005** `[implemented]` — The system MUST give, from every Ed25519 public key, a 120-bit identifier: the first 120 bits of the BLAKE3 hash, under a context of lynx's own, of the 32 bytes of the key — computable by whoever holds only the public key, and the same on every machine.
  - **Standard**: [BLAKE3] §2.6 (clause not verified)
  - **Code**: `crates/lynx-core/src/identity/mod.rs`
  - **Test**: `crates/lynx-core/src/identity/mod.rs`
- **FR-006** `[implemented]` — The system MUST give, from every identifier, its IPv6 address: the octet `fd` followed by the 120 bits of the identifier, in order; and from every address in fd00::/8, the identifier it carries; refusing an address outside that range.
  - **Standard**: [RFC-4193] §3.1 · [RFC-4291] §2.2 (clause not verified)
  - **Code**: `crates/lynx-core/src/identity/mod.rs`
  - **Test**: `crates/lynx-core/src/identity/mod.rs`
- **FR-007** `[implemented]` — The system MUST give, from every identifier, its UUID: a version 8, RFC 9562 variant UUID whose 122 free bits hold the 120 bits of the identifier, in order, around the version and variant bits, followed by two bits of zero; and from every such UUID, the identifier it carries; refusing a UUID of another version or variant, or whose two last free bits are not zero.
  - **Standard**: [RFC-9562] §5.8 (clause not verified)
  - **Code**: `crates/lynx-core/src/identity/mod.rs`
  - **Test**: `crates/lynx-core/src/identity/mod.rs`
- **FR-008** `[implemented]` — The system MUST write and read each name in its text form — the address as RFC 4291 text, the UUID as lowercase hyphenated text and as `urn:uuid:` followed by it, the identifier as 30 lowercase hexadecimal digits — and convert between the identifier, the address and the UUID without loss in every direction.
  - **Standard**: [RFC-4291] §2.2 · [RFC-9562] §4 (clause not verified)
  - **Code**: `crates/lynx-core/src/identity/mod.rs`
  - **Test**: `crates/lynx-core/src/identity/mod.rs`
- **FR-009** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — draw, read, derive, convert —, on what, the cause, and the limit or value involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/lynx-core/src/identity/mod.rs`
  - **Test**: `crates/lynx-core/src/identity/mod.rs`, `crates/lynx-core/src/identity/key.rs`

### The three names of a node

| Form | Bits | Layout |
|---|---|---|
| Identifier | 120 | The first 120 bits of the domain-separated BLAKE3 hash of the 32-byte Ed25519 public key |
| IPv6 address | 128 | `fd` (8 bits) followed by the 120 bits of the identifier |
| UUID | 128 | Identifier bits 0–47 · version `1000` · bits 48–59 · variant `10` · bits 60–119 · `00` |

### Key Entities

- **Randomness interface**: what lynx draws random bytes from; implemented by the application, with
  an implementation over the operating system's generator shipped by lynx.
- **Identity key**: an Ed25519 private key the application gives lynx; wiped when dropped.
- **Identifier**: 120 bits derived from a public key; the canonical name of a node.
- **Address**: the identifier as an IPv6 address in fd00::/8.
- **UUID**: the identifier as a version 8 UUID.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: For every one of a million random keys, converting the identifier to the address and
  the UUID and back gives the same identifier.
- **SC-002**: With a counting generator supplied, 100% of the random bytes drawn while opening a
  connection are drawn from it.
- **SC-003**: After a key is dropped, none of the memory it occupied holds a byte of it.

## Accepted Deviations

### AD-01 — BLAKE3 from an implementation without a public audit

- **Standard**: [BLAKE3] §2 (clause not verified)
- **What the standard asks**: nothing about audits; constitution Principle IV asks for an audited implementation first
- **What the system does**: derives identifiers with the reference Rust implementation of BLAKE3, which has no public third-party security audit (FR-005)
- **Concept**: the reference implementation, by the function's designers, is accepted until an audited one exists
- **Reason**: BLAKE3 is the hash of the constitution's closed list, and no audited implementation of it is known
- **Goal**: identifiers and digests that are fast, domain-separated and Bernstein-family
- **How it reaches the goal**: the implementation is the designers' own, tested against the official vectors
- **Safeguard**: identifiers are names, never proofs — every connection checks the proven key, so a flaw in the hash cannot admit a peer; the implementation lives in one module, and the migration path is replacing it there by an audited one when one exists (maintainer's decision)

## Assumptions

- The application supplies a generator whose output is unpredictable; lynx cannot tell a weak
  generator from a strong one, and says so.
- Keys are made externally (constitution, Principle V); lynx only reads them.

## Related Documentation

- [`docs/random.md`](../../docs/random.md) — the randomness interface and the generator lynx ships
- [`docs/identity.md`](../../docs/identity.md) — keys, identifiers, addresses and UUIDs, and why they are derived this way
