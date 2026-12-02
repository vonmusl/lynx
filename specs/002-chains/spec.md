# Specification: Chains

**Domain**: `002-chains`

## Purpose and Scope

A peer proves it belongs to a network with a chain of Ed25519 keys that ends at an authority the
network's operator holds: each link a key, the key above it and that key's signature of the two, and
nothing else — no name, no date, no role. A link names both ends of what it signs, under a context of
its own, so it cannot be forged, moved under another key, or made by accident by a signature meant for
anything else. This domain says the bytes of a link, the bytes a link's signature covers, and
how a chain is validated against an authority, within a depth. lynx validates; it never makes a key or
signs a link.

**In scope**: reading a key and a link, in bytes and in text; validating a chain against a given
authority, within a depth; the keys a validated chain passes through.

**Out of scope**: making roots, anchors, leaves, their keys and their links — done externally, with any
tool (constitution, Principle V); which authorities are trusted, in which groups, and who is blocked
(`specs/003-membership`); proving that the peer holds the leaf's key, which the handshake does
(`specs/004-transport`).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `RFC-8032` | The Ed25519 signatures a chain is made of, and their strict verification |
| `DJB-ED25519` | Ed25519 |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A chain is checked against an authority, and only that one (Priority: P1)

An application gives lynx an authority's public key; a peer presents its chain; lynx says whether the
chain reaches that authority by valid signatures, within the depth allowed, and which keys it passes
through.

**Why this priority**: admission rests entirely on this check.

**Independent Test**: make a root, an anchor and a leaf externally; validate the leaf's chain against
the root; validate it against another root and see it refused.

**Acceptance Scenarios**:

1. **Given** a leaf signed by an anchor signed by the root, **When** the chain is validated against
   the root, **Then** it passes, giving the leaf's key and the anchor's
2. **Given** the same chain, **When** it is validated against another root, **Then** it is refused
3. **Given** the same chain, **When** it is validated against the anchor, **Then** it passes at depth 1,
   the link above ignored

---

### User Story 2 - A chain made by any tool is read the same way (Priority: P1)

An operator makes keys and signs links with openssl, or any other tool that signs the same bytes; lynx
reads and validates them without caring which tool made them.

**Why this priority**: lynx makes no key and signs nothing, so it must accept what external tools make.

**Independent Test**: sign the same link with openssl and with another Ed25519 implementation, and
validate both.

**Acceptance Scenarios**:

1. **Given** a link in its text form, **When** lynx reads it, **Then** it gives the key, the key
   above it and the signature
2. **Given** text of the wrong length or with a character that is not a hexadecimal digit, **When**
   lynx reads it, **Then** it is refused, saying where

### Edge Cases

- A chain of more than four links is refused before any signature is checked.
- A link whose key above is its own key, or whose key above is not the key of the link after it, is
  refused before any signature is checked.
- A signature over anything but the exact bytes this specification fixes — another context, another
  key, another key above — does not verify.
- A key of small order, or a signature that is not canonical, does not verify.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST read a public key from its 32 bytes or its text of 64 hexadecimal digits, and a link from its 128 bytes — its key, the key above it, then the signature — or its text of 256 hexadecimal digits, upper or lower case; and refuse bytes or text of another length, a character that is not a hexadecimal digit, a key that is not a point Ed25519 accepts, a key whose first 128 bits are all zero, which names no node (`specs/001-keys-and-identity`, FR-013), or a link whose key above is its own key, naming the length, the position or the reason.
  - **Standard**: [RFC-8032] §5.1.3 (clause not verified)
  - **Code**: `crates/lynx-core/src/chain/mod.rs`, `crates/lynx-core/src/identity/key.rs`
  - **Test**: `crates/lynx-core/src/chain/tests.rs`, `crates/lynx-core/src/identity/key.rs`
- **FR-002** `[implemented]` — The system MUST validate a chain — links, leaf first, each naming as its key above the key of the link after it — against an authority key it is given: refuse a chain whose links do not follow on so; check each link's signature with Ed25519, strictly, under the key above the link names, over the bytes `lynx-chain-v1`, a zero byte, the key above and the link's key, until the link whose key above is the authority's; and give, when it passes, the keys it passes through, from the leaf to the authority. The links after that one are not read.
  - **Standard**: [RFC-8032] §5.1.7 (clause not verified)
  - **Code**: `crates/lynx-core/src/chain/mod.rs`, `crates/lynx-core/src/identity/key.rs`
  - **Test**: `crates/lynx-core/src/chain/tests.rs`
- **FR-003** `[implemented]` — The system MUST validate a chain against an authority within a depth it is given — 0 the authority's own key, the chain then empty or its leaf's key the authority's; 1 a key the authority signed; 2 a key signed by one of those; and so on — and refuse a chain that reaches the authority only deeper than that.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/chain/mod.rs`
  - **Test**: `crates/lynx-core/src/chain/tests.rs`
- **FR-004** `[implemented]` — The system MUST refuse a chain of more than four links, before checking any signature.
  - **Standard**: [NIST-800-53] SC-5 (clause not verified)
  - **Code**: `crates/lynx-core/src/chain/mod.rs`
  - **Test**: `crates/lynx-core/src/chain/tests.rs`
- **FR-005** `[implemented]` — The system MUST validate a chain against the authority it is given and only against it — NEVER against a trust store of the operating system or anything else it was not given.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/chain/mod.rs`, `crates/lynx-core/src/lists/mod.rs`
  - **Test**: `crates/lynx-core/src/chain/tests.rs`
- **FR-007** `[implemented]` — The system MUST decide identity only by the key the handshake proved: a chain grants that key the authority's trust and nothing more, and carries no name, role or mark that could decide who a peer is, its group or what it may do.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/chain/mod.rs`, `crates/lynx-core/src/transport/admit.rs`
  - **Test**: `crates/lynx-core/src/transport/tests.rs`
- **FR-008** `[implemented]` — The system MUST NOT generate a key pair nor sign a link: every key and link it reads is made externally.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/chain/mod.rs`, `scripts/chain.sh`
  - **Test**: no test
- **FR-009** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — read, validate —, the link and its place in the chain, the cause, and the limit involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/lynx-core/src/chain/mod.rs`
  - **Test**: `crates/lynx-core/src/chain/tests.rs`
- **FR-010** `[implemented]` — The system MUST check every link of a chain on its own — the links following on, each link's signature verified strictly under the key above it names, over the bytes FR-002 gives — with no authority given, so that a chain is known sound before any admission policy judges whom it reaches.
  - **Standard**: [RFC-8032] §5.1.7 (clause not verified)
  - **Code**: `crates/lynx-core/src/chain/mod.rs`, `crates/lynx-core/src/transport/admit.rs`
  - **Test**: `crates/lynx-core/src/chain/tests.rs`

### The bytes of a link

| Part | Bytes |
|---|---|
| Key | the link's Ed25519 public key, 32 bytes |
| Key above | the Ed25519 public key that signs it, 32 bytes; never the link's own key |
| Signature | 64 bytes: Ed25519, by the private key of the key above, over `lynx-chain-v1` (13 bytes of ASCII) · `0x00` · the key above (32 bytes) · the link's key (32 bytes) |
| Text form | the 128 bytes as 256 hexadecimal digits |

### Key Entities

- **Key**: an Ed25519 public key.
- **Link**: a key, the key above it, and the signature of the key above over both.
- **Chain**: the links a peer presents, leaf first; empty for a node whose own key is an authority.
- **Validated path**: the keys from the leaf to the trusted authority, linked by signatures.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Every chain made by the repository's openssl tooling validates, and every one of the
  broken variants in the tests — wrong authority, too deep, a signature by another key, another
  context, a link moved under another key, links that do not follow on, a link above itself, too
  long, garbled text — is refused with its reason.
- **SC-002**: Validating a chain of four links takes under two milliseconds on a small host.

## Assumptions

- Keys and links are made externally; this repository's tooling and tests make them with openssl, and
  an implementor may use any tool that signs the same bytes.
- A link does not expire: revoking a key or an authority is the blacklist's job (`specs/003-membership`).

## Related Documentation

- [`docs/chain.md`](../../docs/chain.md) — reading keys and links, and validating chains
