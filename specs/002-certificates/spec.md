# Specification: Certificates

**Domain**: `002-certificates`

## Purpose and Scope

A peer proves who it is with a chain of certificates that ends at a root its network's operator made.
This domain says what lynx reads in a certificate, the profile a certificate must follow, and how a
chain is validated against a root. lynx validates; it never makes a certificate.

**In scope**: reading a certificate; the profile lynx validates; building and validating a chain
against a given authority, within a depth; the identity a validated chain proves.

**Out of scope**: making roots, anchors, leaves and their keys — done externally, with any tool
(constitution, Principle V); which authorities are trusted, in which groups, and who is blocked
(`specs/003-membership`); running the validation inside a handshake (`specs/004-transport`).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `RFC-5280` | Certificate structure, basic constraints, key usage, path validation |
| `RFC-8410` | Ed25519 inside a certificate |
| `RFC-8032` | The Ed25519 signatures a chain is checked with |
| `RFC-7468` | The PEM text form of a certificate |
| `RFC-7093` | The key identifiers a certificate may carry |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A chain is checked against a root, and only that root (Priority: P1)

An application gives lynx a root's certificate; a peer presents its certificate and the authorities
above it; lynx says whether the chain ends at that root by valid signatures, and if so, which key it
proves.

**Why this priority**: admission rests entirely on this check.

**Independent Test**: make a root, an anchor and a leaf externally; validate the leaf with its anchor
against the root; validate it against another root and see it refused.

**Acceptance Scenarios**:

1. **Given** a leaf signed by an anchor signed by the root, **When** the chain is validated against
   the root, **Then** it passes and gives the leaf's key
2. **Given** the same chain, **When** it is validated against another root, **Then** it is refused
3. **Given** the authorities presented in any order, **When** the chain is validated, **Then** the
   path is built by signatures and the result is the same

---

### User Story 2 - A certificate made by any tool is read the same way (Priority: P1)

An operator makes certificates with openssl, or any other tool, following lynx's profile; lynx reads
and validates them without caring which tool made them.

**Why this priority**: lynx makes no certificates, so it must accept what external tools make.

**Independent Test**: make the same profile with two different tools and validate both.

**Acceptance Scenarios**:

1. **Given** a certificate in DER or in PEM following the profile, **When** lynx reads it, **Then** it
   gives its Ed25519 public key
2. **Given** a certificate with a key of another algorithm, **When** lynx reads it, **Then** it is
   refused, saying the algorithm

### Edge Cases

- A chain longer than four certificates is refused before any signature is checked.
- With the host's clock, a certificate whose validity has not begun or has ended is refused, naming its
  validity and the instant checked.
- An authority that is not marked as one, or whose path length is exceeded, does not validate what
  sits below it.
- A certificate that names a role, a group or a name decides nothing by that: only the proven
  signature path counts (`specs/003-membership`).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[pending]` — The system MUST read a certificate in DER or in PEM — refusing bytes that do not form one —, and give its public key when it is Ed25519, refusing a certificate whose key is of any other algorithm.
  - **Standard**: [RFC-5280] §4.1 · [RFC-8410] §4 · [RFC-7468] §5 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-002** `[pending]` — The system MUST validate a chain — a leaf, then authorities above it, in any order — against an authority certificate it is given, building the path by signatures and not by the order presented, checking every signature with Ed25519 alone, the basic constraints and path lengths of every authority, and the key usage of every certificate; and give, when it passes, the leaf's key and the path that proved it.
  - **Standard**: [RFC-5280] §6.1 · [RFC-8032] §5.1.7 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-003** `[pending]` — The system MUST validate a chain against an authority within a depth it is given — 0 the authority's own certificate alone, 1 also what it signed, 2 also what those signed, and so on — and refuse a chain that reaches the authority only deeper than that.
  - **Standard**: [RFC-5280] §4.2.1.9 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-004** `[pending]` — The system MUST refuse a chain of more than four certificates, before checking any signature.
  - **Standard**: [NIST-800-53] SC-5 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-005** `[pending]` — The system MUST validate a chain against the authority it is given and only against it — NEVER against the operating system's trusted certificates.
  - **Standard**: [RFC-5280] §6.1.1 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-006** `[pending]` — The system MUST check the validity period of every certificate in a chain by the method each lynx instance is configured with: against the host's clock — the default —, refusing a certificate not yet or no longer valid; or at a fixed instant the instance gives, so that a host without a synchronized clock gets the same answer every time.
  - **Standard**: [RFC-5280] §4.1.2.5 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-007** `[pending]` — The system MUST decide identity only by the key a validated chain proves: no name, role, mark or declared usage a certificate carries decides who a peer is, its group or what it may do.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-008** `[pending]` — The system MUST NOT generate a key pair or a certificate, nor sign one: every certificate it reads is made externally.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-009** `[pending]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — read, validate —, the certificate and its place in the chain, the cause, and the limit involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: —
  - **Test**: —

### The profile lynx validates

| Field | Authority (root or anchor) | Leaf |
|---|---|---|
| Key and signature | Ed25519 | Ed25519 |
| Basic constraints | CA, with the path length it allows below it | not a CA |
| Key usage | keyCertSign (cRLSign allowed) | digitalSignature |
| Names, extended key usage, other extensions | ignored: they decide nothing (FR-007) | ignored |

### Key Entities

- **Certificate**: DER bytes known to parse, with an Ed25519 public key.
- **Chain**: a leaf and the authorities a peer presents above it.
- **Validated path**: the certificates, from the leaf to the trusted authority, linked by signatures.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Every chain made by the repository's openssl tooling under the profile validates, and every
  one of the broken variants in the tests — wrong root, too deep, not a CA, wrong algorithm, too long —
  is refused with its reason.
- **SC-002**: Validating a chain of four certificates takes under a millisecond on a small host.

## Assumptions

- Certificates are made externally; this repository's tooling and tests make them with openssl, and an
  implementor may use any tool that produces the profile above.
- Revoking a key or an authority before its certificate expires is the blacklist's job (`specs/003-membership`).
- A host that checks against its clock needs that clock right; a host without one is configured with a fixed instant.

## Related Documentation

- [`docs/cert.md`](../../docs/cert.md) — reading certificates and validating chains, and the profile
