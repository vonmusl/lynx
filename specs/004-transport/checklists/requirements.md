# Specification Quality Checklist: Transport

**Purpose**: Validate specification completeness and quality before proceeding to planning
**Feature**: [spec.md](../spec.md)

## Content Quality

- [x] No implementation details (languages, frameworks, APIs) — beyond the declared exceptions below
- [x] Focused on user value and business needs
- [x] Written for non-technical stakeholders, as far as a transfer layer allows
- [x] All mandatory sections completed

## Requirement Completeness

- [x] No [NEEDS CLARIFICATION] markers remain
- [x] Requirements are testable and unambiguous
- [x] Success criteria are measurable
- [x] Success criteria are technology-agnostic (no implementation details)
- [x] All acceptance scenarios are defined
- [x] Edge cases are identified
- [x] Scope is clearly bounded
- [x] Dependencies and assumptions identified

## Feature Readiness

- [x] All functional requirements have clear acceptance criteria
- [x] User scenarios cover primary flows
- [x] Feature meets measurable outcomes defined in Success Criteria
- [x] No implementation details leak into specification

## Declared exceptions — where technology is named, and why

The constitution lets a specification name technology only where the name is the rule. This list is
meant to shrink.

- iroh's protocol (Purpose and Scope, AD-03): the peer-to-peer transport other nodes speak — the wire that crosses the boundary
- QUIC version 1, TLS 1.3, raw public keys, QUIC datagrams (FR-001, FR-002, FR-012): the wire protocols that cross the boundary
- ChaCha20-Poly1305, sntrup761 + X25519, Ed25519, AES-128-GCM for the Initial packets only, the private-use group number 0xFE31 (FR-002): the cryptographic primitives, the one QUIC fixes, and the default number on the wire
- Application-layer protocol negotiation with the version in the name, session resumption, early data, server name (FR-005, FR-006): TLS security parameters
- UDP (FR-001): the carrier that crosses the network
- The Mainline distributed table and its signed records (FR-025, FR-026): the public system a node is found through
- Router port mapping (FR-027): the protocols spoken to the local router
- Keep-alive interval 5 s (FR-015): a reliability parameter, the transport's own

## Notes

- Items marked incomplete require spec updates before `/speckit-clarify` or `/speckit-plan`
