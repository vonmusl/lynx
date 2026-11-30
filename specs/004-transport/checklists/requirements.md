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

- QUIC version 1, TLS 1.3, QUIC datagrams (FR-001, FR-002, FR-012): the wire protocols that cross the boundary
- ChaCha20-Poly1305, sntrup761 + X25519, Ed25519, AES-128-GCM for Initial and Retry packets, the private-use group number 0xFE31 (FR-002): the cryptographic primitives, the one protocol-imposed exception and the default number on the wire
- Application-layer protocol negotiation, session resumption, early data, server name (FR-005, FR-006): TLS security parameters
- UDP, TCP and the QUIC fixed bit (FR-001, FR-016, FR-019): the carriers and the packet bit that crosses the network
- ICMP destination unreachable (FR-023): the network signal reported
- Keep-alive values 25 s, 15 s, 10 s, 10 min, 80–100%, 128 paths (FR-015): security and reliability parameters

## Notes

- Items marked incomplete require spec updates before `/speckit-clarify` or `/speckit-plan`
