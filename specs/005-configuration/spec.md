# Specification: Configuration

**Domain**: `005-configuration`

## Purpose and Scope

lynx persists nothing and reads no configuration on its own: an application hands it filled-in
structures that lynx declares. This domain says what those structures hold, how they are validated,
and how lynx reads them from TOML text — the format it suggests for configuration kept in files —
without ever opening a file itself.

**In scope**: the configuration structures — endpoint options, credentials, whitelist, blacklist —;
their validation; the TOML reader; secrets inside configuration.

**Out of scope**: where configuration is kept, whether it is encrypted at rest, and how it reaches the
application — the application's decisions (constitution, Principle I); what each option does
(`specs/001-keys-and-identity` to `specs/004-transport`).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `RFC-7468` | The identity key written as PEM text inside configuration |
| `NIST-800-53` | Input validation, error handling |
| `ETSI-303-645` | Validation of input data |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Configuration as typed values (Priority: P1)

An application builds lynx's configuration in code — from its own store, an encrypted file, a request —
and hands it to lynx, which validates every value before using any.

**Why this priority**: lynx is a library; each application keeps configuration its own way.

**Independent Test**: build a configuration in code and open an endpoint with it; build one with a
value out of bounds and see it refused, naming the value.

**Acceptance Scenarios**:

1. **Given** a configuration built in code, **When** it is handed to lynx, **Then** lynx validates it
   whole and uses it
2. **Given** a value out of its bounds, **When** the configuration is validated, **Then** it is refused,
   naming the option, the value and the bound

---

### User Story 2 - The same configuration from TOML text (Priority: P1)

An application that keeps configuration in files reads the file itself and hands lynx the text; lynx
parses it into the same structures and validates them the same way.

**Why this priority**: TOML is the format lynx suggests for files, so applications need not each write
a parser.

**Independent Test**: write a configuration as TOML; parse it; compare with the same configuration built
in code.

**Acceptance Scenarios**:

1. **Given** valid TOML text, **When** lynx parses it, **Then** it gives the same structures as the
   equivalent configuration built in code
2. **Given** TOML with an unknown key, **When** lynx parses it, **Then** it is refused, naming the key
   and where it is

### Edge Cases

- The identity key is given as PEM text inside the configuration, keys and links as hexadecimal text; lynx never reads a path.
- A configuration that cannot be read is refused whole: no part of it is used and nothing is guessed.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST declare its configuration as typed structures — the endpoint's options (listen address, application protocol, versions, limits, deadlines, the key exchanges and the cipher suites in order of preference, for the peers and apart for the transport's servers — lynx's or the application's own — and the group number of lynx's own hybrid, whether to publish in and look up the public table, whether to ask the router for a port mapping, the prefix octet of addresses), the lookup's options (whether the node takes part in the lookup among nodes, the peers it links to — each a key, with the locators to dial it at when known —, the cap of its links, the deadline of a lookup), the credentials (the identity key and its chain), the whitelist and the blacklist — that an application can build in code and hand to lynx.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/config/mod.rs`, `crates/lynx-core/src/config/toml.rs`
  - **Test**: `crates/lynx-core/src/config/tests.rs`
- **FR-002** `[implemented]` — The system MUST validate a configuration whole before using any of it — every value within its bounds, every required value present, the key matching the chain's leaf — and refuse it, naming the option, the value and the bound or the reason, without using any part of it.
  - **Standard**: [ETSI-303-645] §5.13-1 · [NIST-800-53] SI-10 (clause not verified)
  - **Code**: `crates/lynx-core/src/config/mod.rs`, `crates/lynx-core/src/config/toml.rs`
  - **Test**: `crates/lynx-core/src/config/tests.rs`
- **FR-003** `[implemented]` — The system MUST give every option a good, recommended default wherever one exists — limits, deadlines, intervals, versions, the application protocol, for the peers X25519MLKEM768 then X25519 and ChaCha20-Poly1305 then AES-256-GCM, for the servers the backend's standard lists less AES-128-GCM, the post-quantum key exchange first, the hybrid's group number 0xFE31, the public table and the port mapping both on, the prefix octet `fd`, the lookup on with no peer named, at most 32 links and a 5 s deadline —, documented with the option and overridable by the application; and require only what has no safe default: the identity key, its chain and the whitelist.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/config/mod.rs`, `crates/lynx-core/src/tls/mod.rs`
  - **Test**: `crates/lynx-core/src/config/tests.rs`
- **FR-004** `[implemented]` — The system MUST parse TOML text the application gives into the configuration structures, with the identity key as PEM text and keys and links as hexadecimal text inside it; refuse an unknown key, a value of the wrong type and malformed text, naming the key's path and its line; and open no file, read no environment variable and resolve no path.
  - **Standard**: [RFC-7468] §2 · [NIST-800-53] SI-10 (clause not verified)
  - **Code**: `crates/lynx-core/src/config/toml.rs`
  - **Test**: `crates/lynx-core/src/config/tests.rs`
- **FR-005** `[implemented]` — The system MUST wipe from memory the secrets a configuration holds — the identity key and its text — when the configuration ceases to exist, and NEVER write them through display or debug formatting.
  - **Standard**: [NIST-800-57] §8.3.4 (clause not verified)
  - **Code**: `crates/lynx-core/src/config/toml.rs`, `crates/lynx-core/src/identity/key.rs`, `crates/lynx-core/src/tls/mod.rs`
  - **Test**: `crates/lynx-core/src/config/tests.rs`
- **FR-006** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — parse, validate —, the option's path, the value, and the bound or the reason.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/lynx-core/src/config/mod.rs`, `crates/lynx-core/src/config/toml.rs`
  - **Test**: `crates/lynx-core/src/config/tests.rs`

### Key Entities

- **Configuration**: the endpoint's options, the credentials, the whitelist and the blacklist.
- **Options**: the endpoint's address, protocol, versions, limits, deadlines and intervals, the prefix octet of addresses, and the lookup's peers, cap of links and deadline.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Every configuration built in code has a TOML form that parses back to an equal
  configuration.
- **SC-002**: Every malformed configuration in the tests is refused with the option's path named.

## Assumptions

- The application reads files, decrypts stores or asks a service as it sees fit, and hands lynx the
  result.

## Related Documentation

- [`docs/config.md`](../../docs/config.md) — the configuration structures and the TOML form
