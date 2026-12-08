# Specification: Lookup

**Domain**: `007-lookup`

## Purpose and Scope

An address names a node but does not hold its whole key (`specs/001-keys-and-identity`, FR-011): the
rest of the key, and where the node is reached now, come from its network's **membership table**.
Every member signs a **record** about itself — its locators, the relays it is found at, how far it is
from each, and its chain — so that any member checks, on its own, that the record is a member's.
Members keep **links** with a few others, each an admitted lynx connection, and pass records over
them: on a link's opening, what each end lacks; afterwards, each new record as soon as it is taken.
Every member holds every record of its network, so finding a member — from its address, from an
address in its subnet, or from its key — is a read of the local table, with no round trip. The same
links carry the network's revocation lists (`specs/003-membership`).

The links carry records and revocation lists and nothing else. Traffic between two members always
goes on a connection between them: the direct path first, a relay of the network's when no direct
path opens. It never crosses the links, and no member forwards another's packets.

**In scope**: the links a member keeps; the record and what it carries; passing records over the links;
judging a record before keeping it; the table, its bound and the lifetime of a record; looking up a
member by an address, an address in its subnet, or its key; handing what the table holds to the
transport's dial; carrying revocation lists; the protocol's name and version on the links; the bounds
of everything a link can send; the table the application can watch; the errors.

**Out of scope**: the derivation of an address, a subnet and a partial key from a key
(`specs/001-keys-and-identity`); validating a chain (`specs/002-chains`); the rules a record and a
link are judged by, and the bytes of a revocation list (`specs/003-membership`); the connection, its
handshake, admission, the public table and the bootstrap record (`specs/004-transport`); the options'
form (`specs/005-configuration`); relays, and the choice among them (`specs/013-relays`); carrying
packets, and routing them to the key a lookup found (`specs/014-vpn`).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `LIT-YGGDRASIL` | Finding a node's whole key from its address |
| `LIT-IROH` | The transport the links and the dial run on |
| `RFC-8032` | The Ed25519 signature of a record |
| `RFC-7301` | The protocol name and version every link names in its handshake |
| `BLAKE3` | The hash of the filters the code keeps until the table replaces them (AD-01) |
| `NIST-800-53` | Bounds on what a peer can make a node do, input validation, error handling |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Find a member's key from its address (Priority: P1)

A node has the address of another member of its network, and nothing else. It reads its table, knows
at once the whole key behind the address and where that member is reached, and dials it directly.

**Why this priority**: it is what lets an address alone reach a member anywhere, which the tunnel needs
for every packet to an address it has not seen.

**Independent Test**: link eight members on loopback in a line; once their tables hold every record,
look up, from one end, the address of the member at the other end; get its key with no message sent,
then dial it by the key alone and see the connection open directly between the two ends.

**Acceptance Scenarios**:

1. **Given** a network whose members' records have spread, **When** a member looks up the address of
   any other, **Then** it gets that member's whole key, which gives back the same address, with no
   message sent
2. **Given** the same network, **When** a member looks up an address in another member's subnet,
   **Then** it gets that member's whole key
3. **Given** an address no record holds, **When** a member looks it up, **Then** it gets at once an
   error naming the address

---

### User Story 2 - Find a member's locators by its key (Priority: P1)

A node dials another member by its key alone. Its table already holds the member's record, so the dial
goes straight to the locators and relays the record names.

**Why this priority**: the public table takes seconds and is off by default; the network's own records
are local and current.

**Independent Test**: with the public table off, link three members in a line; dial the far end by its
key alone; the connection opens at the locators its record gave.

**Acceptance Scenarios**:

1. **Given** the public table off and a network whose records have spread, **When** a member dials
   another by its key alone, **Then** the connection opens at the locators the other member's record
   holds
2. **Given** a member whose locators change, **When** it signs a new record, **Then** every member of
   the network holds the new record within the time of the success criteria

---

### User Story 3 - Records spread with no server (Priority: P1)

Each member links to the peers its configuration names and accepts links from admitted members. With
no server and no coordinator, every member comes to hold every record of its network; a member that
joins gets the whole table from its first link; a member that leaves stops being renewed, and its
record ages out.

**Why this priority**: the lookup is only as good as the table it reads.

**Independent Test**: link five members in a ring on loopback; start a sixth linked to one of them; see
it hold all six records within the time of the success criteria; stop a member and see its record
dropped at the end of its lifetime.

**Acceptance Scenarios**:

1. **Given** linked members, **When** a link opens, **Then** each end sends the other every record it
   lacks or holds older
2. **Given** a member that stops, **When** its record's lifetime passes without a newer one, **Then**
   every member drops it
3. **Given** a peer that rules do not allow for `control`, **When** it tries to link, **Then** no link
   opens

---

### User Story 4 - A member that lies cannot take another's place (Priority: P2)

An admitted member may still misbehave. It can withhold records, but it cannot pass off a record of its
own as another's, keep a revoked member in the table, or make a node do unbounded work.

**Why this priority**: admission says who is in the network, not that each member behaves.

**Independent Test**: on loopback, have one member send a record for another's key with its own
signature, a record whose chain reaches another root, a record of a revoked key, and an older record;
see each ignored, and the right record kept.

**Acceptance Scenarios**:

1. **Given** a record whose signature does not verify, or whose chain does not reach the network's root,
   **When** it arrives, **Then** it is ignored
2. **Given** a record of a key that is revoked, or that the rules do not allow for `control`, **When** it
   arrives, **Then** it is ignored, and a record held of that key is dropped
3. **Given** a link that sends faster than its bound, **When** the bound is passed, **Then** what it
   sends over it is dropped
4. **Given** a table at its bound, **When** a record of a new key arrives, **Then** it is refused, and
   the application is told

---

### User Story 5 - Revocations reach every member (Priority: P2)

The network's list key signs a revocation list. Handed to any member, it reaches every member over the
links, and each judges its connections again.

**Why this priority**: a revocation that reaches only the node it was handed to revokes nothing
elsewhere.

**Independent Test**: link five members in a line; hand one end a revocation list naming a member's
key; see every member close its connections to that member.

**Acceptance Scenarios**:

1. **Given** a valid revocation list newer than the one held, **When** a member takes it, **Then** it
   sends it over every other link at once
2. **Given** a revocation list that does not verify, **When** it arrives, **Then** it is ignored and
   passed on to no one

---

### User Story 6 - The application sees the table (Priority: P3)

The application watches the members its node knows and the links it keeps, to show them to a person.

**Why this priority**: a person who runs a node needs to see whom it knows and how it is linked.

**Independent Test**: subscribe to the table; see the whole picture first, then a change when a member's
record changes and when a link opens.

**Acceptance Scenarios**:

1. **Given** a subscription, **When** it starts, **Then** it gives every member known — key, address,
   locators, home relays — and the links
2. **Given** a subscription, **When** a record is taken or dropped, or a link opens or ends, **Then** the
   change is delivered when it happens

### Edge Cases

- Two members that link to each other twice keep one link.
- A record of a key already held, with a sequence not newer than the one held, is ignored, and passed
  on to no one.
- A subnet that two records match fails the lookup, naming both keys, rather than choosing one: a
  member willing to make about 2^49 keys could match another's subnet.
- A member with no link knows only itself and the peers it holds connections to.
- The member sought is the node itself: the answer is its own record.
- A record whose chain expires, or whose key or link becomes revoked, is dropped when that happens.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST keep links with other members, each link a connection of `specs/004-transport` — handshake, admission and cipher — under the members' protocol name: dial the peers the configuration names, by key, and keep each one linked, dialing it again after a back-off when its link ends; accept links from admitted peers; keep one link per peer; keep no more links than the cap the configuration gives; and keep no link when the instance does not turn the links on.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/lookup/node.rs`, `crates/lynx-core/src/transport/endpoint.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-002** `[pending]` — The system MUST name, on every link, the members' protocol and its version — the name `lynx-members`, a slash and the version number —, apart from the application's protocol, so that an application's connection never carries a record and a link never carries the application's data; and refuse a link with no version in common in the handshake.
  - **Standard**: [RFC-7301] §3.2 (clause not verified)
  - **Code**: `crates/lynx-core/src/transport/endpoint.rs`, `crates/lynx-core/src/config/mod.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-009** `[pending]` — The system MUST answer a lookup — by an address, by an address in a subnet, or by a key — from its table alone, giving the member whose key gives back the address, whose subnet holds it, or that is the key sought, with no message sent to any node for it; fail at once, naming what was sought, when no record matches; and fail a lookup of a subnet that two records match, naming both keys.
  - **Standard**: [LIT-YGGDRASIL] (clause not verified)
  - **Code**: `crates/lynx-core/src/lookup/node.rs`, `crates/lynx-core/src/transport/endpoint.rs`, `crates/lynx-core/src/transport/mod.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-010** `[pending]` — The system MUST give the transport the locators and the home relays the table holds for a key, so that a dial by key alone reaches the member at them. What the table holds is a hint: the handshake still proves the key.
  - **Standard**: [LIT-IROH] (clause not verified)
  - **Code**: `crates/lynx-core/src/transport/found.rs`, `crates/lynx-core/src/transport/endpoint.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-011** `[pending]` — The system MUST put in its record exactly the fields of the table *The record*, and nothing else — no name, no peer, no group but what its chain grants —; sign it with its identity key, after the context the table gives; and sign a new one, with a newer sequence, whenever its locators, its home relays or its measured distances to them change, and before half its lifetime has passed.
  - **Standard**: [RFC-8032] §5.1.6 (clause not verified)
  - **Code**: `crates/lynx-core/src/lookup/wire.rs`, `crates/lynx-core/src/transport/found.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-012** `[pending]` — The system MUST bound what a link can make the node do, by the limits of the table below: the size of every message, read whole and refused when it does not form a value of the expected type; the messages a link may send each second; the records a network's table holds; and end a link that sends a message over its size or that does not decode.
  - **Standard**: [NIST-800-53] SC-5 · [NIST-800-53] SI-10 (clause not verified)
  - **Code**: `crates/lynx-core/src/lookup/wire.rs`, `crates/lynx-core/src/lookup/node.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-013** `[pending]` — The system MUST offer the application the lookup by address — a member's address, or one in its subnet —, giving back the whole key, and the table as a subscription — every member known, with its key, address, locators and home relays, and the links, each with its peer's key —, delivering the whole picture first and then each change when it happens; and show no record's bytes or signature.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/transport/endpoint.rs`, `crates/lynx-core/src/lookup/mod.rs`, `crates/lynx-core/src/lookup/node.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-014** `[pending]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — link, pass on, judge, look up —, the peer or what was looked up, the cause, and the limit involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/lynx-core/src/lookup/mod.rs`, `crates/lynx-core/src/transport/endpoint.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-015** `[pending]` — The system MUST, when a link opens, exchange with its peer a digest of the records each holds — each record's key and sequence — and send the peer every record it lacks or holds older; and afterwards send over every other link, at once, each record newly taken; never sending a record back over the link it came by, nor the same key and sequence twice over one link.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-016** `[pending]` — The system MUST take a record only when it is for the node's network, its signature verifies strictly under the key it carries, its chain validates to the network's root with that key as its leaf (`specs/002-chains`), no key or link on that chain is revoked, the access rules allow the key in the direction `control` (`specs/003-membership`), and its sequence is newer than the one held for that key; ignore any other; and drop a record held when its chain stops validating, or its key or a link of its chain is revoked.
  - **Standard**: [RFC-8032] §5.1.7 · [NIST-800-53] SI-10 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-017** `[pending]` — The system MUST hold at most the records of the table's bound per network; refuse a record of a new key above it, telling the application, once per key, the key and the bound; and always let a newer record replace one of a key already held.
  - **Standard**: [NIST-800-53] SC-5 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-018** `[pending]` — The system MUST drop a record that no newer one replaced within the record's lifetime, telling the application.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-019** `[pending]` — The system MUST carry the network's revocation list over its links as it carries records: send the newest it holds when a link opens and each newer one, once taken, at once over every other link; hand every list it receives to the revocations (`specs/003-membership`, FR-010); and pass on only a list they took.
  - **Standard**: —
  - **Code**: —
  - **Test**: —

### Limits

The limits of FR-011, FR-012, FR-017 and FR-018. A link's peer is bound by them whatever the
configuration says; the configuration sets only the cap of links (`specs/005-configuration`).

| Limit | Value |
|---|---|
| A message on a link | 64 KiB |
| Messages a link may send | 64 per second, in bursts of up to 64; the rest dropped |
| Records a network's table holds | 4 096 |
| A record's lifetime, without a newer one | 3 600 s |
| The back-off before dialing a configured peer again | 1 s, doubling up to 60 s |

### The record

| Field | Size | What it holds |
|---|---|---|
| Version | 1 byte | `2` |
| Network | 32 bytes | the network's root key |
| Key | 32 bytes | the member's key, which signs the record |
| Sequence | 8 bytes | the time it was signed, in microseconds since 1970 in UTC; a newer one replaces an older one |
| Locators | at most 16 | each an IP address and a port |
| Home relays | at most 4 | each a relay's key, or its URL for a relay that has none (`specs/013-relays`) |
| Distances | at most 8 | each a home or dial relay's place in the record's relay list and the smoothed round trip to it, in milliseconds |
| Chain | at most 4 links | the member's chain to the network's root (`specs/002-chains`) |
| Signature | 64 bytes | Ed25519, by the member's key, over `lynx-record-v2`, a zero byte, and every field above |

### Key Entities

- **Link**: an admitted connection to another member under the members' protocol.
- **Record**: what a member signs about itself — its locators, its home relays, its distances to relays
  and its chain — under a sequence that grows.
- **Table**: every record a member holds of its network, at most the bound.
- **Digest**: the key and sequence of every record a member holds, exchanged when a link opens.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: In a line of eight members on loopback, a member's new record is held by the member at the
  other end in under one second.
- **SC-002**: A lookup by address, by subnet or by key answers from the table in under one millisecond,
  with no message sent.
- **SC-003**: With the public table off, a member dialed by its key alone, three links away, is connected
  in under one second on loopback.
- **SC-004**: A member that joins a network of 1 000 records on loopback holds them all within five
  seconds of its first link opening.
- **SC-005**: Every forged, foreign, revoked or older record in the tests is ignored, in 100% of the tests.

## Accepted Deviations

### AD-01 — BLAKE3 from an implementation without a public audit

- **Standard**: [BLAKE3] §2 (clause not verified)
- **What the standard asks**: nothing about audits; constitution Principle IV asks for an audited implementation first
- **What the system does**: places a subnet's entry in the filters of the lookup tree the code keeps until the membership table replaces it (FR-009), with the reference implementation of BLAKE3, which has no public third-party security audit
- **Concept**: the reference implementation, by the function's designers, is accepted until an audited one exists or the filters leave
- **Reason**: BLAKE3 is the hash of the constitution's closed list, no audited implementation of it is known, and the maintainer chose it for the filters
- **Goal**: filter positions both ends compute alike, spread evenly whatever the keys
- **How it reaches the goal**: the implementation is the designers' own, tested against the official vectors, and pinned to the version the transport already uses
- **Safeguard**: a filter only steers where a lookup goes; it never admits a peer, verifies a signature or protects a secret, so a flaw in the hash can at most send a lookup down a needless link or miss a node, and the answer is still checked against its key; the hash is used in one module, and it leaves lynx's own code with the filters

## Assumptions

- Every member of a network learns every other member's locators, home relays and distances to relays,
  and the roles and groups its chain grants: that is the price of a lookup with no round trip. A node
  that must not be seen by the others belongs in a network of its own.
- The members of a network link to one another through peers the configuration names; members whose
  links do not join up hold tables that do not know each other.
- Each link is admitted as every connection is (`specs/004-transport`), so records reach only the
  members of the networks a node is admitted to, and only those the rules allow for `control`.
- A network holds at most the table's bound of members; a larger one is several networks.

## Related Documentation

- [`docs/lookup.md`](../../docs/lookup.md) — the links, and how a node finds a member from its address
