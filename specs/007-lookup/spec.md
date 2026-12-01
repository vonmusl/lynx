# Specification: Lookup

**Domain**: `007-lookup`

## Purpose and Scope

An address names a node but does not hold its whole key (`specs/001-keys-and-identity`, FR-011): the
rest of the key, and where the node is reached now, come from a **lookup among nodes**, as Yggdrasil
does it. Each node keeps a few **links** to other nodes of its network, each an admitted lynx
connection. The links form a **tree**, rooted at the node whose key has the most leading zero bits.
Each node tells each neighbour on the tree which nodes lie behind it, in a compact **filter**. A
lookup travels only along the links whose filter holds what is sought. The node it names answers
with its **record**, the locators its own key signs. The node that asked checks that the record's
key matches what it asked for, and from then on reaches that node directly, by its key.

The lookup carries lookups and nothing else. Traffic between two nodes always goes on a connection
between them: the direct path first, a relay when the transport can open no direct path. It never
crosses the tree, and no node forwards another's packets.

**In scope**: the links a node keeps; the tree and its root; the filters; looking up a node by an
address, by an address in its subnet, or by its key; the answer, and the checks it passes; what a
node keeps of the answers it got; handing what was found to the transport's dial; the protocol's name
and version on the links; the bounds of everything a link can send; the state the application can
watch; the errors.

**Out of scope**: the derivation of an address, a subnet and a partial key from a key
(`specs/001-keys-and-identity`); validating a chain (`specs/002-chains`); the lists a link's peer is
judged by (`specs/003-membership`); the connection, its handshake, admission, streams and the public
table (`specs/004-transport`); the options' form (`specs/005-configuration`); relays; carrying
packets, and routing them to the key a lookup found, which belong to the application.

## Normative References

| ID | What it governs in this domain |
|---|---|
| `LIT-YGGDRASIL` | A lookup among nodes, from an address to the whole key |
| `LIT-IRONWOOD` | The tree rooted at the lowest key, the filters per link, the lookup that follows them |
| `LIT-PKARR` | The record a node's key signs: its locators and the time it was made |
| `LIT-IROH` | The transport the links and the dial run on |
| `BLAKE3` | The hash that places an entry in a filter |
| `RFC-4086` | The random identifier of a lookup |
| `RFC-7301` | The protocol name and version every link names in its handshake |
| `NIST-800-53` | Bounds on what a peer can make a node do, input validation, error handling |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Find a node's key from its address (Priority: P1)

A node has the address of another node, and nothing else. It asks its network, and within a moment it
knows the whole key behind the address and where that node is reached, and dials it directly.

**Why this priority**: it is what lets an address alone reach a node anywhere in the network, which
the tunnel needs for every packet to an address it has not seen.

**Independent Test**: link eight nodes on loopback in a line; from one end, look up the address of
the node at the other end; get its key, then dial it by the key alone and see the connection open
directly between the two ends.

**Acceptance Scenarios**:

1. **Given** a tree of linked nodes, **When** a node looks up the address of any other node, **Then**
   it gets that node's whole key, which gives back the same address
2. **Given** a tree of linked nodes, **When** a node looks up an address in another node's subnet,
   **Then** it gets that node's whole key
3. **Given** an address no node of the network holds, **When** a node looks it up, **Then** it gets an
   error naming the address and the deadline once the deadline passes

---

### User Story 2 - Find a node's locators by its key (Priority: P1)

A node dials another by its key alone. Alongside the public table, the network itself answers with
the other node's record, so the dial does not wait for the table.

**Why this priority**: a lookup among linked nodes takes a few round trips; the public table takes
seconds, and is not there at all on a network cut off from the Internet.

**Independent Test**: with the public table disabled, link three nodes in a line; dial the far end by
its key alone; the connection opens at the locators the record gave.

**Acceptance Scenarios**:

1. **Given** the public table disabled and a tree of linked nodes, **When** a node dials another by its
   key alone, **Then** the connection opens at the locators the other node's record holds
2. **Given** a node whose locators change, **When** it is looked up afterwards, **Then** the answer holds
   its new locators

---

### User Story 3 - A tree with no server (Priority: P1)

Each node links to the peers its configuration names and accepts links from admitted peers. With no
server and no coordinator, the nodes agree on a root and each picks a parent. When a node leaves, the
tree mends itself, and lookups find the nodes still there.

**Why this priority**: the lookup is only as good as the tree it follows.

**Independent Test**: link five nodes in a ring on loopback; see every node agree on the same root,
the one whose key has the most leading zero bits; stop the root; see the others agree on the next one,
and lookups succeed again.

**Acceptance Scenarios**:

1. **Given** linked nodes, **When** the tree settles, **Then** every node has the same root, and every
   node but the root has exactly one parent among its links
2. **Given** a settled tree, **When** the root stops, **Then** the remaining nodes agree on a new root
   within the root's lifetime, and every remaining node can be looked up again
3. **Given** a peer that is not admitted, **When** it tries to link, **Then** no link opens

---

### User Story 4 - A member that lies cannot take another's place (Priority: P2)

An admitted member may still misbehave. It can drop the lookups it receives, but it cannot answer for
a node it is not, cannot forge a root, and cannot make a node do unbounded work.

**Why this priority**: admission says who is in the network, not that each member behaves.

**Independent Test**: on loopback, have one node answer a lookup for another's address with its own
record, then with a record whose signature does not verify; see both answers ignored, and the lookup
answered by the right node.

**Acceptance Scenarios**:

1. **Given** an answer whose key does not match what was looked up, or whose signature does not verify,
   **When** it arrives, **Then** it is ignored
2. **Given** a root announcement whose signature does not verify, or older than one already seen,
   **When** it arrives, **Then** it is ignored
3. **Given** a link that sends lookups faster than its bound, **When** the bound is passed, **Then** the
   lookups over it are dropped
4. **Given** two different keys that both answer for the same subnet, **When** the answers arrive,
   **Then** the lookup fails, naming both keys, rather than choosing one

---

### User Story 5 - The application sees the lookup's state (Priority: P3)

The application watches the node's links, the root and the parent, to show them to a person.

**Why this priority**: a person who runs a node needs to see whether it is part of a tree.

**Independent Test**: subscribe to the state; see the whole picture first, then a change when a link
opens and when the root changes.

**Acceptance Scenarios**:

1. **Given** a subscription, **When** it starts, **Then** it gives the links, the root, the parent and
   the node's distance from the root
2. **Given** a subscription, **When** a link opens or ends, or the root or the parent changes, **Then**
   the change is delivered when it happens

### Edge Cases

- Two nodes that link to each other twice keep one link.
- A lookup that comes back to a node it already passed is dropped, as is one past the hop limit.
- A tree that is changing when a lookup passes may lose the lookup; the node that asked gets an error
  at the deadline, and may ask again.
- A node with no link answers lookups only from its own peers and what it already found.
- A record older than one already seen for the same key is ignored.
- The node asked for is the node asking, or a peer it is connected to: the answer comes at once,
  without asking the network.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST keep links with other nodes, each link a connection of `specs/004-transport` — handshake, admission and cipher — under the lookup protocol's name: dial the peers the configuration names, by key, and keep each one linked, dialing it again after a back-off when its link ends; accept links from admitted peers; keep one link per peer; keep no more links than the cap the configuration gives; and keep no link, answer no lookup and send none to the network when the instance disables the lookup.
  - **Standard**: [LIT-IRONWOOD] (clause not verified)
  - **Code**: `crates/lynx-core/src/lookup/node.rs`, `crates/lynx-core/src/transport/endpoint.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-002** `[implemented]` — The system MUST name, on every link, the lookup protocol and its version — the name `lynx-lookup`, a slash and the version number —, apart from the application's protocol, so that an application's connection never carries a lookup and a link never carries the application's data; and refuse a link with no version in common in the handshake.
  - **Standard**: [RFC-7301] §3.2 (clause not verified)
  - **Code**: `crates/lynx-core/src/transport/endpoint.rs`, `crates/lynx-core/src/config/mod.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-003** `[implemented]` — The system MUST build a tree over its links with no coordinator: the root is the node whose key is lowest as a 256-bit number — the one with the most leading zero bits —; the root announces itself to its links in an announcement its key signs, with a sequence that grows with each announcement, renewed at the root's interval; every other node takes as parent the link that offers the lowest root and, for that root, the shortest path to it, and passes the root's newest announcement on to its other links with the path to the root it follows, its own key appended.
  - **Standard**: [LIT-IRONWOOD] · [LIT-YGGDRASIL] (clause not verified)
  - **Code**: `crates/lynx-core/src/lookup/tree.rs`, `crates/lynx-core/src/lookup/node.rs`, `crates/lynx-core/src/lookup/wire.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-004** `[implemented]` — The system MUST ignore an announcement whose signature does not verify, whose sequence is older than the newest already seen for the same root, whose path holds the node's own key or any key twice, or whose path is longer than the hop limit; and drop a root it has not heard a newer announcement from within the root's lifetime, the tree then settling on the next lowest root still heard.
  - **Standard**: [NIST-800-53] SI-10 (clause not verified)
  - **Code**: `crates/lynx-core/src/lookup/tree.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-005** `[implemented]` — The system MUST keep, for each link on the tree — its parent and its children —, a filter of the subnets reachable through it, and send over each such link the filter of the node's own subnet together with the filters it received over its other links on the tree, whenever that union changes; send an empty filter over a link that leaves the tree; and place an entry in a filter by the subnet's partial key (`specs/001-keys-and-identity`, FR-011), hashed to the filter's positions.
  - **Standard**: [LIT-IRONWOOD] · [BLAKE3] (clause not verified)
  - **Code**: `crates/lynx-core/src/lookup/filter.rs`, `crates/lynx-core/src/lookup/node.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-006** `[implemented]` — The system MUST look up a node by an address, by an address in its subnet, or by its key: send the lookup, under a random identifier, over each link on the tree whose filter holds the subnet sought; and, at each node a lookup reaches, pass it on the same way over every other link on the tree, never back over the link it came by, dropping a lookup whose identifier it has already seen or that has passed the hop limit.
  - **Standard**: [LIT-IRONWOOD] · [RFC-4086] (clause not verified)
  - **Code**: `crates/lynx-core/src/lookup/node.rs`, `crates/lynx-core/src/lookup/wire.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-007** `[implemented]` — The system MUST answer a lookup that names the node itself — its key matching the partial key sought, or equal to the key sought — with its current record, sent back along the links the lookup came by; and keep its record current, signed by its key with the time it was made, whenever its locators change.
  - **Standard**: [LIT-PKARR] (clause not verified)
  - **Code**: `crates/lynx-core/src/lookup/node.rs`, `crates/lynx-core/src/lookup/wire.rs`, `crates/lynx-core/src/transport/found.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-008** `[implemented]` — The system MUST take an answer only when its record's signature verifies under the key it carries, that key matches what was looked up — it gives back the address sought, lies in the subnet sought, or is the key sought —, and the record is not older than one already seen for the same key; ignore any other answer; and fail a lookup of a subnet that two different keys answer within its settling time, naming both.
  - **Standard**: [LIT-PKARR] · [NIST-800-53] SI-10 (clause not verified)
  - **Code**: `crates/lynx-core/src/lookup/node.rs`, `crates/lynx-core/src/lookup/wire.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-009** `[implemented]` — The system MUST answer a lookup from what it already knows, without asking the network, when the node sought is the node itself, a peer it holds a connection to, or a node it found within the record's lifetime; ask the network once for a node however many times it is looked up at once; and end a lookup no node answered within the deadline the configuration gives, with an error naming what was looked up and the deadline.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/lookup/node.rs`, `crates/lynx-core/src/transport/endpoint.rs`, `crates/lynx-core/src/transport/mod.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-010** `[implemented]` — The system MUST give the transport the locators a lookup found, so that a dial by key alone reaches the node at them; and, when the transport dials a key with no locators, look the key up among the nodes alongside the public table, the first record found serving the dial. What a lookup finds is a hint: the handshake still proves the key.
  - **Standard**: [LIT-IROH] (clause not verified)
  - **Code**: `crates/lynx-core/src/transport/found.rs`, `crates/lynx-core/src/transport/endpoint.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-011** `[implemented]` — The system MUST put in its record its locators — its IP addresses and ports, and its relay when it has one — and nothing else: no chain, group, peer or name.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/lookup/wire.rs`, `crates/lynx-core/src/transport/found.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-012** `[implemented]` — The system MUST bound what a link can make the node do, by the limits of the table below: the size of every message, read whole and refused when it does not form a value of the expected type; the messages a link may send each second; the lookups a node tracks at once; the hops a path or a lookup may take; and the records a node keeps; and end a link that sends a message over its size or that does not decode.
  - **Standard**: [NIST-800-53] SC-5 · [NIST-800-53] SI-10 (clause not verified)
  - **Code**: `crates/lynx-core/src/lookup/wire.rs`, `crates/lynx-core/src/lookup/filter.rs`, `crates/lynx-core/src/lookup/node.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-013** `[implemented]` — The system MUST offer the application the lookup by address — a node's address, or one in its subnet —, giving back the whole key, and the lookup's state as a subscription — the links, each with its peer's key and whether it is on the tree, the root, the parent and the node's distance from the root —, delivering the whole picture first and then each change when it happens; and show no filter, announcement, path or record.
  - **Standard**: —
  - **Code**: `crates/lynx-core/src/transport/endpoint.rs`, `crates/lynx-core/src/lookup/mod.rs`, `crates/lynx-core/src/lookup/node.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`
- **FR-014** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — link, announce, filter, look up, answer —, the peer or what was looked up, the cause, and the limit involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/lynx-core/src/lookup/mod.rs`, `crates/lynx-core/src/transport/endpoint.rs`
  - **Test**: `crates/lynx-core/src/lookup/tests.rs`

### Limits

The limits of FR-012, and the intervals of FR-003 and FR-004. A link's peer is bound by them whatever
the configuration says; the configuration sets only the cap of links and the deadline of a lookup
(`specs/005-configuration`).

| Limit | Value |
|---|---|
| A message on a link | 4 KiB |
| A filter | 8 192 bits; each entry sets 8 of them |
| The hops of a path to the root, or of a lookup | 32 |
| Messages a link may send | 64 per second, in bursts of up to 64; the rest dropped |
| Lookups a node tracks at once, its own and those it passes on | 4 096 |
| How long a node holds a lookup it passed on, and the longest deadline a configuration may give | 10 s |
| How long a lookup of a subnet waits, after its first answer, for an answer from another key — its settling time | as long as the first answer took, and at least 20 ms |
| Records a node keeps of the nodes it found | 4 096, the least recently used leaving first |
| How long a record found serves, before the node is looked up again — the record's lifetime | 300 s |
| The root's interval between announcements | 60 s |
| The root's lifetime without a newer announcement | 180 s |
| The back-off before dialing a configured peer again | 1 s, doubling up to 60 s |

### Key Entities

- **Link**: an admitted connection to another node under the lookup protocol, on the tree or off it.
- **Tree**: the root, each node's parent, and the path from each node to the root.
- **Announcement**: the root's key and sequence, signed by the root, and the path it came along.
- **Filter**: the set of subnets reachable through a link, as 8 192 bits.
- **Lookup**: what is sought — a partial key or a key —, its random identifier and the hops it took.
- **Record**: a node's locators and the time they were signed, under its key's signature.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: In a line of eight nodes on loopback, a lookup by address from one end gives the other
  end's key in under 500 ms.
- **SC-002**: With the public table disabled, a node dialed by its key alone, three links away, is
  connected in under 1 s on loopback.
- **SC-003**: After the root of a tree of five nodes stops, every remaining node is found again within
  the root's lifetime and 10 s more.
- **SC-004**: Every forged answer and announcement in the tests — wrong key, bad signature, an older
  sequence, a path through the node itself — is ignored, in 100% of the tests.

## Accepted Deviations

### AD-01 — BLAKE3 from an implementation without a public audit

- **Standard**: [BLAKE3] §2 (clause not verified)
- **What the standard asks**: nothing about audits; constitution Principle IV asks for an audited implementation first
- **What the system does**: places a subnet's entry in a filter with the reference implementation of BLAKE3, which has no public third-party security audit (FR-005)
- **Concept**: the reference implementation, by the function's designers, is accepted until an audited one exists
- **Reason**: BLAKE3 is the hash of the constitution's closed list, no audited implementation of it is known, and the maintainer chose it for the filters
- **Goal**: filter positions both ends compute alike, spread evenly whatever the keys
- **How it reaches the goal**: the implementation is the designers' own, tested against the official vectors, and pinned to the version the transport already uses
- **Safeguard**: a filter only steers where a lookup goes; it never admits a peer, verifies a signature or protects a secret, so a flaw in the hash can at most send a lookup down a needless link or miss a node, and the answer is still checked against its key; the hash is used in one module, and the migration path is an audited implementation when one exists, at the maintainer's decision

## Assumptions

- The nodes of a network link to one another through peers the configuration names; a node with no
  link finds only its own peers.
- Each link is admitted as every connection is (`specs/004-transport`), so a lookup reaches only the
  members of the networks a node is admitted to.
- Every member of a network may see which subnets are reachable through it and which root it follows;
  a member a lookup passes learns what was sought, but not who asked.

## Related Documentation

- [`docs/lookup.md`](../../docs/lookup.md) — the links, the tree, the filters and the lookup, and why
  they follow Yggdrasil
