# Specification: Transport

**Domain**: `004-transport`

## Purpose and Scope

Two lynx nodes talk over one kind of connection: QUIC whose handshake is mutual TLS 1.3, with one
cipher suite, one post-quantum hybrid key exchange and one signature scheme. A node has one
**endpoint** — one address and port, UDP and TCP — from which it both dials and accepts. Every
connection proves both ends, agrees a protocol version, and then carries messages on streams and
packets as datagrams, until silence, a close or a revocation ends it.

**In scope**: the endpoint; the TLS profile and the key exchange; credentials; admission during and
after the handshake; dialing by identifier; version negotiation; streams, messages and datagrams;
limits and deadlines; keep-alive, adapted to NAT; carrying a connection over TCP when UDP does not
pass; the randomness of QUIC; how a connection ends; what the application sees of a connection.

**Out of scope**: validating a chain (`specs/002-certificates`); the lists a peer is judged by
(`specs/003-membership`); the options' form (`specs/005-configuration`); relays and NAT traversal, a
later domain.

## Normative References

| ID | What it governs in this domain |
|---|---|
| `RFC-9000` | QUIC: streams, connection IDs, idle timeout, stateless reset, address validation |
| `RFC-9001` | TLS inside QUIC, and the Initial and Retry packets' protection |
| `RFC-9221` | QUIC datagrams |
| `RFC-8446` | TLS 1.3: version, suite, groups, mutual authentication |
| `RFC-9325` | Secure configuration of TLS |
| `RFC-7301` | The application protocol each use names |
| `RFC-8439` | ChaCha20-Poly1305 |
| `NTRU-PRIME` | sntrup761 |
| `SNTRUP-SSH` | The model of the sntrup761 + X25519 hybrid |
| `RFC-7748` | X25519 |
| `RFC-8032` | Ed25519 |
| `RFC-9308` | Networks that block UDP |
| `RFC-8085` | Keep-alive pacing for NAT bindings |
| `NIST-800-53` | Denial-of-service protection, input validation, error handling |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - One endpoint dials and accepts (Priority: P1)

A node opens one endpoint on one port; from it, it dials peers and accepts peers, and every connection,
whichever end opened it, proves both nodes before carrying a byte for the application.

**Why this priority**: a single port that both dials and accepts is what direct peer-to-peer paths are
built on.

**Independent Test**: open two endpoints on loopback; each dials the other; both connections open, each
end seeing the other's proven identity.

**Acceptance Scenarios**:

1. **Given** two endpoints with chains to a common root, **When** one dials the other, **Then** both
   get a connection with the other's proven key, identifier and address
2. **Given** a peer whose chain fits no group, **When** it dials, **Then** the handshake ends and no
   connection exists on either side
3. **Given** a dial by identifier, **When** the key at the address gives another identifier, **Then**
   the handshake ends with the reason, before any data

---

### User Story 2 - Prove first, agree a version, then carry data (Priority: P1)

After the handshake, both ends check each other, agree a protocol version on a stream the application
never sees, and only then hand the connection to the application.

**Why this priority**: no application byte may cross before both ends are proven and speak a common
version.

**Independent Test**: offer disjoint version lists; see the dial fail with the peer's versions named.

**Acceptance Scenarios**:

1. **Given** overlapping version lists, **When** a connection opens, **Then** both ends use the newest
   version both speak
2. **Given** disjoint version lists, **When** a connection opens, **Then** the dial fails, naming the
   versions the peer speaks

---

### User Story 3 - Messages on streams, packets as datagrams (Priority: P1)

The application opens tagged streams that carry whole messages, by priority, and sends datagrams that
carry packets without retransmission.

**Why this priority**: streams carry control, datagrams carry the tunnel's packets.

**Independent Test**: send messages on two streams of different priority and datagrams at once; see
whole messages arrive and datagrams arrive or be lost whole.

**Acceptance Scenarios**:

1. **Given** a message under the size cap, **When** it is sent, **Then** it arrives whole, never split
2. **Given** a message over the cap, **When** it is sent, **Then** it is refused without sending, naming
   the size and the cap
3. **Given** a datagram over the path's current maximum, **When** it is sent, **Then** it is refused,
   naming the maximum

---

### User Story 4 - When UDP does not pass, TCP carries the same connection (Priority: P2)

On a network that drops UDP, the dialing end also tries the same address and port over TCP, and the
connection — the same QUIC connection, with no second cipher — runs over it, returning to UDP when it
passes again.

**Why this priority**: a share of networks block UDP; lynx must still connect.

**Independent Test**: block UDP between two endpoints; see the connection open over TCP; unblock it;
see it return to UDP.

**Acceptance Scenarios**:

1. **Given** UDP blocked, **When** a node dials, **Then** the connection opens over TCP after the
   fallback wait
2. **Given** a connection on TCP, **When** UDP passes again, **Then** the connection returns to UDP at
   the next probe

---

### User Story 5 - Limits, deadlines and the end of a connection (Priority: P2)

Every connection and the endpoint as a whole are bounded; keep-alive keeps NAT bindings open; and the
application learns how each connection ended.

**Why this priority**: an unbounded endpoint is one a peer can exhaust.

**Independent Test**: open one connection over the cap and see it refused; go silent past the idle
timeout and see the connection end as silent.

**Acceptance Scenarios**:

1. **Given** the connection cap reached, **When** another peer dials, **Then** it is refused before the
   handshake and the application is told once
2. **Given** a peer silent past the idle timeout, **When** the timeout passes, **Then** the connection
   ends and is reported as ended by silence

### Edge Cases

- A TCP connection to the endpoint's port that brings no packet within the opening deadline, or a
  length that is not a packet's, is closed.
- A UDP datagram whose QUIC fixed bit is clear never belongs to a connection; it is set aside for a
  later protocol.
- A connection whose peer is blocked mid-stream ends at once, as revoked, whatever it was sending.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[pending]` — The system MUST offer an endpoint that listens on UDP and TCP at the same address and port — an unspecified address meaning every IPv6 and IPv4 address of the host —, from which the application dials a peer at an IP address and port — always both, never an address alone, since every node may listen on a port of its own — and accepts whoever dials, says the IP address and port it listens on, and closes.
  - **Standard**: [RFC-9000] §5 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-002** `[pending]` — The system MUST open every connection with the TLS 1.3 handshake inside QUIC version 1, speaking only TLS 1.3, only the ChaCha20-Poly1305 suite, only Ed25519 signatures and only the sntrup761 + X25519 hybrid key exchange — under the TLS group number the instance is configured with, the private-use number 0xFE31 by default, the session secret depending on both halves —, refusing a peer that does not offer each; and protect every packet under a handshake key with ChaCha20-Poly1305, the Initial and Retry packets being protected as QUIC fixes them.
  - **Standard**: [RFC-8446] §4.2.7 · [RFC-9001] §5 · [RFC-8439] §2.8 · [NTRU-PRIME] · [RFC-7748] §5 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-003** `[pending]` — The system MUST present, as an end's credentials, its certificate followed by the authorities above it the peer does not hold, with the private key of that certificate, checking that the two match; the same credentials when dialing and when accepting; and hand the key to the TLS layer as a signer, NEVER as bytes, wiping it and every copy when it stops being used.
  - **Standard**: [RFC-8446] §4.4.2 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-004** `[pending]` — The system MUST, during the handshake, validate the peer's chain against the whitelist and refuse a chain that fits no group; and, once the handshake ends — when the peer has shown it holds its certificate's key, NEVER on a certificate alone, which anyone can copy —, judge the proven peer against the blacklist and run the application's own check, before any other byte of the connection.
  - **Standard**: [RFC-8446] §4.4.3 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-005** `[pending]` — The system MUST require, on both ends, the application protocol the use names — one fixed name per use, which does not change with the protocol version — and refuse in the handshake, before any stream, a peer that does not offer it or picks another.
  - **Standard**: [RFC-7301] §3.2 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-006** `[pending]` — The system MUST NOT resume a session: no ticket is issued or accepted, no early data is sent or read, and every handshake is full; and the server name MUST NOT travel in the clear.
  - **Standard**: [RFC-8446] §2.2 · [RFC-9325] §4 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-007** `[pending]` — The system MUST let the dialing end ask for a node by its identifier and check, inside the handshake — after the chain fits and before the handshake ends —, that the key of the other end's certificate gives that identifier; a key that does not give it ends the handshake with the alert of a certificate that is not of the name asked for, and no connection comes to exist; the dialing end learns the identifier asked for and the one the key gave.
  - **Standard**: [RFC-8446] §6.2 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-008** `[pending]` — The system MUST agree the protocol version of every connection by a negotiation of its own, whose messages never change, made after both ends have proven and checked each other and before any application data, on an internal stream no application sees: the dialing end offers the versions the application gives it, newest first, at most 16; the accepting end picks, from its own list, the first the dialing end offered, or refuses, listing its own; and only then hand the connection to the application, a refusal or the lack of a common version being an error of the dial.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-009** `[pending]` — The system MUST give, of every connection, the peer the handshake proved — its certificate, the chain it presented, its public key, its identifier and address, and the group it was admitted into — and the IP address and port of the other end, and nothing more about who it is.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-010** `[pending]` — The system MUST let either end of a connection open bidirectional streams, each beginning with a one-byte tag the opening end writes and the other end receives when accepting it; cap at the number the application gives the streams the peer keeps open at once, besides the internal one; and, when more than one stream has something to send, send first the one with the higher priority the application gave it.
  - **Standard**: [RFC-9000] §4.6 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-011** `[pending]` — The system MUST carry whole messages on a stream, each preceded by its length; send in one write all the messages the application gives at once; hand a message to the application only when it has arrived whole, and the end when the peer finishes the stream; refuse, sending nothing, a message larger than the cap the application gives, naming the size and the cap; and end the connection that receives a message larger than that cap.
  - **Standard**: [NIST-800-53] SI-10 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-012** `[pending]` — The system MUST let either end of a connection send and receive unreliable datagrams on it once the version is agreed, each delivered whole or not at all; refuse a datagram larger than the connection's current maximum, naming the maximum; tell the application that maximum as it changes; and bound what it holds of datagrams received and not yet taken.
  - **Standard**: [RFC-9221] §5 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-013** `[pending]` — The system MUST cap the endpoint's connections at the number the application gives, counting the open ones, the ones opening and the TCP connections of the fallback path; refuse the one over the cap before the handshake, telling the application of each refused dial once, even when its opening arrives in several packets; give up an opening — handshake, checks and negotiation — that does not end within the deadline the application gives; and bound what it holds of connections still on their way in.
  - **Standard**: [NIST-800-53] SC-5 · [RFC-9000] §8.1 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-014** `[pending]` — The system MUST end a connection on which nothing arrives for the idle time the application gives; let the application close a connection with a code; and say how every connection ended — by silence, by a close with its code and the side that closed, by a revocation, or by a failure.
  - **Standard**: [RFC-9000] §10.1 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-015** `[pending]` — The system MUST keep every connection's path alive with signs of life — by default at an interval that adapts to the NAT on the path, or at the fixed interval, or not at all, as the instance is configured —, the adaptive interval starting at 25 s; 5 s shorter, down to a floor of 15 s, when a connection to the same peer died silent and reopened within 10 s; 1 s longer, up to 25 s, for every 10 minutes a connection lives; each interval taken at 80–100% of its value at random; remembering the interval of at most 128 paths.
  - **Standard**: [RFC-8085] §3.5 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-016** `[pending]` — The system MUST carry a connection's packets over UDP or, when UDP does not pass, over a TCP connection to the same address and port, each packet preceded by its length and with no cipher of the path: the dialing end sends over UDP and, with no packet from the peer within the fallback wait the application gives, over TCP too; each end sends to a peer by the path the peer's last packet came by; and while a connection runs over TCP, UDP is tried again at the probe interval the application gives, and the connection returns to it when it passes.
  - **Standard**: [RFC-9308] §3.1 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-017** `[pending]` — The system MUST close a TCP connection to the endpoint's port that brings no packet of a connection within the opening deadline, or that brings a length that is not a packet's.
  - **Standard**: [NIST-800-53] SC-5 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-018** `[pending]` — The system MUST draw every random value of QUIC — the connection IDs, the first destination ID a dialing end sends, the stateless reset key, the token key and the seed of a connection's generator — from the randomness interface (`specs/001-keys-and-identity`), and issue no address-validation token and send no Retry.
  - **Standard**: [RFC-9000] §5.1 · [RFC-9000] §10.3 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-019** `[pending]` — The system MUST keep the QUIC fixed bit set in every packet the endpoint sends and not advertise greasing it, so that a datagram with the bit clear never belongs to a connection.
  - **Standard**: [RFC-9000] §17.2 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-020** `[pending]` — The system MUST show the application only the endpoint, its connections, streams, datagrams, options, events and errors — no type of the QUIC library, of the TLS library or of a network socket, no packet, token or route.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-021** `[pending]` — The system MUST publish the endpoint's events as a subscription — a connection opened, a connection ended and how, a peer's group changed, a dial refused over the cap —, delivering each one when it happens.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-022** `[pending]` — The system MUST let a new dial to the same peer, by the same path, start from the round-trip time measured on the previous connection instead of the initial default, the handshake staying full and new; and offer the application each connection's smoothed round-trip time once measured, and nothing while it is not.
  - **Standard**: [RFC-9000] §5.1 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-023** `[pending]` — The system MUST deliver to the application, as an event, an ICMP destination-unreachable error the host returns to a UDP datagram the endpoint sent, read from the socket's error queue when it signals, giving only the destination address and port of the datagram cited.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-024** `[pending]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — bind, dial, accept, handshake, negotiate, send, receive —, the address or the peer, the cause, and the limit involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: —
  - **Test**: —

### Key Entities

- **Endpoint**: one IP address and port, UDP and TCP, from which a node dials and accepts.
- **Locator**: the IP address and port a peer is reached at — always both; distinct from the peer's
  fd00::/8 address, which names it (`specs/001-keys-and-identity`).
- **Connection**: a proven peer, an agreed version, streams and datagrams, until it ends.
- **Credentials**: a certificate, the authorities above it, and the private key as a signer.
- **Proven peer**: certificate, chain, key, identifier, address and group.
- **Stream**: a tagged, prioritized, bidirectional carrier of whole messages.
- **Datagram**: an unreliable packet, delivered whole or not at all.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Two endpoints on loopback open a connection, proven and negotiated, in under 100 ms on a
  small host.
- **SC-002**: With UDP blocked, a connection opens over TCP within the fallback wait plus one handshake.
- **SC-003**: A connection over the cap, a message over the cap and a silent peer are each handled as
  this specification says in 100% of the tests.

## Accepted Deviations

### AD-01 — sntrup761 from an implementation without a public audit

- **Standard**: [NTRU-PRIME] (clause not verified)
- **What the standard asks**: nothing about audits; constitution Principle IV asks for an audited implementation first
- **What the system does**: computes the post-quantum half of the key exchange with a Rust sntrup761 implementation that states it has had no security audit and makes no constant-time guarantee (FR-002)
- **Concept**: the post-quantum half is kept even unaudited, because the classical half alone falls to a quantum computer
- **Reason**: no audited implementation of sntrup761 is available to the workspace; the maintainer chose to keep the hybrid as it is for the first version
- **Goal**: sessions that stay secret against a future quantum computer
- **How it reaches the goal**: the session secret depends on both halves, so breaking it takes breaking sntrup761 and X25519
- **Safeguard**: X25519 still protects the session if the sntrup761 implementation fails; the implementation is pinned to one reviewed version and tested against the published known answers; it lives in one module, and the migration path is an audited post-quantum backend, at the maintainer's decision

### AD-02 — The hybrid combiner and X25519 written in lynx

- **Standard**: [SNTRUP-SSH] · [RFC-7748] §6.1 (clause not verified)
- **What the standard asks**: the hybrid model combines both secrets; X25519 refuses an all-zero shared secret
- **What the system does**: implements the hybrid group in lynx's own code — the two shares concatenated, the secret the sntrup761 secret followed by the X25519 one, X25519 on an audited curve implementation's Montgomery ladder — rather than through an audited library's group (FR-002)
- **Concept**: a small, reviewed piece of glue between two primitives, instead of an unavailable audited hybrid
- **Reason**: no audited library offers the sntrup761 + X25519 group
- **Goal**: the hybrid key exchange in TLS 1.3, under a group number only lynx nodes speak — configurable, private-use by default, since no number is registered for this hybrid
- **How it reaches the goal**: the concatenated secret feeds TLS 1.3's key schedule, which hashes it with the transcript
- **Safeguard**: the code is short and tested with the RFC 7748 vectors, small-order keys are refused, and the migration path is an audited hybrid group, at the maintainer's decision

### AD-03 — A QUIC stack without a public audit

- **Standard**: [RFC-9000] · [RFC-9001] (clause not verified)
- **What the standard asks**: nothing about audits; constitution Principle IV asks for an audited implementation first
- **What the system does**: runs QUIC on a widely used Rust implementation that has no public security audit, pinned at or above the release that fixes its published advisories (FR-001)
- **Concept**: no audited QUIC implementation exists for the workspace's language, so the most used one is taken and bounded
- **Reason**: QUIC is the transport the constitution fixes, and every candidate is unaudited
- **Goal**: a mature transport with streams, datagrams and connection migration
- **How it reaches the goal**: the stack's TLS is the audited one, configured with lynx's profile, and lynx bounds what a peer can make it hold (FR-013)
- **Safeguard**: every limit is set by lynx; the stack is wrapped in one module and named nowhere else; advisories are tracked and the pin raised; the migration path is an audited stack when one exists

### AD-04 — QUIC's reset, token and connection-ID keys built in lynx

- **Standard**: [RFC-9000] §10.3 (clause not verified)
- **What the standard asks**: stateless reset tokens and connection IDs unpredictable to an outsider
- **What the system does**: derives stateless reset tokens and connection IDs with BLAKE3 keyed by keys drawn from the randomness interface, and keeps the never-issued token key under ChaCha20-Poly1305, instead of the QUIC library's HMAC and AES defaults (FR-018)
- **Concept**: the primitives of the constitution's list replace the library's defaults
- **Reason**: the library's defaults use primitives outside the list
- **Goal**: QUIC's own secrets made only of Bernstein primitives and the application's randomness
- **How it reaches the goal**: each value is a keyed hash or an AEAD under a fresh random key
- **Safeguard**: the constructions are a few lines over the listed primitives, tested for uniqueness and verification; the migration path follows the QUIC stack's

## Assumptions

- The application gives credentials made externally, and the lists of `specs/003-membership`.
- Relays and NAT traversal are a later domain; until then a connection needs one end reachable.

## Related Documentation

- [`docs/tls.md`](../../docs/tls.md) — the TLS profile and the hybrid key exchange
- [`docs/transport.md`](../../docs/transport.md) — the endpoint, connections, streams, datagrams, the TCP path and keep-alive
