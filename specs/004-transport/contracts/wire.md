# Contract: what lynx puts on the wire

Every format here is part of the protocol: two nodes that disagree on a byte of it cannot talk. A
change to one is a new protocol version (004 FR-008).

## The connection

| Element | Value |
|---|---|
| Transport | QUIC version 1 over UDP, or the same packets over TCP (below) |
| Default port | 7523, UDP and TCP |
| TLS | 1.3 only, mutual authentication, no resumption, no early data, no server name |
| Cipher suite | `TLS_CHACHA20_POLY1305_SHA256` only |
| Key exchange | sntrup761 + X25519 hybrid, group number configurable, `0xFE31` by default |
| Client key share | sntrup761 public key (1158 bytes) ‖ X25519 public key (32 bytes) = 1190 bytes |
| Server key share | sntrup761 ciphertext (1039 bytes) ‖ X25519 public key (32 bytes) = 1071 bytes |
| Shared secret | sntrup761 secret (32 bytes) ‖ X25519 secret (32 bytes), into TLS 1.3's key schedule |
| Signatures | Ed25519 only |
| ALPN | configurable, `lynx` by default; one fixed name per use |
| QUIC fixed bit | always set, never greased; a UDP datagram with it clear is not QUIC |
| Retry, address-validation tokens | never sent |

## Version negotiation (internal stream, after both ends are proven)

The dialing end opens the internal stream and sends an **offer**; the accepting end answers with a
**choice** or a **refusal**. Versions are 2 bytes, network order. Any other message closes the
connection.

| Message | Bytes |
|---|---|
| Offer | `0x05` · count (1 byte, 1–16) · versions, newest first |
| Choice | `0x06` · the chosen version |
| Refusal | `0x15` · count (1 byte) · the versions the accepting end speaks |

The internal stream stays open for the connection's life.

## Streams

| Element | Bytes |
|---|---|
| Opening | the tag (1 byte) the opening end writes first |
| Message | length (4 bytes, network order) · the message |

A length above the receiver's cap ends the connection.

## Datagrams

QUIC datagrams (RFC 9221), sent only after the version is agreed. One datagram is one unit for the
application: lynx adds no header.

## The TCP path

| Element | Bytes |
|---|---|
| Opening (dialing end only) | its own UDP port (2 bytes, network order) |
| Each packet | length (2 bytes, network order) · the QUIC packet, 21–1472 bytes, fixed bit set |

No cipher of the path: the packets are already QUIC's. A TCP connection that brings no packet within
the opening deadline, a length outside 21–1472, or a packet with its fixed bit clear, is closed.
