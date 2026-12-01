# Contract: what lynx puts on the wire

Every format here is part of the protocol: two nodes that disagree on a byte of it cannot talk. A
change to one is a new protocol version (004 FR-005).

## The connection

| Element | Value |
|---|---|
| Transport | iroh's protocol: QUIC version 1 over UDP |
| Default port | 7523 |
| TLS | 1.3 only, mutual, raw public keys (RFC 7250), Ed25519; no resumption, no ticket, no early data, no server name |
| Cipher suite | `TLS_CHACHA20_POLY1305_SHA256` only; AES-128-GCM protects the Initial packets alone (RFC 9001 §5.2) |
| Key exchange | sntrup761 + X25519 hybrid, group number configurable, `0xFE31` by default |
| Client key share | sntrup761 public key (1158 bytes) ‖ X25519 public key (32 bytes) = 1190 bytes |
| Server key share | sntrup761 ciphertext (1039 bytes) ‖ X25519 public key (32 bytes) = 1071 bytes |
| Shared secret | sntrup761 secret (32 bytes) ‖ X25519 secret (32 bytes), into TLS 1.3's key schedule |
| ALPN | `<name>/<version>`, the name configurable (`lynx` by default), the version in decimal; the dialing end offers up to 16, newest first |
| Retry, address-validation tokens | never sent |

## Admission (the first bidirectional stream, right after the handshake)

The dialing end opens the stream. Each end writes one **admission** message and reads the other's;
an end that admits the other then writes its **verdict** and finishes its half, and reads the other's
verdict; an end that refuses writes no verdict and closes the connection. All of it within the
opening deadline.

| Element | Bytes |
|---|---|
| Admission | `0x01` · count (1 byte, 0–4) · each link, leaf first: its key (32 bytes) · the key above (32 bytes) · the signature (64 bytes) |
| A link's signature | Ed25519 by the key above, over `lynx-chain-v1` · `0x00` · the key above · the link's key (spec 002) |
| Verdict | `0x02`: admitted |

A refused peer's connection is closed with the refusal's code, above every code an application gives
(a `u32`):

| Code | Refusal |
|---|---|
| 2³² + 1 | the chain fits no group |
| 2³² + 2 | a key on the path is on the blacklist |
| 2³² + 3 | the leaf's key is not the key the handshake proved |
| 2³² + 4 | the application's check refused the peer |
| 2³² + 5 | the admission message is malformed or too large |
| 2³² + 6 | the admission did not arrive within the opening deadline |
| 2³² + 7 | the peer was blocked while connected |
| 2³² + 256 | a message on a stream was over the receiver's ceiling |

## Streams

| Element | Bytes |
|---|---|
| Opening | the tag (1 byte) the opening end writes first |
| Message | length (4 bytes, network order) · the message |

A length above the receiver's cap ends the connection.

## Datagrams

QUIC datagrams (RFC 9221), sent only once the connection is admitted. One datagram is one unit for
the application: lynx adds no header.

## The public table

iroh's record format: a DNS packet signed by the node's Ed25519 key, stored as a BEP 44 mutable item
under that key, holding the node's IP addresses and ports and nothing else.
