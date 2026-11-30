# Data Model: The transfer layer of lynx-core

## Identity (001)

| Entity | Fields | Rules |
|---|---|---|
| `Random` (trait) | `fill(&mut [u8]) -> Result<(), RandomError>` | the only source of random bytes; a failure fails the caller |
| `OsRandom` | — | the operating system's generator (feature `os-random`) |
| `IdentityKey` | Ed25519 signing key | from PKCS #8 (DER/PEM) or a 32-byte seed; zeroized on drop; no `Debug` of its bytes |
| `PublicKey` | 32 bytes | Ed25519 |
| `NodeId` | 15 bytes | `derive_key(context, key)[..15]`; text: 30 lowercase hex digits |
| `NodeId` ↔ `Ipv6Addr` | `fd ‖ id` | an address outside fd00::/8 is refused |
| `NodeId` ↔ `Uuid` | v8, variant `10`, last two free bits `00` | another version, variant or non-zero spare bits is refused |

## Certificates (002)

| Entity | Fields | Rules |
|---|---|---|
| `Certificate` | shared DER bytes, Ed25519 public key | read from DER or PEM; another key algorithm refused |
| `ValidityCheck` | `HostClock` \| `Fixed(instant)` | `HostClock` by default |
| `ValidatedPath` | leaf key, certificates leaf → authority | built by signatures; at most four certificates |

## Membership (003)

| Entity | Fields | Rules |
|---|---|---|
| `GroupName` | `u8` | chosen by the application |
| `Group` | authority `Certificate`, depth `u8`, `GroupName` | a chain fits when it reaches the authority within the depth |
| `Whitelist` | ordered `Vec<Group>` | the first group that fits; an empty whitelist admits no one |
| `Blacklist` | set of `PublicKey` | any key on the proven path refuses the peer |
| `Lists` | shared whitelist + blacklist | `set_white`, `set_black` judge every open connection again |
| `Refused` | `NoGroup` \| `Blocked { key, place }` | the typed reason of a refusal |

## Transport (004)

| Entity | Fields | Rules |
|---|---|---|
| `Credentials` | chain (leaf first), `IdentityKey` | the key matches the leaf; iroh's key is built from the same seed |
| `Locator` | `SocketAddr` | an IP address and a port, always both |
| `Endpoint` | options, credentials, lists, random, check | one UDP port; dials by `PublicKey` at locators or through the table; accepts |
| `Connection` | admitted `Peer`, version, locator | tagged streams, datagrams, `close(code)`, `closed() -> Ended` |
| `Peer` | certificate, presented authorities, `PublicKey`, `NodeId`, group | identity only from the handshake; authority only from the chain |
| `Stream`, `Sender`, `Receiver` | tag `u8`, priority `i32` | whole messages, length-prefixed, capped |
| `Ended` | `Silent` \| `Closed { code, by }` \| `Revoked(Refused)` \| `Failed(Error)` | how a connection ended |
| `Event` | `Opened` \| `Ended` \| `GroupChanged` \| `Refused` \| `NotAdmitted` | published as they happen |
| `Refusal` | `NoGroup` \| `Blocked` \| `LeafNotProven` \| `Check` \| `Garbled` \| `Late` | why admission refused a peer; each has its close code |

## Configuration (005)

| Entity | Fields | Rules |
|---|---|---|
| `Options` | listen, alpn, versions, group, validity, limits, windows, opening, idle, keep-alive, table, port mapping | every field defaulted (contracts/config.md) |
| `KeepAlive` | `Every(Duration)` \| `Off` | 15 s by default |
| `Table` | enabled, entry nodes | on by default; no entry node named means the table's customary ones |
| `Config` | `Options`, credentials (PEM), whitelist (PEM authorities, depth, name), blacklist (keys) | validated whole; secrets zeroized |

### State of a connection

```text
dial(key, locators | table) / accept (under the cap, else refused)
  → handshake: raw public keys, the dialed key checked, the version taken from the ALPN
  → admission (iroh's after-handshake hook): chains exchanged on the first stream,
    validated, leaf key = proven key, whitelist, blacklist, application check
  → open ── (streams, datagrams) ──→ ended
open ──(lists change: no longer admitted)──→ ended: Revoked
open ──(idle timeout)──→ ended: Silent
open ──(close by either end)──→ ended: Closed
```
