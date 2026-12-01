# Research: Yggdrasil-derived addresses

## R1 — An address cannot be the key

**Decision**: an address carries the key's leading bits, and the whole key is found elsewhere.

**Rationale**: an IPv6 address holds 128 bits and an Ed25519 public key 256 — a 255-bit coordinate and
a sign bit —, and no curve whose keys fit in 120 bits is secure. Yggdrasil does not recover the key
from an address either: `GetKey` gives back a partial key, `ipv6rwc` buffers the packet and sends a
lookup for it, ironwood forwards the lookup along the links whose bloom filter holds the partial key,
and the node that answers is taken only when `AddrForKey` of its key is the address asked for.

**Alternatives considered**: keeping the BLAKE3 hash. A lookup among nodes could index the hash just
as well, but the key's own bits need no hash, can be compared in key order, and make lynx's names
Yggdrasil's — which lets the lookup overlay follow Yggdrasil's design as it is.

## R2 — The derivation, and the octet mapping

**Decision**: the identifier is `0` · the count of the key's leading zero bits (7 bits) · the 112 bits
after its first one bit, inverted; the address is the prefix octet and the identifier; the subnet is
the prefix octet, `1`, and the identifier's bits 1–55.

**Rationale**: Yggdrasil inverts the key, counts the leading ones — the original's leading zeros —,
drops them and the first zero after them, and writes `02` · the count (8 bits) · the next 112 bits for
an address, `03` · the count · the next 48 bits for a subnet. Its count is a whole octet, but its code
assumes it never passes 127 (a FIXME in `AddrForKey`), so the octet's top bit is free: lynx keeps
Yggdrasil's 112 and 48 key bits and moves the bit that tells subnets from nodes from the end of
Yggdrasil's `/7` prefix to the top of the count's octet. The result is a one-to-one mapping:

| Yggdrasil | lynx (default prefix) |
|---|---|
| `200:848a:604f:bb7e:4384:65db:8db6:6895` | `fd00:848a:604f:bb7e:4384:65db:8db6:6895` |
| `300:848a:604f:bb7e::/64` | `fd80:848a:604f:bb7e::/64` |

**Alternatives considered**: taking 120 raw key bits with no count. That gives 120 bits to every key,
against Yggdrasil's 113 or more, but loses the count — which lets a key mined for leading zero bits
carry more of itself — and the identity with Yggdrasil's addresses.

## R3 — A fresh implementation, not a translation

**Decision**: write the derivation in Rust from the layout of R2, with whole-word operations: the key
read as two `u128` halves, the count from `leading_zeros`, the 112 bits by one shift and one inversion.

**Rationale**: Yggdrasil's code is under the LGPLv3 with a linking exception; a translation would carry
its notice and make lynx LGPL-3.0-only in practice (maintainer's answer Q2). The layout is a fact; its
code is a 30-line bit loop. Bit-identity is proven by Yggdrasil's own vectors (R8) and by a bitwise
oracle written from the specification's wording.

## R4 — The prefix

**Decision**: a `Prefix` type holding one octet, `fd` by default, built only through a check that
refuses `00` (unspecified, loopback, IPv4-mapped), `01` (the discard prefix `100::/64`), `20`–`3f`
(global unicast, `2000::/3`), `fe` (link-local and the old site-local) and `ff` (multicast). It is an
option of the endpoint, `[endpoint] prefix = 0xFD` in TOML, since the endpoint names its peers.

**Rationale**: the octets refused are those whose /8 holds addresses already given a meaning (RFC 4291
§2.4); routing them into a tunnel would take addresses from the host. The others are either the
Unique Local range or reserved by the IETF — `02` among them, which reproduces Yggdrasil's own
addresses. A prefix of one octet keeps every name's key bits as they are; longer prefixes, for
networks laid side by side, are future work.

## R5 — A key that names no node

**Decision**: refuse a key whose first 128 bits are zero where a key enters as text or in a link; give
it a name anyway, its count taken as 127 and its bits read after its 128th.

**Rationale**: such a key's count would not fit in seven bits. No one can hold its private key —
finding one takes about 2^128 key generations —, so it can only appear as text or as the key of a link
an authority signed, which are where it is refused. Naming it anyway keeps `PublicKey::id` total, so
an error can always name a key; the partial key of that name has a one where the key has a zero, so it
never matches it.

## R6 — The partial key

**Decision**: `PartialKey` holds the key's bits that a name carries, every other bit zero, and how many
are known: the count plus 113 for an identifier, the count plus 49 for a subnet. A key matches when its
leading bits equal those.

**Rationale**: Yggdrasil's `GetKey` fills the unknown bits with ones and leaves the count of known bits
implicit; carrying the count makes a match exact, and comparing leading bits needs no mask from the
caller.

## R7 — BLAKE3 leaves lynx-core

**Decision**: remove `blake3` from `lynx-core`'s manifest, the workspace's profile and the contract's
closed list; retire 001 AD-01.

**Rationale**: the identifier was BLAKE3's only use in lynx's own code. The crate stays in the lock
through `iroh` and `iroh-relay`, under 004 AD-03. The constitution keeps BLAKE3 as the hash of the
closed list.

The same review finds `rustls-webpki` still declared, though no code has used it since chains of keys
replaced certificates; it leaves the manifest and the closed list too, and stays in the lock through
`rustls`.

## R8 — Test vectors

**Decision**: Yggdrasil's own test key, `bdbacfd8 2240de3d cd123924 cbb55256 fb8dab08 aa98e305
528ab84f 419e6efb`, with its address and subnet under `fd` and under `02`, and the partial keys
Yggdrasil's tests give back from them compared in every bit lynx knows; plus keys built for every
count from 0 to 127.

## R9 — Out of this feature

Finding the whole key an address names — among the peers a node knows, or by a lookup — belongs to the
next features: the lookup overlay, inspired by Yggdrasil's, then the VPN, which resolves addresses
through it.
