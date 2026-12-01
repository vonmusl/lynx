# Data Model: Yggdrasil-derived addresses

## Prefix

| Field | Type | Rule |
|---|---|---|
| octet | `u8` | not `00`, `01`, `20`–`3f`, `fe` or `ff`; `fd` by default |

Built only by `Prefix::new`, which refuses an octet with an assigned meaning; `Prefix::default()` is
`fd`.

## NodeId — the identifier

| Bits | Content |
|---|---|
| 0 | `0` — a node; `1` marks a subnet's bits, never a node's |
| 1–7 | the count of the key's leading zero bits, at most 127 |
| 8–119 | the 112 bits after the key's first one bit, inverted |

15 bytes. `from_bytes`, the text, the address and the UUID all refuse bit 0 set.

## Subnet

| Bits | Content |
|---|---|
| 0 | `1` |
| 1–7 | the count |
| 8–55 | the first 48 of the identifier's key bits |

7 bytes: the 56 bits after the prefix octet of the /64.

## PartialKey

| Field | Type | Rule |
|---|---|---|
| bits | `[u8; 32]` | the key's leading bits a name carries; every other bit zero |
| known | `u16` | count + 113 for an identifier, count + 49 for a subnet |

`matches(key)`: the first `known` bits of `key` equal those of `bits`.

## Peer (004)

Gains the endpoint's `Prefix`: `address()` is its identifier under it, `subnet()` the first address
of its /64.

## Options (005)

Gains `prefix: Prefix`, `fd` by default; `[endpoint] prefix` in TOML, an integer.

## The derivation, as operations

With the key read as `hi` (bytes 0–15) and `lo` (bytes 16–31), each a big-endian `u128`:

1. `count = min(hi.leading_zeros(), 127)`
2. `skip = count + 1`; the 128 bits after the first `skip` of the inverted key:
   `window = (!hi << skip) | (!lo >> (128 - skip))`, or `!lo` when `skip` is 128
3. `identifier = (count << 112) | (window >> 16)` — the top bit zero
