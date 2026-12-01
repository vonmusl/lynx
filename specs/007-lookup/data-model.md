# Data Model: A lookup among linked nodes

## Messages on a link (`lynx-lookup/1`)

Every message is one message of the link's stream (a length, then the bytes), at most 4 KiB, its
first byte its kind. Numbers are big-endian. A message is read whole: one byte too many or too few,
an unknown kind, or a value out of its range, and the link ends.

| Kind | Message | Body |
|---|---|---|
| `0x01` | Announcement | root key (32) · sequence (8) · signature (64) · path length (1, ≤ 32) · path keys (32 each) |
| `0x02` | Filter | all-zero words (16) · all-one words (16) · every other word (8 each), in order; no word marked twice |
| `0x03` | Lookup | identifier (8) · hops (1, ≤ 32) · what (1) · sought: an identifier (15), a subnet (7) or a key (32) |
| `0x04` | Answer | identifier (8) · record |

`what`: `0x00` an identifier — a node's address —, `0x01` a subnet, `0x02` a key. An identifier whose
first bit is set, a subnet whose first bit is not, and a key lynx refuses are refused.

The announcement's signature is the root's, over `lynx-lookup-root-v1\0 ‖ root key ‖ sequence`.

## Record

| Field | Bytes |
|---|---|
| version | 1, `0x01` |
| key | 32 |
| time it was made, microseconds since 1970 | 8 |
| locator count | 1, ≤ 16 |
| each locator | family (1: `4` or `6`) · address (4 or 16) · port (2) |
| relay length | 1 |
| relay | that many bytes of UTF-8; none until relays come |
| signature | 64, by the key, over `lynx-lookup-record-v1\0` and every byte before it |

At most 1 + 32 + 8 + 1 + 16 × 19 + 1 + 255 + 64 = 666 bytes.

## The node's state

| Entity | Holds | Bound |
|---|---|---|
| Link | the peer's key, who dialed, its sending queue, the announcement and filter heard from it, the filter sent to it | the cap of links |
| Tree | the newest sequence of each root heard and when, the root, the parent, the node's own announcement | one root per link, and the node's own |
| Held lookup | identifier → where it came from (a link, or the node itself with what it seeks and who waits), when it lapses | 4 096 |
| Asking | what is sought → the identifier of the lookup asking for it | one per held lookup |
| Record kept | key → record, when found, when last used; looked up by identifier and by subnet | 4 096 |
| Known peers | key → number of application connections with it | the endpoint's ceiling |

## State shown to the application

| Field | Meaning |
|---|---|
| `root` | the root's key — the node's own while it is the root |
| `parent` | the parent's key, none at the root |
| `distance` | hops from the root |
| `links` | each link's peer key, whether this end dialed it, and whether it is on the tree |
| `unlinked` | each configured peer with no link, and why the last dial failed |
