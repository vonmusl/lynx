# Research: A lookup among linked nodes

## R1 — What is taken from ironwood, and what is not

**Decision**: take ironwood's lookup — the tree rooted at the lowest key, a filter per tree link of the
subnets behind it, and a lookup that follows only the links whose filter matches — and reimplement it
from the design. Leave out its traffic routing (greedy routing by tree coordinates, source routes, the
path notification and the broken-path message), its peer framing, keep-alive and cryptography, and
its signatures on every hop of a path.

**Rationale**: lynx carries traffic on direct connections (constitution I, VIII); iroh frames, keeps
alive and encrypts the links; admission says who may link at all. Of ironwood's `network/`, about
4 200 lines, the lookup is about a third. ironwood's own notes call greedy routing by coordinates
insecure — a node can give the same port to two children — and its answer to a lookup travels by
coordinates; here it travels back along the links the lookup came by (R5), so there are no coordinates
to forge. ironwood is MPL-2.0: translating its files would make them MPL-2.0 inside an
LGPL-3.0-or-later crate; a fresh implementation keeps one license, as for the addresses (feature 006).

**Alternatives considered**: a port of ironwood — more code to translate and then remove, a one-second
maintenance loop where lynx works by events (XIII), and no interoperability gained, since the links
run over iroh with lynx's admission. A distributed hash table keyed by the subnet's partial key — what
Yggdrasil used before ironwood, and left for the cost and instability of its upkeep.

## R2 — The record is lynx's own

**Decision**: the record is a type of `lookup/wire.rs`: a version byte, the key, the time it was made
in microseconds since 1970, up to 16 IP addresses and ports, a relay of up to 255 bytes — none until
relays come —, and an Ed25519 signature by the key over the context `lynx-lookup-record-v1\0` and every
byte before it. The node's locators come from the transport's lookup hook, which hears them whenever
they change; the node signs a new record each time.

**Rationale**: the transport's own record is a signed DNS packet (pkarr), whose type the transport
does not export: reading it would make the DNS crate a direct dependency, and a DNS parser would run
on every answer. Principle IX wants every message on the wire to be a type lynx declares. The record
holds the same facts as the one the public table holds, signed by the same key.

**Alternatives considered**: the transport's pkarr packet, the same bytes as in the public table —
a direct dependency more, and a format lynx does not own.

## R3 — The tree

**Decision**:
- The root is the lowest key as a 256-bit number. The root signs `lynx-lookup-root-v1\0 ‖ root ‖
  sequence` with its identity key; the sequence is the time in microseconds, never below the last one
  plus one, renewed every 60 s.
- An announcement carries the path from the root to its sender: the root's child first, the sender
  last; the root's own has an empty path. It is refused when its signature does not verify, it is
  older than the newest seen for its root, its path holds a key twice, is longer than 32, or does not
  end at the link's peer (the root's own: the root is the peer).
- A link's announcement counts while it is fresh: heard within the root's lifetime, 180 s. A root
  counts while its newest sequence was heard within the same lifetime.
- The node's root is the lowest of its own key and the roots that count. Its parent is the link whose
  announcement names that root, never one whose path holds the node's own key, with the shortest path;
  the parent stays until the root changes, its announcement stops counting, or another link offers a
  path at least two hops shorter; ties go to the lower key.
- The node's own announcement is the root's, with the path its parent sent and its own key appended;
  it goes to every link whenever it changes, and to a new link at once.
- A link is a child when its announcement names the node's root and the node is the last key before
  the link's peer on its path (or the node is the root and the path is the peer alone).

**Rationale**: the root at the lowest key is Yggdrasil's choice (the key with the most leading zero
bits); a signature by the root over a growing sequence stops a member from inventing a root or
keeping a dead one alive; a path that must end at the peer stops a member from claiming to be the
root's neighbour; the two-hop margin avoids flapping between paths of equal length.

**Alternatives considered**: ironwood's signature by every parent over each child — stops a member
from inventing a whole path, at the cost of a request and an answer per hop and per change; not taken
(maintainer, Q5).

## R4 — The filter

**Decision**: 8 192 bits, 128 words of 64 bits. An entry is a subnet's 7 bytes; its positions are 8
indices of 13 bits each taken from the first 13 bytes of `BLAKE3(lynx-lookup-filter-v1\0 ‖ subnet)`.
Over each tree link the node sends the union of its own entry and the filters received over its other
tree links, whenever that union changes; over a link that left the tree it sends one empty filter. On
the wire: 16 bytes marking the words that are all zero, 16 marking those all one, then the other
words, in order — at most 1 056 bytes.

**Rationale**: ironwood's sizes, proven at Yggdrasil's scale: with 200 entries, a false positive is
about one in a million; with 1 000, about 2 in 100, and a false positive only sends a lookup down one
link more. The entry is the subnet so that an address and an address in its subnet find the same node.

## R5 — The lookup and its answer

**Decision**:
- A lookup carries a random 64-bit identifier from the randomness interface, the number of hops so
  far, and what is sought: an identifier (15 bytes), a subnet (7) or a key (32).
- A node that receives one drops it when its identifier is already held, when it took 32 hops, or when
  4 096 lookups are held; otherwise it holds the identifier with the link it came by for 10 s, answers
  when the lookup names the node itself, and passes it, one hop more, over every other tree link whose
  filter holds the subnet sought.
- An answer carries the identifier and the record; a node holding the identifier from a link passes
  it back over that link; the node that asked checks it (FR-008).
- The asker sends one lookup per target at once; others asking for the same wait for the same answer.

**Rationale**: the answer finds its way back with nothing more than what each node already held to
drop repeats, so no node learns who asked, and nothing in the answer's path can be forged. A node can
only answer for itself, so a record found is always first-hand.

## R6 — A subnet two keys answer

**Decision**: a lookup of a subnet, once its first good answer arrives, waits its settling time — as
long as the first answer took, at least 20 ms — for an answer from another key; two keys fail the
lookup, naming both. A later answer from another key drops what was kept, so the next lookup asks
again.

**Rationale**: a subnet carries at least 49 bits of the key; a member willing to make about 2^49 keys
could match another's subnet. Failing closed costs one settling time on every subnet's lookup; an
address's 113 bits leave no such doubt, so its lookup returns at the first good answer.

## R7 — Links

**Decision**:
- A link is a connection of the endpoint under the protocol name `lynx-lookup/1`, admitted by the same
  lists and the same check as every connection, counted against the same ceiling; it carries one
  stream, which the dialing end opens, of messages of at most 4 KiB.
- The endpoint routes an accepted connection by the protocol its handshake agreed; with the lookup off,
  the endpoint does not speak `lynx-lookup`, so no link opens.
- A configured peer is dialed by a task of its own, which waits while a link with that peer exists,
  and dials again after a back-off of 1 s doubling to 60 s.
- Of two links with the same peer, the one dialed by the lower key stays; of two dialed by the same
  end, the newer.
- Links are not the application's connections: they are not offered by `accept` and do not appear in
  the endpoint's events; the lookup's state shows them.

## R8 — What the transport gets

**Decision**: `transport/found.rs` implements the transport's lookup hook. When the transport
publishes the node's locators, the hook hands the IP addresses and ports to the node, which signs a
new record. When the transport dials a key with no locators, the hook asks the node: a record found
within its lifetime answers at once; otherwise the node looks the key up among the nodes, and the
answer's locators serve the dial. The public table, when on, is asked at the same time.

## R9 — Bounds

| What | Bound |
|---|---|
| A message on a link | 4 KiB |
| Messages a link may send | 64 per second, bursts of 64, counted in the link's reading loop |
| Lookups held, own and passed on | 4 096 |
| A lookup passed on, held | 10 s; a configuration's deadline is at most 10 s |
| Records kept | 4 096, least recently used out; each serves 300 s |
| Hops | 32, for a path and for a lookup |
| Messages waiting to be sent on a link | 256; more are dropped |
| Links | the configured cap, 32 by default, within the endpoint's ceiling |

## R10 — The known peers

**Decision**: the endpoint keeps the keys of the peers it holds application connections to, counted
by connection, changed in one place as connections open and end; `lookup` answers from them, then from
the links' peers and the records kept, before asking the network (FR-009).

## R11 — Tests

**Decision**: `scripts/chain.sh testset` makes eight more throwaway nodes, `net-0` to `net-7`, under
the anchor. The socket tests build lines, rings and stars of them on loopback with intervals shortened
for the tests — an interval of 1 s and a lifetime of 3 s —, wait on the lookup's state until the tree
settles, and measure. The unit tests cover every message's encoding and refusal, the filter, the
record, the tree's choices and the rate.
