# Public API: A lookup among linked nodes

What `lynx-core` adds for an application. Nothing of the transport's crates appears.

## `config`

```rust
pub struct Options {
    // … the endpoint's options, as before …
    /// The lookup among nodes (spec 007).
    pub lookup: Lookup,
}

/// The lookup's options; `Lookup::default()`: on, no peer, 32 links, a 5 s deadline.
pub struct Lookup {
    pub enabled: bool,
    pub peers: Vec<LookupPeer>,
    pub links: usize,        // at least 1; links count against the endpoint's connections too
    pub deadline: Duration,  // 100 ms to 10 s
}

/// A peer to keep a link with: its key, and where to dial it when known (none: found by the lookups).
pub struct LookupPeer {
    pub key: PublicKey,
    pub locators: Vec<SocketAddr>,
}
```

TOML:

```toml
[endpoint.lookup]
enabled = true
links = 32
deadline = "5s"

[[endpoint.lookup.peers]]
key = "<64 hexadecimal digits>"
locators = ["192.0.2.1:7523"]
```

## `transport::Endpoint` (feature `lookup`)

```rust
impl Endpoint {
    /// The whole key of the node `address` names under the endpoint's prefix — a node's address, or
    /// one in its subnet: the node itself, a peer it is connected to, a link's peer, a record kept,
    /// or a lookup among the nodes within the deadline.
    pub async fn lookup(&self, address: Ipv6Addr) -> Result<PublicKey, lookup::Error>;

    /// The lookup's state: the whole picture now, then each change; `None` when the lookup is off.
    pub fn lookup_state(&self) -> Option<lookup::Watch>;
}
```

`Endpoint::dial(key, &[])` also finds the node through the lookup (FR-010).

## `lookup`

```rust
pub struct State { pub root: PublicKey, pub parent: Option<PublicKey>, pub distance: u8,
                   pub links: Vec<LinkInfo>, pub unlinked: Vec<(PublicKey, String)> }
pub struct LinkInfo { pub key: PublicKey, pub dialed: bool, pub on_tree: bool }
pub struct Watch;  // now() -> State; changed().await -> Option<State>, None once the node is gone

pub enum Error {
    NotLynxAddress { address, reason },       // not a node's address, nor one in a subnet, under the prefix
    Disabled { address },                     // the lookup is off and no known peer holds it
    NoLink { address },                       // no link to ask, and no known node holds it
    NotFound { address, deadline },           // no node answered within the deadline
    Ambiguous { address, first, second },     // two keys answered a subnet's lookup
    Full { address, limit },                  // 4 096 lookups under way
    Random { address, reason },               // the randomness interface gave no identifier
    Closed { address },                       // the endpoint is closed
}
```
