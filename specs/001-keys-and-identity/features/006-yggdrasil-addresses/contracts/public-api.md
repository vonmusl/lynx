# Public API: Yggdrasil-derived addresses

What `lynx-core` offers after this feature. Every function has its `///` comment in the code; this is
the outline.

## `lynx_core::identity`

```rust
pub struct Prefix(/* u8 */);
impl Prefix {
    pub const DEFAULT: Prefix;                          // fd
    pub fn new(octet: u8) -> Result<Prefix, Error>;      // FR-012: refuses 00, 01, 20–3f, fe, ff
    pub fn octet(self) -> u8;
}
impl Default for Prefix;                                 // Prefix::DEFAULT

pub struct NodeId(/* [u8; 15] */);
impl NodeId {
    pub fn of(key: &PublicKey) -> NodeId;                // FR-005
    pub fn to_bytes(&self) -> [u8; 15];
    pub fn from_bytes(bytes: [u8; 15]) -> Result<NodeId, Error>;      // refuses the first bit set
    pub fn address(&self, prefix: Prefix) -> Ipv6Addr;                // FR-006
    pub fn from_address(address: Ipv6Addr, prefix: Prefix) -> Result<NodeId, Error>;
    pub fn subnet(&self) -> Subnet;                                   // FR-010
    pub fn partial_key(&self) -> PartialKey;                          // FR-011
    pub fn uuid(&self) -> [u8; 16];                                   // FR-007
    pub fn from_uuid(uuid: [u8; 16]) -> Result<NodeId, Error>;
    pub fn uuid_text(&self) -> String;
    pub fn urn(&self) -> String;
    pub fn from_uuid_text(text: &str) -> Result<NodeId, Error>;
}
impl Display for NodeId;  impl FromStr for NodeId;                    // FR-008: 30 digits, the first below 8

pub struct Subnet(/* [u8; 7] */);
impl Subnet {
    pub fn network(&self, prefix: Prefix) -> Ipv6Addr;                // the /64's first address
    pub fn from_address(address: Ipv6Addr, prefix: Prefix) -> Result<Subnet, Error>;
    pub fn text(&self, prefix: Prefix) -> String;                     // FR-008: "fd80:…::/64"
    pub fn from_text(text: &str, prefix: Prefix) -> Result<Subnet, Error>;
    pub fn partial_key(&self) -> PartialKey;                          // FR-011
}

pub struct PartialKey(/* bits, known */);
impl PartialKey {
    pub fn bits(&self) -> [u8; 32];                       // the known bits, every other bit zero
    pub fn known(&self) -> u16;                           // how many leading bits are known
    pub fn matches(&self, key: &PublicKey) -> bool;
}

impl PublicKey {
    pub fn id(&self) -> NodeId;                           // unchanged: NodeId::of
    pub fn from_text(text: &str) -> Result<PublicKey, Error>;   // FR-013: also refuses a key that names no node
}

pub enum Error {
    // … the key and text variants, unchanged …
    NotLynxAddress { address: Ipv6Addr, reason: &'static str },  // another octet, or the other half
    NotNodeId { reason: &'static str },                          // a node name with its first bit set
    Prefix { octet: u8, range: &'static str },                   // an octet with an assigned meaning
    // NotLynxUuid, Text: as before, with the first-bit reason added
}
```

## `lynx_core::chain`

```rust
pub enum Error {
    Key { which: &'static str, reason: &'static str },   // not a point, small order, or names no node
    // … the rest unchanged …
}
```

## `lynx_core::transport`

```rust
impl Peer {
    pub fn address(&self) -> Ipv6Addr;   // its identifier under the endpoint's prefix
    pub fn subnet(&self) -> Ipv6Addr;    // the first address of its /64 under the endpoint's prefix
}
```

## `lynx_core::config`

```rust
pub struct Options {
    // … as before …
    pub prefix: Prefix,                  // fd by default
}
```

TOML:

```toml
[endpoint]
prefix = 0xFD
```
