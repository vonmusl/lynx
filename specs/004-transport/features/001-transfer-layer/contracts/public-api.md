# Contract: the public API of lynx-core

The names an application uses. No type of iroh, its QUIC stack, the table crates, rustls, sntrup761 or the curve crates
appears here (004 FR-020). Every fallible call returns its module's error type.

## `random`

```rust
pub trait Random: Send + Sync { fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError>; }
pub struct OsRandom;                       // feature "os-random"
```

## `identity`

```rust
pub struct IdentityKey;                    // zeroized on drop; no Debug of its bytes
impl IdentityKey {
    pub fn from_pkcs8_der(der: &[u8]) -> Result<IdentityKey, Error>;
    pub fn from_pkcs8_pem(pem: &str) -> Result<IdentityKey, Error>;
    pub fn from_seed(seed: [u8; 32]) -> IdentityKey;
    pub fn public_key(&self) -> PublicKey;
}
pub struct PublicKey([u8; 32]);
impl PublicKey { pub fn id(&self) -> NodeId; }
pub struct NodeId([u8; 15]);
impl NodeId {
    pub fn address(&self) -> std::net::Ipv6Addr;
    pub fn from_address(address: std::net::Ipv6Addr) -> Result<NodeId, Error>;
    pub fn uuid(&self) -> [u8; 16];
    pub fn from_uuid(uuid: [u8; 16]) -> Result<NodeId, Error>;
    // Display / FromStr: 30 hex digits; uuid_text(), urn(), and their readers
}
```

## `chain`

```rust
pub const MAX_CHAIN: usize = 4;
pub struct Link;                           // a key, the key above it, and the signature of the two
impl Link {
    pub fn from_bytes(bytes: &[u8; 128]) -> Result<Link, Error>;
    pub fn from_text(text: &str) -> Result<Link, Error>;    // 256 hexadecimal digits
    pub fn to_bytes(&self) -> [u8; 128];
    pub fn key(&self) -> PublicKey;
    pub fn above(&self) -> PublicKey;
}
pub struct Chain;                          // 0 to 4 links, leaf first
impl Chain {
    pub fn new(links: Vec<Link>) -> Result<Chain, Error>;
    pub fn links(&self) -> &[Link];
    pub fn validate(&self, leaf: &PublicKey, authority: &PublicKey, depth: u8) -> Result<ValidatedPath, Error>;
}
pub struct ValidatedPath;                  // keys(): the leaf's, …, the authority's
```

## `lists`

```rust
pub struct GroupName(u8);
pub struct Group;    impl Group { pub fn new(authority: PublicKey, depth: u8, name: GroupName) -> Group; }
pub struct Whitelist; impl Whitelist { pub fn new(groups: Vec<Group>) -> Whitelist; }
pub struct Blacklist; impl Blacklist { pub fn new(keys: impl IntoIterator<Item = PublicKey>) -> Blacklist; }
pub struct Lists;    // shared; every change judges open connections again
impl Lists {
    pub fn new(white: Whitelist, black: Blacklist) -> Lists;
    pub fn set_white(&self, white: Whitelist);
    pub fn set_black(&self, black: Blacklist);
}
pub enum Refused { NoGroup, Blocked { key: PublicKey } }
```

## `transport`

```rust
pub struct Credentials; impl Credentials { pub fn new(chain: Chain, key: IdentityKey) -> Result<Credentials, Error>; }
pub type Check = Arc<dyn Fn(&Peer) -> Result<(), u32> + Send + Sync>;   // the application's own judgement
pub struct Endpoint;
impl Endpoint {
    pub async fn bind(options: Options, credentials: Credentials, lists: Lists, random: Arc<dyn Random>, check: Option<Check>) -> Result<Endpoint, Error>;
    pub fn id(&self) -> NodeId;
    pub fn locators(&self) -> Vec<SocketAddr>;           // every IP address and port it is reached at
    // A peer is dialed by its key, at the IP addresses AND ports given (never an IP alone),
    // or, with none given, at those the table finds.
    pub async fn dial(&self, key: PublicKey, locators: &[SocketAddr]) -> Result<Connection, Error>;
    pub async fn accept(&self) -> Option<Connection>;
    pub fn events(&self) -> Events;                      // a subscription; a Stream with feature "stream"
    pub async fn close(&self);
}
pub struct Connection;
impl Connection {
    pub fn peer(&self) -> &Peer;
    pub fn remote(&self) -> Option<SocketAddr>;
    pub fn version(&self) -> u16;
    pub fn rtt(&self) -> Option<Duration>;
    pub fn groups(&self) -> Groups;
    pub async fn open(&self, tag: u8) -> Result<Stream, Error>;
    pub async fn accept(&self) -> Result<(u8, Stream), Error>;
    pub fn send_datagram(&self, packet: &[u8]) -> Result<(), Error>;
    pub async fn read_datagram(&self) -> Result<Vec<u8>, Error>;
    pub fn max_datagram_size(&self) -> Option<usize>;
    pub fn close(&self, code: u32);
    pub async fn closed(&self) -> Ended;
}
pub struct Peer;   // chain(), public_key(), id(), address(), group()
pub struct Stream; // priority(i32), send(&[&[u8]]), receive() -> Option<Vec<u8>>, finish(), split()
pub enum Ended { Silent, Closed { code: u32, by: Side }, Revoked(Refused), Failed(Error) }
pub enum Event { Opened(Peer), Ended(NodeId, Ended), GroupChanged(NodeId, GroupName), Refused, NotAdmitted(PublicKey, Refusal) }
```

## `config`

```rust
pub struct Options;  // every field with its default (research R7); Default implemented
pub struct Config { pub options: Options, pub credentials: Credentials, pub lists: Lists }
impl Config { pub fn from_toml(text: &str) -> Result<Config, Error>; } // feature "toml"
```
