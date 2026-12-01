# Quickstart: Yggdrasil-derived addresses

## Names of a key

```rust
use lynx_core::identity::{Prefix, PublicKey};

// Yggdrasil's own test key: bdbacfd8 2240de3d cd123924 cbb55256 fb8dab08 aa98e305 528ab84f 419e6efb
let key = PublicKey::from_bytes(YGGDRASIL_TEST_KEY);
let id = key.id();
assert_eq!(id.address(Prefix::DEFAULT).to_string(), "fd00:848a:604f:bb7e:4384:65db:8db6:6895");
assert_eq!(id.subnet().text(Prefix::DEFAULT), "fd80:848a:604f:bb7e::/64");

// Yggdrasil's own address for the same key, under the octet 02:
let yggdrasil = Prefix::new(0x02)?;
assert_eq!(id.address(yggdrasil).to_string(), "200:848a:604f:bb7e:4384:65db:8db6:6895");
```

## From an address back to a key

```rust
let address: std::net::Ipv6Addr = "fd00:848a:604f:bb7e:4384:65db:8db6:6895".parse()?;
let partial = NodeId::from_address(address, Prefix::DEFAULT)?.partial_key();
assert_eq!(partial.known(), 113);     // a count of 0: one bit, then 112
assert!(partial.matches(&key));       // the key found elsewhere is the one the address names
```

## The prefix in configuration

```toml
[endpoint]
prefix = 0xFD    # the default; 0x02 gives Yggdrasil's own addresses; 0xFF is refused (multicast)
```

## Running the checks

```sh
sh tests/native.sh test identity
sh tests/native.sh test chain
sh tests/native.sh test config
mise run test
```
