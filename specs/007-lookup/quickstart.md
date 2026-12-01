# Quickstart: A lookup among linked nodes

1. Give each node the peers to link to — any node already in the network will do:

   ```toml
   [[endpoint.lookup.peers]]
   key = "<the peer's key, 64 hexadecimal digits>"
   locators = ["198.51.100.7:7523"]   # optional: without it, the public table finds the peer
   ```

2. Bind the endpoint. It links, the tree settles on the lowest key as its root, and filters flow.

3. Find a node by its address alone, then dial it by its key:

   ```rust
   let key = endpoint.lookup("fd00:848a:604f:bb7e:4384:65db:8db6:6895".parse()?).await?;
   let connection = endpoint.dial(key, &[]).await?;   // the record the lookup found serves the dial
   ```

4. Watch the tree:

   ```rust
   let mut state = endpoint.lookup_state();
   println!("root {}, {} links", state.now().root, state.now().links.len());
   ```

To check it: `sh tests/native.sh test lookup` runs the unit tests and the trees of nodes on loopback.
