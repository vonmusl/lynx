# Quickstart: validating the transfer layer

How to prove, end to end, that feature 001 does what its five specifications say. The details of the
API are in [contracts/public-api.md](contracts/public-api.md), the bytes in
[contracts/wire.md](contracts/wire.md), the configuration in [contracts/config.md](contracts/config.md).

## Prerequisites

- podman and mise; nothing else on the host.
- The network, once, for the build image, the dependencies and the patched transport's sources
  (`scripts/patched.sh`, run by `tests/native.sh`).

## 1. Make a network's keys and chains, externally

```bash
sh scripts/chain.sh root  /tmp/net/root                    # root.key.pem, root.pub
sh scripts/chain.sh issue /tmp/net/root   /tmp/net/anchor  # anchor.key.pem, .pub, .link, .chain
sh scripts/chain.sh issue /tmp/net/anchor /tmp/net/node-a
sh scripts/chain.sh issue /tmp/net/anchor /tmp/net/node-b
sh scripts/chain.sh inspect /tmp/net/node-a.pub            # its identifier, address and UUID
```

Expected: the files, never overwriting an existing one; `inspect` prints the node's three names.

## 2. Run every test

```bash
mise run test      # contracts, then the native suites with throwaway chains, no network
mise run clippy
mise run lint
```

Expected: all pass. The native suites prove, among others:

| Scenario | Specification |
|---|---|
| identifier ↔ address ↔ UUID round trips for random keys | 001 FR-005 to FR-008 |
| a counting generator sees every draw; a failing one fails the operation | 001 FR-001, FR-002 |
| chains of each broken kind refused with their reason | 002 FR-001 to FR-005 |
| a peer admitted into the first group it fits; a blocked anchor closes its peers' connections | 003 FR-001 to FR-003 |
| two endpoints on loopback dial each other by key, ChaCha20-Poly1305 the only suite | 004 FR-001, FR-002 |
| a dial to one key answered by another fails; no ticket, no 0-RTT on a second connection | 004 FR-006, FR-007 |
| a chain that fits no group, a leaf that is not the proven key, a blocked key: closed before the application | 004 FR-004 |
| the newest common version agreed; disjoint versions refused in the handshake | 004 FR-005 |
| messages whole and capped; datagrams whole or refused over the maximum | 004 FR-010 to FR-012 |
| a dial over the connection cap refused before the handshake; a silent peer ends as silent | 004 FR-013, FR-014 |
| a node known only by its key found on a loopback table and dialed | 004 FR-025, FR-026 |
| the TOML example parses to the same configuration as the one built in code | 005 FR-004 |

## 3. See what the specification still asks for

```bash
mise run spec-status
```

Expected at the end of the feature: zero pending, and `specs/deviations.md` empty.
