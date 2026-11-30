# Quickstart: validating the transfer layer

How to prove, end to end, that feature 001 does what its five specifications say. The details of the
API are in [contracts/public-api.md](contracts/public-api.md), the bytes in
[contracts/wire.md](contracts/wire.md), the configuration in [contracts/config.md](contracts/config.md).

## Prerequisites

- podman and mise; nothing else on the host.
- The network, once, for the build image and the dependencies.

## 1. Make a network's certificates, externally

```bash
sh scripts/certs.sh root   /tmp/net/root            # root.key.pem, root.pem
sh scripts/certs.sh anchor /tmp/net/root /tmp/net/anchor
sh scripts/certs.sh leaf   /tmp/net/anchor /tmp/net/node-a
sh scripts/certs.sh leaf   /tmp/net/anchor /tmp/net/node-b
sh scripts/certs.sh inspect /tmp/net/node-a.pem     # its key, identifier, address and UUID
```

Expected: PEM files, never overwriting an existing one; `inspect` prints the node's three names.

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
| chains of each broken kind refused with their reason; host clock and fixed instant | 002 FR-001 to FR-006 |
| a peer admitted into the first group it fits; a blocked anchor closes its peers' connections | 003 FR-001 to FR-003 |
| two endpoints on loopback dial each other on one port each | 004 FR-001, FR-002 |
| version agreed or the dial refused naming the peer's versions | 004 FR-008 |
| messages whole and capped; datagrams whole or lost; the cap refused | 004 FR-010 to FR-012 |
| UDP blocked: the connection opens over TCP and comes back to UDP | 004 FR-016 |
| the TOML example parses to the same configuration as the one built in code | 005 FR-004 |

## 3. See what the specification still asks for

```bash
mise run spec-status
```

Expected at the end of the feature: zero pending, and `specs/deviations.md` empty.
