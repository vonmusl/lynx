# lynx

**A peer-to-peer VPN where a node's address is its key — built on iroh, inspired by Yggdrasil.**

## 📚 Contents

- [💡 About](#-about)
- [🐾 The name](#-the-name)
- [🧭 How it works](#-how-it-works)
- [📦 Crates](#-crates)
- [🔐 Cryptography](#-cryptography)
- [🚧 Status](#-status)
- [🛠️ Development](#️-development)
- [⚖️ License](#️-license)

---

## 💡 About

🌐 lynx connects machines directly to one another, wherever they are, and gives each one a stable IPv6 address that nobody assigns: the address is derived from the node's own key. Two nodes that can reach each other open a connection on iroh's protocol — QUIC whose handshake is mutual TLS 1.3 with raw public keys —, prove their keys to each other, and from then on carry each other's packets under one end-to-end cipher.

🧱 Underneath the VPN is a transfer layer that stands on its own as a library: it proves who a peer is, admits or refuses it against its network's authorities and a whitelist, and carries bytes and packets between peers. It stores nothing, makes no key and signs nothing — an application gives it its configuration, its key and its chain, and keeps them however it sees fit.

---

## 🐾 The name

🔗 lynx comes from **links** — what it makes between machines. And lynxes live across Europe, Asia and North America, in forests, mountains and snow: wherever they are, they get around. lynx is meant to do the same, reaching anywhere, peer to peer.

---

## 🧭 How it works

🪪 **The address is the key.** A node's identity is an Ed25519 key, and its names carry the key's own leading bits, derived exactly as Yggdrasil derives its addresses: a 120-bit identifier, an IPv6 address — the Unique Local prefix `fd00::/8` by default, or an octet the operator chooses, followed by those 120 bits —, a /64 subnet and a version 8 UUID. A lynx address is Yggdrasil's address for the same key with its first octet replaced. No address can hold a whole key, but each gives the key's first 113 bits or more back, so a key found elsewhere is checked against the address; and none can be claimed without the key: every connection checks the address against the key the handshake proved, and every packet's source against its sender.

📜 **Admission is a chain of keys to a root.** Each network has a root key, made by its operator with any tool they like. A node presents a chain of Ed25519 keys, each signed by the key above it, up to that root or an anchor below it; lynx checks it right after the handshake and hands it to an admission policy, which decides whom to trust. The default policy is a whitelist of groups and a blacklist of keys that can revoke a node, or a whole branch, while it is connected; an application may plug in any other scheme over the chains — lynx's library is a meta-protocol, and the VPN one composition of it.

🛰️ **Direct paths first, no server needed.** Peers talk to each other directly over UDP. A node publishes its addresses in the public Mainline distributed table under a record its key signs, so another can find it knowing only its key, and asks its router to map its port. Relays are planned, and will carry only the end-to-end cipher: a relay never decrypts what passes through it.

🔍 **An address finds its node.** Since no address holds a whole key, lynx finds the rest the way Yggdrasil does: each node keeps a few links to other nodes of its network, the links form a tree rooted at the lowest key, and each tree link carries a filter of the subnets behind it. A lookup for an address follows only the links whose filter holds it; the node it names answers with its locators under its own signature, and the node that asked checks the key against the address and dials it directly. The links carry lookups and nothing else: traffic always goes straight between the two nodes.

🧪 **Built on iroh, inspired by Yggdrasil.** lynx runs on iroh: every connection is iroh's, which dials a peer by its key over QUIC and prefers the direct path. From Yggdrasil, lynx takes the idea of an IPv6 address that names a key and a tunnel device that carries it. Unlike either, lynx admits peers by a chain of keys to a root the network's operator owns.

---

## 📦 Crates

| Crate | What it is |
|---|---|
| `lynx-core` | The library: identity, chains of keys, admission as a pluggable policy with the whitelist and the blacklist as its default, the transport on iroh, and the lookup among nodes |
| `lynx-vpn` | The VPN, built as the binary `lynx`: the tunnel device, routing between addresses and peers, and the command line |

---

## 🔐 Cryptography

🥇 lynx uses Daniel J. Bernstein's primitives and accepts no weaker fallback: ChaCha20-Poly1305 is the only TLS 1.3 suite, the key exchange is the post-quantum hybrid sntrup761 + X25519, keys, signatures and the links of a chain are Ed25519, and hashing, where lynx needs it, is BLAKE3. There is no AES (beyond what QUIC itself fixes for its first packets), no RSA, no NIST curve and no TLS before 1.3.

> ⚠️ Not every implementation lynx uses has had a public security audit. The sntrup761 implementation, the hybrid key exchange's combiner, the BLAKE3 implementation the lookup's filters use, and iroh and its QUIC stack are among those without one; lynx also carries two small patches of its own to iroh, kept in the open under `patches/`. Each is recorded, with its safeguard and its migration path, in the *Accepted Deviations* of the specification that uses it. Moving to audited implementations is planned once the first version works.

---

## 🚧 Status

🌱 lynx is at its beginning. The repository's tooling and constitution are in place; the transfer layer and the VPN are being specified and built, one Spec Kit feature at a time.

---

## 🛠️ Development

📐 lynx is developed **only** through Spec-Driven Development with [Spec Kit](https://github.com/github/spec-kit): every change starts in a specification under `specs/`, and the constitution in `.specify/memory/constitution.md` governs all of it. `AGENTS.md` holds the day-to-day rules for people and coding agents alike.

🧰 The tests and builds run in a container (podman), from a pinned build image:

```bash
mise run agent-setup -- <agent>   # Spec Kit's commands for your coding agent, untracked
mise run test                     # every contract, then the native suites
mise run lint                     # ShellCheck over every script
mise run clippy                   # Rust lints, warnings as errors
mise run spec-status              # what the specification still asks for
```

---

## ⚖️ License

📄 lynx is free software under the **GNU Lesser General Public License, version 3 or later**: changes to lynx itself stay free, and a program that links lynx must let its users rebuild it with a modified lynx. The terms are in `LICENSE`, the LGPL's own text, and the GPL it builds on is in `COPYING`. Copyright © 2026 vonmusl.
