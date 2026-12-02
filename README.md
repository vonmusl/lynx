# lynx

**Every computer you own, one address away — from anywhere, with nobody in the middle.**

## 📚 Contents

- [💡 About](#-about)
- [🔥 Why lynx exists](#-why-lynx-exists)
- [🌍 No center, no hierarchy](#-no-center-no-hierarchy)
- [🗽 Free as in freedom](#-free-as-in-freedom)
- [🐾 The name](#-the-name)
- [🧭 How it works](#-how-it-works)
- [📦 Crates](#-crates)
- [🔐 Cryptography](#-cryptography)
- [🚧 Status](#-status)
- [🛠️ Development](#️-development)
- [⚖️ License](#️-license)

---

## 💡 About

🌐 lynx is a peer-to-peer VPN. Every machine gets an IPv6 address that nobody hands out — it comes from the machine's own key — and any machine can reach any other, wherever both happen to be: behind a home router, on a phone network, across an ocean. The connection goes straight from one end to the other, encrypted end to end, and only after both ends have proved who they are. No account. No subscription. No company in the path.

🔑 You don't ask a server for permission to reach your own computer. You dial its key, and you're there.

🧱 Under the VPN sits `lynx-core`, a library that stands on its own: it proves a peer's key, admits it by a chain of keys under whatever policy you plug in, carries bytes and packets, and finds a machine from its address alone. It stores nothing, issues nothing, and trusts nothing it cannot verify. The VPN is just the first thing I'm building with it — yours can be the next.

---

## 🔥 Why lynx exists

🏠 I believe anyone should be able to reach any computer they own, from anywhere, directly. Yggdrasil believes it too, and it is a big part of why lynx exists. Somewhere along the way we were taught the opposite: that to open a file on your own computer from your own phone, it has to take a detour through someone else's.

🖥️ Take remote desktop. To reach a computer you most likely own — the one under your desk — tools like TeamViewer start every session at their own servers, relay it through them whenever a direct path fails, and keep the whole thing under their license and their terms. A middleman for a conversation between two of your machines, and you pay for the privilege.

☁️ Or take storage. Google and Apple rent you back your own photos and your own calendar: a monthly fee for a slice of their disks — a year of it costs about what a disk of the same size would — while your private life sits on their computers, under their rules, because we've been told that's the only way to have it everywhere. It isn't. A disk at home, one address away from your phone over a direct and encrypted connection, is faster, cheaper, and yours.

🧰 None of this needs new technology. Public keys, QUIC, hole punching and a spare machine at home have been around for years; they were just never put in order for *you*. That's all lynx does. Once every machine you own is one address away, half of what we call "the cloud" stops looking like a necessity and starts looking like a joke — a computer you rent, when you already have one.

⛰️ It's the same idea behind [hyground](https://github.com/vonmusl/hyground-core), an earlier project of mine: a cloud in reverse, a computer on the ground beside you rather than one floating out of reach, and the high ground you take back by hosting your own life. lynx goes further, from one app to a whole network — a path anyone can take, and one that hands the advantage to the side of the table that usually doesn't have it. This is not a crusade against anyone. It's a different way to network, and I think a better one.

🛡️ It isn't only about independence, either. Every connection is mutually authenticated and encrypted; every member of a network gets in by a chain of keys its owner controls, with no password to guess and nothing to brute-force; and networks grow into meshes of any size with no central point to fail, leak or be switched off. That's worth having anywhere — a home lab, an office, a team spread over three continents, a tactical network in the field.

---

## 🌍 No center, no hierarchy

🌳 Yggdrasil asked a question the internet stopped asking a long time ago: why should routing need a center at all? Today's networks are hierarchical, configured by hand, and lean on central authorities to scale. Yggdrasil's answer is a global mesh with no built-in point of centralisation, where every node mints its own identity instead of waiting for an authority to assign it an address, where a failed link heals around itself, and which aims at nothing less than the scale of the internet. It is one of the boldest ideas in networking, and lynx is built in its spirit: no registry, no gatekeeper, no center — only the owners of each network deciding who belongs in it.

🔢 Then there's IPv6. I think IPv6 is how the internet was always meant to work: an address space so vast that every machine can have its own, forever, and talk to any other end to end. NAT was a patch for running out of IPv4 addresses, and it broke that promise — it's why your computer at home can't simply be reached, and why whole products exist only to tunnel around it. Yggdrasil showed what happens when you take IPv6 seriously: give every node a stable address that comes from its own key, and ordinary applications work across the mesh unmodified. lynx does exactly that — its addresses are Yggdrasil's, under a prefix of your choosing — so anything that speaks IPv6 already speaks lynx.

🛤️ Where lynx takes another road is the data path. Yggdrasil carries packets through the mesh itself, multi-hop by design, and that's what lets it reach places the internet doesn't. lynx makes a different trade: its overlay only *finds* a machine, then gets out of the way, and your packets go straight from one end to the other, over QUIC, direct first. Same addresses, same freedom, a shorter road — the shortest path between two computers is a straight line.

---

## 🗽 Free as in freedom

🐃 GNU taught a generation that software should be free as in free speech, not as in free beer: you can run it, study it, change it and share it, and nobody gets to take that back. lynx is free software in exactly that sense, and the license keeps it so.

🪙 Satoshi Nakamoto's paper opened with a simple, radical promise: payments "sent directly from one party to another without going through a financial institution". Peer to peer, with no trusted third party, because the third party was the problem. lynx makes the same promise for the oldest thing computers do — talking to each other. Your machines connect directly; what proves who they are is mathematics, not a company's database; and the only authority over your network is the root key in your own hands.

🔓 Freedom here is concrete. Free to reach your own computers from anywhere. Free to decide who joins your network, and to throw anyone out. Free to read every line that carries your traffic, and to change it. Free to leave: there is no account to close, because there never was one.

---

## 🐾 The name

🔗 lynx comes from **links** — what it makes between machines. And lynxes live across Europe, Asia and North America, in forests, mountains and snow: wherever they are, they get around. So does lynx.

---

## 🧭 How it works

🪪 **Your address is your key.** A machine's identity is an Ed25519 key, and its names carry the key's own leading bits, derived exactly the way Yggdrasil derives its addresses: a 120-bit identifier, an IPv6 address — the Unique Local prefix `fd00::/8` by default, or any octet you choose —, a /64 subnet for whatever lives behind it, and a UUID. No registry hands addresses out, and nobody takes yours without your key: faking one means making a key that matches it in 113 bits or more, and every connection checks the address against the key the handshake proved, and every packet's source against its sender.

📜 **You decide who's in.** Each network has a root key, made by you with any tool you like — lynx never makes keys or signs anything for you. A machine presents a chain of Ed25519 keys, each signed by the one above it, up to your root; lynx checks every link, and then hands it to *your* admission policy. The default one is a whitelist of groups and a blacklist that can throw out a machine, or a whole branch of them, while it's connected. Want a different scheme? Plug it in: `lynx-core` is a meta-protocol, and the VPN is just one way to compose it.

🛰️ **Direct first, no server required.** Machines talk to each other directly over UDP. A machine can publish where it is in the public Mainline distributed table, under a record its own key signs, so another can find it knowing nothing but its key; it asks its router to open a port, too. Relays are coming, and they'll carry ciphertext and nothing else: a relay never reads what passes through it.

🔍 **An address finds its machine.** No address can hold a whole key, so lynx finds the rest the way Yggdrasil does: each machine keeps a few links to others in its network, the links grow into a tree rooted at the lowest key, and every tree link carries a filter of the subnets behind it. A lookup follows only the links whose filter matches; the machine it names answers with its locators under its own signature; the one that asked checks the key against the address — and dials it directly. The links carry lookups and nothing else. Your traffic never takes the scenic route.

🧪 **Built on iroh, inspired by Yggdrasil.** iroh did the hard part — dialing by key, punching through NATs, keeping the fastest path alive — and every lynx connection is an iroh connection. Yggdrasil proved that an address can carry a key, and showed what a global mesh looks like. lynx adds what neither has on its own: networks that belong to whoever holds their root.

---

## 📦 Crates

| Crate | What it is |
|---|---|
| `lynx-core` | The library: identity, chains of keys, admission as a pluggable policy with the whitelist and the blacklist as its default, the transport on iroh, and the lookup among machines |
| `lynx-vpn` | The VPN, built as the binary `lynx`: the tunnel device, routing between addresses and peers, and the command line |

---

## 🔐 Cryptography

🥇 No weak fallbacks, no "compatibility mode", no TLS before 1.3. ChaCha20-Poly1305 is the only cipher suite; the key exchange is a post-quantum hybrid, sntrup761 + X25519, so a recording of today's traffic stays useless to tomorrow's quantum computer; keys, signatures and the links of a chain are Ed25519; and hashing, where lynx needs any, is BLAKE3. No AES beyond what QUIC itself fixes for its very first packets, no RSA, no NIST curves. Next on the list: the key exchange and the cipher suite become yours to choose, with X25519MLKEM768 on aws-lc-rs as the default — after a careful look at the latest research on the post-quantum standards.

> ⚠️ Not every implementation lynx uses has had a public security audit — the sntrup761 implementation, the hybrid's combiner, the BLAKE3 implementation the lookup's filters use, and iroh and its QUIC stack among them; lynx also carries two small patches of its own to iroh, kept in the open under `patches/`. Each one is written down, with its safeguard and its way out, in the *Accepted Deviations* of the specification that uses it. I'd rather tell you than pretend.

---

## 🚧 Status

🌱 lynx is young, and honest about it. The library works and is tested end to end, in containers with no route out: identities and addresses, chains of keys, pluggable admission, the transport on iroh, and the lookup among machines. The VPN itself — the tunnel device and the `lynx` command — comes next, after pluggable cryptography, a round of metadata privacy and self-hosted relays. Don't run your life on it yet. Do keep an eye on it.

---

## 🛠️ Development

📐 lynx is built one specification at a time, with [Spec Kit](https://github.com/github/spec-kit): nothing lands without a specification under `specs/` saying what it must do, and the constitution in `.specify/memory/constitution.md` keeps every decision honest. Slower to write, much faster to trust. `AGENTS.md` holds the day-to-day rules, for people and coding agents alike.

🧰 Everything builds and tests in a container (podman), from a pinned image:

```bash
mise run agent-setup -- <agent>   # Spec Kit's commands for your coding agent, untracked
mise run test                     # every contract, then the native suites
mise run lint                     # ShellCheck over every script
mise run clippy                   # Rust lints, warnings as errors
mise run spec-status              # what the specification still asks for
```

---

## ⚖️ License

📄 lynx is free software, and it stays that way: it is under the **GNU Lesser General Public License, version 3 or later**. Changes to lynx itself stay free, and a program that links lynx must let its users rebuild it with a modified lynx. The terms are in `LICENSE`, the LGPL's own text, and the GPL it builds on is in `COPYING`. Copyright © 2026 vonmusl.
