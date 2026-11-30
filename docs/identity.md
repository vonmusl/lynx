# Identity

**A node is its Ed25519 key: its identifier, its fd00::/8 address and its UUID all come from it.**

---

## 💡 About

🔑 lynx takes the private key of an identity from the application — PKCS #8, DER or PEM, as `openssl genpkey -algorithm ed25519` writes it, or the bare 32-byte seed — and never makes one (spec 001, FR-003). The key is held as a signer and wiped from memory when it goes; neither display nor debug formatting writes a byte of it. The transport builds its own key from the same seed, so the key the handshake proves is the identity's.

🧬 The identifier is the first 120 bits of BLAKE3 in key-derivation mode, under a context of lynx's own, over the public key's 32 bytes. The address is `fd` followed by those bits, in the Unique Local range; the UUID lays the same bits around the version and variant bits of a version 8 UUID. The three convert into one another without loss (FR-005 to FR-008).

🪪 A public key reads from 64 hexadecimal digits too, refusing a point Ed25519 does not accept or one of small order; and it checks a signature strictly, refusing a non-canonical one, for the links of a chain ([chain.md](chain.md)).

🧭 An identifier names a node, and never proves it: whoever claims one proves it with the key, in the handshake ([transport.md](transport.md)).
