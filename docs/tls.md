# TLS

**The one TLS profile every connection speaks: ChaCha20-Poly1305, the sntrup761 + X25519 hybrid, Ed25519, and the application's generator.**

---

## 💡 About

🔒 `crates/lynx-core/src/tls/` builds one narrowed rustls provider on ring's primitives, which the transport takes for every TLS it speaks: the `TLS13_CHACHA20_POLY1305_SHA256` suite alone, the hybrid key exchange alone, Ed25519 alone to check a signature, and the application's generator for every random byte (spec 004, FR-002, FR-018). QUIC still protects its Initial packets with AES-128-GCM, as RFC 9001 fixes; lynx's patch to the transport takes that cipher apart from the suites, so it is never negotiated ([patches.md](patches.md)).

⚛️ The hybrid group (`kx.rs`) is sntrup761 and X25519 together: the client's share is a fresh sntrup761 public key followed by a fresh X25519 one; the server encapsulates to the first and answers with the ciphertext and its own X25519 key; the session's secret is both secrets, one after the other, so reading a session takes breaking both. No number is registered for this hybrid, so it is configurable, the private-use `0xFE31` by default.

🪪 The handshake proves raw Ed25519 keys (RFC 7250): no certificate travels in it. Which authority trusts the proven key is settled right after, by the chains each end sends ([transport.md](transport.md)). An end's `Credentials` are its identity key and its chain, whose leaf must be that key.

♾️ TLS takes the provider's random source and its group as `'static`; since both depend on the instance, each distinct generator and group number is made once and kept for the life of the process.
