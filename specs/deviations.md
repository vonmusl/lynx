# Specification Deviations

**Every requirement the specification demands and the code does not meet yet — one row each. The list is empty before any new feature starts.**

---

## 📐 How this list is used

🧭 A **specification deviation** is a functional requirement in the `[pending]` state: the specification says the system MUST do it, and the code does not do it yet. It is written in two places that move together — the requirement's state in its domain's `spec.md`, and its row here — and `tests/contracts/spec-format.sh` refuses one without the other.

🚦 **This list MUST be empty before any new feature starts**, and before any specification is extended (constitution, "Specification deviations come first"). A deviation closes in one of two ways: the code comes to meet the requirement, or the maintainer changes the requirement and the code meets the new text on the same branch. **The row leaves in the same commit that changes the requirement's state.**

🔍 Code found breaking an `[implemented]` requirement is a deviation found: the requirement goes back to `[pending]`, gets its row here, and is fixed first. Only the maintainer opens a deviation on purpose.

---

## 📋 Open deviations

| Specification | Requirement | What the specification requires | What the code does today | Why it is open |
|---|---|---|---|---|
| `001-keys-and-identity` | FR-001 | Every random byte from the interface, but for the transport's own draws, the backend's key shares and an application's own cryptography | Every TLS draw comes from the interface, the transport's own draws apart | Feature 011, pluggable cryptography with ML-KEM by default, in progress |
| `004-transport` | FR-002 | The key exchanges and suites configured, in order, the first both ends support agreed; by default X25519MLKEM768 then X25519, ChaCha20-Poly1305 then AES-256-GCM then AES-128-GCM | sntrup761 + X25519 and ChaCha20-Poly1305 alone, fixed | Feature 011, pluggable cryptography with ML-KEM by default, in progress |
| `004-transport` | FR-018 | The handshake's randoms and lynx's own group from the interface; the backend's groups from its generator | Every handshake draw from the interface | Feature 011, pluggable cryptography with ML-KEM by default, in progress |
| `004-transport` | FR-031 | Every TLS 1.3 group and suite of the backend, and lynx's own hybrid, offered as choices | One group and one suite | Feature 011, pluggable cryptography with ML-KEM by default, in progress |
| `004-transport` | FR-032 | An application's own key exchange, through lynx's interface | No such interface | Feature 011, pluggable cryptography with ML-KEM by default, in progress |
| `004-transport` | FR-033 | An application's own cipher suite, through lynx's interface | No such interface | Feature 011, pluggable cryptography with ML-KEM by default, in progress |
| `005-configuration` | FR-001 | The options hold the key exchanges and suites in order, for peers and for servers, and the hybrid's group number | The options hold the hybrid's group number alone | Feature 011, pluggable cryptography with ML-KEM by default, in progress |
| `005-configuration` | FR-003 | Peers: X25519MLKEM768 then X25519, ChaCha20-Poly1305 then the AES-GCM suites; servers: the backend's standard, post-quantum first | The hybrid's group number 0xFE31 by default | Feature 011, pluggable cryptography with ML-KEM by default, in progress |
| `004-transport` | FR-034 | A TLS profile apart for the transport's servers, by default the backend's standard with the Web PKI, so stock relays work | One provider, lynx's narrowed one, for peers and servers alike | Feature 011, pluggable cryptography with ML-KEM by default, in progress |
