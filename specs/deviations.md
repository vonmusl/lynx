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
| `001-keys-and-identity` | FR-005 | The identifier carries the key's own leading bits: a zero bit, the count of leading zero bits, the 112 bits after the first one bit, inverted | The identifier is the first 120 bits of a BLAKE3 hash of the key | Feature 006, Yggdrasil-derived addresses, in progress |
| `001-keys-and-identity` | FR-006 | The address is the configured prefix octet and the identifier; an address in the subnets' half is refused as a node's | The address is always `fd` and the identifier; every address in fd00::/8 is read as a node's | Feature 006, Yggdrasil-derived addresses, in progress |
| `001-keys-and-identity` | FR-007 | A UUID whose first identifier bit is set is refused | Every version 8 UUID with the spare bits zero is read | Feature 006, Yggdrasil-derived addresses, in progress |
| `001-keys-and-identity` | FR-008 | The subnet has a text form; an identifier's text begins with a digit below 8 | No subnet; every 30-digit text is read | Feature 006, Yggdrasil-derived addresses, in progress |
| `001-keys-and-identity` | FR-010 | Every identifier gives its /64 subnet, and every address in the subnets' half the subnet it lies in | No subnet | Feature 006, Yggdrasil-derived addresses, in progress |
| `001-keys-and-identity` | FR-011 | Every identifier and subnet gives back the partial key it carries, and tells whether a key matches it | No partial key: a hash gives none | Feature 006, Yggdrasil-derived addresses, in progress |
| `001-keys-and-identity` | FR-012 | The prefix octet is `fd` by default and configurable, refusing octets with an assigned meaning | The prefix is the fixed octet `fd` | Feature 006, Yggdrasil-derived addresses, in progress |
| `001-keys-and-identity` | FR-013 | A key whose first 128 bits are zero is refused wherever a key enters | Such a key is read like any other | Feature 006, Yggdrasil-derived addresses, in progress |
| `002-chains` | FR-001 | A key whose first 128 bits are zero is refused, as text and in a link | Such a key is read like any other | Feature 006, Yggdrasil-derived addresses, in progress |
| `004-transport` | FR-009 | A peer's address and subnet are under the endpoint's prefix | A peer's address is always under `fd`, and it has no subnet | Feature 006, Yggdrasil-derived addresses, in progress |
| `005-configuration` | FR-001 | The options hold the prefix octet of addresses | No such option | Feature 006, Yggdrasil-derived addresses, in progress |
| `005-configuration` | FR-003 | The prefix octet defaults to `fd` | No such option | Feature 006, Yggdrasil-derived addresses, in progress |
