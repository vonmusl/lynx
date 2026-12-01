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
| `002-chains` | FR-010 | Every link of a chain checked on its own, with no authority given | Links are checked only while validating against an authority | Feature 008, admission as a pluggable policy, in progress |
| `003-membership` | FR-006 | The lists offered as an admission policy, refusing with codes 1 and 2 | The lists are the only admission, wired into the transport | Feature 008, admission as a pluggable policy, in progress |
| `004-transport` | FR-004 | Admission checks the chain's links and leaf, then hands the candidate to the policy the application gives | Admission judges by the lists and the application's check, fixed | Feature 008, admission as a pluggable policy, in progress |
| `004-transport` | FR-028 | An admission interface: admit into a group or refuse with a code; revoke or regroup later | No such interface | Feature 008, admission as a pluggable policy, in progress |
| `004-transport` | FR-029 | A stack of policies; an empty one admits no one | No such stack | Feature 008, admission as a pluggable policy, in progress |
| `004-transport` | FR-030 | A policy made of a function, judging once | A fixed check after the lists | Feature 008, admission as a pluggable policy, in progress |
