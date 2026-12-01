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
| `005-configuration` | FR-001 | The options hold the lookup's: whether the node takes part, its peers, the cap of links, the deadline | No such options | Feature 007, the lookup among nodes, in progress |
| `005-configuration` | FR-003 | The lookup is on by default, with no peer named, at most 32 links and a 5 s deadline | No such options | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-001 | Links to the configured peers and from admitted peers, one per peer, capped, kept and redialed | No links | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-002 | Every link names `lynx-lookup` and its version, apart from the application's protocol | No lookup protocol | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-003 | A tree rooted at the lowest key, announced by the root under its signature, each node taking a parent | No tree | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-004 | Forged, stale, looping and over-long announcements ignored; a silent root dropped | No announcements | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-005 | A filter of reachable subnets per tree link, sent when it changes | No filters | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-006 | A lookup by address, subnet or key follows the links whose filter matches, with no loop | No lookup among nodes | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-007 | The node sought answers with its current signed record, back along the lookup's path | No answers | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-008 | An answer is taken only when signed, matching what was sought and not stale; a subnet two keys answer fails | No answers | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-009 | Answers from the node itself, its peers and what it found; one lookup per target at once; a deadline | No lookup | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-010 | What a lookup found serves the transport's dial by key, alongside the public table | Only the public table serves a dial by key | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-011 | The record holds the locators and nothing else | No record of the lookup's own | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-012 | Every message, lookup rate, tracked lookup, path and record is bounded | No links to bound | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-013 | The lookup and its state offered to the application, as a call and a subscription | Neither | Feature 007, the lookup among nodes, in progress |
| `007-lookup` | FR-014 | Every failure a typed error naming the operation, the peer or target, the cause and the limit | No such errors | Feature 007, the lookup among nodes, in progress |
