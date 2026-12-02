# Implementation Plan: Admission as a pluggable policy

**Branch**: `feature/008-admission-middleware` | **Specification**: [004-transport](../../spec.md), with [003-membership](../../../003-membership/spec.md) and [002-chains](../../../002-chains/spec.md)

**Input**: the six `[pending]` requirements of `specs/deviations.md` — 004 FR-004, FR-028, FR-029,
FR-030; 003 FR-006; 002 FR-010

## Summary

Admission stops being the lists wired into the transport. Right after the handshake each end checks
that every link of the other's chain verifies and that its leaf is the proven key — mechanisms that
stay in `lynx-core` —, then hands the proven key, the chain and the use to the **admission policy**
the application gives: anything that implements one small interface, which admits into a group or
refuses with a code, and may revoke or regroup the peer later. The whitelist and the blacklist become
the default implementation; a stack combines policies; a function makes a policy, in place of the
fixed check. `lynx-core` becomes a meta-protocol for admission: `lynx-vpn` will use the lists by
default, and any application may plug in its own scheme over the chains.

## Design Questionnaire

Asked of the maintainer before this plan, and answered: every recommendation taken.

| # | Question | Answer |
|---|---|---|
| Q1 | What stays in the core: the proof of the key, every link of the chain verified, the leaf the proven key — or also make the chain's checking pluggable? | The core keeps the proof and the chain's soundness; trust — which authorities, how deep, whom to block, which group — is the policy's |
| Q2 | No policy given? | No peer is admitted; the lists remain the default, built from the configuration |
| Q3 | Combining policies? | A stack: every layer must admit, the first refusal ends it, the first layer's group names the peer |
| Q4 | Application connections and lookup links? | One policy, told which use it judges; the lists treat both alike |
| Q5 | Later verdicts? | The policy revokes or regroups a connected peer when it wants, as the lists do |
| Q6 | The application's check? | Removed: a policy made of a function replaces it |
| Q7 | What an admission gives? | A group, the small number it is today |

Settled in this plan (research):
- A refusal carries a code from 0 to 65 535 and a reason; on the wire it closes the connection with a
  code of the endpoint's own range, so the other end learns it (R2).
- The lists refuse with code 1 (no group) and 2 (blocked); an empty stack with code 0 (R2).
- The trait, the stack and the function policy live in a new public module, `admission` (R1).

## Technical Context

**Crates affected**: `lynx-core` — a new module `admission/`; `transport/` (admission through the
policy, refusal codes, revocations); `lists/` (the lists as a policy); `chain/` (every link checked on
its own); `lookup/tests.rs` and `transport/tests.rs` (endpoints built with a policy).

**New dependencies**: none.

**Wire formats**: the admission message and the verdict byte are unchanged. The close codes of a
refusal change: a policy's code `c` closes the connection with the endpoint's own base plus
`0x1_0000 + c`; the codes of a garbled admission, a late one, a leaf that is not the proven key and a
revocation keep theirs. There is no earlier release to stay compatible with.

**Cryptography**: none added. Every link of a received chain is verified before the policy runs.

**Tests**: unit tests of the stack and the function policy in `admission/tests.rs`; the lists as a
policy in `lists/tests.rs`; `Chain::check` in `chain/tests.rs`; the socket suite of the transport
with the lists, a stack and a function policy; the lookup's trees with the lists as their policy.

**Constraints**: the public API changes — `Endpoint::bind` takes a policy instead of the lists and
the check; `Check` goes. `lynx-vpn` does not exist yet, so no caller outside the crate changes.

## Standards Consulted

`LYNX_STANDARDS_DIR` is not set on this host: every citation carries `(clause not verified)`.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| RFC-8032 | §5.1.7 | no — clause not verified | each link verified strictly, with no authority |
| RFC-8446 | §4.4.3 | no — clause not verified | the proof of the key before admission, unchanged |
| NIST-800-53 | AC-2 | no — clause not verified | a policy that admits, refuses and revokes accounts while they are open |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| I Transfer Only | pass — 4.0.0: mechanisms in the library, the admission policy plugged in |
| II Fail Closed | pass — no policy, or an empty stack, admits no one; a chain whose links do not verify never reaches a policy |
| V Independent authorities | pass — 4.0.0: which authorities a node trusts is its policy's; the lists by default |
| VI Mutually authenticated | pass — 4.0.0: the proof and the chain's soundness stay in the core, the policy judges, revocation stays |
| IX Opaque library | pass — the policy interface speaks lynx's types only: keys, chains, groups |
| X Explicit errors | pass — a refusal carries its code and reason to the error and to the other end |
| XIII Events first | pass — a policy publishes later verdicts when they happen |
| Hard rules 5–9 | to be held in review |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| 002, 003, 004 | the six rows of `specs/deviations.md` | the lists and the check fixed in the transport | yes — they are this feature's requirements |

## Standards Deviations Found

None.

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `specs/004-transport/spec.md` | FR-004, FR-028, FR-029, FR-030 | `[pending]` → `[implemented]` |
| `specs/003-membership/spec.md` | FR-006 | `[pending]` → `[implemented]` |
| `specs/002-chains/spec.md` | FR-010 | `[pending]` → `[implemented]` |

## Project Structure

### Documents of this feature

```text
specs/004-transport/
├── spec.md
└── features/008-admission-middleware/
    ├── plan.md              # this file
    ├── research.md
    ├── data-model.md
    ├── contracts/public-api.md
    └── tasks.md
```

### Source code

```text
crates/lynx-core/src/admission/mod.rs     # Candidate, Purpose, Refused, Verdict, Hold, Admission, Stack, Judge
crates/lynx-core/src/admission/tests.rs
crates/lynx-core/src/lib.rs               # pub mod admission
crates/lynx-core/src/chain/mod.rs         # Chain::check
crates/lynx-core/src/lists/mod.rs         # impl Admission for Lists; NO_GROUP, BLOCKED; GroupName moves
crates/lynx-core/src/transport/admit.rs   # the chain checked, then the policy
crates/lynx-core/src/transport/error.rs   # Refusal::Policy(code); Barred carries the policy's refusal
crates/lynx-core/src/transport/mod.rs     # Judged and Ended carry the policy's refusal; Check goes
crates/lynx-core/src/transport/endpoint.rs  # bind takes a policy
docs/membership.md docs/transport.md docs/chain.md docs/organization.md README.md AGENTS.md
```

**Structure decision**: the interface is a module of its own, `admission`, beside `lists`, which
implements it: the transport depends on the interface, never on the lists.

## Complexity Tracking

> Not needed: no violation to justify.
