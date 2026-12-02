# Tasks: Admission as a pluggable policy

**Input**: [plan.md](plan.md), [research.md](research.md), [data-model.md](data-model.md),
[contracts/](contracts/), and the specifications 004, 003 and 002. `[P]` marks a task that touches
files no other open task touches.

## Phase 1 — The mechanisms

- [x] T001 `chain/mod.rs`: `Chain::check`, every link verified on its own; `chain/tests.rs` (002 FR-010)
- [x] T002 `admission/mod.rs`: `GroupName` (moved from `lists`), `Purpose`, `Candidate`, `Refused`, `Verdict`, `OnVerdict`, `Hold`, the `Admission` trait (004 FR-028)
- [x] T003 `admission/mod.rs`: `Stack` — every layer in order, the first refusal ends it, the first layer's group and regrouping, any layer's revocation, an empty stack refusing with code 0 (004 FR-029)
- [x] T004 `admission/mod.rs`: `Judge`, a policy of a function (004 FR-030)
- [x] T005 [P] `admission/tests.rs`: the stack's order, refusal, group, verdicts and emptiness; a function policy

## Phase 2 — The lists as the default policy (003 FR-006)

- [x] T006 `lists/mod.rs`: `impl Admission for Lists` — codes `NO_GROUP` 1 and `BLOCKED` 2, the lists' verdicts as the policy's; `GroupName` re-exported
- [x] T007 [P] `lists/tests.rs`: the lists judged through the interface, their revocation and regrouping

## Phase 3 — The transport through the policy (004 FR-004)

- [x] T008 `transport/error.rs`: `Refusal::Policy(code)` and its close code; `Barred` carries the policy's refusal; `Rejected` goes
- [x] T009 `transport/admit.rs`: the chain checked — links and leaf —, the candidate with its purpose, the policy's judgement and hold
- [x] T010 `transport/mod.rs`, `transport/endpoint.rs`: `Judged` and `Ended::Revoked` carry the policy's refusal; `bind` takes the policy; `Check` goes; the lookup's links judged as `Purpose::Lookup`
- [x] T011 `transport/tests.rs`, `lookup/tests.rs`: endpoints built with a policy; a stranger refused with code 1, a blocked key with 2; a stack with a function layer refusing with its code; an empty stack refusing everyone

## Phase 4 — Polish

- [x] T012 `docs/membership.md`, `docs/transport.md`, `docs/chain.md`, `docs/organization.md`, `README.md`, `AGENTS.md`; `docs/admission.md` new
- [x] T013 Specifications: the six requirements `[implemented]` with their code and test paths, their rows out of `specs/deviations.md`, in the same commit
- [x] T014 `mise run test`, `mise run lint`, `mise run clippy`; the leak check
