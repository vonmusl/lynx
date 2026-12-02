# Research: Admission as a pluggable policy

## R1 — The interface

**Decision**: a trait, `admission::Admission`, with one method: given a `Candidate` — the proven key,
the chain whose links all verify and whose leaf is that key, and the `Purpose` (the application's
protocol and version, or a link of the lookup) — and an `OnVerdict` callback, it returns the group the
peer is admitted in and a `Hold`, or a `Refused`. While the hold is kept, the policy may call the
callback with a `Verdict`: revoked, with its refusal, or regrouped. Dropping the hold — the connection
ended — stops it.

**Rationale**: the shape the lists already have (`watch` with a callback and a guard), made public and
general: events, not polling (XIII); the connection's lifetime bounds what the policy holds for it. A
trait object lets an application keep a handle on its own policy — the lists, to change them — while
the endpoint holds another.

**Alternatives considered**: a stream of verdicts per connection — more machinery for each policy to
write; a policy returning only a judgement, with revocation through a separate API — two ways to do
one thing.

## R2 — Refusals and their codes

**Decision**: `Refused` is a code from 0 to 65 535 and a reason. On the wire, the refusing end closes
the connection with the endpoint's own base (above every code an application uses) plus
`0x1_0000 + code`, so the other end reads the code back. The lists refuse with 1 (fits no group) and 2
(blocked); an empty stack with 0. `Refusal::Policy(code)` replaces `NoGroup`, `Blocked` and `Check`;
`LeafNotProven`, `Garbled`, `Late`, `Revoked`, `Protocol` and `WrongPeer` stay.

**Rationale**: the other end should learn a refusal it can count, without learning the refusing end's
reasons, which stay in its own error.

## R3 — The stack and the function policy

**Decision**: `Stack` holds layers in order; each judges in turn; the first refusal ends the judgement
— the holds already taken are dropped —; the first layer's group names the peer; any layer's revocation
reaches the connection, only the first layer's regrouping does. An empty stack refuses with code 0.
`Judge` wraps a function from a candidate to a group or a refusal, judging once.

**Rationale**: the common case — the lists, then an application's own condition — is a stack of two,
and the old check becomes a `Judge` layer after the lists.

## R4 — The chain checked before any policy

**Decision**: `Chain::check` verifies every link's signature, strictly, under the key above it names;
the links already follow on when the chain is read. Admission refuses a chain that fails it as garbled
— the peer's own fault — before the policy runs.

**Rationale**: a policy should be able to trust that the chain it is shown is sound, whatever it then
decides about authorities (constitution VI, 4.0.0). The cost is at most four signature checks per
connection, which the lists then repeat for the links they walk.
