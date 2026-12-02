# Data Model: Admission as a pluggable policy

| Entity | Holds | Notes |
|---|---|---|
| Candidate | the proven key, the chain (every link verified, its leaf the key), the purpose | built by the transport, never by a policy |
| Purpose | the application's protocol version, or a link of the lookup | lets one policy treat the two uses differently |
| Refused | a code (0–65 535) and a reason | the code crosses the wire in the close; the reason stays |
| Verdict | revoked with a refusal, or regrouped into a group | sent by a policy while the connection lives |
| Hold | whatever the policy keeps for one connection | dropped when the connection ends: the policy stops following it |
| Stack | policies in order | every one must admit; the first names the group |
| Judge | a function | judges once |

## Close codes of a refusal

| Refusal | Code |
|---|---|
| A policy's code `c` | base + `0x1_0000` + `c` |
| The leaf is not the proven key | base + 3 |
| A garbled admission, or a chain whose links do not verify | base + 5 |
| Late | base + 6 |
| Revoked | base + 7 |

The base is `2^32`, above every code an application closes a connection with.
