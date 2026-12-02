# Public API: Admission as a pluggable policy

## `admission`

```rust
pub struct GroupName(pub u8);                       // moved from lists, re-exported there

pub enum Purpose { Application { version: u16 }, Lookup }

pub struct Candidate;                               // key(), chain(), purpose()

pub struct Refused;                                 // new(code: u16, reason), code(), reason()

pub enum Verdict { Revoked(Refused), Regrouped(GroupName) }

pub type OnVerdict = Box<dyn Fn(Verdict) + Send + Sync>;

pub struct Hold;                                    // new(anything kept), none()

pub trait Admission: Send + Sync {
    fn admit(&self, candidate: &Candidate, on: OnVerdict) -> Result<(GroupName, Hold), Refused>;
}

pub struct Stack;                                   // new(Vec<Arc<dyn Admission>>): every layer must admit
pub struct Judge<F>;                                // new(F), F: Fn(&Candidate) -> Result<GroupName, Refused>
```

## `lists`

```rust
pub const NO_GROUP: u16 = 1;
pub const BLOCKED: u16 = 2;
impl Admission for Lists { … }                      // the default policy
```

## `chain`

```rust
impl Chain { pub fn check(&self) -> Result<(), Error>; }   // every link verified, no authority
```

## `transport`

```rust
impl Endpoint {
    pub async fn bind(options, credentials, policy: Arc<dyn Admission>, random) -> Result<Endpoint, Error>;
}
pub enum Refusal { Policy(u16), LeafNotProven, Garbled, Late, Revoked, Protocol, WrongPeer }
pub enum Ended { …, Revoked { refused: admission::Refused } }
// Check is removed: Stack::new(vec![lists, Arc::new(Judge::new(f))]) does what it did.
```
