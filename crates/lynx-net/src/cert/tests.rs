//! The tests of chain validation, over the throwaway chains `scripts/certs.sh testset` makes with
//! openssl into the folder `LYNX_TEST_CERTS` names (`tests/native.sh` makes them before every run).

use std::path::PathBuf;
use std::time::Duration;

use super::*;

/// The folder of the throwaway chains; the tests refuse to run without it.
pub(crate) fn certs_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("LYNX_TEST_CERTS").expect("LYNX_TEST_CERTS names the throwaway chains: run the tests through tests/native.sh"))
}

/// Every certificate of the PEM file `name` in the throwaway folder.
pub(crate) fn load(name: &str) -> Vec<Certificate> {
    let text = std::fs::read_to_string(certs_dir().join(name)).unwrap_or_else(|error| panic!("reading {name}: {error}"));
    Certificate::from_pem(&text).unwrap_or_else(|error| panic!("{name}: {error}"))
}

/// The one certificate of the PEM file `name`.
pub(crate) fn one(name: &str) -> Certificate {
    load(name).remove(0)
}

/// FR-001: a certificate reads from PEM and from DER, to the same key.
#[test]
fn a_certificate_reads_from_pem_and_der() {
    let pem = one("node-a.pem");
    let der = Certificate::from_der(pem.der()).unwrap();
    assert_eq!(der.public_key(), pem.public_key());
}

/// FR-001: bytes that do not form a certificate, and a key of another algorithm, are refused.
#[test]
fn malformed_bytes_and_other_algorithms_are_refused() {
    assert!(matches!(Certificate::from_der(b"not a certificate"), Err(Error::Malformed { .. })));
    let text = std::fs::read_to_string(certs_dir().join("p256.pem")).unwrap();
    assert!(matches!(Certificate::from_pem(&text), Err(Error::KeyAlgorithm)));
}

/// FR-002: a leaf under an anchor under the root validates, giving the path's keys, leaf first.
#[test]
fn a_good_chain_validates_and_gives_its_path() {
    let chain = load("node-a.chain.pem");
    let root = one("root.pem");
    let path = validate(&chain, &root, 2, &ValidityCheck::HostClock).unwrap();
    assert_eq!(path.leaf(), chain[0].public_key());
    assert_eq!(path.keys(), &[chain[0].public_key(), chain[1].public_key(), root.public_key()]);
}

/// FR-002: the authorities presented in any order give the same path.
#[test]
fn the_order_presented_does_not_matter() {
    let mut chain = load("deep-leaf.chain.pem");
    chain[1..].reverse();
    let path = validate(&chain, &one("root.pem"), 3, &ValidityCheck::HostClock).unwrap();
    assert_eq!(path.keys().len(), 4);
}

/// FR-002, FR-005: the same chain against another root is refused.
#[test]
fn another_root_refuses() {
    let result = validate(&load("node-a.chain.pem"), &one("other-root.pem"), 2, &ValidityCheck::HostClock);
    assert!(matches!(result, Err(Error::Unfit { .. })));
}

/// FR-003: a chain deeper than the depth asked for is refused; the same chain within its depth passes.
#[test]
fn a_chain_deeper_than_the_depth_is_refused() {
    let chain = load("deep-leaf.chain.pem");
    let root = one("root.pem");
    assert!(matches!(validate(&chain, &root, 2, &ValidityCheck::HostClock), Err(Error::Unfit { depth: 2, .. })));
    assert!(validate(&chain, &root, 3, &ValidityCheck::HostClock).is_ok());
    let direct = load("direct.chain.pem");
    assert!(matches!(validate(&direct, &root, 0, &ValidityCheck::HostClock), Err(Error::Unfit { depth: 0, .. })));
    assert!(validate(&direct, &root, 1, &ValidityCheck::HostClock).is_ok());
}

/// FR-003: the authority's own certificate fits at depth 0.
#[test]
fn the_authority_itself_fits_depth_zero() {
    let root = one("root.pem");
    assert_eq!(validate(std::slice::from_ref(&root), &root, 0, &ValidityCheck::HostClock).unwrap().keys(), &[root.public_key()]);
}

/// FR-002: an issuer that is not a CA, and an anchor whose path length forbids an authority below it,
/// do not validate what they signed.
#[test]
fn basic_constraints_and_path_lengths_hold() {
    let root = one("root.pem");
    let under_leaf = [load("under-leaf.pem"), load("node-a.chain.pem")].concat();
    assert!(validate(&under_leaf, &root, 3, &ValidityCheck::HostClock).is_err());
    assert!(validate(&load("broken-leaf.chain.pem"), &root, 3, &ValidityCheck::HostClock).is_err());
}

/// FR-002: an authority that does not declare keyCertSign, and a leaf that does not declare
/// digitalSignature, are refused with the place and the usage named.
#[test]
fn key_usage_outside_the_profile_is_refused() {
    let root = one("root.pem");
    let anchor = validate(&load("nosign-leaf.chain.pem"), &root, 2, &ValidityCheck::HostClock);
    assert!(matches!(anchor, Err(Error::KeyUsage { place: Place::Authority(1), expected: "keyCertSign" })), "{anchor:?}");
    let leaf = validate(&load("wrong-usage.chain.pem"), &root, 2, &ValidityCheck::HostClock);
    assert!(matches!(leaf, Err(Error::KeyUsage { place: Place::Leaf, expected: "digitalSignature" })), "{leaf:?}");
}

/// FR-004: a chain of five certificates is refused before any signature is checked.
#[test]
fn a_chain_of_more_than_four_is_refused() {
    let chain = load("long-leaf.chain.pem");
    assert_eq!(chain.len(), 4);
    let five = [chain, vec![one("long-root.pem")]].concat();
    assert!(matches!(validate(&five, &one("long-root.pem"), 4, &ValidityCheck::HostClock), Err(Error::Length { len: 5, limit: 4 })));
    assert!(matches!(validate(&[], &one("root.pem"), 2, &ValidityCheck::HostClock), Err(Error::Length { len: 0, .. })));
}

/// FR-006: under the host's clock, an expired and a not-yet-valid leaf are refused.
#[test]
fn the_host_clock_refuses_expired_and_future_certificates() {
    let root = one("root.pem");
    assert!(matches!(validate(&load("expired.chain.pem"), &root, 2, &ValidityCheck::HostClock), Err(Error::Unfit { .. })));
    assert!(matches!(validate(&load("future.chain.pem"), &root, 2, &ValidityCheck::HostClock), Err(Error::Unfit { .. })));
}

/// FR-006: at a fixed instant the instant decides, whatever the host's clock: the good leaf passes at
/// the present instant and is refused at one past its expiry.
#[test]
fn a_fixed_instant_decides_whatever_the_clock() {
    let root = one("root.pem");
    let now = ValidityCheck::Fixed(std::time::SystemTime::now());
    assert!(validate(&load("node-a.chain.pem"), &root, 2, &now).is_ok());
    let past_expiry = ValidityCheck::Fixed(std::time::SystemTime::now() + Duration::from_secs(20 * 365 * 86_400));
    assert!(validate(&load("node-a.chain.pem"), &root, 2, &past_expiry).is_err());
    assert!(validate(&load("expired.chain.pem"), &root, 2, &now).is_err());
}

/// FR-007: nothing a certificate declares decides: leaves of any name under the same anchor validate
/// alike.
#[test]
fn names_decide_nothing() {
    let root = one("root.pem");
    assert!(validate(&load("node-a.chain.pem"), &root, 2, &ValidityCheck::HostClock).is_ok());
    assert!(validate(&load("node-b.chain.pem"), &root, 2, &ValidityCheck::HostClock).is_ok());
}
