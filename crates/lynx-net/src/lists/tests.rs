//! The tests of the lists, over the throwaway chains of `scripts/certs.sh testset`.

use std::sync::Mutex;

use super::*;
use crate::cert::tests::{load, one};

/// The whitelist of the tests: the regular nodes under the root to depth 2, the administrators under
/// their root to depth 1.
fn whitelist() -> Whitelist {
    Whitelist::new(vec![Group::new(one("root.pem"), 2, GroupName(0)), Group::new(one("admin-root.pem"), 1, GroupName(1))])
}

/// The lists of the tests, with `black` blocked.
fn lists(black: Blacklist) -> Lists {
    Lists::new(whitelist(), black, ValidityCheck::HostClock)
}

/// FR-001: a peer is admitted into the first group its chain fits.
#[test]
fn a_peer_takes_the_first_group_it_fits() {
    let lists = lists(Blacklist::default());
    assert_eq!(lists.admit(&load("node-a.chain.pem")), Ok(GroupName(0)));
    assert_eq!(lists.admit(&load("admin.chain.pem")), Ok(GroupName(1)));
}

/// FR-001: a peer whose chain fits no group is refused; an empty whitelist admits no one.
#[test]
fn a_peer_of_no_group_is_refused() {
    assert_eq!(lists(Blacklist::default()).admit(&load("stranger.chain.pem")), Err(Refused::NoGroup));
    let empty = Lists::new(Whitelist::default(), Blacklist::default(), ValidityCheck::HostClock);
    assert_eq!(empty.admit(&load("node-a.chain.pem")), Err(Refused::NoGroup));
}

/// FR-002: blocking the leaf, its anchor or the group's authority refuses the peer, naming how far
/// above it the key signed.
#[test]
fn a_blocked_key_anywhere_on_the_path_refuses() {
    let chain = load("node-a.chain.pem");
    let (leaf, anchor, root) = (chain[0].public_key(), chain[1].public_key(), one("root.pem").public_key());
    for (key, above) in [(leaf, 0), (anchor, 1), (root, 2)] {
        let refused = lists(Blacklist::new([key])).admit(&chain);
        assert_eq!(refused, Err(Refused::Blocked { group: GroupName(0), above, key }));
    }
}

/// FR-002: blocking an anchor refuses every peer it issued, and no other.
#[test]
fn blocking_an_anchor_refuses_what_it_issued() {
    let anchor = load("node-a.chain.pem")[1].public_key();
    let lists = lists(Blacklist::new([anchor]));
    assert!(lists.admit(&load("node-b.chain.pem")).is_err());
    assert_eq!(lists.admit(&load("node-c.chain.pem")), Ok(GroupName(0)));
}

/// FR-003: a change of the blacklist revokes an open connection whose path holds the key, at once; a
/// change of the whitelist regroups another.
#[test]
fn changes_judge_open_connections_again() {
    let lists = lists(Blacklist::default());
    let verdicts = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&verdicts);
    let (_held, group) = lists.watch(load("node-a.chain.pem"), Box::new(move |verdict| seen.lock().unwrap().push(verdict))).unwrap();
    assert_eq!(group, GroupName(0));
    lists.set_white(Whitelist::new(vec![Group::new(one("root.pem"), 2, GroupName(7))]));
    let anchor = load("node-a.chain.pem")[1].public_key();
    lists.set_black(Blacklist::new([anchor]));
    lists.set_black(Blacklist::default());
    let verdicts = verdicts.lock().unwrap();
    assert_eq!(verdicts.len(), 2, "regrouped once, revoked once, and never readmitted: {verdicts:?}");
    assert_eq!(verdicts[0], Verdict::Regrouped(GroupName(7)));
    assert!(matches!(verdicts[1], Verdict::Revoked(Refused::Blocked { above: 1, .. })));
}

/// FR-003: a connection whose hold is dropped is judged no more.
#[test]
fn a_dropped_connection_is_judged_no_more() {
    let lists = lists(Blacklist::default());
    let calls = Arc::new(Mutex::new(0));
    let counted = Arc::clone(&calls);
    let (held, _) = lists.watch(load("node-a.chain.pem"), Box::new(move |_| *counted.lock().unwrap() += 1)).unwrap();
    drop(held);
    lists.set_black(Blacklist::new([load("node-a.chain.pem")[0].public_key()]));
    assert_eq!(*calls.lock().unwrap(), 0);
}

/// FR-002: the reason of a refusal names the blocked node.
#[test]
fn a_refusal_names_the_blocked_node() {
    let chain = load("node-a.chain.pem");
    let key = chain[0].public_key();
    let text = lists(Blacklist::new([key])).admit(&chain).unwrap_err().to_string();
    assert!(text.contains(&key.id().to_string()), "{text}");
}
