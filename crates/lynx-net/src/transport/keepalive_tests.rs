//! Tests of the keep-alive: the interval of a path, how it falls when a NAT forgot the mapping and
//! grows back while the path lives, and the draw of each wait (spec 004, FR-015).

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::super::Ended;

use super::{Keepalive, LONGEST, PATHS, SHORTEST};

/// The address numbered `n`.
fn address(n: u8) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(10, 0, 0, n), 7523))
}

/// `n` seconds.
fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// A path starts at 25 s, and a path never seen has that interval too.
#[test]
fn a_path_starts_at_twenty_five_seconds() {
    let (mut keepalive, now) = (Keepalive::new(), Instant::now());
    assert_eq!(keepalive.interval(address(1), now), LONGEST);
    assert!(!keepalive.opened(address(1), now));
    assert_eq!(keepalive.interval(address(1), now), secs(25));
}

/// A connection that died of silence and opened again to the same address within 10 s lost the mapping:
/// the path's interval falls 5 s each time, never below 15 s; the fall is told only when it fell.
#[test]
fn a_mapping_lost_shortens_the_path_by_five_seconds_down_to_fifteen() {
    let (mut keepalive, mut now) = (Keepalive::new(), Instant::now());
    keepalive.opened(address(1), now);
    let mut shortened = Vec::new();
    for _ in 0..4 {
        now += secs(30);
        keepalive.ended(address(1), Ended::Silent, now);
        now += secs(10);
        shortened.push(keepalive.opened(address(1), now));
        assert!(keepalive.interval(address(1), now) >= SHORTEST);
    }
    assert_eq!(shortened, vec![true, true, false, false]);
    assert_eq!(keepalive.interval(address(1), now), secs(15));
}

/// Not a mapping lost: a reopening after more than 10 s, a connection that ended any other way than
/// silence, a connection opened on another address.
#[test]
fn only_a_silent_death_reopened_within_ten_seconds_is_a_mapping_lost() {
    let (mut keepalive, mut now) = (Keepalive::new(), Instant::now());
    keepalive.opened(address(1), now);
    now += secs(30);
    keepalive.ended(address(1), Ended::Silent, now);
    now += secs(11);
    assert!(!keepalive.opened(address(1), now), "a reopening after 11 s shortened the path");
    keepalive.ended(address(1), Ended::Closed { code: 0, by_peer: true }, now);
    assert!(!keepalive.opened(address(1), now + secs(1)), "a closed connection shortened the path");
    keepalive.ended(address(1), Ended::Failed, now + secs(2));
    assert!(!keepalive.opened(address(1), now + secs(3)), "a failed connection shortened the path");
    keepalive.opened(address(2), now);
    keepalive.ended(address(2), Ended::Silent, now + secs(30));
    assert!(!keepalive.opened(address(3), now + secs(31)), "a connection to another address shortened the path");
    assert_eq!(keepalive.interval(address(1), now), LONGEST);
}

/// While a connection lives on a path, its interval grows 1 s every 10 minutes, back to 25 s and no
/// further; with no connection on the path it does not grow.
#[test]
fn a_living_path_grows_one_second_every_ten_minutes_up_to_twenty_five() {
    let (mut keepalive, mut now) = (Keepalive::new(), Instant::now());
    keepalive.opened(address(1), now);
    for _ in 0..2 {
        now += secs(30);
        keepalive.ended(address(1), Ended::Silent, now);
        now += secs(1);
        keepalive.opened(address(1), now);
    }
    assert_eq!(keepalive.interval(address(1), now), secs(15));
    assert_eq!(keepalive.interval(address(1), now + secs(599)), secs(15));
    assert_eq!(keepalive.interval(address(1), now + secs(600)), secs(16));
    assert_eq!(keepalive.interval(address(1), now + secs(3 * 600 + 300)), secs(18));
    now += secs(3 * 600 + 300);
    // No connection: the interval waits where it is.
    keepalive.ended(address(1), Ended::Closed { code: 0, by_peer: false }, now);
    assert_eq!(keepalive.interval(address(1), now + secs(3600)), secs(18));
    keepalive.opened(address(1), now + secs(3600));
    assert_eq!(keepalive.interval(address(1), now + secs(3600 + 100 * 600)), LONGEST);
}

/// Each wait is a draw between 80 % and 100 % of the interval, both ends reached; with no draw, the
/// shortest, 80 %.
#[test]
fn each_wait_is_drawn_between_eighty_and_a_hundred_percent() {
    let (mut keepalive, now) = (Keepalive::new(), Instant::now());
    keepalive.opened(address(1), now);
    assert_eq!(keepalive.wait(address(1), now, Some(0)), secs(20));
    assert_eq!(keepalive.wait(address(1), now, Some(2_000)), secs(25));
    assert_eq!(keepalive.wait(address(1), now, Some(2_001)), secs(20));
    for draw in [1, 7, 1_000, 123_456_789, u64::MAX] {
        let wait = keepalive.wait(address(1), now, Some(draw));
        assert!((secs(20)..=secs(25)).contains(&wait), "{wait:?}");
    }
    assert_eq!(keepalive.wait(address(1), now, None), secs(20), "no draw is not the shortest wait");
}

/// Past the ceiling of paths, a path with no connection is forgotten: no more than the ceiling is kept.
#[test]
fn no_more_paths_than_the_ceiling_are_kept() {
    let (mut keepalive, mut now) = (Keepalive::new(), Instant::now());
    // Each path learns a lost mapping, so none is forgotten as holding nothing.
    for n in 1..=PATHS as u8 + 3 {
        keepalive.opened(address(n), now);
        keepalive.ended(address(n), Ended::Silent, now);
        keepalive.opened(address(n), now);
        keepalive.ended(address(n), Ended::Closed { code: 0, by_peer: false }, now);
        now += Duration::from_millis(1);
    }
    assert_eq!(keepalive.paths.len(), PATHS);
}

/// A path with nothing learned is forgotten once its connection ends, and one that learned is kept.
#[test]
fn a_path_with_nothing_learned_is_forgotten() {
    let (mut keepalive, now) = (Keepalive::new(), Instant::now());
    keepalive.opened(address(1), now);
    keepalive.ended(address(1), Ended::Closed { code: 0, by_peer: false }, now);
    assert!(keepalive.paths.is_empty());
    keepalive.opened(address(2), now);
    keepalive.ended(address(2), Ended::Silent, now + secs(30));
    keepalive.opened(address(2), now + secs(31));
    keepalive.ended(address(2), Ended::Closed { code: 0, by_peer: false }, now + secs(40));
    keepalive.opened(address(3), now + secs(100));
    assert!(keepalive.paths.contains_key(&address(2)), "a shortened path was forgotten");
}
