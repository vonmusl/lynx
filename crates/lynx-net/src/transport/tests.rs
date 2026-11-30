//! The tests of the transport: real endpoints on loopback, with the credentials of the throwaway chains
//! `scripts/certs.sh testset` makes (spec 004).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::time::timeout;

use super::*;
use crate::cert::tests::{load, one};
use crate::cert::ValidityCheck;
use crate::config::{KeepAlive, Options};
use crate::lists::{Blacklist, Group, GroupName, Lists, Whitelist};
use crate::random::{OsRandom, SharedRandom};
use crate::tls::tests::{counting, credentials};

/// How long a test waits for anything before it fails.
const PATIENCE: Duration = Duration::from_secs(20);

/// The options of the tests: a free port on loopback, everything else recommended.
fn options() -> Options {
    Options { listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), ..Options::default() }
}

/// The lists of the tests: the nodes under the root, to depth 2, as group 0.
fn lists() -> Lists {
    Lists::new(Whitelist::new(vec![Group::new(one("root.pem"), 2, GroupName(0))]), Blacklist::default(), ValidityCheck::HostClock)
}

/// The endpoint of the throwaway identity `name`, with `options` and `lists`.
fn endpoint(name: &str, options: Options, lists: Lists) -> Endpoint {
    let random: SharedRandom = Arc::new(OsRandom);
    Endpoint::bind(options, credentials(name), lists, random, None).unwrap()
}

/// `future`, or the test's failure when it takes too long.
async fn soon<T>(future: impl std::future::Future<Output = T>) -> T {
    timeout(PATIENCE, future).await.expect("the test waited too long")
}

/// A connection from `dialer` to `acceptor`, and the acceptor's side of it.
async fn connected(dialer: &Endpoint, acceptor: &Endpoint) -> (Connection, Connection) {
    let (dialed, accepted) = tokio::join!(dialer.dial(acceptor.local()), acceptor.accept());
    (dialed.unwrap(), accepted.unwrap().unwrap())
}

/// FR-001, FR-009: one endpoint dials and accepts on one port, both ways, and each end sees the other's
/// proven identity.
#[tokio::test]
async fn one_endpoint_dials_and_accepts_both_ways() {
    let (a, b) = (endpoint("node-a", options(), lists()), endpoint("node-b", options(), lists()));
    let (ab, ba) = soon(connected(&a, &b)).await;
    assert_eq!(ab.peer().id(), credentials("node-b").id());
    assert_eq!(ba.peer().id(), credentials("node-a").id());
    assert_eq!(ba.peer().address(), credentials("node-a").id().address());
    assert_eq!(ab.peer().group(), GroupName(0));
    let (ba2, ab2) = soon(connected(&b, &a)).await;
    assert_eq!(ba2.peer().id(), credentials("node-a").id());
    assert_eq!(ab2.peer().id(), credentials("node-b").id());
    assert_eq!(ab.remote(), b.local());
}

/// FR-004: a peer whose chain fits no group is refused in the handshake, on both sides.
#[tokio::test]
async fn a_stranger_is_refused() {
    let (stranger, b) = (endpoint("stranger", options(), lists()), endpoint("node-b", options(), lists()));
    let (dialed, accepted) = soon(async { tokio::join!(stranger.dial(b.local()), b.accept()) }).await;
    assert!(dialed.is_err());
    assert!(accepted.unwrap().is_err());
}

/// FR-004: a peer the blacklist holds is refused once proven, and the dialing end learns it was refused.
#[tokio::test]
async fn a_blocked_peer_is_refused() {
    let blocked = Lists::new(lists().whitelist(), Blacklist::new([credentials("node-a").chain()[0].public_key()]), ValidityCheck::HostClock);
    let (a, b) = (endpoint("node-a", options(), lists()), endpoint("node-b", options(), blocked));
    let (dialed, accepted) = soon(async { tokio::join!(a.dial(b.local()), b.accept()) }).await;
    assert!(dialed.is_err());
    let error = accepted.unwrap().unwrap_err();
    assert_eq!(error.refusal(), Some(Refusal::Barred), "{error}");
}

/// FR-004: the application's own check refuses a proven peer.
#[tokio::test]
async fn the_applications_check_refuses() {
    let random: SharedRandom = Arc::new(OsRandom);
    let check: Check = Arc::new(|peer: &Peer| Err(format!("node {} is not welcome", peer.id())));
    let b = Endpoint::bind(options(), credentials("node-b"), lists(), random, Some(check)).unwrap();
    let a = endpoint("node-a", options(), lists());
    let (_, accepted) = soon(async { tokio::join!(a.dial(b.local()), b.accept()) }).await;
    let error = accepted.unwrap().unwrap_err();
    assert_eq!(error.refusal(), Some(Refusal::Check));
    assert!(error.to_string().contains("not welcome"));
}

/// FR-005: a peer of another application protocol is refused in the handshake.
#[tokio::test]
async fn another_protocol_is_refused() {
    let other = Options { alpn: b"other".to_vec(), ..options() };
    let (a, b) = (endpoint("node-a", other, lists()), endpoint("node-b", options(), lists()));
    let (dialed, _) = soon(async { tokio::join!(a.dial(b.local()), b.accept()) }).await;
    let error = dialed.unwrap_err();
    assert_eq!(error.refusal(), Some(Refusal::Protocol), "{error}");
}

/// FR-007: dialing a node by an identifier its key does not give ends the handshake, naming both.
#[tokio::test]
async fn dialing_the_wrong_node_is_refused_in_the_handshake() {
    let (a, b) = (endpoint("node-a", options(), lists()), endpoint("node-b", options(), lists()));
    let wanted = credentials("node-c").id();
    let error = soon(a.dial_id(b.local(), wanted)).await.unwrap_err();
    match error {
        Error::WrongPeer { asked, presented, .. } => {
            assert_eq!(asked, wanted);
            assert_eq!(presented, credentials("node-b").id());
        }
        other => panic!("not a wrong peer: {other}"),
    }
    let right = soon(async { tokio::join!(a.dial_id(b.local(), credentials("node-b").id()), b.accept()) }).await;
    assert!(right.0.is_ok());
}

/// FR-008: the newest version both ends speak is agreed.
#[tokio::test]
async fn the_newest_common_version_is_agreed() {
    let (a, b) = (endpoint("node-a", Options { versions: vec![3, 2, 1], ..options() }, lists()), endpoint("node-b", Options { versions: vec![2, 1], ..options() }, lists()));
    let (ab, ba) = soon(connected(&a, &b)).await;
    assert_eq!(ab.version(), 2);
    assert_eq!(ba.version(), 2);
}

/// FR-008: with no version in common, the dial fails naming the peer's versions.
#[tokio::test]
async fn no_common_version_refuses_the_dial() {
    let (a, b) = (endpoint("node-a", Options { versions: vec![2], ..options() }, lists()), endpoint("node-b", Options { versions: vec![1], ..options() }, lists()));
    let (dialed, _) = soon(async { tokio::join!(a.dial(b.local()), b.accept()) }).await;
    match dialed.unwrap_err() {
        Error::Versions { ours, theirs, .. } => {
            assert_eq!(ours, vec![2]);
            assert_eq!(theirs, vec![1]);
        }
        other => panic!("not a version refusal: {other}"),
    }
}

/// FR-008: an offer that is not one closes the connection, naming why.
#[tokio::test]
async fn a_garbled_offer_closes_the_connection() {
    let (a, b) = (endpoint("node-a", options(), lists()), endpoint("node-b", options(), lists()));
    let (_, accepted) = soon(async { tokio::join!(a.dial_offering(b.local(), &[0x07, 1, 0, 1]), b.accept()) }).await;
    assert!(matches!(accepted.unwrap(), Err(Error::Negotiation { why: Garbled::Opening { byte: 0x07 }, .. })));
}

/// FR-010, FR-011: streams carry whole messages, tagged; a message over the cap is refused unsent.
#[tokio::test]
async fn streams_carry_whole_messages_under_the_cap() {
    let small = Options { message: 1024, ..options() };
    let (a, b) = (endpoint("node-a", small.clone(), lists()), endpoint("node-b", small, lists()));
    let (ab, ba) = soon(connected(&a, &b)).await;
    let mut out = soon(ab.open(9)).await.unwrap();
    out.send(&[b"first", &[7u8; 1000]]).await.unwrap();
    let (tag, mut incoming) = soon(ba.accept()).await.unwrap();
    assert_eq!(tag, 9);
    assert_eq!(soon(incoming.receive()).await.unwrap().unwrap(), b"first");
    assert_eq!(soon(incoming.receive()).await.unwrap().unwrap().len(), 1000);
    assert!(matches!(out.send(&[&[0u8; 1025]]).await, Err(Error::TooLong { len: 1025, limit: 1024, .. })));
}

/// FR-012: datagrams arrive whole; one larger than the path carries is refused, naming the maximum.
#[tokio::test]
async fn datagrams_arrive_whole_and_are_bounded() {
    let (a, b) = (endpoint("node-a", options(), lists()), endpoint("node-b", options(), lists()));
    let (ab, ba) = soon(connected(&a, &b)).await;
    let max = ab.max_datagram_size().expect("datagrams are on");
    assert!(max >= 1000, "{max}");
    ab.send_datagram(&[1, 2, 3]).unwrap();
    assert_eq!(soon(ba.read_datagram()).await.unwrap(), vec![1, 2, 3]);
    assert!(matches!(ab.send_datagram(&vec![0u8; max + 1]), Err(Error::DatagramTooLarge { .. })));
}

/// FR-013: past the ceiling, a dial is refused before the handshake, and the refusal is published once.
#[tokio::test]
async fn the_connection_ceiling_holds() {
    let b = endpoint("node-b", Options { connections: 1, ..options() }, lists());
    let mut events = b.events();
    let (a, c) = (endpoint("node-a", options(), lists()), endpoint("node-c", options(), lists()));
    let _first = soon(connected(&a, &b)).await;
    let second = soon(c.dial(b.local())).await;
    assert!(second.is_err());
    assert!(matches!(soon(b.accept()).await.unwrap(), Err(Error::Full { limit: 1, .. })));
    loop {
        match soon(events.next()).await.unwrap() {
            Event::Refused { .. } => break,
            Event::Opened { .. } => continue,
            other => panic!("unexpected event: {other:?}"),
        }
    }
}

/// FR-014: a close carries its code to both ends, each knowing who closed.
#[tokio::test]
async fn a_close_carries_its_code() {
    let (a, b) = (endpoint("node-a", options(), lists()), endpoint("node-b", options(), lists()));
    let (ab, ba) = soon(connected(&a, &b)).await;
    ab.close(7);
    assert_eq!(soon(ba.closed()).await, Ended::Closed { code: 7, by_peer: true });
    assert_eq!(soon(ab.closed()).await, Ended::Closed { code: 7, by_peer: false });
}

/// FR-014: a connection on which nothing arrives for the idle time ends as silent.
#[tokio::test]
async fn silence_ends_a_connection() {
    let quiet = Options { idle: Duration::from_millis(800), keep_alive: KeepAlive::Off, fallback: Duration::from_secs(60), ..options() };
    let (a, b) = (endpoint("node-a", quiet.clone(), lists()), endpoint("node-b", quiet, lists()));
    let (ab, _ba) = soon(connected(&a, &b)).await;
    b.carrier().block(true);
    assert_eq!(soon(ab.closed()).await, Ended::Silent);
}

/// 003 FR-003, FR-021: a key added to the blacklist revokes the open connection at once, and the end is
/// published as revoked.
#[tokio::test]
async fn a_live_revocation_closes_the_connection() {
    let b_lists = lists();
    let (a, b) = (endpoint("node-a", options(), lists()), endpoint("node-b", options(), b_lists.clone()));
    let mut events = b.events();
    let (_ab, ba) = soon(connected(&a, &b)).await;
    b_lists.set_black(Blacklist::new([credentials("node-a").chain()[0].public_key()]));
    assert!(matches!(soon(ba.closed()).await, Ended::Revoked { .. }));
    loop {
        if let Event::Ended { ended: Ended::Revoked { .. }, id } = soon(events.next()).await.unwrap() {
            assert_eq!(id, credentials("node-a").id());
            break;
        }
    }
}

/// 003 FR-003: a change of the whitelist regroups an open connection, and the change is published.
#[tokio::test]
async fn a_regrouping_is_told() {
    let b_lists = lists();
    let (a, b) = (endpoint("node-a", options(), lists()), endpoint("node-b", options(), b_lists.clone()));
    let mut events = b.events();
    let (_ab, ba) = soon(connected(&a, &b)).await;
    let mut groups = ba.groups();
    b_lists.set_white(Whitelist::new(vec![Group::new(one("root.pem"), 2, GroupName(5))]));
    assert_eq!(soon(groups.changed()).await, GroupName(5));
    loop {
        if let Event::GroupChanged { group, .. } = soon(events.next()).await.unwrap() {
            assert_eq!(group, GroupName(5));
            break;
        }
    }
}

/// FR-016: with UDP blocked, the connection opens over TCP; once UDP passes, it comes back to UDP.
#[tokio::test]
async fn with_udp_blocked_tcp_carries_the_connection_and_udp_returns() {
    let fast = Options { fallback: Duration::from_millis(300), probe: Duration::from_millis(500), ..options() };
    let (a, b) = (endpoint("node-a", fast.clone(), lists()), endpoint("node-b", fast, lists()));
    a.carrier().block(true);
    let (ab, ba) = soon(connected(&a, &b)).await;
    assert!(a.carrier().on_tcp(b.local()), "the connection did not take TCP");
    let mut out = soon(ab.open(1)).await.unwrap();
    out.send(&[b"over tcp"]).await.unwrap();
    let (_, mut incoming) = soon(ba.accept()).await.unwrap();
    assert_eq!(soon(incoming.receive()).await.unwrap().unwrap(), b"over tcp");
    a.carrier().block(false);
    soon(async {
        while a.carrier().on_tcp(b.local()) {
            out.send(&[b"ping"]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
}

/// FR-021: an opened connection is published, then its end.
#[tokio::test]
async fn openings_and_ends_are_published() {
    let (a, b) = (endpoint("node-a", options(), lists()), endpoint("node-b", options(), lists()));
    let mut events = a.events();
    let (ab, _ba) = soon(connected(&a, &b)).await;
    match soon(events.next()).await.unwrap() {
        Event::Opened { peer, remote } => {
            assert_eq!(peer.id(), credentials("node-b").id());
            assert_eq!(remote, b.local());
        }
        other => panic!("not an opening: {other:?}"),
    }
    ab.close(3);
    match soon(events.next()).await.unwrap() {
        Event::Ended { id, ended } => {
            assert_eq!(id, credentials("node-b").id());
            assert_eq!(ended, Ended::Closed { code: 3, by_peer: false });
        }
        other => panic!("not an end: {other:?}"),
    }
}

/// FR-022: a measured round trip is kept for the peer's path, and a redial to it opens.
#[tokio::test]
async fn a_redial_starts_from_the_measured_round_trip() {
    let (a, b) = (endpoint("node-a", options(), lists()), endpoint("node-b", options(), lists()));
    let (ab, ba) = soon(connected(&a, &b)).await;
    let mut out = soon(ab.open(1)).await.unwrap();
    out.send(&[b"measure"]).await.unwrap();
    let (_, mut incoming) = soon(ba.accept()).await.unwrap();
    soon(incoming.receive()).await.unwrap();
    soon(async {
        while ab.rtt().is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let id = credentials("node-b").id();
    assert!(a.estimate_for_test(b.local(), id).is_some());
    let (redialed, _) = soon(async { tokio::join!(a.redial(b.local(), id), b.accept()) }).await;
    assert!(redialed.is_ok());
}

/// 001 FR-001, FR-018: binding and dialing draw from the instance's generator.
#[tokio::test]
async fn the_endpoint_draws_from_the_instances_generator() {
    let counted = counting();
    let random: SharedRandom = counted.clone();
    let a = Endpoint::bind(options(), credentials("node-a"), lists(), random, None).unwrap();
    let after_bind = counted.0.load(Ordering::SeqCst);
    assert!(after_bind >= 3 * 32);
    let b = endpoint("node-b", options(), lists());
    let _ = soon(connected(&a, &b)).await;
    assert!(counted.0.load(Ordering::SeqCst) > after_bind);
}

/// FR-023: a datagram sent to a closed port on loopback comes back as a destination-unreachable event.
#[tokio::test]
async fn an_unreachable_destination_is_published() {
    let a = endpoint("node-a", Options { opening: Duration::from_secs(2), ..options() }, lists());
    let mut events = a.events();
    let closed = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = closed.local_addr().unwrap();
    drop(closed);
    let _ = a.dial(target).await;
    let hint = soon(async {
        loop {
            if let Some(Event::Unreachable { destination }) = events.next().await {
                return destination;
            }
        }
    })
    .await;
    assert_eq!(hint, target);
}

/// FR-013: options that cannot be used are refused before anything binds.
#[tokio::test]
async fn unusable_options_are_refused() {
    let random: SharedRandom = Arc::new(OsRandom);
    let bad = Options { versions: Vec::new(), ..options() };
    assert!(matches!(Endpoint::bind(bad, credentials("node-a"), lists(), random, None), Err(Error::Options(_))));
}

/// The chains and keys the tests read exist: a guard that the throwaway set was made.
#[test]
fn the_throwaway_chains_are_there() {
    assert_eq!(load("node-a.chain.pem").len(), 2);
}

/// The timing of the path tests: a short fallback and probe.
fn timing() -> super::path::Timing {
    super::path::Timing { fallback: Duration::from_millis(300), probe: Duration::from_secs(1), opening: Duration::from_secs(5), idle: Duration::from_secs(10) }
}

/// FR-016: an inbound leg outlives the previous connection's last user, and goes once unused.
#[tokio::test]
async fn an_inbound_leg_survives_the_previous_connections_last_user() {
    let (udp, tcp) = super::path::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let local = udp.local_addr().unwrap();
    let (carrier, _listener, _errors) = super::path::Carrier::new(udp, tcp, local, Arc::new(Places::new(16)), timing()).unwrap();
    let remote = SocketAddr::from(([127, 0, 0, 1], 9000));
    let previous = carrier.using(remote);
    let inbound = carrier.inbound_for_test(remote);
    drop(previous);
    assert!(inbound.has_changed().is_ok(), "the old connection cancelled the new inbound leg before QUIC could accept it");
    let current = carrier.using(remote);
    drop(current);
    assert!(inbound.has_changed().is_err(), "a cancelled new connection retained its now-unused leg");
}

/// FR-016: a dialed peer's packets go by UDP alone until the fallback time passes unanswered, then by a
/// leg too; the way of the last packet once answered; on a leg, a try of UDP alone every probe interval,
/// which a packet by UDP ends on UDP and nothing ends back on the leg.
#[test]
fn the_route_follows_the_last_packet_and_tries_udp_again() {
    use super::path::{Path, Via};
    let timing = timing();
    let start = std::time::Instant::now();
    let at = |millis: u64| start + Duration::from_millis(millis);
    let (out, _queue) = tokio::sync::mpsc::channel(4);
    let mut path = Path::dialed(start, None);
    let route = path.route(at(100), &timing);
    assert!(route.udp && route.tcp.is_none() && !route.open, "before the fallback time");
    let route = path.route(at(400), &timing);
    assert!(route.udp && route.open, "the fallback time passed and no leg was asked for");
    let mut path = Path::dialed(start, Some(out));
    let route = path.route(at(400), &timing);
    assert!(route.udp && route.tcp.is_some(), "a late dial does not go both ways");
    path.arrived(Via::Tcp, at(500), &timing);
    assert!(path.via() == Via::Tcp);
    let route = path.route(at(600), &timing);
    assert!(!route.udp && route.tcp.is_some(), "on a leg, a packet went by UDP");
    let route = path.route(at(1600), &timing);
    assert!(route.udp && route.tcp.is_none(), "the try of UDP did not begin");
    path.arrived(Via::Tcp, at(1700), &timing);
    assert!(path.via() == Via::Tcp && path.route(at(1750), &timing).tcp.is_none(), "a packet by TCP ended the try");
    let route = path.route(at(2000), &timing);
    assert!(!route.udp && route.tcp.is_some(), "the try of UDP did not end back on the leg");
    let route = path.route(at(3100), &timing);
    assert!(route.udp && route.tcp.is_none(), "the next try did not begin");
    path.arrived(Via::Udp, at(3150), &timing);
    assert!(path.via() == Via::Udp);
    let route = path.route(at(3200), &timing);
    assert!(route.udp && route.tcp.is_none(), "back on UDP, a packet went by the leg");
}

/// FR-016: an end heard by its leg and then by UDP sends back a copy of the last packet it sent — at most
/// once per fallback time, never longer than every QUIC path carries, and not while it tries UDP itself.
#[test]
fn a_peer_heard_by_udp_again_gets_a_copy_of_the_last_packet() {
    use super::path::{Path, Via};
    let timing = timing();
    let start = std::time::Instant::now();
    let at = |millis: u64| start + Duration::from_millis(millis);
    let (out, _queue) = tokio::sync::mpsc::channel(4);
    let mut path = Path::accepted(out.clone());
    path.sent(&[0x41; 40]);
    path.sent(&[0x42; 1201]);
    assert_eq!(path.arrived(Via::Tcp, at(0), &timing), None, "a packet by the leg was answered");
    assert_eq!(path.arrived(Via::Udp, at(100), &timing), Some(vec![0x41; 40]), "no copy, or not of the last short packet");
    assert_eq!(path.arrived(Via::Udp, at(150), &timing), None, "a peer already on UDP was answered");
    path.arrived(Via::Tcp, at(200), &timing);
    assert_eq!(path.arrived(Via::Udp, at(250), &timing), None, "two copies within the fallback time");
    path.arrived(Via::Tcp, at(500), &timing);
    path.sent(&[0x43; 60]);
    assert_eq!(path.arrived(Via::Udp, at(600), &timing), Some(vec![0x43; 60]), "the next try was not answered");
    let mut path = Path::dialed(start, Some(out));
    path.arrived(Via::Tcp, at(0), &timing);
    path.arrived(Via::Tcp, at(100), &timing);
    path.sent(&[0x44; 40]);
    assert!(path.route(at(1200), &timing).tcp.is_none(), "the try of UDP did not begin");
    assert_eq!(path.arrived(Via::Udp, at(1250), &timing), None, "the answer to a try was answered");
    assert!(path.via() == Via::Udp, "the try did not end on UDP");
}

/// FR-013: a connection fills the endpoint's only place and returns it when its handles are gone.
#[tokio::test]
async fn the_places_come_back_when_the_connections_go() {
    let one = Options { connections: 1, ..options() };
    let (a, b) = (endpoint("node-a", one.clone(), lists()), endpoint("node-b", one, lists()));
    let (dialed, accepted) = soon(connected(&a, &b)).await;
    assert_eq!((a.places_used(), b.places_used()), (1, 1));
    drop((dialed, accepted));
    soon(async {
        while (a.places_used(), b.places_used()) != (0, 0) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

/// FR-022: a measured round trip lets a redial recover a lost Initial within one second, on a fresh
/// connection; an estimate belongs to its own peer and path.
#[tokio::test]
async fn a_redial_recovers_a_lost_initial_from_the_measured_round_trip() {
    let (a, b) = (endpoint("node-a", options(), lists()), endpoint("node-b", options(), lists()));
    let peer = credentials("node-b").id();
    assert_eq!(a.estimate_for_test(b.local(), peer), None);
    let (old, held) = soon(connected(&a, &b)).await;
    soon(async {
        while a.estimate_for_test(b.local(), peer).is_none() {
            old.open(1).await.unwrap().send(&[b"measure"]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert_eq!(a.estimate_for_test(b.local(), credentials("node-c").id()), None);
    a.carrier().lose_initial();
    let (fresh, accepted) = timeout(Duration::from_secs(1), async { tokio::join!(a.redial(b.local(), peer), b.accept()) })
        .await
        .expect("a measured round trip must recover the lost Initial within one second");
    let fresh = fresh.unwrap();
    assert_eq!(fresh.peer().id(), peer);
    assert_eq!(a.carrier().initials_lost(), 1);
    assert!(!Arc::ptr_eq(&old.live, &fresh.live), "this must be a fresh connection");
    drop((old, held, fresh, accepted));
}

/// FR-022: the estimates are bounded by the connection ceiling; a cancelled dial gives back its place.
#[tokio::test]
async fn estimates_have_a_ceiling_and_a_cancelled_dial_releases_its_place() {
    let a = endpoint("node-a", Options { connections: 2, ..options() }, lists());
    for _ in 0..4 {
        let b = endpoint("node-b", options(), lists());
        let (outgoing, incoming) = soon(connected(&a, &b)).await;
        drop((outgoing, incoming));
        assert!(a.estimates_for_test() <= 2);
    }
    let absent = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    assert!(timeout(Duration::from_millis(20), a.redial(absent.local_addr().unwrap(), credentials("node-c").id())).await.is_err());
    soon(async {
        while a.places_used() != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

/// FR-016: every destination-unreachable code is packet loss to the carrier, never the end of its loop.
#[test]
fn unreachable_codes_cannot_end_the_udp_carriers_receive_loop() {
    for errno in [libc::ECONNREFUSED, libc::EHOSTUNREACH, libc::ENETUNREACH, libc::EACCES, libc::EPROTO, libc::ENOPROTOOPT, libc::EMSGSIZE, libc::EOPNOTSUPP, libc::EHOSTDOWN, libc::ENONET, libc::ETIMEDOUT] {
        assert!(super::path::passing(&std::io::Error::from_raw_os_error(errno)), "network error {errno} would close QUIC");
    }
    assert!(!super::path::passing(&std::io::Error::from_raw_os_error(libc::EBADF)));
}

/// FR-023: only a destination unreachable is a hint — every ICMPv4 type 3 code but fragmentation needed,
/// every ICMPv6 type 1 code — and nothing of another type or origin.
#[test]
fn only_destination_unreachable_is_a_hint() {
    let (icmp, icmp6) = (libc::SO_EE_ORIGIN_ICMP, libc::SO_EE_ORIGIN_ICMP6);
    for code in 0..=15u8 {
        assert_eq!(super::unreachable::unreachable(true, icmp, 3, code), code != 4, "ICMPv4 type 3 code {code}");
    }
    for code in 0..=7u8 {
        assert!(super::unreachable::unreachable(false, icmp6, 1, code), "ICMPv6 type 1 code {code}");
    }
    assert!(!super::unreachable::unreachable(false, icmp6, 2, 0));
    assert!(!super::unreachable::unreachable(true, icmp, 11, 0));
    assert!(!super::unreachable::unreachable(true, libc::SO_EE_ORIGIN_LOCAL, 3, 3));
    assert!(!super::unreachable::unreachable(true, icmp6, 1, 4));
}

/// FR-023: a hint names the original destination, changes no connection, and comes once per datagram.
#[tokio::test]
async fn a_hint_names_the_original_destination_and_changes_nothing() {
    let (end, other) = (endpoint("node-a", options(), lists()), endpoint("node-b", options(), lists()));
    let mut events = end.events();
    let (outgoing, incoming) = soon(connected(&end, &other)).await;
    let mut sent = soon(outgoing.open(3)).await.unwrap();
    let closed = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let destination = closed.local_addr().unwrap();
    drop(closed);
    end.carrier().send_for_test(destination, &[0x40; 32]).await;
    let hint = soon(async {
        loop {
            if let Some(Event::Unreachable { destination }) = events.next().await {
                return destination;
            }
        }
    })
    .await;
    assert_eq!(hint, destination);
    assert_eq!(end.unreachable_dropped(), 0);
    sent.send(&[b"still connected"]).await.unwrap();
    let (_, mut received) = soon(incoming.accept()).await.unwrap();
    assert_eq!(soon(received.receive()).await.unwrap().unwrap(), b"still connected");
}

/// FR-023: with an idle consumer, the queue of hints keeps at most its ceiling, and counts the overflow.
#[tokio::test]
async fn a_flood_of_hints_is_capped_and_its_overflow_counted() {
    let (hints, mut events) = super::unreachable::Hints::new();
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let receiver = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let destination = receiver.local_addr().unwrap();
    socket.writable().await.unwrap();
    let flood = super::unreachable::LIMIT + 17;
    for n in 0..flood {
        let mut bytes = vec![0x40; 32];
        bytes[1..9].copy_from_slice(&(n as u64).to_be_bytes());
        hints.send(&socket, destination, &bytes).unwrap();
        hints.received(destination, &bytes);
    }
    assert_eq!(hints.dropped(), 17);
    assert_eq!(hints.processed(), flood);
    let mut queued = 0;
    while events.try_recv().is_ok() {
        queued += 1;
    }
    assert_eq!(queued, super::unreachable::LIMIT);
}

/// FR-023: a quote needs both a sent destination and a matching payload; the record of sends is bounded.
#[tokio::test]
async fn hints_refuse_unrelated_quotes_and_forget_old_sends() {
    let (hints, mut events) = super::unreachable::Hints::new();
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let receiver = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let destination = receiver.local_addr().unwrap();
    socket.writable().await.unwrap();
    hints.send(&socket, destination, &[1; 32]).unwrap();
    hints.received(destination, &[]);
    hints.received(destination, &[2; 32]);
    hints.received(SocketAddr::from(([127, 0, 0, 1], 1)), &[1; 32]);
    assert!(events.try_recv().is_err());
    for _ in 0..super::unreachable::LIMIT {
        hints.send(&socket, destination, &[2; 32]).unwrap();
    }
    hints.received(destination, &[1; 32]);
    assert!(events.try_recv().is_err());
    hints.received(destination, &[2; 16]);
    assert_eq!(events.try_recv().unwrap().destination(), destination);
}
