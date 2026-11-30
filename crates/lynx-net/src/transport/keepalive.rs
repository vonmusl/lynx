//! # The keep-alive of a path — how often an idle connection speaks, so a NAT on its way keeps the
//! mapping it needs (spec 004, FR-015).
//!
//! A connection with nothing to say still sends signs of life at its path's interval, so every NAT
//! between the two nodes keeps the mapping open; and a connection that receives nothing for the idle
//! time takes its path for dead. The interval belongs to the path — the remote address and port —, not
//! to one connection, and it learns: it starts at 25 s; a connection that died of silence and opened
//! again to the same address within 10 s lost the mapping of a NAT that forgets sooner, so that path's
//! interval falls 5 s, never below 15 s (RFC 8085 §3.5); and every 10 minutes a connection lives on the
//! path, the interval grows 1 s back towards 25 s. Each connection takes a draw between 80 % and 100 %
//! of the interval, so nodes that started together do not speak together.
//!
//! A pure state machine: the endpoint hands it each connection that opened and ended on a path, with
//! the monotonic time, and asks it the interval of the next connection, with a draw.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::Ended;

/// The interval a path starts with, and the longest.
pub(crate) const LONGEST: Duration = Duration::from_secs(25);

/// The shortest interval of a path.
pub(crate) const SHORTEST: Duration = Duration::from_secs(15);

/// How much a path's interval falls when its NAT forgot the mapping.
const STEP_DOWN: Duration = Duration::from_secs(5);

/// How much a path's interval grows back each [`GROWTH`] a connection lives on it.
const STEP_UP: Duration = Duration::from_secs(1);

/// How long a connection lives on a path for its interval to grow by [`STEP_UP`].
const GROWTH: Duration = Duration::from_secs(10 * 60);

/// A connection opened on a path within this time after one died there of silence: the mapping was lost.
const REOPEN: Duration = Duration::from_secs(10);

/// The most paths kept; one with no connection and nothing learned is forgotten first.
const PATHS: usize = 128;

/// What the keep-alive knows of one path.
struct Path {
    /// The interval now.
    interval: Duration,
    /// Since when the path's interval has been growing: a connection has lived on it since then.
    since: Option<Instant>,
    /// When the last connection on the path died of silence, until one opens again.
    died: Option<Instant>,
    /// How many connections are open on the path.
    open: usize,
}

impl Path {
    /// A path not seen before.
    fn new() -> Path {
        Path { interval: LONGEST, since: None, died: None, open: 0 }
    }

    /// Grows the interval by the time connections have lived on the path, a step per full period.
    fn grow(&mut self, now: Instant) {
        let Some(since) = self.since else {
            return;
        };
        let periods = now.saturating_duration_since(since).as_secs() / GROWTH.as_secs();
        if periods == 0 {
            return;
        }
        let steps = u32::try_from(periods).unwrap_or(u32::MAX);
        self.interval = self.interval.saturating_add(STEP_UP.saturating_mul(steps)).min(LONGEST);
        // The growth counted moves `since` on by whole periods, so the part of a period left counts
        // next time.
        self.since = Some(since.checked_add(GROWTH.saturating_mul(steps)).unwrap_or(now));
    }

    /// Whether the path holds nothing worth keeping: no connection, no death to match a reopening, the
    /// interval it starts with.
    fn idle(&self, now: Instant) -> bool {
        let dying = self.died.is_some_and(|died| now.saturating_duration_since(died) <= REOPEN);
        self.open == 0 && !dying && self.interval == LONGEST
    }
}

/// The keep-alive intervals of the paths an endpoint's connections take.
pub(crate) struct Keepalive {
    /// What is known of each path.
    paths: BTreeMap<SocketAddr, Path>,
}

impl Keepalive {
    /// No path known.
    pub(crate) fn new() -> Keepalive {
        Keepalive { paths: BTreeMap::new() }
    }

    /// Forgets the paths that hold nothing, and, over the ceiling, any path without a connection.
    fn prune(&mut self, now: Instant) {
        self.paths.retain(|_, path| !path.idle(now));
        while self.paths.len() > PATHS {
            let Some(address) = self.paths.iter().find(|(_, path)| path.open == 0).map(|(address, _)| *address) else {
                break;
            };
            self.paths.remove(&address);
        }
    }

    /// A connection opened on the path to `address`. Gives whether the path's interval fell: the last
    /// connection there died of silence within [`REOPEN`], the mapping of a NAT was lost.
    pub(crate) fn opened(&mut self, address: SocketAddr, now: Instant) -> bool {
        self.prune(now);
        let path = self.paths.entry(address).or_insert_with(Path::new);
        path.grow(now);
        let lost = path.died.take().is_some_and(|died| now.saturating_duration_since(died) <= REOPEN);
        let before = path.interval;
        if lost {
            path.interval = path.interval.saturating_sub(STEP_DOWN).max(SHORTEST);
        }
        path.open += 1;
        if path.since.is_none() || lost {
            path.since = Some(now);
        }
        path.interval < before
    }

    /// A connection on the path to `address` ended as `ended`; one that ended of silence may be a mapping
    /// lost, which the next connection opened there tells.
    pub(crate) fn ended(&mut self, address: SocketAddr, ended: Ended, now: Instant) {
        if let Some(path) = self.paths.get_mut(&address) {
            path.grow(now);
            path.open = path.open.saturating_sub(1);
            if path.open == 0 {
                path.since = None;
            }
            if ended == Ended::Silent {
                path.died = Some(now);
            }
        }
        self.prune(now);
    }

    /// The interval of the path to `address` now.
    pub(crate) fn interval(&mut self, address: SocketAddr, now: Instant) -> Duration {
        match self.paths.get_mut(&address) {
            Some(path) => {
                path.grow(now);
                path.interval
            }
            None => LONGEST,
        }
    }

    /// How long a connection on the path to `address` waits without sending before its keep-alive: a draw
    /// between 80 % and 100 % of the path's interval; with no draw, the shortest, 80 % — the
    /// restrictive way, which keeps a NAT's mapping surest.
    pub(crate) fn wait(&mut self, address: SocketAddr, now: Instant, draw: Option<u64>) -> Duration {
        let interval = self.interval(address, now);
        let share = 8_000 + draw.map_or(0, |drawn| (drawn % 2_001) as u32);
        interval * share / 10_000
    }
}

#[cfg(test)]
#[path = "keepalive_tests.rs"]
mod tests;
