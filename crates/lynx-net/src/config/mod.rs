//! # The configuration lynx is handed (spec 005).
//!
//! lynx persists nothing and reads no configuration on its own: the application hands it filled-in
//! structures. [`Options`] are the endpoint's — every one with a good, recommended default, documented
//! where it is declared (FR-003) —; [`Config`] adds what has no safe default: the identity's key and
//! chain, and the whitelist. A configuration is validated whole before any of it is used (FR-002).
//! With the `toml` feature, [`Config::from_toml`] reads the same structures from TOML text the
//! application hands it, without opening any file (FR-004).

#[cfg(feature = "toml")]
mod toml;

use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::cert::ValidityCheck;
use crate::lists::Lists;
use crate::tls::Credentials;

/// The port an endpoint listens on by default, UDP and TCP. Only a fallback: every endpoint may listen
/// on a port of its own, and the recommended practice is for each project built on lynx — or each node
/// — to choose a random port as its convention.
pub const DEFAULT_PORT: u16 = 7523;

/// The most versions an offer, or a refusal, of the negotiation carries.
pub const VERSIONS: usize = 16;

/// The receive windows of a connection: what the peer may have sent and this end not yet read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// Bytes on the whole connection; 1 MiB by default.
    pub connection: u32,
    /// Bytes on one stream; 256 KiB by default.
    pub stream: u32,
}

impl Default for Window {
    /// 1 MiB per connection, 256 KiB per stream.
    fn default() -> Window {
        Window { connection: 1024 * 1024, stream: 256 * 1024 }
    }
}

/// How a connection's path is kept alive (spec 004, FR-015).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum KeepAlive {
    /// An interval that adapts to the NAT on each path: 25 s, falling to 15 s when a path's NAT forgets
    /// sooner. The default.
    #[default]
    Adaptive,
    /// A fixed interval.
    Fixed(Duration),
    /// No signs of life from the endpoint: the application keeps its connections alive itself.
    Off,
}

/// The endpoint's options. Every one has a recommended default ([`Options::default`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// Where the endpoint listens, UDP and TCP; `[::]:7523` by default (every address of the host).
    pub listen: SocketAddr,
    /// The application protocol both ends name; `lynx` by default.
    pub alpn: Vec<u8>,
    /// The versions of the protocol spoken, newest first, 1 to [`VERSIONS`]; `[1]` by default.
    pub versions: Vec<u16>,
    /// The TLS group number of the hybrid key exchange; the private-use 0xFE31 by default.
    pub group: u16,
    /// How the validity of certificates is checked; the host's clock by default.
    pub validity: ValidityCheck,
    /// The ceiling of one message on a stream; 4 MiB by default.
    pub message: usize,
    /// The connections the endpoint holds, those opening and the TCP ones of the path included; 64 by
    /// default.
    pub connections: usize,
    /// The streams the peer may keep open at once on one connection, the internal one apart; 16 by
    /// default.
    pub streams: u8,
    /// The bytes of datagrams received and not yet taken a connection holds; 1 MiB by default.
    pub datagrams: usize,
    /// The receive windows.
    pub window: Window,
    /// The time to dial or accept: the handshake, the checks and the negotiation; 10 s by default.
    pub opening: Duration,
    /// With nothing received for this long, a connection ends; 30 s by default.
    pub idle: Duration,
    /// How paths are kept alive; adaptive by default.
    pub keep_alive: KeepAlive,
    /// With no packet from the peer for this long after dialing, the packets go by TCP too; 1 s by
    /// default.
    pub fallback: Duration,
    /// On TCP, how often a dialing end tries UDP again; 60 s by default.
    pub probe: Duration,
}

impl Default for Options {
    /// The recommended options (research R7 of feature 001).
    fn default() -> Options {
        Options {
            listen: SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), DEFAULT_PORT),
            alpn: b"lynx".to_vec(),
            versions: vec![1],
            group: crate::tls::DEFAULT_GROUP,
            validity: ValidityCheck::HostClock,
            message: 4 * 1024 * 1024,
            connections: 64,
            streams: 16,
            datagrams: 1024 * 1024,
            window: Window::default(),
            opening: Duration::from_secs(10),
            idle: Duration::from_secs(30),
            keep_alive: KeepAlive::Adaptive,
            fallback: Duration::from_secs(1),
            probe: Duration::from_secs(60),
        }
    }
}

/// What went wrong with a configuration.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An option is out of its bounds.
    #[error("validating the configuration failed: {path} = {value}: {reason}")]
    Invalid {
        /// The option's path, as the TOML form names it.
        path: &'static str,
        /// The value given.
        value: String,
        /// The bound or the reason.
        reason: &'static str,
    },
    /// TOML text could not be read.
    #[error("reading the configuration failed at {path} (line {line}): {reason}")]
    Toml {
        /// The key's path, when known.
        path: String,
        /// The line, when known (0 otherwise).
        line: usize,
        /// Why.
        reason: String,
    },
}

impl Options {
    /// Whether every option is within its bounds, naming the first that is not (FR-002).
    pub fn validate(&self) -> Result<(), Error> {
        let invalid = |path, value: String, reason| Err(Error::Invalid { path, value, reason });
        let len = self.versions.len();
        if len == 0 || len > VERSIONS {
            return invalid("endpoint.versions", format!("{:?}", self.versions), "1 to 16 versions are spoken");
        }
        for (at, version) in self.versions.iter().enumerate() {
            if self.versions[..at].contains(version) {
                return invalid("endpoint.versions", format!("{:?}", self.versions), "a version is named twice");
            }
        }
        if self.alpn.is_empty() || self.alpn.len() > 255 {
            return invalid("endpoint.alpn", String::from_utf8_lossy(&self.alpn).into_owned(), "1 to 255 bytes");
        }
        if self.streams == 0 {
            return invalid("endpoint.limits.streams", "0".to_string(), "the peer must be able to open a stream");
        }
        if self.connections == 0 {
            return invalid("endpoint.limits.connections", "0".to_string(), "at least one connection");
        }
        if self.message == 0 || self.message > u32::MAX as usize {
            return invalid("endpoint.limits.message", self.message.to_string(), "1 byte to 4 GiB, what a frame's length says");
        }
        if self.window.connection == 0 || self.window.stream == 0 {
            return invalid("endpoint.windows", format!("{:?}", self.window), "a window of at least one byte");
        }
        for (path, duration) in [("endpoint.timing.opening", self.opening), ("endpoint.timing.idle", self.idle), ("endpoint.timing.fallback", self.fallback), ("endpoint.timing.probe", self.probe)] {
            if duration.is_zero() {
                return invalid(path, "0s".to_string(), "some time, not none");
            }
        }
        if let KeepAlive::Fixed(interval) = self.keep_alive
            && (interval.is_zero() || interval >= self.idle)
        {
            return invalid("endpoint.timing.keep-alive", format!("{interval:?}"), "more than zero and less than the idle time");
        }
        Ok(())
    }
}

/// A whole configuration: the endpoint's options, the identity's credentials and the lists.
#[derive(Clone, Debug)]
pub struct Config {
    /// The endpoint's options.
    pub options: Options,
    /// The identity's chain and key.
    pub credentials: Credentials,
    /// The whitelist and the blacklist, judging validity by `options.validity`.
    pub lists: Lists,
}

#[cfg(test)]
mod tests;
