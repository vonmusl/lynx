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

use crate::identity::Prefix;
use crate::lists::Lists;
use crate::tls::Credentials;

/// The port an endpoint listens on by default. Only a fallback: every endpoint may listen
/// on a port of its own, and the recommended practice is for each project built on lynx — or each node
/// — to choose a random port as its convention.
pub const DEFAULT_PORT: u16 = 7523;

/// The most versions a dialing end offers.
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

/// The public table — the Mainline distributed table — as an endpoint uses it (spec 004, FR-025,
/// FR-026).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    /// Whether the endpoint publishes its addresses in the table and looks peers up there; on by
    /// default. Off, it publishes nothing and looks nothing up.
    pub enabled: bool,
    /// The table's nodes to enter it by, as `host:port`; none — the default — means the table's
    /// customary entry nodes.
    pub bootstrap: Vec<String>,
}

impl Default for Table {
    /// The table on, entered by its customary nodes.
    fn default() -> Table {
        Table { enabled: true, bootstrap: Vec::new() }
    }
}

/// The transport's heartbeat: every connection, and each of its paths, hears from the endpoint this
/// often (spec 004, FR-015), so the idle time must be longer.
pub const HEARTBEAT: Duration = Duration::from_secs(5);

/// The endpoint's options. Every one has a recommended default ([`Options::default`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// Where the endpoint listens; `[::]:7523` by default (every address of the host).
    pub listen: SocketAddr,
    /// The application protocol both ends name; `lynx` by default.
    pub alpn: Vec<u8>,
    /// The versions of the protocol spoken, newest first, 1 to [`VERSIONS`]; `[1]` by default.
    pub versions: Vec<u16>,
    /// The TLS group number of the hybrid key exchange; the private-use 0xFE31 by default.
    pub group: u16,
    /// The ceiling of one message on a stream; 4 MiB by default.
    pub message: usize,
    /// The connections the endpoint holds, those opening included; 64 by default.
    pub connections: usize,
    /// The streams the peer may keep open at once on one connection, admission's apart; 16 by default.
    pub streams: u8,
    /// The bytes of datagrams received and not yet taken a connection holds; 1 MiB by default.
    pub datagrams: usize,
    /// The receive windows.
    pub window: Window,
    /// The time to dial or accept: the handshake and admission; 10 s by default.
    pub opening: Duration,
    /// With nothing received for this long, a connection ends; 30 s by default, and always longer than
    /// the [`HEARTBEAT`].
    pub idle: Duration,
    /// The public table.
    pub table: Table,
    /// Whether the endpoint asks the local router to map its port; on by default (spec 004, FR-027).
    pub port_mapping: bool,
    /// The octet peers' addresses and subnets are named under; `fd`, the Unique Local range, by
    /// default (spec 001, FR-012). Another octet separates networks, or — `02` — gives Yggdrasil's own
    /// addresses; one whose range already has a meaning cannot be built.
    pub prefix: Prefix,
}

impl Default for Options {
    /// The recommended options (research R7 of feature 001).
    fn default() -> Options {
        Options {
            listen: SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), DEFAULT_PORT),
            alpn: b"lynx".to_vec(),
            versions: vec![1],
            group: crate::tls::DEFAULT_GROUP,
            message: 4 * 1024 * 1024,
            connections: 64,
            streams: 16,
            datagrams: 1024 * 1024,
            window: Window::default(),
            opening: Duration::from_secs(10),
            idle: Duration::from_secs(30),
            table: Table::default(),
            port_mapping: true,
            prefix: Prefix::DEFAULT,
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
        if self.opening.is_zero() {
            return invalid("endpoint.timing.opening", "0s".to_string(), "some time, not none");
        }
        if self.idle <= HEARTBEAT {
            return invalid("endpoint.timing.idle", format!("{:?}", self.idle), "longer than the transport's heartbeat of 5 s");
        }
        for entry in &self.table.bootstrap {
            if entry.rsplit_once(':').is_none_or(|(host, port)| host.is_empty() || port.parse::<u16>().is_err()) {
                return invalid("endpoint.table.bootstrap", entry.clone(), "a host and a port, as host:port");
            }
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
    /// The whitelist and the blacklist.
    pub lists: Lists,
}

#[cfg(test)]
mod tests;
