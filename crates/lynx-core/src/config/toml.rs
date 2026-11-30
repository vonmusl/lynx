//! # The TOML form of the configuration (spec 005, FR-004; feature `toml`).
//!
//! TOML is the format lynx suggests for configuration kept in files. The application reads the file —
//! or decrypts it, or receives it — and hands lynx the text: this module opens no file, reads no
//! environment variable and resolves no path. Keys and certificates are PEM text inside it. Every
//! option of `[endpoint]` may be left out and takes its recommended default; `[identity]` and at least
//! one `[[whitelist]]` group are required. An unknown key, a value of the wrong type or malformed text
//! is refused, naming where.
//!
//! ```toml
//! [endpoint]
//! listen = "[::]:7523"
//! alpn = "lynx"
//! versions = [1]
//! group = 0xFE31
//! validity = "host-clock"      # or { fixed = 2026-01-01T00:00:00Z }
//!
//! [endpoint.limits]
//! message = 4194304
//! connections = 64
//! streams = 16
//! datagrams = 1048576
//!
//! [endpoint.windows]
//! connection = 1048576
//! stream = 262144
//!
//! [endpoint.timing]
//! opening = "10s"
//! idle = "30s"
//! keep-alive = "adaptive"      # or a duration, or "off"
//! fallback = "1s"
//! probe = "60s"
//!
//! [identity]
//! key = "-----BEGIN PRIVATE KEY-----\n…"
//! chain = "-----BEGIN CERTIFICATE-----\n…"
//!
//! [[whitelist]]
//! name = 0
//! depth = 2
//! authority = "-----BEGIN CERTIFICATE-----\n…"
//!
//! [blacklist]
//! keys = ["<64 hexadecimal digits of an Ed25519 public key>"]
//! ```

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use zeroize::Zeroizing;

use super::{Config, Error, KeepAlive, Options, Window};
use crate::cert::{Certificate, ValidityCheck};
use crate::identity::{IdentityKey, PublicKey};
use crate::lists::{Blacklist, Group, GroupName, Lists, Whitelist};
use crate::tls::Credentials;

/// The whole text.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// The endpoint's options.
    #[serde(default)]
    endpoint: Endpoint,
    /// The identity.
    identity: Identity,
    /// The whitelist's groups.
    whitelist: Vec<GroupEntry>,
    /// The blacklist.
    #[serde(default)]
    blacklist: BlacklistEntry,
}

/// `[endpoint]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    /// Where to listen.
    listen: Option<String>,
    /// The application protocol.
    alpn: Option<String>,
    /// The versions, newest first.
    versions: Option<Vec<u16>>,
    /// The hybrid's group number.
    group: Option<u16>,
    /// The validity check.
    validity: Option<Validity>,
    /// `[endpoint.limits]`.
    #[serde(default)]
    limits: Limits,
    /// `[endpoint.windows]`.
    #[serde(default)]
    windows: Windows,
    /// `[endpoint.timing]`.
    #[serde(default)]
    timing: Timing,
}

/// The validity check: `"host-clock"`, or `{ fixed = <datetime> }`.
#[derive(Deserialize)]
#[serde(untagged)]
enum Validity {
    /// A word: `host-clock`.
    Word(String),
    /// A fixed instant.
    Fixed {
        /// The instant, as a TOML datetime.
        fixed: ::toml::value::Datetime,
    },
}

/// `[endpoint.limits]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Limits {
    /// The ceiling of a message.
    message: Option<usize>,
    /// The connections.
    connections: Option<usize>,
    /// The streams per connection.
    streams: Option<u8>,
    /// The datagram bytes held.
    datagrams: Option<usize>,
}

/// `[endpoint.windows]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Windows {
    /// Per connection.
    connection: Option<u32>,
    /// Per stream.
    stream: Option<u32>,
}

/// `[endpoint.timing]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Timing {
    /// The opening deadline.
    opening: Option<String>,
    /// The idle time.
    idle: Option<String>,
    /// The keep-alive.
    keep_alive: Option<String>,
    /// The TCP fallback wait.
    fallback: Option<String>,
    /// The UDP probe interval.
    probe: Option<String>,
}

/// `[identity]`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    /// The PKCS #8 PEM of the key.
    key: String,
    /// The PEM of the chain, the node's certificate first.
    chain: String,
}

/// One `[[whitelist]]` group.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupEntry {
    /// The group's number.
    name: u8,
    /// Its depth.
    depth: u8,
    /// The PEM of its authority.
    authority: String,
}

/// `[blacklist]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BlacklistEntry {
    /// The blocked keys, in hexadecimal.
    #[serde(default)]
    keys: Vec<String>,
}

/// The error of an option at `path` whose value `value` is refused for `reason`.
fn invalid(path: &'static str, value: impl Into<String>, reason: &'static str) -> Error {
    Error::Invalid { path, value: value.into(), reason }
}

/// A duration written as a number and a unit — `500ms`, `10s`, `5m`, `1h` —, read at `path`.
fn duration(path: &'static str, text: &str) -> Result<Duration, Error> {
    let split = text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: u64 = number.parse().map_err(|_| invalid(path, text, "a duration is a number and a unit: ms, s, m or h"))?;
    match unit {
        "ms" => Ok(Duration::from_millis(number)),
        "s" => Ok(Duration::from_secs(number)),
        "m" => Ok(Duration::from_secs(number * 60)),
        "h" => Ok(Duration::from_secs(number * 3600)),
        _ => Err(invalid(path, text, "a duration is a number and a unit: ms, s, m or h")),
    }
}

/// The days from 1970-01-01 to the civil date `year-month-day` (H. Hinnant's algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The instant a TOML datetime names: a full date and time, in UTC or with an offset.
fn instant(datetime: &::toml::value::Datetime) -> Result<SystemTime, Error> {
    let refused = || invalid("endpoint.validity.fixed", datetime.to_string(), "a full date, time and offset, such as 2026-01-01T00:00:00Z");
    let (date, time, offset) = (datetime.date.ok_or_else(refused)?, datetime.time.ok_or_else(refused)?, datetime.offset.ok_or_else(refused)?);
    let offset_minutes = match offset {
        ::toml::value::Offset::Z => 0,
        ::toml::value::Offset::Custom { minutes } => i64::from(minutes),
    };
    let days = days_from_civil(i64::from(date.year), u32::from(date.month), u32::from(date.day));
    let seconds = days * 86_400 + i64::from(time.hour) * 3600 + i64::from(time.minute) * 60 + i64::from(time.second.unwrap_or(0)) - offset_minutes * 60;
    let seconds = u64::try_from(seconds).map_err(|_| refused())?;
    Ok(UNIX_EPOCH + Duration::from_secs(seconds) + Duration::from_nanos(u64::from(time.nanosecond.unwrap_or(0))))
}

/// The options of `[endpoint]`, each left out taking its default.
fn options(endpoint: Endpoint) -> Result<Options, Error> {
    let defaults = Options::default();
    let listen = match endpoint.listen {
        Some(text) => text.parse::<SocketAddr>().map_err(|_| invalid("endpoint.listen", text, "an IP address and a port, such as [::]:7523"))?,
        None => defaults.listen,
    };
    let validity = match endpoint.validity {
        None => defaults.validity,
        Some(Validity::Word(word)) if word == "host-clock" => ValidityCheck::HostClock,
        Some(Validity::Word(word)) => return Err(invalid("endpoint.validity", word, "\"host-clock\", or { fixed = <datetime> }")),
        Some(Validity::Fixed { fixed }) => ValidityCheck::Fixed(instant(&fixed)?),
    };
    let timing = endpoint.timing;
    let keep_alive = match timing.keep_alive.as_deref() {
        None | Some("adaptive") => KeepAlive::Adaptive,
        Some("off") => KeepAlive::Off,
        Some(text) => KeepAlive::Fixed(duration("endpoint.timing.keep-alive", text)?),
    };
    let timed = |path, text: Option<String>, default| text.map_or(Ok(default), |text| duration(path, &text));
    let options = Options {
        listen,
        alpn: endpoint.alpn.map_or(defaults.alpn, String::into_bytes),
        versions: endpoint.versions.unwrap_or(defaults.versions),
        group: endpoint.group.unwrap_or(defaults.group),
        validity,
        message: endpoint.limits.message.unwrap_or(defaults.message),
        connections: endpoint.limits.connections.unwrap_or(defaults.connections),
        streams: endpoint.limits.streams.unwrap_or(defaults.streams),
        datagrams: endpoint.limits.datagrams.unwrap_or(defaults.datagrams),
        window: Window {
            connection: endpoint.windows.connection.unwrap_or(defaults.window.connection),
            stream: endpoint.windows.stream.unwrap_or(defaults.window.stream),
        },
        opening: timed("endpoint.timing.opening", timing.opening, defaults.opening)?,
        idle: timed("endpoint.timing.idle", timing.idle, defaults.idle)?,
        keep_alive,
        fallback: timed("endpoint.timing.fallback", timing.fallback, defaults.fallback)?,
        probe: timed("endpoint.timing.probe", timing.probe, defaults.probe)?,
    };
    options.validate()?;
    Ok(options)
}

/// The key of 64 hexadecimal digits `text`, read at `[blacklist] keys`.
fn blocked_key(text: &str) -> Result<PublicKey, Error> {
    let refused = || invalid("blacklist.keys", text, "an Ed25519 public key is 64 hexadecimal digits");
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(refused());
    }
    let mut key = [0u8; 32];
    for (place, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * place..2 * place + 2], 16).map_err(|_| refused())?;
    }
    Ok(PublicKey::from_bytes(key))
}

/// The line of the byte at `offset` in `text`, counted from 1.
fn line_of(text: &str, offset: usize) -> usize {
    text.get(..offset).map_or(0, |before| before.matches('\n').count() + 1)
}

impl Config {
    /// The configuration of the TOML `text` (FR-004): parsed, validated whole, the key wiped as soon as
    /// it is read.
    pub fn from_toml(text: &str) -> Result<Config, Error> {
        let file: File = ::toml::from_str(text).map_err(|error| Error::Toml {
            path: String::new(),
            line: error.span().map_or(0, |span| line_of(text, span.start)),
            reason: error.message().to_string(),
        })?;
        let options = options(file.endpoint)?;
        let key_text = Zeroizing::new(file.identity.key);
        let key = IdentityKey::from_pkcs8_pem(&key_text).map_err(|_| invalid("identity.key", "(not shown)", "a PKCS #8 Ed25519 private key in PEM"))?;
        let chain = Certificate::from_pem(&file.identity.chain).map_err(|_| invalid("identity.chain", "(PEM)", "the node's certificate, then the authorities above it, in PEM"))?;
        let credentials = Credentials::new(chain, key).map_err(|_| invalid("identity", "(key and chain)", "the key must be the one the chain's first certificate certifies"))?;
        if file.whitelist.is_empty() {
            return Err(invalid("whitelist", "[]", "at least one group"));
        }
        let mut groups = Vec::with_capacity(file.whitelist.len());
        for entry in file.whitelist {
            let authority = Certificate::from_pem(&entry.authority)
                .ok()
                .and_then(|mut certificates| (certificates.len() == 1).then(|| certificates.remove(0)))
                .ok_or_else(|| invalid("whitelist.authority", "(PEM)", "one certificate in PEM"))?;
            groups.push(Group::new(authority, entry.depth, GroupName(entry.name)));
        }
        let blacklist = Blacklist::new(file.blacklist.keys.iter().map(|text| blocked_key(text)).collect::<Result<Vec<_>, _>>()?);
        let lists = Lists::new(Whitelist::new(groups), blacklist, options.validity);
        Ok(Config { options, credentials, lists })
    }
}
