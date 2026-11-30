//! # Kernel error-queue hints, isolated from QUIC and from the public transport API (spec 004, FR-023).

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use ::tokio::net::UdpSocket;
use ::tokio::sync::mpsc;

/// The maximum pending hints and remembered datagrams; neither grows with the network's input.
pub(super) const LIMIT: usize = 256;

/// An untrusted destination-unreachable hint about a datagram this endpoint sent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Unreachable {
    /// The original datagram's destination, never the router that reported the error.
    destination: SocketAddr,
}

impl Unreachable {
    /// The destination address and port; this hint proves nothing about its peer's life.
    pub fn destination(&self) -> SocketAddr {
        self.destination
    }
}

/// A recent datagram actually submitted to UDP, for checking the kernel's quoted payload.
struct Sent {
    /// The destination in canonical address form.
    destination: SocketAddr,
    /// The full payload, bounded by the carrier's packet ceiling.
    bytes: Vec<u8>,
}

/// Bounded hints and their provenance; a full event queue drops the incoming hint and counts it.
pub(super) struct Hints {
    /// The recent UDP sends, never TCP traffic.
    sent: Mutex<VecDeque<Sent>>,
    /// Taken on endpoint close so a waiting consumer finishes, even if connections retain a carrier.
    sender: Mutex<Option<mpsc::Sender<Unreachable>>>,
    /// The number of matching hints dropped because the consumer's queue was full.
    dropped: AtomicU64,
}

/// Canonicalize IPv4 mapped onto the endpoint's IPv6 socket before comparing destinations.
fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

impl Hints {
    /// An empty bounded queue, with its consumer handed to the endpoint.
    pub(super) fn new() -> (Self, mpsc::Receiver<Unreachable>) {
        let (sender, receiver) = mpsc::channel(LIMIT);
        let hints = Self {
            sent: Mutex::new(VecDeque::new()),
            sender: Mutex::new(Some(sender)),
            dropped: AtomicU64::new(0),
        };
        (hints, receiver)
    }

    /// Send under the provenance lock so an immediate local ICMP cannot outrun its record.
    pub(super) fn send(&self, socket: &UdpSocket, destination: SocketAddr, bytes: &[u8]) -> io::Result<usize> {
        let mut sent = self.sent.lock().unwrap_or_else(PoisonError::into_inner);
        let count = socket.try_send_to(bytes, destination)?;
        if bytes.len() <= 1472 {
            if sent.len() == LIMIT {
                sent.pop_front();
            }
            sent.push_back(Sent { destination: canonical(destination), bytes: bytes.to_vec() });
        }
        Ok(count)
    }

    /// A quote must match a retained send and its payload; empty or unrelated quotes fail closed.
    fn take(&self, destination: SocketAddr, quoted: &[u8]) -> bool {
        if quoted.is_empty() {
            return false;
        }
        let mut sent = self.sent.lock().unwrap_or_else(PoisonError::into_inner);
        let matching = sent.iter().position(|held| held.destination == destination && held.bytes.starts_with(quoted));
        match matching {
            Some(index) => {
                sent.remove(index);
                true
            }
            None => false,
        }
    }

    /// Publish only verified provenance; no error here changes QUIC, a path or a deadline.
    pub(super) fn received(&self, destination: SocketAddr, quoted: &[u8]) {
        let destination = canonical(destination);
        if !self.take(destination, quoted) {
            return;
        }
        let sender = self.sender.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(sender) = sender.as_ref() {
            if matches!(sender.try_send(Unreachable { destination }), Err(mpsc::error::TrySendError::Full(_))) {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Stop the stream, independently of QUIC's retained carrier handles.
    pub(super) fn close(&self) {
        self.sender.lock().unwrap_or_else(PoisonError::into_inner).take();
    }

    /// The overflow count is observable without exposing the error or any transport type.
    pub(super) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// The processed count for deterministic queue tests that deliberately leave the consumer idle.
    #[cfg(test)]
    pub(super) fn processed(&self) -> usize {
        let sender = self.sender.lock().unwrap_or_else(PoisonError::into_inner);
        sender.as_ref().map_or(0, |sender| LIMIT - sender.capacity()) + self.dropped() as usize
    }
}

/// Enable the family-specific Linux error queue before any datagram leaves the bound socket.
pub(super) fn enable(socket: &impl AsRawFd, ipv6: bool) -> io::Result<()> {
    let enabled: libc::c_int = 1;
    let mut options = vec![(libc::SOL_IP, libc::IP_RECVERR)];
    if ipv6 {
        options.push((libc::SOL_IPV6, libc::IPV6_RECVERR));
    }
    for (level, option) in options {
        // SAFETY: socket owns this live descriptor; enabled is a correctly sized, initialized int.
        let result = unsafe {
            libc::setsockopt(socket.as_raw_fd(), level, option, std::ptr::from_ref(&enabled).cast(), std::mem::size_of_val(&enabled) as libc::socklen_t)
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Decode the original destination from an initialized sockaddr returned by recvmsg.
fn destination(storage: &libc::sockaddr_storage, length: libc::socklen_t) -> Option<SocketAddr> {
    match libc::c_int::from(storage.ss_family) {
        libc::AF_INET if length as usize >= std::mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: family and length identify an initialized sockaddr_in; read_unaligned accepts
            // storage's alignment without creating a possibly misaligned reference.
            let address = unsafe { std::ptr::from_ref(storage).cast::<libc::sockaddr_in>().read_unaligned() };
            Some(SocketAddr::new(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()).into(), u16::from_be(address.sin_port)))
        }
        libc::AF_INET6 if length as usize >= std::mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: the same family/length check for sockaddr_in6, copied without a reference.
            let address = unsafe { std::ptr::from_ref(storage).cast::<libc::sockaddr_in6>().read_unaligned() };
            Some(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(address.sin6_addr.s6_addr), u16::from_be(address.sin6_port), address.sin6_flowinfo, address.sin6_scope_id)))
        }
        _ => None,
    }
}

/// ICMPv4 code 4 of destination unreachable: fragmentation needed and the don't-fragment bit set.
/// A router on a working path sends it to the sender of a datagram too large for the next hop, as
/// QUIC's path MTU discovery provokes on purpose (RFC 1191, RFC 9000 §14.3); it is no sign the
/// destination is unreachable.
const FRAGMENTATION_NEEDED: u8 = 4;

/// Whether an error-queue entry is a destination unreachable for a datagram this socket sent:
/// ICMPv4 type 3 with any code but fragmentation needed, for a quoted IPv4 datagram; ICMPv6 type 1
/// with any code, for a quoted IPv6 one (FR-023). Every other error — the local ones, the
/// other ICMP types, a packet too big — is no hint.
pub(super) fn unreachable(quoted_v4: bool, origin: u8, kind: u8, code: u8) -> bool {
    if quoted_v4 {
        origin == libc::SO_EE_ORIGIN_ICMP && kind == 3 && code != FRAGMENTATION_NEEDED
    } else {
        origin == libc::SO_EE_ORIGIN_ICMP6 && kind == 1
    }
}

/// Drain one error only after error readiness; unrelated errors never become a peer failure.
pub(super) fn receive(socket: &UdpSocket, hints: &Hints) -> io::Result<()> {
    let mut bytes = [0u8; 1472];
    let mut control = [0usize; 64];
    // SAFETY: these plain C structs permit an all-zero value; recvmsg initializes the output fields.
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
    // SAFETY: every pointer and capacity in the header below refers to its live local output buffer.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = std::ptr::from_mut(&mut address).cast();
    message.msg_namelen = std::mem::size_of_val(&address) as libc::socklen_t;
    message.msg_iov = std::ptr::from_mut(&mut iov);
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = std::mem::size_of_val(&control) as _;
    // SAFETY: the descriptor remains owned by socket; all output buffers outlive this syscall.
    let count = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    if message.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
        return Ok(());
    }
    let Some(destination) = destination(&address, message.msg_namelen) else {
        return Ok(());
    };
    // SAFETY: recvmsg returned this bounded, aligned control buffer; CMSG_NXTHDR checks its bounds.
    let mut header = unsafe { libc::CMSG_FIRSTHDR(&message) };
    while !header.is_null() {
        // SAFETY: header points inside the initialized control buffer, as checked by CMSG helpers.
        let item = unsafe { &*header };
        let ipv4 = item.cmsg_level == libc::SOL_IP && item.cmsg_type == libc::IP_RECVERR;
        let ipv6 = item.cmsg_level == libc::SOL_IPV6 && item.cmsg_type == libc::IPV6_RECVERR;
        let enough = item.cmsg_len as usize >= std::mem::size_of::<libc::cmsghdr>() + std::mem::size_of::<libc::sock_extended_err>();
        if (ipv4 || ipv6) && enough {
            // SAFETY: the ancillary length includes sock_extended_err; it is copied unaligned.
            let error = unsafe { libc::CMSG_DATA(header).cast::<libc::sock_extended_err>().read_unaligned() };
            // A dual-stack socket reports IPv4 ICMP under IPV6_RECVERR too: the ancillary level
            // names the socket family, while origin and type identify the quoted IP packet.
            let quoted_v4 = destination.ip().to_canonical().is_ipv4();
            if unreachable(quoted_v4, error.ee_origin, error.ee_type, error.ee_code) {
                if let Some(quoted) = bytes.get(..count as usize) {
                    hints.received(destination, quoted);
                }
                break;
            }
        }
        // SAFETY: message and header still describe the same bounded initialized control buffer.
        header = unsafe { libc::CMSG_NXTHDR(&message, header) };
    }
    Ok(())
}
