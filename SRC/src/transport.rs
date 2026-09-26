// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Transport — the ONLY place Dante control bytes meet a socket.
//!
//! Owns: sending a [`Request`](crate::protocol::Request) to a device and
//! waiting for the reply whose transaction id matches; the multicast
//! listeners (heartbeat, conmon notifications, metering). The controller is
//! written against the [`Transport`] trait so a test drives it with
//! [`MockTransport`] or the virtual device in `sim`, never a real network.

use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// No reply inside the timeout, after every retry.
    Timeout,
    /// The OS said no — bind, send or receive failed.
    Io(String),
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportError::Timeout => write!(f, "no reply (timeout)"),
            TransportError::Io(e) => write!(f, "i/o: {e}"),
        }
    }
}

impl std::error::Error for TransportError {}

/// Request/response over UDP. Implementations must be safe to share between
/// the controller's worker threads.
pub trait Transport: Send + Sync {
    /// Send `packet` to `addr:port` and return the first reply that carries
    /// `transaction_id` (bytes 4..6 of ARC/CMC packets), or an error.
    fn request(
        &self,
        addr: IpAddr,
        port: u16,
        transaction_id: u16,
        packet: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError>;

    /// Fire and forget.
    fn send(&self, addr: IpAddr, port: u16, packet: &[u8]) -> Result<(), TransportError>;
}

// ════════════════════════════════════════════════════════════════════════════
// Implementations. Reference (public domain, Unlicense): chris-ritsen/
// network-audio-controller `packages/netaudio-core/src/client.rs`
// (`request_to` / `wait_for_response`) and `netif.rs` (source-address and
// host-MAC lookup). Ported, then reshaped for a shared, multi-threaded
// controller.
// ════════════════════════════════════════════════════════════════════════════

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

/// The largest datagram UDP can carry. Dante replies are far smaller, but a
/// short buffer silently truncates, and a truncated page parses as garbage.
const MAX_DATAGRAM: usize = 65_536;

/// A reply must at least reach the transaction id (bytes 4..6) to be matched.
const MIN_MATCHABLE: usize = 6;

/// Pull the transaction id out of an ARC/CMC packet, if it is long enough.
fn transaction_id_of(packet: &[u8]) -> Option<u16> {
    packet.get(4..6).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

/// Pull the opcode out of an ARC/CMC packet (bytes 6..8), if present.
fn opcode_of(packet: &[u8]) -> Option<u16> {
    packet.get(6..8).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

fn io_err(e: io::Error) -> TransportError {
    TransportError::Io(e.to_string())
}

// ── UdpTransport ───────────────────────────────────────────────────────────

/// The real transport: plain blocking UDP.
///
/// # One socket per request — why not a shared socket and a dispatcher
///
/// Each [`request`](Transport::request) binds its OWN ephemeral socket, sends,
/// waits, and drops it. The kernel then does the demultiplexing a dispatcher
/// thread would do: a reply can only arrive on the socket whose port the
/// request came from, so two threads interrogating two devices (or one device
/// on two ports) can never steal each other's replies, and there is no shared
/// state, lock or background thread to get wrong. The cost — one `bind` per
/// request — is nothing next to a network round trip.
///
/// Dante devices answer to the source address:port of the request (from the
/// port they were addressed on for ARC 4440 / CMC 8800 / settings 8700), so a
/// private ephemeral port is enough to receive them. We filter on the reply's
/// source IP and transaction id, but NOT on its source port: the reference
/// client does the same, and a reply from an unexpected port on the right
/// device with the right id is still the answer.
///
/// Anything else that lands on the socket — a late reply to a previous
/// attempt carrying an old id, a datagram from another host — is dropped and
/// the wait continues until the deadline.
///
/// # Timeout and retries
///
/// `timeout` passed to `request` is PER ATTEMPT. A request is sent at most
/// `1 + retries` times, so the worst case is `timeout × (1 + retries)`. The
/// retry is a resend of the same bytes with the same transaction id — Dante
/// requests are idempotent reads or absolute writes, so a duplicate is safe,
/// and a late reply to attempt 1 is accepted during attempt 2.
#[derive(Debug, Clone)]
pub struct UdpTransport {
    retries: u32,
}

impl UdpTransport {
    /// Default: 2 retries (3 attempts) — what the reference client settles on
    /// for a device on a busy switch.
    pub const DEFAULT_RETRIES: u32 = 2;

    /// Build a transport. Probes that the OS will give us a UDP socket at all,
    /// so a sandbox without networking fails here, loudly, and not on the
    /// first device.
    pub fn new() -> io::Result<Self> {
        UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        Ok(UdpTransport { retries: Self::DEFAULT_RETRIES })
    }

    /// Change the number of RESENDS after the first attempt (0 = send once).
    pub fn with_retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }

    pub fn retries(&self) -> u32 {
        self.retries
    }

    /// An ephemeral socket of the right family for `addr`.
    fn socket_for(addr: IpAddr) -> io::Result<UdpSocket> {
        match addr {
            IpAddr::V4(_) => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)),
            IpAddr::V6(_) => UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)),
        }
    }

    /// Wait until `deadline` for a datagram from `from` carrying `txn`.
    /// `Ok(None)` = deadline passed.
    fn wait_for(
        socket: &UdpSocket,
        from: IpAddr,
        txn: u16,
        deadline: Instant,
        buf: &mut [u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            socket.set_read_timeout(Some(deadline - now)).map_err(io_err)?;
            let (len, source) = match socket.recv_from(buf) {
                Ok(r) => r,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    return Ok(None);
                }
                // An ICMP port-unreachable from an earlier send surfaces here
                // on Linux. The device may still answer the resend, so it is
                // treated like silence rather than a hard failure.
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
                Err(e) => return Err(io_err(e)),
            };
            if !same_host(source.ip(), from) {
                continue; // someone else's datagram
            }
            let reply = &buf[..len];
            if len >= MIN_MATCHABLE && transaction_id_of(reply) == Some(txn) {
                return Ok(Some(reply.to_vec()));
            }
            // a stray or a late reply to an older transaction — keep waiting
        }
    }
}

/// Source-IP equality that survives IPv4-mapped IPv6 (`::ffff:a.b.c.d`).
fn same_host(a: IpAddr, b: IpAddr) -> bool {
    a.to_canonical() == b.to_canonical()
}

impl Transport for UdpTransport {
    fn request(
        &self,
        addr: IpAddr,
        port: u16,
        transaction_id: u16,
        packet: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        let socket = Self::socket_for(addr).map_err(io_err)?;
        let target = SocketAddr::new(addr, port);
        let mut buf = vec![0u8; MAX_DATAGRAM];
        for _ in 0..=self.retries {
            socket.send_to(packet, target).map_err(io_err)?;
            let deadline = Instant::now() + timeout;
            if let Some(reply) = Self::wait_for(&socket, addr, transaction_id, deadline, &mut buf)? {
                return Ok(reply);
            }
        }
        Err(TransportError::Timeout)
    }

    fn send(&self, addr: IpAddr, port: u16, packet: &[u8]) -> Result<(), TransportError> {
        let socket = Self::socket_for(addr).map_err(io_err)?;
        socket.send_to(packet, SocketAddr::new(addr, port)).map_err(io_err)?;
        Ok(())
    }
}

// ── MockTransport ──────────────────────────────────────────────────────────

type Responder = Arc<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

/// A scripted transport for tests: no sockets at all.
///
/// Script it with [`on`](MockTransport::on) — keyed by (port, opcode), the
/// opcode read from bytes 6..8 of the request — and read back everything the
/// code under test transmitted with [`sent`](MockTransport::sent). A request
/// with no script, or whose script returns `None`, times out — which is how a
/// test plays a silent or unplugged device.
///
/// Scripts are added through `&self`, so a mock already wrapped in the
/// `Arc<dyn Transport>` the controller holds can still be re-scripted mid-test.
#[derive(Default)]
pub struct MockTransport {
    scripts: Mutex<HashMap<(u16, u16), Responder>>,
    sent: Mutex<Vec<(IpAddr, u16, Vec<u8>)>>,
}

impl MockTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Answer requests to `port` with `opcode` by calling `reply(request)`.
    /// A later `on` for the same key replaces the earlier one.
    pub fn on(
        &self,
        port: u16,
        opcode: u16,
        reply: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> &Self {
        if let Ok(mut s) = self.scripts.lock() {
            s.insert((port, opcode), Arc::new(reply));
        }
        self
    }

    /// Remove the script for (port, opcode) — the device goes quiet.
    pub fn forget(&self, port: u16, opcode: u16) {
        if let Ok(mut s) = self.scripts.lock() {
            s.remove(&(port, opcode));
        }
    }

    /// Every datagram handed to `request` or `send`, in order.
    pub fn sent(&self) -> Vec<(IpAddr, u16, Vec<u8>)> {
        self.sent.lock().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn clear_sent(&self) {
        if let Ok(mut s) = self.sent.lock() {
            s.clear();
        }
    }

    fn record(&self, addr: IpAddr, port: u16, packet: &[u8]) {
        if let Ok(mut s) = self.sent.lock() {
            s.push((addr, port, packet.to_vec()));
        }
    }
}

impl Transport for MockTransport {
    fn request(
        &self,
        addr: IpAddr,
        port: u16,
        transaction_id: u16,
        packet: &[u8],
        _timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        self.record(addr, port, packet);
        let Some(opcode) = opcode_of(packet) else {
            return Err(TransportError::Timeout);
        };
        // Clone the responder out so the script runs without the lock held —
        // a script may itself call `on`/`sent`.
        let responder = self
            .scripts
            .lock()
            .ok()
            .and_then(|s| s.get(&(port, opcode)).cloned());
        let reply = responder.and_then(|r| r(packet)).ok_or(TransportError::Timeout)?;
        // Hold the mock to the same rule as the wire: a reply carrying the
        // wrong id is not an answer.
        if transaction_id_of(&reply) != Some(transaction_id) {
            return Err(TransportError::Timeout);
        }
        Ok(reply)
    }

    fn send(&self, addr: IpAddr, port: u16, packet: &[u8]) -> Result<(), TransportError> {
        self.record(addr, port, packet);
        Ok(())
    }
}

// ── MulticastListener ──────────────────────────────────────────────────────

/// How often the listener thread wakes to check whether it has been stopped.
const LISTENER_POLL: Duration = Duration::from_millis(200);

/// Passive multicast receiver — heartbeats (224.0.0.233:8708), conmon
/// notifications (224.0.0.231:8702), multicast metering (8752).
///
/// Bound with SO_REUSEADDR + SO_REUSEPORT, the house precedent from the
/// engine's `sap.rs` / `ptp.rs`, so it coexists with the discovery engine's
/// own sniffers on the same ports: for multicast, every bound socket gets its
/// own copy of each datagram.
pub struct MulticastListener;

impl MulticastListener {
    /// Bind `0.0.0.0:port`, join `group` on `iface` (or on every local IPv4
    /// interface when `None`), and call `on_packet(source, bytes)` from a
    /// background thread until [`ListenerHandle::stop`].
    ///
    /// Joining fails soft per interface (one down interface must not stop the
    /// others); it is an error only if the group could be joined nowhere.
    pub fn spawn(
        group: [u8; 4],
        port: u16,
        iface: Option<Ipv4Addr>,
        on_packet: impl Fn(IpAddr, &[u8]) + Send + 'static,
    ) -> io::Result<ListenerHandle> {
        let group = Ipv4Addr::from(group);
        let socket = bind_reusable_v4(port)?;
        socket.set_read_timeout(Some(LISTENER_POLL))?;
        let ifaces: Vec<Ipv4Addr> = match iface {
            Some(ip) => vec![ip],
            None => {
                let mut all = local_ipv4_addrs();
                // UNSPECIFIED lets the kernel pick one too — covers a host
                // whose addresses we could not enumerate.
                all.push(Ipv4Addr::UNSPECIFIED);
                all
            }
        };
        let mut joined = 0usize;
        let mut last_err = None;
        for ip in &ifaces {
            match socket.join_multicast_v4(&group, ip) {
                Ok(()) => joined += 1,
                // EADDRINUSE = already joined via another address on the same
                // interface; that is success for our purposes.
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => joined += 1,
                Err(e) => last_err = Some(e),
            }
        }
        if joined == 0 {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::other("no interface to join the group on")
            }));
        }
        let local_port = socket.local_addr()?.port();

        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name(format!("dante-mcast:{group}:{port}"))
            .spawn(move || {
                let mut buf = vec![0u8; MAX_DATAGRAM];
                while !flag.load(Ordering::Relaxed) {
                    match socket.recv_from(&mut buf) {
                        Ok((len, src)) => {
                            if flag.load(Ordering::Relaxed) {
                                break;
                            }
                            // A panicking callback must not kill the listener.
                            let data = &buf[..len];
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                on_packet(src.ip(), data)
                            }));
                        }
                        Err(e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                || e.kind() == io::ErrorKind::TimedOut
                                || e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => std::thread::sleep(LISTENER_POLL),
                    }
                }
            })?;
        Ok(ListenerHandle {
            stop,
            thread: Mutex::new(Some(thread)),
            port: local_port,
        })
    }
}

/// `0.0.0.0:port` with SO_REUSEADDR (+ SO_REUSEPORT on unix).
fn bind_reusable_v4(port: u16) -> io::Result<UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    Ok(socket.into())
}

/// A running [`MulticastListener`]. `stop` (or drop) ends the thread within
/// one poll interval (~200 ms) and leaves the group with the socket.
pub struct ListenerHandle {
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
    port: u16,
}

impl ListenerHandle {
    /// Stop and join the listener thread. Idempotent; safe from any thread
    /// except the listener's own callback (which would wait on itself — so
    /// from there it only raises the flag).
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        let handle = self.thread.lock().ok().and_then(|mut t| t.take());
        if let Some(h) = handle
            && h.thread().id() != std::thread::current().id()
        {
            let _ = h.join();
        }
    }

    /// The UDP port actually bound (useful when spawned with port 0).
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn is_running(&self) -> bool {
        self.thread
            .lock()
            .map(|t| t.as_ref().is_some_and(|h| !h.is_finished()))
            .unwrap_or(false)
    }
}

impl Drop for ListenerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

// ── Local addressing ───────────────────────────────────────────────────────

/// The local IPv4 the kernel would use to reach `dest` — found by
/// `connect()`ing a UDP socket (no packet is sent) and reading its local
/// address. For an IPv6 `dest` the answer is `None`; for an IPv4-mapped v6
/// address the embedded v4 is used.
pub fn local_ipv4_for(dest: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V4(v4) = dest.to_canonical() else {
        return None;
    };
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // Port 9 (discard) — connect() on UDP only consults the routing table.
    socket.connect((v4, 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(a) if !a.is_unspecified() => Some(a),
        _ => None,
    }
}

/// The MAC of the interface that carries traffic to `dest` — what Dante
/// conmon/metering packets must carry as the controller's identity.
///
/// Linux only, and without `unsafe` or shelling out: the egress interface is
/// the longest-prefix, lowest-metric match in `/proc/net/route` (IPv4) or
/// `/proc/net/ipv6_route` (IPv6) — the same main-table lookup the kernel
/// makes, and the kernel picks its source address on that same interface, so
/// it is the interface owning [`local_ipv4_for`]'s answer. The MAC is then
/// `/sys/class/net/<if>/address`. Loopback (all-zero MAC) and policy-routed
/// setups outside the main table give `None`.
pub fn local_mac_for(dest: IpAddr) -> Option<[u8; 6]> {
    let iface = match dest.to_canonical() {
        IpAddr::V4(v4) => {
            let table = std::fs::read_to_string("/proc/net/route").ok()?;
            route_iface_v4(&table, v4)?
        }
        IpAddr::V6(v6) => {
            let table = std::fs::read_to_string("/proc/net/ipv6_route").ok()?;
            route_iface_v6(&table, v6)?
        }
    };
    mac_of_iface(&iface)
}

/// `/sys/class/net/<iface>/address` → bytes; `None` for all-zero (loopback,
/// tunnels) or anything unreadable. The name is refused if it could escape
/// the directory.
pub fn mac_of_iface(iface: &str) -> Option<[u8; 6]> {
    if iface.is_empty() || iface.contains('/') || iface.contains("..") {
        return None;
    }
    let text = std::fs::read_to_string(format!("/sys/class/net/{iface}/address")).ok()?;
    parse_mac(&text).filter(|m| m.iter().any(|b| *b != 0))
}

/// "aa:bb:cc:dd:ee:ff" → bytes.
fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = text.trim().split(':');
    for slot in &mut mac {
        *slot = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(mac)
}

/// Longest-prefix match over `/proc/net/route` text. Addresses and masks are
/// hex in host byte order (little-endian on every Linux target we build for),
/// so they are read as u32 and converted with `from_le` — i.e. the file's
/// bytes are the address in network order.
fn route_iface_v4(table: &str, dest: Ipv4Addr) -> Option<String> {
    const RTF_UP: u32 = 0x0001;
    let d = u32::from(dest);
    let mut best: Option<(u32, u32, String)> = None; // (prefix len, metric, iface)
    for line in table.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        let (Ok(net), Ok(flags), Ok(metric), Ok(mask)) = (
            u32::from_str_radix(f[1], 16),
            u32::from_str_radix(f[3], 16),
            f[6].parse::<u32>(),
            u32::from_str_radix(f[7], 16),
        ) else {
            continue;
        };
        if flags & RTF_UP == 0 {
            continue;
        }
        let net = u32::from_be_bytes(net.to_le_bytes());
        let mask = u32::from_be_bytes(mask.to_le_bytes());
        if d & mask != net & mask {
            continue;
        }
        let len = mask.count_ones();
        let better = match &best {
            None => true,
            Some((bl, bm, _)) => len > *bl || (len == *bl && metric < *bm),
        };
        if better {
            best = Some((len, metric, f[0].to_string()));
        }
    }
    best.map(|(_, _, i)| i)
}

/// Longest-prefix match over `/proc/net/ipv6_route` text (32-hex address,
/// hex prefix length, …, metric at field 5, iface last). Loopback and
/// reject routes (iface `lo`) are left in — `mac_of_iface` refuses `lo`'s
/// all-zero MAC anyway.
fn route_iface_v6(table: &str, dest: Ipv6Addr) -> Option<String> {
    let d = u128::from(dest);
    let mut best: Option<(u32, u32, String)> = None;
    for line in table.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let (Ok(net), Ok(len), Ok(metric)) = (
            u128::from_str_radix(f[0], 16),
            u32::from_str_radix(f[1], 16),
            u32::from_str_radix(f[5], 16),
        ) else {
            continue;
        };
        if len > 128 {
            continue;
        }
        let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
        if d & mask != net & mask {
            continue;
        }
        let better = match &best {
            None => true,
            Some((bl, bm, _)) => len > *bl || (len == *bl && metric < *bm),
        };
        if better {
            best = Some((len, metric, f[9].to_string()));
        }
    }
    best.map(|(_, _, i)| i)
}

/// Every local, non-loopback IPv4 address, from `/proc/net/fib_trie` (the
/// `/32 host LOCAL` leaves). Used to join a multicast group on every
/// interface. Empty off Linux or when /proc is not mounted.
pub fn local_ipv4_addrs() -> Vec<Ipv4Addr> {
    std::fs::read_to_string("/proc/net/fib_trie")
        .map(|t| parse_fib_trie_locals(&t))
        .unwrap_or_default()
}

fn parse_fib_trie_locals(text: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut last: Option<Ipv4Addr> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("|--") {
            last = rest.trim().parse().ok();
        } else if t.starts_with("/32")
            && t.contains("host LOCAL")
            && let Some(ip) = last.take()
            && !ip.is_loopback()
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;

    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// A 10-byte ARC-shaped packet: protocol, length, txn, opcode, result.
    fn packet(txn: u16, opcode: u16) -> Vec<u8> {
        let mut p = vec![0x27, 0xFF, 0x00, 0x0A];
        p.extend_from_slice(&txn.to_be_bytes());
        p.extend_from_slice(&opcode.to_be_bytes());
        p.extend_from_slice(&[0x00, 0x00]);
        p
    }

    /// What the loopback "device" does with each request it receives.
    #[derive(Clone, Copy)]
    enum Behaviour {
        /// Echo with result=success.
        Echo,
        /// Send two strays (wrong txn; then garbage too short) before the answer.
        StraysFirst,
        /// Swallow the first request, answer the resend.
        DropFirst,
        /// Never answer.
        Silent,
        /// Wait `ms` then echo — used to interleave concurrent requests.
        Delay(u64),
    }

    /// A UDP "device" on 127.0.0.1:ephemeral. Returns its port and a channel of
    /// every request it saw.
    fn device(behaviour: Behaviour) -> (u16, mpsc::Receiver<Vec<u8>>) {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind device");
        let port = sock.local_addr().expect("addr").port();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let mut seen = 0u32;
            sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                seen += 1;
                let req = buf[..n].to_vec();
                if tx.send(req.clone()).is_err() {
                    return;
                }
                let mut reply = req.clone();
                if reply.len() >= 10 {
                    reply[8..10].copy_from_slice(&1u16.to_be_bytes());
                }
                match behaviour {
                    Behaviour::Echo => {}
                    Behaviour::StraysFirst => {
                        let mut stray = reply.clone();
                        stray[4] ^= 0xFF;
                        sock.send_to(&stray, from).ok();
                        sock.send_to(&[1, 2, 3], from).ok();
                    }
                    Behaviour::DropFirst if seen == 1 => continue,
                    Behaviour::DropFirst => {}
                    Behaviour::Silent => continue,
                    Behaviour::Delay(ms) => {
                        let s = sock.try_clone().expect("clone");
                        thread::spawn(move || {
                            thread::sleep(Duration::from_millis(ms));
                            s.send_to(&reply, from).ok();
                        });
                        continue;
                    }
                }
                sock.send_to(&reply, from).ok();
            }
        });
        (port, rx)
    }

    #[test]
    fn request_returns_the_matching_reply() {
        let (port, seen) = device(Behaviour::Echo);
        let t = UdpTransport::new().expect("transport");
        let reply = t
            .request(LO, port, 0x1234, &packet(0x1234, 0x1000), Duration::from_millis(500))
            .expect("reply");
        assert_eq!(&reply[4..6], &[0x12, 0x34]);
        assert_eq!(&reply[8..10], &[0x00, 0x01]);
        assert_eq!(seen.recv().expect("seen"), packet(0x1234, 0x1000));
    }

    #[test]
    fn strays_and_short_datagrams_are_ignored() {
        let (port, _seen) = device(Behaviour::StraysFirst);
        let t = UdpTransport::new().expect("transport");
        let reply = t
            .request(LO, port, 7, &packet(7, 0x2000), Duration::from_millis(500))
            .expect("reply after strays");
        assert_eq!(transaction_id_of(&reply), Some(7));
    }

    #[test]
    fn silent_device_times_out_after_every_retry() {
        let (port, seen) = device(Behaviour::Silent);
        let t = UdpTransport::new().expect("transport").with_retries(2);
        let started = Instant::now();
        let err = t.request(LO, port, 9, &packet(9, 0x1000), Duration::from_millis(80));
        assert_eq!(err, Err(TransportError::Timeout));
        assert!(started.elapsed() >= Duration::from_millis(240));
        let sends = seen.try_iter().count()
            + seen.recv_timeout(Duration::from_millis(100)).iter().count();
        assert_eq!(sends, 3, "1 attempt + 2 retries");
    }

    #[test]
    fn a_retry_recovers_a_dropped_request() {
        let (port, seen) = device(Behaviour::DropFirst);
        let t = UdpTransport::new().expect("transport").with_retries(1);
        let reply = t
            .request(LO, port, 3, &packet(3, 0x1000), Duration::from_millis(150))
            .expect("second attempt answered");
        assert_eq!(transaction_id_of(&reply), Some(3));
        assert_eq!(seen.try_iter().count(), 2);
    }

    #[test]
    fn nothing_listening_is_a_timeout_not_an_error() {
        // Grab a port, then free it: ICMP port-unreachable comes back on lo.
        let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|s| s.local_addr())
            .expect("probe")
            .port();
        let t = UdpTransport::new().expect("transport").with_retries(1);
        let err = t.request(LO, port, 1, &packet(1, 1), Duration::from_millis(50));
        assert_eq!(err, Err(TransportError::Timeout));
    }

    #[test]
    fn concurrent_requests_each_get_their_own_reply() {
        // Replies are delayed inversely to arrival so they come back out of
        // order; each thread must still receive exactly its own transaction.
        let (port, _seen) = device(Behaviour::Delay(60));
        let t = Arc::new(UdpTransport::new().expect("transport"));
        let handles: Vec<_> = (0..16u16)
            .map(|i| {
                let t = Arc::clone(&t);
                thread::spawn(move || {
                    let txn = 0x4000 + i;
                    let r = t.request(LO, port, txn, &packet(txn, 0x1000 + i), Duration::from_secs(2));
                    (txn, i, r)
                })
            })
            .collect();
        for h in handles {
            let (txn, i, r) = h.join().expect("thread");
            let reply = r.expect("reply");
            assert_eq!(transaction_id_of(&reply), Some(txn));
            assert_eq!(opcode_of(&reply), Some(0x1000 + i));
        }
    }

    #[test]
    fn same_txn_to_two_devices_does_not_cross() {
        let (a, _seen_a) = device(Behaviour::Delay(40));
        let (b, _seen_b) = device(Behaviour::Echo);
        let t = Arc::new(UdpTransport::new().expect("transport"));
        let t2 = Arc::clone(&t);
        let ha = thread::spawn(move || t2.request(LO, a, 5, &packet(5, 0xAAAA), Duration::from_secs(1)));
        let rb = t.request(LO, b, 5, &packet(5, 0xBBBB), Duration::from_secs(1)).expect("b");
        let ra = ha.join().expect("join").expect("a");
        assert_eq!(opcode_of(&ra), Some(0xAAAA));
        assert_eq!(opcode_of(&rb), Some(0xBBBB));
    }

    #[test]
    fn send_is_fire_and_forget() {
        let (port, seen) = device(Behaviour::Silent);
        let t = UdpTransport::new().expect("transport");
        t.send(LO, port, &packet(1, 2)).expect("send");
        assert_eq!(seen.recv_timeout(Duration::from_secs(1)).expect("seen"), packet(1, 2));
    }

    #[test]
    fn ipv6_loopback_works_when_available() {
        let Ok(sock) = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)) else {
            return; // host without IPv6 — nothing to prove
        };
        let port = sock.local_addr().expect("addr").port();
        thread::spawn(move || {
            let mut buf = [0u8; 64];
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                sock.send_to(&buf[..n], from).ok();
            }
        });
        let t = UdpTransport::new().expect("transport");
        let r = t.request(IpAddr::V6(Ipv6Addr::LOCALHOST), port, 42, &packet(42, 1), Duration::from_millis(500));
        assert_eq!(r.map(|p| transaction_id_of(&p)), Ok(Some(42)));
    }

    // ── MockTransport ──

    #[test]
    fn mock_answers_by_port_and_opcode_and_records() {
        let m = MockTransport::new();
        m.on(4440, 0x1000, |req| {
            let mut r = req.to_vec();
            r[9] = 1;
            Some(r)
        })
        .on(8800, 0x1000, |_| None);
        let ok = m.request(LO, 4440, 11, &packet(11, 0x1000), Duration::ZERO).expect("scripted");
        assert_eq!(ok[9], 1);
        // Same opcode, other port: scripted to stay silent.
        assert_eq!(m.request(LO, 8800, 12, &packet(12, 0x1000), Duration::ZERO), Err(TransportError::Timeout));
        // Unscripted opcode.
        assert_eq!(m.request(LO, 4440, 13, &packet(13, 0x2000), Duration::ZERO), Err(TransportError::Timeout));
        // Too short to carry an opcode.
        assert_eq!(m.request(LO, 4440, 14, &[0, 1, 2], Duration::ZERO), Err(TransportError::Timeout));
        m.send(LO, 8700, &[9, 9]).expect("send");
        let sent = m.sent();
        assert_eq!(sent.len(), 5);
        assert_eq!(sent[0], (LO, 4440, packet(11, 0x1000)));
        assert_eq!(sent[4], (LO, 8700, vec![9, 9]));
        m.clear_sent();
        assert!(m.sent().is_empty());
    }

    #[test]
    fn mock_rejects_a_reply_with_the_wrong_txn_and_can_be_rescripted() {
        let m = Arc::new(MockTransport::new());
        m.on(4440, 1, |_| Some(packet(999, 1)));
        assert_eq!(m.request(LO, 4440, 1, &packet(1, 1), Duration::ZERO), Err(TransportError::Timeout));
        // Rescript through the Arc the controller would hold.
        let as_dyn: Arc<dyn Transport> = m.clone();
        m.on(4440, 1, |req| Some(req.to_vec()));
        assert!(as_dyn.request(LO, 4440, 1, &packet(1, 1), Duration::ZERO).is_ok());
        m.forget(4440, 1);
        assert!(as_dyn.request(LO, 4440, 1, &packet(1, 1), Duration::ZERO).is_err());
    }

    // ── MulticastListener ──

    #[test]
    fn listener_binds_reusably_and_stops_promptly() {
        // Two listeners on the same port must coexist (engine sniffers do too).
        let a = MulticastListener::spawn([239, 255, 77, 1], 0, Some(Ipv4Addr::LOCALHOST), |_, _| {});
        let a = match a {
            Ok(h) => h,
            // A sandbox may refuse the join on lo; the socket part is still
            // proven by `bind_reusable_twice` below.
            Err(_) => return,
        };
        let b = MulticastListener::spawn([239, 255, 77, 1], a.port(), Some(Ipv4Addr::LOCALHOST), |_, _| {})
            .expect("second listener on the same port");
        assert!(a.is_running() && b.is_running());
        let started = Instant::now();
        a.stop();
        a.stop(); // idempotent
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(!a.is_running());
        drop(b); // Drop stops too
    }

    #[test]
    fn bind_reusable_twice() {
        let a = bind_reusable_v4(0).expect("first");
        let port = a.local_addr().expect("addr").port();
        let _b = bind_reusable_v4(port).expect("SO_REUSEPORT lets a second socket share the port");
    }

    /// Needs multicast routing on `lo` (Linux normally allows a join on
    /// 127.0.0.1 with IP_MULTICAST_IF set on the sender; passes on a stock
    /// Linux host, 2026-09-24). Ignored by default
    /// because containers/sandboxes often lack it; run with `--ignored`.
    #[test]
    #[ignore = "needs multicast on the loopback interface; sandbox-dependent"]
    fn listener_receives_group_traffic_on_loopback() {
        let (tx, rx) = mpsc::channel();
        let group = [239, 255, 77, 2];
        let h = MulticastListener::spawn(group, 0, Some(Ipv4Addr::LOCALHOST), move |from, data| {
            tx.send((from, data.to_vec())).ok();
        })
        .expect("listener");
        let s2 = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).expect("sender");
        s2.set_multicast_if_v4(&Ipv4Addr::LOCALHOST).expect("mcast if");
        s2.set_multicast_loop_v4(true).expect("loop");
        s2.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into()).expect("bind");
        let s: UdpSocket = s2.into();
        s.send_to(b"heartbeat", (Ipv4Addr::from(group), h.port())).expect("send");
        let (from, data) = rx.recv_timeout(Duration::from_secs(2)).expect("received");
        assert_eq!(from, LO);
        assert_eq!(data, b"heartbeat");
        h.stop();
    }

    #[test]
    fn a_panicking_callback_does_not_kill_the_listener() {
        let Ok(h) = MulticastListener::spawn([239, 255, 77, 3], 0, Some(Ipv4Addr::LOCALHOST), |_, _| {
            panic!("hook bug")
        }) else {
            return;
        };
        // Unicast to the bound port still reaches a 0.0.0.0-bound socket.
        let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("sender");
        s.send_to(b"x", (Ipv4Addr::LOCALHOST, h.port())).expect("send");
        thread::sleep(Duration::from_millis(100));
        assert!(h.is_running());
        h.stop();
    }

    // ── Local addressing ──

    #[test]
    fn local_ipv4_for_loopback_is_loopback() {
        assert_eq!(local_ipv4_for(LO), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(local_ipv4_for(IpAddr::V6(Ipv6Addr::LOCALHOST)), None);
    }

    #[test]
    fn loopback_has_no_mac() {
        assert_eq!(mac_of_iface("lo"), None);
        assert_eq!(mac_of_iface("../etc"), None);
    }

    #[test]
    fn parse_mac_accepts_sysfs_text_only() {
        assert_eq!(parse_mac("00:1d:c1:0a:0b:ff\n"), Some([0x00, 0x1d, 0xc1, 0x0a, 0x0b, 0xff]));
        assert_eq!(parse_mac("00:1d:c1:0a:0b"), None);
        assert_eq!(parse_mac("00:1d:c1:0a:0b:ff:01"), None);
        assert_eq!(parse_mac("zz:1d:c1:0a:0b:ff"), None);
    }

    const ROUTE: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
enp12s0\t00000000\t012C2C2C\t0003\t0\t0\t100\t00000000\t0\t0\t0
wlp13s0\t00000000\t012C2C2C\t0003\t0\t0\t600\t00000000\t0\t0\t0
enp12s0\t00002C2C\t00000000\t0001\t0\t0\t100\t0000FFFF\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
down0\t0000A8C0\t00000000\t0000\t0\t0\t0\t00FFFFFF\t0\t0\t0
";

    #[test]
    fn route_lookup_picks_longest_prefix_then_lowest_metric() {
        assert_eq!(route_iface_v4(ROUTE, Ipv4Addr::new(44, 44, 1, 2)).as_deref(), Some("enp12s0"));
        assert_eq!(route_iface_v4(ROUTE, Ipv4Addr::new(172, 17, 0, 5)).as_deref(), Some("docker0"));
        // Default route: enp12s0 (metric 100) beats wlp13s0 (600).
        assert_eq!(route_iface_v4(ROUTE, Ipv4Addr::new(8, 8, 8, 8)).as_deref(), Some("enp12s0"));
        // A route that is not UP is skipped.
        assert_eq!(route_iface_v4(ROUTE, Ipv4Addr::new(192, 168, 0, 9)).as_deref(), Some("enp12s0"));
        assert_eq!(route_iface_v4("garbage\nnot a route\n", Ipv4Addr::new(1, 1, 1, 1)), None);
    }

    #[test]
    fn route_lookup_v6() {
        let t = "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth1
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0
";
        let ll: Ipv6Addr = "fe80::1234".parse().expect("v6");
        assert_eq!(route_iface_v6(t, ll).as_deref(), Some("eth1"));
        let global: Ipv6Addr = "2001:db8::1".parse().expect("v6");
        assert_eq!(route_iface_v6(t, global).as_deref(), Some("eth0"));
    }

    #[test]
    fn fib_trie_lists_local_addresses_once() {
        let t = "Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 44.44.0.0/16 2 0 2
        |-- 44.44.44.166
           /32 host LOCAL
        |-- 44.44.255.255
           /32 link BROADCAST
  +-- 127.0.0.0/8 2 0 2
     |-- 127.0.0.1
        /32 host LOCAL
Local:
        |-- 44.44.44.166
           /32 host LOCAL
";
        assert_eq!(parse_fib_trie_locals(t), vec![Ipv4Addr::new(44, 44, 44, 166)]);
    }
}
