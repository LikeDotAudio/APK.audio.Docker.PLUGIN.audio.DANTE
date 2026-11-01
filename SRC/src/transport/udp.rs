// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! [`UdpTransport`]: one ephemeral socket per request, matched by source host
//! and transaction id, with retries.

use super::contract::{Transport, TransportError};
use super::packet::{io_err, transaction_id_of, MAX_DATAGRAM, MIN_MATCHABLE};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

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
                // TRAFFIC, counted for the loopback telemetry (ROAD-3478): the
                // device ANSWERED this request — not every attempt, every reply.
                apk_plugin_runner::loopback::packet_received();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::test_support::*;
    use super::super::packet::opcode_of;
    use std::sync::Arc;
    use std::thread;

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
        // The fake device records on its own thread, which can lag the
        // request under a loaded `cargo test --workspace`: wait for each
        // datagram rather than counting what has landed so far.
        let mut sends = 0;
        while seen.recv_timeout(Duration::from_secs(2)).is_ok() {
            sends += 1;
            if sends == 3 {
                break;
            }
        }
        sends += seen.recv_timeout(Duration::from_millis(100)).iter().count();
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
}
