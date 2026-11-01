// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Passive multicast receive: [`MulticastListener`], its [`ListenerHandle`],
//! and the SO_REUSEPORT bind it shares ports with.

use super::local_ip::local_ipv4_addrs;
use super::packet::MAX_DATAGRAM;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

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
                            // TRAFFIC, counted for the loopback telemetry
                            // (ROAD-3478): one heartbeat / conmon datagram.
                            apk_plugin_runner::loopback::packet_received();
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::test_support::*;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Instant;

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
}
