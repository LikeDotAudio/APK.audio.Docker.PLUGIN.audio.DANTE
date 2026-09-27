// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! [`VirtualDevice`]: the sans-IO [`DeviceState`] behind three loopback
//! sockets (ARC, CMC, settings), with its serve loop.

use super::network::{deliver_peer_ops, Peers, Publisher};
use super::{DeviceState, VirtualDeviceConfig};
use crate::protocol::{DEVICE_ARC_PORT, DEVICE_ARC_SECONDARY_PORT, DEVICE_CONTROL_PORT, DEVICE_SETTINGS_PORT};
use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Next loopback host octet handed out to a sim with no explicit `bind`.
static NEXT_LOOPBACK: AtomicU8 = AtomicU8::new(10);

fn next_loopback() -> Ipv4Addr {
    let octet = NEXT_LOOPBACK.fetch_add(1, Ordering::Relaxed);
    // Stay inside 127.0.0.10..=127.0.0.250: never .1 (the host's own
    // services) and never the broadcast-looking tail.
    Ipv4Addr::new(127, 0, 0, 10 + octet.wrapping_sub(10) % 240)
}

/// A running virtual Dante device. Stops (and frees its ports) on drop.
pub struct VirtualDevice {
    pub(super) state: Arc<Mutex<DeviceState>>,
    pub(super) publisher: Arc<Mutex<Publisher>>,
    pub(super) peers: Peers,
    pub(super) address: Ipv4Addr,
    pub(super) arc_port: u16,
    pub(super) control_port: u16,
    settings_port: u16,
    stop: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    config: VirtualDeviceConfig,
}

impl VirtualDevice {
    /// Bind the three endpoints and start answering.
    pub fn start(config: VirtualDeviceConfig) -> io::Result<Self> {
        let address = config.bind.unwrap_or_else(next_loopback);
        // Some systems only route 127.0.0.1; fall back rather than fail.
        let (address, arc) = match UdpSocket::bind((address, 0)) {
            Ok(s) => (address, s),
            Err(_) => (Ipv4Addr::LOCALHOST, UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?),
        };
        let control = UdpSocket::bind((address, 0))?;
        let settings = UdpSocket::bind((address, 0))?;
        let mut initial = DeviceState::new(&config);
        initial.set_address(address);
        let state = Arc::new(Mutex::new(initial));
        let publisher = Arc::new(Mutex::new(Publisher::default()));
        let peers: Peers = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let arc_port = arc.local_addr()?.port();
        let control_port = control.local_addr()?.port();
        let settings_port = settings.local_addr()?.port();
        let mut threads = Vec::new();
        for (label, socket) in [("arc", arc), ("cmc", control), ("settings", settings)] {
            socket.set_read_timeout(Some(Duration::from_millis(50)))?;
            let state = state.clone();
            let publisher = publisher.clone();
            let peers = peers.clone();
            let stop = stop.clone();
            let from = IpAddr::V4(address);
            let name = format!("dante-sim-{}-{label}", config.name);
            threads.push(
                std::thread::Builder::new()
                    .name(name)
                    .spawn(move || serve(socket, from, state, publisher, peers, stop))?,
            );
        }
        Ok(Self {
            state,
            publisher,
            peers,
            address,
            arc_port,
            control_port,
            settings_port,
            stop,
            threads: Mutex::new(threads),
            config,
        })
    }

    pub fn address(&self) -> IpAddr {
        IpAddr::V4(self.address)
    }
    pub fn arc_port(&self) -> u16 {
        self.arc_port
    }
    pub fn control_port(&self) -> u16 {
        self.control_port
    }
    pub fn settings_port(&self) -> u16 {
        self.settings_port
    }

    /// Default Dante port -> the port this sim really answers on.
    pub fn port_map(&self) -> Vec<(u16, u16)> {
        vec![
            (DEVICE_ARC_PORT, self.arc_port),
            (DEVICE_ARC_SECONDARY_PORT, self.arc_port),
            (DEVICE_CONTROL_PORT, self.control_port),
            (DEVICE_SETTINGS_PORT, self.settings_port),
        ]
    }

    /// A copy of the device's state right now.
    pub fn snapshot(&self) -> DeviceState {
        self.lock().clone()
    }

    /// Change the state directly — "someone else changed it", for tests
    /// proving the controller notices on refresh/notification.
    pub fn with_state<R>(&self, f: impl FnOnce(&mut DeviceState) -> R) -> R {
        f(&mut self.lock())
    }

    pub fn name(&self) -> String {
        self.lock().name.clone()
    }

    pub fn mac(&self) -> [u8; 6] {
        self.config.mac
    }

    /// Current route on an RX channel, as (tx channel, tx device).
    pub fn subscription(&self, rx_channel: u16) -> Option<(String, String)> {
        self.lock().subscriptions.get(&rx_channel).cloned()
    }

    /// Answer a datagram in-process (no sockets) — what the socket threads do,
    /// publications included.
    pub fn handle(&self, data: &[u8]) -> Option<Vec<u8>> {
        let (reply, published, ops) = {
            let mut s = self.lock();
            let reply = s.handle(data);
            (reply, std::mem::take(&mut s.outbox), std::mem::take(&mut s.peer_ops))
        };
        deliver_peer_ops(&self.peers, ops);
        Publisher::deliver(&self.publisher, self.address(), published);
        reply
    }

    /// Deliver every future publication (what the device would multicast to
    /// 224.0.0.231:8702) to `sink` — typically `ControllerHandle::
    /// feed_notification`. Anything published before a sink was set is
    /// delivered now. WHY a callback and not real multicast: the sim must
    /// never put packets on a real network group, and a test wants the
    /// publication delivered to exactly one controller.
    pub fn set_notification_sink(&self, sink: impl Fn(IpAddr, &[u8]) + Send + Sync + 'static) {
        let backlog = {
            let mut p = self.publisher.lock().unwrap_or_else(|e| e.into_inner());
            p.sink = Some(Arc::new(sink));
            std::mem::take(&mut p.pending)
        };
        Publisher::deliver(&self.publisher, self.address(), backlog);
    }

    /// Stop delivering; publications queue for [`take_notifications`] again.
    pub fn clear_notification_sink(&self) {
        self.publisher.lock().unwrap_or_else(|e| e.into_inner()).sink = None;
    }

    /// Publications made since the last call, when no sink is set.
    pub fn take_notifications(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.publisher.lock().unwrap_or_else(|e| e.into_inner()).pending)
    }

    /// Heartbeat bytes to feed `ControllerHandle::feed_heartbeat`.
    pub fn heartbeat(&self) -> Vec<u8> {
        self.lock().heartbeat()
    }

    /// Conmon notification bytes to feed `ControllerHandle::feed_notification`.
    pub fn notification(&self, message_type: u16) -> Vec<u8> {
        self.lock().notification(message_type)
    }

    /// Stop the socket threads. Idempotent.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        let threads = std::mem::take(&mut *self.threads.lock().unwrap_or_else(|p| p.into_inner()));
        for t in threads {
            let _ = t.join();
        }
    }

    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, DeviceState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Drop for VirtualDevice {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve(
    socket: UdpSocket,
    me: IpAddr,
    state: Arc<Mutex<DeviceState>>,
    publisher: Arc<Mutex<Publisher>>,
    peers: Peers,
    stop: Arc<AtomicBool>,
) {
    let mut buf = vec![0u8; 65_536];
    while !stop.load(Ordering::Relaxed) {
        let (len, from) = match socket.recv_from(&mut buf) {
            Ok(r) => r,
            Err(_) => continue, // timeout tick, or an ICMP echo of a past send
        };
        let (reply, published, ops) = {
            let mut s = state.lock().unwrap_or_else(|p| p.into_inner());
            let reply = s.handle(&buf[..len]);
            (reply, std::mem::take(&mut s.outbox), std::mem::take(&mut s.peer_ops))
        };
        // Flows are set up with the transmitter BEFORE the subscription is
        // acknowledged, so a controller re-reading on the ack sees both ends.
        deliver_peer_ops(&peers, ops);
        // Reply next: a request/reply caller is waiting on it; the
        // publication is what a send-and-listen caller waits on.
        if let Some(reply) = reply {
            let _ = socket.send_to(&reply, from);
        }
        Publisher::deliver(&publisher, me, published);
    }
}
