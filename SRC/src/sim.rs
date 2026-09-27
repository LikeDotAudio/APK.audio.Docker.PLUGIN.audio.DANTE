// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The simulator — a Dante device that lives on loopback, so the controller
//! can be exercised end to end without a single packet reaching real gear.
//!
//! Owns: [`DeviceState`] (a SANS-IO Dante device: request bytes in, reply
//! bytes out, state mutated in between), [`VirtualDevice`] (that state behind
//! three UDP sockets on a private loopback address, standing in for ARC 4440,
//! CMC/conmon 8800 and settings 8700) and [`PortMapTransport`] (a transport
//! wrapper that sends "port 8800 on 127.0.0.12" to wherever that sim really
//! bound it).
//!
//! WHY A SIM AND NOT ONLY MOCKS. `MockTransport` proves the controller sends
//! the right bytes; it cannot prove that what it sends and what it parses
//! agree with a device that REMEMBERS — subscribe, then read the RX channels
//! back and see the route. The sim closes that loop: its replies are built in
//! the shapes captured from real hardware, and its state changes only when
//! the controller's requests say so.
//!
//! WHY ITS OWN ENCODERS. Replies are encoded here, from the upstream capture
//! layouts, rather than through the protocol modules' encoders. The sim is the
//! INDEPENDENT witness: if a parser and the sim were both built from the same
//! (possibly wrong) encoder, they would agree with each other and prove
//! nothing. The captured byte layouts are the ground truth both sides answer
//! to — see the tests at the bottom, which pin the sim to those layouts.
//!
//! WHY EACH SIM GETS ITS OWN 127.0.0.x. The controller keys devices by
//! address, and Dante answers ARC, CMC and settings on fixed ports. Two sims
//! on 127.0.0.1 would need the same fixed ports; two sims on 127.0.0.11 and
//! 127.0.0.12 (all of 127/8 is loopback on Linux) can each have ephemeral
//! ports, and [`PortMapTransport`] maps the fixed ones per address.
//!
//! Reference (public domain, Unlicense): chris-ritsen/network-audio-controller
//! `packages/netaudio/src/netaudio/dante/virtual_device.py` and
//! `virtual_device_requests.py` — the upstream virtual device this ports —
//! plus the request builders in `packages/netaudio-core/src/commands/` and the
//! response parsers in `packages/netaudio-core/src/parser.rs` /
//! `responses/`, which fix the byte layouts used here.

mod config;
mod device;
mod opcodes;
mod port_map;
#[cfg(test)]
mod test_support;
mod wire;

pub use config::VirtualDeviceConfig;
pub use opcodes::{
    CONMON_AES67_STATUS, CONMON_CLOCK_STATUS, CONMON_ENCODING_STATUS, CONMON_PROPERTY_CHANGE,
    CONMON_RX_CHANNEL_CHANGE, CONMON_RX_FLOW_CHANGE, CONMON_SAMPLE_RATE_STATUS, CONMON_TX_FLOW_CHANGE,
    CONMON_TX_LABEL_CHANGE,
};
pub use port_map::{arc_endpoint, PortMapTransport};
pub use wire::arc_reply;
pub use device::{DeviceState, PeerOp, Seen, SimChannel, SimRxFlow, SimTxFlow};

use crate::model::Advertisement;
use crate::protocol::{
    DEVICE_ARC_PORT, DEVICE_ARC_SECONDARY_PORT, DEVICE_CONTROL_PORT, DEVICE_SETTINGS_PORT, PROTOCOL_ARC_280F,
};
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

// ════════════════════════════════════════════════════════════════════════════
// VirtualDevice — the state on sockets
// ════════════════════════════════════════════════════════════════════════════

/// Next loopback host octet handed out to a sim with no explicit `bind`.
static NEXT_LOOPBACK: AtomicU8 = AtomicU8::new(10);

fn next_loopback() -> Ipv4Addr {
    let octet = NEXT_LOOPBACK.fetch_add(1, Ordering::Relaxed);
    // Stay inside 127.0.0.10..=127.0.0.250: never .1 (the host's own
    // services) and never the broadcast-looking tail.
    Ipv4Addr::new(127, 0, 0, 10 + octet.wrapping_sub(10) % 240)
}

/// Where a sim's publications go: `(the sim's address, packet)`.
pub type NotificationSink = Arc<dyn Fn(IpAddr, &[u8]) + Send + Sync>;

/// Publications not yet delivered, and who (if anyone) to deliver them to.
#[derive(Default)]
struct Publisher {
    sink: Option<NotificationSink>,
    pending: Vec<Vec<u8>>,
}

/// Keep at most this many undelivered publications (a sim nobody drains
/// must not grow without bound).
const MAX_PENDING: usize = 256;

impl Publisher {
    /// Deliver `packets` to the sink, or keep them for `take_notifications`.
    fn deliver(me: &Mutex<Publisher>, from: IpAddr, packets: Vec<Vec<u8>>) {
        if packets.is_empty() {
            return;
        }
        let sink = {
            let mut p = me.lock().unwrap_or_else(|e| e.into_inner());
            match p.sink.clone() {
                Some(sink) => sink,
                None => {
                    p.pending.extend(packets);
                    let excess = p.pending.len().saturating_sub(MAX_PENDING);
                    p.pending.drain(..excess);
                    return;
                }
            }
        };
        // Outside the lock: the sink is usually `ControllerHandle::
        // feed_notification`, which may call back into anything.
        for packet in packets {
            sink(from, &packet);
        }
    }
}

/// Another sim this one can reach — held weakly, so linked sims never keep
/// each other alive.
#[derive(Clone)]
struct Peer {
    state: std::sync::Weak<Mutex<DeviceState>>,
    publisher: std::sync::Weak<Mutex<Publisher>>,
    address: IpAddr,
}

type Peers = Arc<Mutex<Vec<Peer>>>;

/// Hand `ops` to every linked peer (each ignores the ones not naming it),
/// delivering whatever the peer publishes as a result. One lock at a time,
/// so two sims routing to each other cannot deadlock.
fn deliver_peer_ops(peers: &Peers, ops: Vec<PeerOp>) {
    if ops.is_empty() {
        return;
    }
    let peers = peers.lock().unwrap_or_else(|p| p.into_inner()).clone();
    for peer in peers {
        let (Some(state), Some(publisher)) = (peer.state.upgrade(), peer.publisher.upgrade()) else { continue };
        let published = {
            let mut s = state.lock().unwrap_or_else(|p| p.into_inner());
            for op in &ops {
                s.apply_peer_op(op);
            }
            std::mem::take(&mut s.outbox)
        };
        Publisher::deliver(&publisher, peer.address, published);
    }
}

/// Put sims on one network: each can now set up flows with the others, the
/// way a receiver asks its transmitter for a unicast flow when a route is
/// made. Routes present at power-on are replayed, so their transmitters get
/// their TX flows now. WHY explicit: tests run in parallel, each with its
/// own "Stagebox" — a global registry would wire them to each other.
pub fn link(devices: &[&VirtualDevice]) {
    for a in devices {
        let mut peers = a.peers.lock().unwrap_or_else(|p| p.into_inner());
        for b in devices.iter().filter(|b| !std::ptr::eq(**b, *a)) {
            if !peers.iter().any(|p| p.state.ptr_eq(&Arc::downgrade(&b.state))) {
                peers.push(Peer { state: Arc::downgrade(&b.state), publisher: Arc::downgrade(&b.publisher), address: b.address() });
            }
        }
    }
    for a in devices {
        let ops = {
            let mut s = a.lock();
            s.peer_ops.clear(); // superseded by the full replay below
            s.current_peer_ops()
        };
        deliver_peer_ops(&a.peers, ops);
    }
}

/// A running virtual Dante device. Stops (and frees its ports) on drop.
pub struct VirtualDevice {
    state: Arc<Mutex<DeviceState>>,
    publisher: Arc<Mutex<Publisher>>,
    peers: Peers,
    address: Ipv4Addr,
    arc_port: u16,
    control_port: u16,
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

    /// The mDNS advertisements a real device would announce for its current
    /// name: `arc` (on the sim's ARC port), `cmc` (its control port) and one
    /// `chan` per TX channel.
    pub fn advertisements(&self) -> Vec<Advertisement> {
        let s = self.lock();
        let name = s.name.clone();
        let hostname = format!("{name}.local.");
        let addresses = vec![self.address()];
        let mac_hex: String = s.mac.iter().map(|b| format!("{b:02x}")).collect();
        let mut out = Vec::new();
        let txt = |pairs: &[(&str, String)]| -> BTreeMap<String, String> {
            pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
        };
        out.push(Advertisement::Resolved {
            service: "arc".into(),
            fullname: format!("{name}._netaudio-arc._udp.local."),
            device: name.clone(),
            channel: None,
            hostname: hostname.clone(),
            addresses: addresses.clone(),
            port: self.arc_port,
            txt: txt(&[
                ("arcp_vers", arcp_vers(&s).into()),
                ("arcp_min", "0.2.4".into()),
                ("router_vers", "4.0.2".into()),
                ("router_info", s.model.clone()),
                ("mf", s.manufacturer.clone()),
                ("model", s.model.clone()),
            ]),
        });
        out.push(Advertisement::Resolved {
            service: "cmc".into(),
            fullname: format!("{name}._netaudio-cmc._udp.local."),
            device: name.clone(),
            channel: None,
            hostname: hostname.clone(),
            addresses: addresses.clone(),
            port: self.control_port,
            txt: txt(&[
                ("id", format!("{mac_hex}0000")),
                ("process", "0".into()),
                ("cmcp_vers", "1.2.0".into()),
                ("cmcp_min", "1.0.0".into()),
                ("server_vers", "4.0.2".into()),
                ("mf", s.manufacturer.clone()),
                ("model", s.model.clone()),
            ]),
        });
        for (i, ch) in s.tx.iter().enumerate() {
            out.push(Advertisement::Resolved {
                service: "chan".into(),
                fullname: format!("{}@{name}._netaudio-chan._udp.local.", ch.name()),
                device: name.clone(),
                channel: Some(ch.name().to_string()),
                hostname: hostname.clone(),
                addresses: addresses.clone(),
                port: self.arc_port,
                txt: txt(&[
                    ("txtvers", "2".into()),
                    ("id", (i + 1).to_string()),
                    ("rate", s.sample_rate.to_string()),
                    ("en", s.encoding.to_string()),
                    ("enc", s.encoding.to_string()),
                    ("latency_ns", s.latency_ns.to_string()),
                ]),
            });
        }
        out
    }

    /// The goodbyes (`Removed`) for everything [`advertisements`] announces.
    pub fn goodbyes(&self) -> Vec<Advertisement> {
        self.advertisements()
            .into_iter()
            .filter_map(|a| match a {
                Advertisement::Resolved { service, fullname, device, .. } => {
                    Some(Advertisement::Removed { service, fullname, device })
                }
                Advertisement::Removed { .. } => None,
            })
            .collect()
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

    fn lock(&self) -> std::sync::MutexGuard<'_, DeviceState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Drop for VirtualDevice {
    fn drop(&mut self) {
        self.stop();
    }
}

/// What the `arc` TXT says the ARC version is: the modern flow generation's
/// version when the sim speaks and advertises it, else upstream's 2.7.41.
fn arcp_vers(s: &DeviceState) -> &'static str {
    match (s.modern_flows, s.advertise_flow_generation) {
        (Some(PROTOCOL_ARC_280F), true) => "2.8.15",
        (Some(_), true) => "2.8.9",
        _ => "2.7.41",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linked_sims_set_up_flows_with_each_other() {
        let stage = VirtualDevice::start(VirtualDeviceConfig::new("Stage", 2, 0).with_tx_names(&["Kick", "Snare"])).unwrap();
        let desk = VirtualDevice::start(VirtualDeviceConfig::new("Desk", 0, 2).with_subscription(1, "Snare", "Stage")).unwrap();
        assert!(stage.snapshot().tx_flows.is_empty(), "not linked: nobody told the stage");
        link(&[&stage, &desk]);
        let f = &stage.snapshot().tx_flows[&1];
        assert_eq!((f.receiver.as_deref(), f.channels.clone()), (Some("Desk"), vec![2]));
        assert_eq!(f.address, Some(match desk.address() {
            IpAddr::V4(a) => a,
            IpAddr::V6(_) => unreachable!(),
        }));
        assert!(!stage.take_notifications().is_empty(), "the stage published its TX flow change");
        stage.stop();
        desk.stop();
    }
}
