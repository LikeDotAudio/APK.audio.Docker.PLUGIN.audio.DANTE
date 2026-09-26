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

use crate::model::Advertisement;
use crate::protocol::{
    DEVICE_ARC_PORT, DEVICE_ARC_SECONDARY_PORT, DEVICE_CONTROL_PORT, DEVICE_SETTINGS_PORT,
    PROTOCOL_ARC, PROTOCOL_ARC_2729, PROTOCOL_ARC_2801, PROTOCOL_ARC_2809, PROTOCOL_ARC_280F,
    PROTOCOL_CMC, PROTOCOL_SETTINGS, RESULT_ERROR, RESULT_FRONTEND_UNAVAILABLE, RESULT_MORE_PAGES,
    RESULT_SUCCESS,
};
use crate::transport::{Transport, TransportError};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

// ── Opcodes the sim answers (ARC, bytes 6..8) ─────────────────────────────
const OP_CHANNEL_COUNT: u16 = 0x1000;
const OP_DEVICE_NAME_SET: u16 = 0x1001;
const OP_DEVICE_NAME: u16 = 0x1002;
const OP_DEVICE_INFO: u16 = 0x1003;
const OP_DEVICE_SETTINGS: u16 = 0x1100;
const OP_DEVICE_SETTINGS_SET: u16 = 0x1101;
const OP_PROPERTY_DIRECTORY: u16 = 0x1102;
const OP_TX_CHANNELS: u16 = 0x2000;
const OP_TX_CHANNEL_NAMES: u16 = 0x2010;
const OP_TX_CHANNEL_NAME_SET: u16 = 0x2013;
const OP_TX_FLOWS: u16 = 0x2200;
const OP_TX_FLOW_LABELS: u16 = 0x2204;
const OP_RX_CHANNELS: u16 = 0x3000;
const OP_RX_CHANNEL_NAME_SET: u16 = 0x3001;
const OP_SUBSCRIPTION_ADD: u16 = 0x3010;
const OP_SUBSCRIPTION_REMOVE: u16 = 0x3014;
const OP_RX_FLOWS: u16 = 0x3200;
const OP_RX_PORT_RANGES: u16 = 0x3300;
/// Modern (0x2809/0x280F) flow status — TX, and RX from a start flow.
const OP_TX_FLOWS_MODERN: u16 = 0x2600;
const OP_RX_FLOWS_MODERN: u16 = 0x3600;

// ── Conmon message types (bytes 26..28 of a settings/conmon packet) ───────
/// PTP clock status (reply / notification).
pub const CONMON_CLOCK_STATUS: u16 = 0x0020;
const CONMON_CLOCK_CONFIG: u16 = 0x0021;
const CONMON_BOARD_INFO: u16 = 0x0060;
const CONMON_BOARD_QUERY: u16 = 0x0061;
const CONMON_IDENTIFY_ACK: u16 = 0x0062;
const CONMON_IDENTIFY: u16 = 0x0063;
/// Sample-rate status (reply / notification).
pub const CONMON_SAMPLE_RATE_STATUS: u16 = 0x0080;
const CONMON_SAMPLE_RATE_CONTROL: u16 = 0x0081;
/// Encoding status (reply / notification).
pub const CONMON_ENCODING_STATUS: u16 = 0x0082;
const CONMON_ENCODING_CONTROL: u16 = 0x0083;
const CONMON_PRODUCT_INFO: u16 = 0x00C0;
const CONMON_PRODUCT_QUERY: u16 = 0x00C1;
const CONMON_AES67_SET: u16 = 0x1006;
/// AES67 current/new status (reply / notification).
pub const CONMON_AES67_STATUS: u16 = 0x1007;
const CONMON_LOCK_QUERY: u16 = 0x1008;
const CONMON_LOCK_STATUS: u16 = 0x1009;
/// "Something about my RX channels changed" (subscriptions, RX labels).
pub const CONMON_RX_CHANNEL_CHANGE: u16 = 0x0102;
/// "My TX labels changed".
pub const CONMON_TX_LABEL_CHANGE: u16 = 0x0103;
/// "My TX flows changed" (a receiver set one up or tore one down).
pub const CONMON_TX_FLOW_CHANGE: u16 = 0x0104;
/// "My RX flows changed".
pub const CONMON_RX_FLOW_CHANGE: u16 = 0x0105;
/// Generic property change — device name and latency travel here.
pub const CONMON_PROPERTY_CHANGE: u16 = 0x0106;
/// Record version the sim's bare publications carry (as `conmon` encodes).
const VERSION_DEVICE: u16 = 0x0724;

/// Records per page — the parser rejects a "more pages" answer that is not
/// exactly this full (`parser.rs` RX_CHANNELS_PER_PAGE / TX_CHANNELS_PER_PAGE).
const RX_PER_PAGE: usize = 16;
const TX_PER_PAGE: usize = 32;
const NAME_MAX: usize = 31;

const HEADER: usize = 10;
const CONMON_HEADER: usize = 32;

/// Flow ids run 1..=32 (every capture's capacity, upstream's checks).
const MAX_FLOWS: u16 = 32;
/// Legacy flow pages are 16-slot windows (the captured capacity 0x10).
const LEGACY_FLOW_WINDOW: u16 = 16;
/// Modern RX status records per page — 16 × 92 B stays under upstream's
/// 1400-byte modern flow datagram.
const MODERN_RX_FLOWS_PER_PAGE: usize = 16;
/// Receive flows land on ports 0x3800 + id — inside the range 0x3300
/// (`OP_RX_PORT_RANGES`) reports, and the shape of every captured one.
const RX_FLOW_PORT_BASE: u16 = 0x3800;
/// Channel-count capability bit: "I author/list flows with the modern
/// commands" (`arc::ChannelCount::modern_flow_authoring`).
const CAPABILITY_MODERN_FLOWS: u16 = 0x1000;

// ════════════════════════════════════════════════════════════════════════════
// Configuration
// ════════════════════════════════════════════════════════════════════════════

/// What the virtual device is, before anything changes it.
#[derive(Debug, Clone, PartialEq)]
pub struct VirtualDeviceConfig {
    /// The advertised (and ARC-reported) device name.
    pub name: String,
    pub manufacturer: String,
    pub model: String,
    /// Model code as 0x1003 reports it (the "board" string).
    pub model_id: String,
    pub software_version: String,
    /// Factory TX channel names; channel N is `tx_channels[N-1]`.
    pub tx_channels: Vec<String>,
    /// Factory RX channel names.
    pub rx_channels: Vec<String>,
    pub sample_rate: u32,
    pub supported_sample_rates: Vec<u32>,
    pub encoding: u8,
    pub supported_encodings: Vec<u8>,
    pub latency_us: u32,
    /// Routes present at power-on: (rx channel, tx channel name, tx device).
    pub subscriptions: Vec<(u16, String, String)>,
    pub mac: [u8; 6],
    /// Loopback address to bind; `None` picks the next free 127.0.0.x.
    pub bind: Option<Ipv4Addr>,
    /// True: the sim reports itself PTP leader; false: follower.
    pub clock_leader: bool,
    pub preferred_leader: bool,
    pub aes67: bool,
    /// `None`: the device speaks the LEGACY flow queries (0x2729 · 0x2200 /
    /// 0x3200). `Some(0x2809 | 0x280F)`: it speaks only the MODERN status
    /// queries (0x2600 / 0x3600) under that protocol id and refuses the
    /// legacy ones — so which generation a controller asks is observable.
    pub modern_flows: Option<u16>,
    /// Say which generation it is: the channel-count capability bit and
    /// mDNS `arcp_vers`. False: say nothing, so a controller must find out
    /// by asking (the fallback path).
    pub advertise_flow_generation: bool,
}

impl VirtualDeviceConfig {
    /// A device named `name` with `tx` transmit and `rx` receive channels,
    /// numbered the way most Dante gear ships them (`01`, `02`, …).
    pub fn new(name: &str, tx: u16, rx: u16) -> Self {
        let mac = mac_for(name);
        Self {
            name: name.to_string(),
            manufacturer: "APK.audio".into(),
            model: "Virtual Dante".into(),
            model_id: "APKSIM".into(),
            software_version: "4.2.0".into(),
            tx_channels: (1..=tx).map(|n| format!("{n:02}")).collect(),
            rx_channels: (1..=rx).map(|n| format!("{n:02}")).collect(),
            sample_rate: 48_000,
            supported_sample_rates: vec![44_100, 48_000, 88_200, 96_000],
            encoding: 24,
            supported_encodings: vec![16, 24, 32],
            latency_us: 1_000,
            subscriptions: Vec::new(),
            mac,
            bind: None,
            clock_leader: false,
            preferred_leader: false,
            aes67: false,
            modern_flows: None,
            advertise_flow_generation: true,
        }
    }

    /// Serve flows in the modern (ARC 0x2809) generation only.
    pub fn modern_flows(mut self) -> Self {
        self.modern_flows = Some(PROTOCOL_ARC_2809);
        self
    }

    /// Advertise neither the capability bit nor a modern `arcp_vers`.
    pub fn hide_flow_generation(mut self) -> Self {
        self.advertise_flow_generation = false;
        self
    }

    /// Replace the factory TX names.
    pub fn with_tx_names(mut self, names: &[&str]) -> Self {
        self.tx_channels = names.iter().map(|s| s.to_string()).collect();
        self
    }

    /// Replace the factory RX names.
    pub fn with_rx_names(mut self, names: &[&str]) -> Self {
        self.rx_channels = names.iter().map(|s| s.to_string()).collect();
        self
    }

    /// Start with `rx_channel` listening to `tx_channel@tx_device`.
    pub fn with_subscription(mut self, rx_channel: u16, tx_channel: &str, tx_device: &str) -> Self {
        self.subscriptions.push((rx_channel, tx_channel.into(), tx_device.into()));
        self
    }

    pub fn leader(mut self) -> Self {
        self.clock_leader = true;
        self
    }

    pub fn bind(mut self, addr: Ipv4Addr) -> Self {
        self.bind = Some(addr);
        self
    }
}

/// A locally-administered MAC derived from the name, so a sim's identity is
/// stable across runs (tests can assert on it) and never collides with a
/// real vendor OUI (bit 1 of the first octet set).
fn mac_for(name: &str) -> [u8; 6] {
    // FNV-1a: tiny, deterministic, no dependency.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let b = h.to_be_bytes();
    [0x02, b[1], b[2], b[3], b[4], b[5]]
}

// ════════════════════════════════════════════════════════════════════════════
// DeviceState — the SANS-IO device
// ════════════════════════════════════════════════════════════════════════════

/// One channel as the sim holds it: the factory name and the user label.
#[derive(Debug, Clone, PartialEq)]
pub struct SimChannel {
    pub default_name: String,
    pub label: Option<String>,
}

impl SimChannel {
    fn new(name: &str) -> Self {
        Self { default_name: name.to_string(), label: None }
    }
    /// What the device calls this channel now.
    pub fn name(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.default_name)
    }
}

/// A transmit flow the sim is sending. Unicast ones exist because some
/// receiver routed from this device — the receiver's sim tells this one
/// ([`PeerOp`]), as a real receiver sets the flow up with its transmitter.
#[derive(Debug, Clone, PartialEq)]
pub struct SimTxFlow {
    pub id: u16,
    pub multicast: bool,
    /// The receiving device's name (unicast).
    pub receiver: Option<String>,
    /// Destination: the receiver's address and receive port (unicast), or
    /// the group (multicast).
    pub address: Option<Ipv4Addr>,
    pub port: u16,
    /// This device's TX channel per slot, slot order; 0 = unresolved slot.
    pub channels: Vec<u16>,
}

/// A receive flow: one per transmitting device this one routes from.
#[derive(Debug, Clone, PartialEq)]
pub struct SimRxFlow {
    pub id: u16,
    pub transmitter: String,
    /// Where the flow lands: this device's address, port 0x3800 + id.
    pub address: Option<Ipv4Addr>,
    pub port: u16,
    /// Per slot: the TX channel name it carries and the RX channels it feeds.
    pub slots: Vec<(String, Vec<u16>)>,
}

/// What a receiver asks of its transmitter when its routes change: "send me
/// these channels, in this slot order, to address:port" — an empty list
/// tears the flow down. Delivered between linked sims by [`link`].
#[derive(Debug, Clone, PartialEq)]
pub enum PeerOp {
    UnicastFlow { tx_device: String, rx_device: String, address: Option<Ipv4Addr>, port: u16, tx_channels: Vec<String> },
}

/// Which protocol and opcode (or conmon message type) the sim was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub protocol_id: u16,
    pub opcode: u16,
}

/// Everything the virtual device knows and can be told to change. Public so a
/// test can read it back, or set it behind the controller's back to prove a
/// refresh notices.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceState {
    pub name: String,
    pub default_name: String,
    pub manufacturer: String,
    pub model: String,
    pub model_id: String,
    pub software_version: String,
    pub mac: [u8; 6],
    pub tx: Vec<SimChannel>,
    pub rx: Vec<SimChannel>,
    /// rx channel -> (tx channel name, tx device name).
    pub subscriptions: BTreeMap<u16, (String, String)>,
    pub sample_rate: u32,
    pub supported_sample_rates: Vec<u32>,
    pub encoding: u8,
    pub supported_encodings: Vec<u8>,
    pub latency_ns: u32,
    pub clock_leader: bool,
    pub preferred_leader: bool,
    pub aes67: bool,
    /// How many identify requests arrived.
    pub identify_count: u32,
    /// Every request, in arrival order.
    pub seen: Vec<Seen>,
    /// Sequence counter for unsolicited (notification/heartbeat) packets.
    pub notification_seq: u16,
    /// Publications the device would multicast to 224.0.0.231:8702 as a
    /// result of the requests it handled — WHY: real Dante answers conmon
    /// writes by PUBLISHING the new status, not with a matched reply, and
    /// the controller confirms writes by hearing it. Drained by
    /// [`VirtualDevice`] into its notification sink (or `take_notifications`).
    pub outbox: Vec<Vec<u8>>,
    /// See [`VirtualDeviceConfig::modern_flows`].
    pub modern_flows: Option<u16>,
    pub advertise_flow_generation: bool,
    /// This device's own address (where its RX flows land), once bound.
    pub address: Option<Ipv4Addr>,
    pub tx_flows: BTreeMap<u16, SimTxFlow>,
    pub rx_flows: BTreeMap<u16, SimRxFlow>,
    /// Requests for transmitters, drained by [`VirtualDevice`] to linked sims.
    pub peer_ops: Vec<PeerOp>,
}

impl DeviceState {
    pub fn new(config: &VirtualDeviceConfig) -> Self {
        Self {
            name: config.name.clone(),
            default_name: config.name.clone(),
            manufacturer: config.manufacturer.clone(),
            model: config.model.clone(),
            model_id: config.model_id.clone(),
            software_version: config.software_version.clone(),
            mac: config.mac,
            tx: config.tx_channels.iter().map(|n| SimChannel::new(n)).collect(),
            rx: config.rx_channels.iter().map(|n| SimChannel::new(n)).collect(),
            subscriptions: config
                .subscriptions
                .iter()
                .map(|(rx, ch, dev)| (*rx, (ch.clone(), dev.clone())))
                .collect(),
            sample_rate: config.sample_rate,
            supported_sample_rates: config.supported_sample_rates.clone(),
            encoding: config.encoding,
            supported_encodings: config.supported_encodings.clone(),
            latency_ns: config.latency_us.saturating_mul(1_000),
            clock_leader: config.clock_leader,
            preferred_leader: config.preferred_leader,
            aes67: config.aes67,
            identify_count: 0,
            seen: Vec::new(),
            notification_seq: 1,
            outbox: Vec::new(),
            modern_flows: config.modern_flows,
            advertise_flow_generation: config.advertise_flow_generation,
            address: None,
            tx_flows: BTreeMap::new(),
            rx_flows: BTreeMap::new(),
            peer_ops: Vec::new(),
        }
        .with_rx_flows()
    }

    fn with_rx_flows(mut self) -> Self {
        self.rebuild_rx_flows();
        self
    }

    /// Where this device's RX flows land. Rebuilds them with the new address
    /// (tearing down the old ones at their transmitters first).
    pub fn set_address(&mut self, address: Ipv4Addr) {
        let before = std::mem::take(&mut self.subscriptions);
        self.rebuild_rx_flows();
        self.address = Some(address);
        self.subscriptions = before;
        self.rebuild_rx_flows();
    }

    /// Answer one datagram. `None` = the device stays silent (malformed or
    /// not addressed to anything the sim implements).
    pub fn handle(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let protocol_id = rd16(data, 0)?;
        if usize::from(rd16(data, 2)?) != data.len() || data.len() < 8 {
            return None; // the length field must agree, as on a real device
        }
        match protocol_id {
            PROTOCOL_ARC | PROTOCOL_ARC_2729 | PROTOCOL_ARC_2801 | PROTOCOL_ARC_2809
            | PROTOCOL_ARC_280F => {
                let opcode = rd16(data, 6)?;
                self.seen.push(Seen { protocol_id, opcode });
                Some(self.handle_arc(protocol_id, opcode, data))
            }
            PROTOCOL_CMC => {
                let opcode = rd16(data, 6)?;
                self.seen.push(Seen { protocol_id, opcode });
                Some(self.handle_cmc(data))
            }
            PROTOCOL_SETTINGS if data.get(16..24) == Some(b"Audinate") => {
                let message_type = rd16(data, 26)?;
                self.seen.push(Seen { protocol_id, opcode: message_type });
                self.handle_conmon(message_type, data)
            }
            _ => None,
        }
    }

    /// Has a request with this opcode arrived?
    pub fn saw(&self, opcode: u16) -> bool {
        self.seen.iter().any(|s| s.opcode == opcode)
    }

    // ── ARC ────────────────────────────────────────────────────────────────

    fn handle_arc(&mut self, pid: u16, opcode: u16, data: &[u8]) -> Vec<u8> {
        let txn = rd16(data, 4).unwrap_or(0);
        let ok = |body: Vec<u8>| arc_reply(pid, txn, opcode, RESULT_SUCCESS, &body);
        match opcode {
            OP_CHANNEL_COUNT => ok(self.channel_count_body()),
            OP_DEVICE_NAME => {
                let mut body = self.name.as_bytes().to_vec();
                body.push(0);
                ok(body)
            }
            OP_DEVICE_NAME_SET => {
                // [0,0] then a NUL-terminated name at 10; no name = reset.
                let name = cstr(data, 10).unwrap_or_default();
                if name.is_empty() {
                    self.name = self.default_name.clone();
                } else if name.len() > NAME_MAX || !valid_device_name(&name) {
                    return arc_reply(pid, txn, opcode, RESULT_ERROR, &[]);
                } else {
                    self.name = name;
                }
                self.publish(CONMON_PROPERTY_CHANGE);
                ok(Vec::new())
            }
            OP_DEVICE_INFO => ok(self.device_info_body()),
            OP_DEVICE_SETTINGS => ok(self.settings_body()),
            OP_DEVICE_SETTINGS_SET => match self.apply_settings(data) {
                Some(body) => {
                    self.publish(CONMON_PROPERTY_CHANGE);
                    ok(body)
                }
                None => arc_reply(pid, txn, opcode, RESULT_FRONTEND_UNAVAILABLE, &[]),
            },
            OP_PROPERTY_DIRECTORY => ok(property_directory_body()),
            OP_TX_CHANNELS => {
                let (start, _) = page_query(data);
                let (body, more) = self.tx_info_page(start);
                arc_reply(pid, txn, opcode, if more { RESULT_MORE_PAGES } else { RESULT_SUCCESS }, &body)
            }
            OP_TX_CHANNEL_NAMES => {
                let (start, end) = page_query(data);
                let (body, more) = self.tx_names_page(start, end);
                arc_reply(pid, txn, opcode, if more { RESULT_MORE_PAGES } else { RESULT_SUCCESS }, &body)
            }
            OP_RX_CHANNELS => {
                let (start, _) = page_query(data);
                let (body, more) = self.rx_page(start);
                arc_reply(pid, txn, opcode, if more { RESULT_MORE_PAGES } else { RESULT_SUCCESS }, &body)
            }
            OP_TX_CHANNEL_NAME_SET | OP_RX_CHANNEL_NAME_SET => {
                if self.apply_channel_name(opcode, data) {
                    self.publish(if opcode == OP_TX_CHANNEL_NAME_SET {
                        CONMON_TX_LABEL_CHANGE
                    } else {
                        CONMON_RX_CHANNEL_CHANGE
                    });
                    ok(Vec::new())
                } else {
                    arc_reply(pid, txn, opcode, RESULT_ERROR, &[])
                }
            }
            OP_SUBSCRIPTION_ADD => {
                self.apply_subscribe(data);
                self.publish(CONMON_RX_CHANNEL_CHANGE);
                if self.rebuild_rx_flows() {
                    self.publish(CONMON_RX_FLOW_CHANGE);
                }
                ok(Vec::new())
            }
            OP_SUBSCRIPTION_REMOVE => {
                self.apply_unsubscribe(data);
                self.publish(CONMON_RX_CHANNEL_CHANGE);
                if self.rebuild_rx_flows() {
                    self.publish(CONMON_RX_FLOW_CHANGE);
                }
                ok(Vec::new())
            }
            // Flows: a legacy sim answers only the legacy queries, a modern
            // one only the modern — see `VirtualDeviceConfig::modern_flows`.
            // (The upstream sim answers an empty `[2, 0]`; these carry the
            // flows routing actually made.)
            OP_TX_FLOWS | OP_RX_FLOWS if self.modern_flows.is_none() => {
                let start = rd16(data, 12).unwrap_or(1).max(1);
                let (body, more) = if opcode == OP_TX_FLOWS {
                    self.legacy_tx_flow_page(start)
                } else {
                    self.legacy_rx_flow_page(start)
                };
                arc_reply(pid, txn, opcode, if more { RESULT_MORE_PAGES } else { RESULT_SUCCESS }, &body)
            }
            OP_TX_FLOWS_MODERN if self.modern_flows == Some(pid) => ok(self.modern_tx_flow_body()),
            OP_RX_FLOWS_MODERN if self.modern_flows == Some(pid) => {
                let start = rd16(data, 18).unwrap_or(1).max(1);
                let (body, more) = self.modern_rx_flow_page(pid, start);
                arc_reply(pid, txn, opcode, if more { RESULT_MORE_PAGES } else { RESULT_SUCCESS }, &body)
            }
            OP_TX_FLOW_LABELS => ok(vec![0x02, 0x00]),
            OP_RX_PORT_RANGES => ok(vec![0x38, 0x00, 0x38, 0xFD, 0x38, 0xFE, 0x38, 0xFF]),
            // Unimplemented: say so at once rather than make the controller
            // wait out a timeout. 0x0030 is what firmware answers for an
            // operation its front end does not offer.
            _ => arc_reply(pid, txn, opcode, RESULT_FRONTEND_UNAVAILABLE, &[]),
        }
    }

    /// 0x1000 body: capability word, tx, rx, then the fixed tail the upstream
    /// sim sends (the parser reads tx at absolute 12, rx at 14).
    fn channel_count_body(&self) -> Vec<u8> {
        let tx = self.tx.len() as u16;
        let rx = self.rx.len() as u16;
        let modern = self.modern_flows.is_some() && self.advertise_flow_generation;
        let mut b = Vec::new();
        put16(&mut b, 0x0030 | if modern { CAPABILITY_MODERN_FLOWS } else { 0 });
        put16(&mut b, tx);
        put16(&mut b, rx);
        for v in [4u16, 8, 8, 32, 32, tx.saturating_add(rx), 1, 1] {
            put16(&mut b, v);
        }
        b.extend_from_slice(&[0; 12]);
        b
    }

    /// 0x1003 body: 34 bytes of pointers/fixed words, then strings. Pointer
    /// layout from the upstream sim: @6 model/board, @8 revision, @12 friendly
    /// hostname, @14 factory hostname, @16 friendly again, @30 0x2729.
    fn device_info_body(&self) -> Vec<u8> {
        const FIXED: usize = 34;
        let base = HEADER + FIXED;
        let model_id = z(&self.model_id);
        let revision = z(&self.software_version);
        let friendly = z(&self.name);
        let factory = z(&self.default_name);
        let p_model = base;
        let p_rev = p_model + model_id.len();
        let p_friendly = p_rev + revision.len();
        let p_factory = p_friendly + friendly.len();
        let mut b = vec![0u8; FIXED];
        set16(&mut b, 6, p_model as u16);
        set16(&mut b, 8, p_rev as u16);
        set16(&mut b, 10, 0x0500);
        set16(&mut b, 12, p_friendly as u16);
        set16(&mut b, 14, p_factory as u16);
        set16(&mut b, 16, p_friendly as u16);
        set16(&mut b, 30, 0x2729);
        b.extend(model_id);
        b.extend(revision);
        b.extend(friendly);
        b.extend(factory);
        b
    }

    /// 0x1100 body: [2, count] then (info code, value pointer) records, then
    /// u32 values — the layout `parse_device_settings` walks.
    fn settings_body(&self) -> Vec<u8> {
        let settings = [
            (0x8020u16, self.sample_rate),
            (0x8204, 1_000_000),
            (0x8205, self.latency_ns),
            (0x8301, self.latency_ns),
            (0x8302, 21_333_334),
            (0x8306, 150_000),
        ];
        let first_value = HEADER + 2 + settings.len() * 4;
        let mut b = vec![2, settings.len() as u8];
        for (i, (code, _)) in settings.iter().enumerate() {
            put16(&mut b, *code);
            put16(&mut b, (first_value + i * 4) as u16);
        }
        for (_, v) in settings {
            put32(&mut b, v);
        }
        b
    }

    /// 0x1101: latency write. Walk the (info code, pointer) records the
    /// request carries (`LATENCY_SET_PREAMBLE` upstream); 0x8205 configured
    /// and 0x8301 active must agree, as the upstream sim insists.
    fn apply_settings(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let count = usize::from(*data.get(11)?);
        let (mut configured, mut active) = (None, None);
        for i in 0..count {
            let at = 12 + i * 4;
            let code = rd16(data, at)?;
            let ptr = usize::from(rd16(data, at + 2)?);
            match code {
                0x8205 => configured = Some(rd32(data, ptr)?),
                0x8301 => active = Some(rd32(data, ptr)?),
                _ => {}
            }
        }
        let configured = configured?;
        if active.is_some_and(|a| a != configured) {
            return None;
        }
        self.latency_ns = configured;
        let mut b = vec![4, 4];
        for v in [0x8205u16, 28, 0x0211, 4, 0x8301, 32, 0x0310, 4] {
            put16(&mut b, v);
        }
        put32(&mut b, configured);
        put32(&mut b, configured);
        Some(b)
    }

    /// The 16-byte audio-format block every channel record points at:
    /// rate, 0x0101, encoding, 0x0400, encoding, encoding, capability bits.
    fn channel_metadata(&self) -> Vec<u8> {
        let caps = self.supported_encodings.iter().fold(0u16, |acc, e| {
            acc | match e {
                16 => 0x0002,
                24 => 0x0004,
                32 => 0x0008,
                _ => 0,
            }
        });
        let enc = u16::from(self.encoding);
        let mut b = Vec::with_capacity(16);
        put32(&mut b, self.sample_rate);
        for v in [0x0101, enc, 0x0400, enc, enc, caps] {
            put16(&mut b, v);
        }
        b
    }

    /// 0x2000 page: [n, n], n × (channel, flags, metadata ptr, name ptr),
    /// metadata, names. Reports FACTORY names — labels come from 0x2010.
    fn tx_info_page(&self, start: u16) -> (Vec<u8>, bool) {
        let (from, to, more) = window(start, self.tx.len(), TX_PER_PAGE);
        let n = to - from;
        if n == 0 {
            return (vec![0, 0], false);
        }
        let meta = self.channel_metadata();
        let meta_ptr = HEADER + 2 + n * 8;
        let mut strings = Vec::new();
        let mut b = vec![n as u8, n as u8];
        let strings_at = meta_ptr + meta.len();
        for i in from..to {
            put16(&mut b, (i + 1) as u16);
            put16(&mut b, 0x0007);
            put16(&mut b, meta_ptr as u16);
            put16(&mut b, (strings_at + strings.len()) as u16);
            strings.extend(z(&self.tx[i].default_name));
        }
        b.extend(meta);
        b.extend(strings);
        (b, more)
    }

    /// 0x2010 page: [n, n], n × (index, channel, name ptr), pad to 4, names.
    /// Reports the CURRENT name (label, else factory) for every channel.
    fn tx_names_page(&self, start: u16, end: u16) -> (Vec<u8>, bool) {
        let limit = if end == 0 { self.tx.len() } else { usize::from(end).min(self.tx.len()) };
        let (from, to, _) = window(start, limit, TX_PER_PAGE);
        let more = to < self.tx.len() && to - from == TX_PER_PAGE;
        let n = to - from;
        if n == 0 {
            return (vec![0, 0], false);
        }
        let mut strings_at = HEADER + 2 + n * 6;
        let pad = (4 - strings_at % 4) % 4;
        strings_at += pad;
        let mut strings = Vec::new();
        let mut b = vec![n as u8, n as u8];
        for i in from..to {
            put16(&mut b, (i + 1) as u16);
            put16(&mut b, (i + 1) as u16);
            put16(&mut b, (strings_at + strings.len()) as u16);
            strings.extend(z(self.tx[i].name()));
        }
        b.extend(std::iter::repeat_n(0u8, pad));
        b.extend(strings);
        (b, more)
    }

    /// 0x3000 page: [n, n], n × 20-byte record (channel, flags, metadata ptr,
    /// tx channel ptr, tx device ptr, rx name ptr, rx status, subscription
    /// status, 4 reserved), metadata, strings.
    fn rx_page(&self, start: u16) -> (Vec<u8>, bool) {
        let (from, to, more) = window(start, self.rx.len(), RX_PER_PAGE);
        let n = to - from;
        if n == 0 {
            return (vec![0, 0], false);
        }
        let meta = self.channel_metadata();
        let meta_ptr = HEADER + 2 + n * 20;
        let strings_at = meta_ptr + meta.len();
        let mut strings: Vec<u8> = Vec::new();
        let mut b = vec![n as u8, n as u8];
        for i in from..to {
            let number = (i + 1) as u16;
            let name_ptr = strings_at + strings.len();
            strings.extend(z(self.rx[i].name()));
            let (ch_ptr, dev_ptr, rx_status, sub_status) = match self.subscriptions.get(&number) {
                Some((ch, dev)) => {
                    let ch_ptr = strings_at + strings.len();
                    strings.extend(z(ch));
                    let dev_ptr = strings_at + strings.len();
                    strings.extend(z(dev));
                    (ch_ptr, dev_ptr, 0x0000u16, self.status_for(dev))
                }
                None => (0, 0, 0, 0),
            };
            put16(&mut b, number);
            put16(&mut b, 0x0006);
            put16(&mut b, meta_ptr as u16);
            put16(&mut b, ch_ptr as u16);
            put16(&mut b, dev_ptr as u16);
            put16(&mut b, name_ptr as u16);
            put16(&mut b, rx_status);
            put16(&mut b, sub_status);
            put32(&mut b, 0);
        }
        b.extend(meta);
        b.extend(strings);
        (b, more)
    }

    /// Subscription status the sim reports: 0x0004 SUBSCRIBE_SELF for a route
    /// to itself, else 0x0009 DYNAMIC (connected unicast) — a loopback sim has
    /// no way to fail flow setup, so it does not pretend to.
    fn status_for(&self, tx_device: &str) -> u16 {
        if tx_device == "." || tx_device == self.name {
            0x0004
        } else {
            0x0009
        }
    }

    /// 0x2013 / 0x3001 channel rename. RX layout: channel u16 @12, name
    /// pointer @14; TX: channel u32 @12 (low half @14), pointer @16. A pointer
    /// at or past the end of the packet (no name) resets to factory.
    fn apply_channel_name(&mut self, opcode: u16, data: &[u8]) -> bool {
        let (channel, ptr) = if opcode == OP_RX_CHANNEL_NAME_SET {
            (rd16(data, 12), rd16(data, 14))
        } else {
            (rd16(data, 14), rd16(data, 16))
        };
        let (Some(channel), Some(ptr)) = (channel, ptr) else { return false };
        let list = if opcode == OP_RX_CHANNEL_NAME_SET { &mut self.rx } else { &mut self.tx };
        let Some(slot) = usize::from(channel).checked_sub(1).and_then(|i| list.get_mut(i)) else {
            return false;
        };
        match cstr(data, usize::from(ptr)).filter(|s| !s.is_empty()) {
            Some(name) if name.len() <= NAME_MAX => slot.label = Some(name),
            Some(_) => return false,
            None => slot.label = None,
        }
        true
    }

    /// 0x3010: [0,0,2,count] at 8, then count × (0, rx u8, tx ch ptr, tx dev
    /// ptr) at 12. Both pointers 0 clears the route.
    fn apply_subscribe(&mut self, data: &[u8]) {
        let count = usize::from(data.get(11).copied().unwrap_or(0));
        for i in 0..count {
            let at = 12 + i * 6;
            let (Some(rx), Some(ch_ptr), Some(dev_ptr)) = (rd16(data, at), rd16(data, at + 2), rd16(data, at + 4))
            else {
                break;
            };
            if rx == 0 || usize::from(rx) > self.rx.len() {
                continue;
            }
            if ch_ptr == 0 && dev_ptr == 0 {
                self.subscriptions.remove(&rx);
                continue;
            }
            let ch = cstr(data, usize::from(ch_ptr)).unwrap_or_default();
            let mut dev = cstr(data, usize::from(dev_ptr)).unwrap_or_default();
            if dev == "." {
                dev = self.name.clone();
            }
            if !ch.is_empty() && !dev.is_empty() {
                self.subscriptions.insert(rx, (ch, dev));
            }
        }
    }

    /// 0x3014: u32 count @8, then count × u32 rx channel.
    fn apply_unsubscribe(&mut self, data: &[u8]) {
        let count = rd32(data, 8).unwrap_or(0) as usize;
        for i in 0..count.min(512) {
            match rd32(data, 12 + i * 4) {
                Some(rx) => {
                    self.subscriptions.remove(&(rx as u16));
                }
                None => break,
            }
        }
    }

    // ── Flows ──────────────────────────────────────────────────────────────

    /// Recompute the RX flows from the routes: one unicast flow per remote
    /// transmitter, a slot per distinct TX channel (feeding every RX channel
    /// routed to it). A transmitter keeps its flow id while it stays routed.
    /// Each transmitter whose slot list changed is told ([`PeerOp`]). Routes
    /// to this device itself travel no network flow. Returns whether any RX
    /// flow changed.
    fn rebuild_rx_flows(&mut self) -> bool {
        let mut wanted: BTreeMap<String, Vec<(String, Vec<u16>)>> = BTreeMap::new();
        for (rx, (ch, dev)) in &self.subscriptions {
            if *dev == self.name || dev == "." {
                continue;
            }
            let slots = wanted.entry(dev.clone()).or_default();
            match slots.iter_mut().find(|(name, _)| name == ch) {
                Some((_, fed)) => fed.push(*rx),
                None => slots.push((ch.clone(), vec![*rx])),
            }
        }
        let old = std::mem::take(&mut self.rx_flows);
        let kept: BTreeMap<&str, u16> =
            old.values().filter(|f| wanted.contains_key(&f.transmitter)).map(|f| (f.transmitter.as_str(), f.id)).collect();
        let mut used: Vec<u16> = kept.values().copied().collect();
        let mut next = BTreeMap::new();
        for (tx_device, slots) in wanted {
            let id = match kept.get(tx_device.as_str()) {
                Some(id) => *id,
                None => match (1..=MAX_FLOWS).find(|i| !used.contains(i)) {
                    Some(id) => id,
                    None => break, // a real device runs out of flows too
                },
            };
            used.push(id);
            let port = RX_FLOW_PORT_BASE + id;
            next.insert(id, SimRxFlow { id, transmitter: tx_device, address: self.address, port, slots });
        }
        self.rx_flows = next;
        // Tell every transmitter whose flow appeared, changed or went.
        let asks = |flows: &BTreeMap<u16, SimRxFlow>| -> BTreeMap<String, (u16, Vec<String>)> {
            flows.values().map(|f| (f.transmitter.clone(), (f.port, f.slots.iter().map(|(n, _)| n.clone()).collect()))).collect()
        };
        let (before, after) = (asks(&old), asks(&self.rx_flows));
        for (tx_device, (port, _)) in &before {
            if after.get(tx_device).is_none_or(|(p, _)| p != port) {
                self.peer_ops.push(self.unicast_op(tx_device, *port, Vec::new()));
            }
        }
        for (tx_device, (port, channels)) in &after {
            if before.get(tx_device) != Some(&(*port, channels.clone())) {
                self.peer_ops.push(self.unicast_op(tx_device, *port, channels.clone()));
            }
        }
        old != self.rx_flows
    }

    fn unicast_op(&self, tx_device: &str, port: u16, tx_channels: Vec<String>) -> PeerOp {
        PeerOp::UnicastFlow {
            tx_device: tx_device.to_string(),
            rx_device: self.name.clone(),
            address: self.address,
            port,
            tx_channels,
        }
    }

    /// Every flow request this device would make right now — what [`link`]
    /// replays so routes present at power-on get their TX flows.
    pub fn current_peer_ops(&self) -> Vec<PeerOp> {
        self.rx_flows
            .values()
            .map(|f| self.unicast_op(&f.transmitter, f.port, f.slots.iter().map(|(n, _)| n.clone()).collect()))
            .collect()
    }

    /// A receiver's request, on the transmitter's side: create, update or
    /// tear down the unicast TX flow to `address:port` (the flow's identity
    /// on both ends — it survives renames). Ignored unless it names this
    /// device. Publishes a TX flow change when anything changed.
    pub fn apply_peer_op(&mut self, op: &PeerOp) -> bool {
        let PeerOp::UnicastFlow { tx_device, rx_device, address, port, tx_channels } = op;
        if *tx_device != self.name {
            return false;
        }
        let existing = self.tx_flows.values().find(|f| !f.multicast && f.address == *address && f.port == *port).map(|f| f.id);
        let channels: Vec<u16> = tx_channels
            .iter()
            .map(|n| self.tx.iter().position(|c| c.name() == n).map(|i| i as u16 + 1).unwrap_or(0))
            .collect();
        let id = match (existing, channels.is_empty()) {
            (Some(id), true) => {
                self.tx_flows.remove(&id);
                self.publish(CONMON_TX_FLOW_CHANGE);
                return true;
            }
            (None, true) => return false,
            (Some(id), false) => id,
            (None, false) => match (1..=MAX_FLOWS).find(|i| !self.tx_flows.contains_key(i)) {
                Some(id) => id,
                None => return false,
            },
        };
        let flow = SimTxFlow { id, multicast: false, receiver: Some(rx_device.clone()), address: *address, port: *port, channels };
        let changed = self.tx_flows.insert(id, flow.clone()) != Some(flow);
        if changed {
            self.publish(CONMON_TX_FLOW_CHANGE);
        }
        changed
    }

    /// Legacy flow page: capacity 16, count, 16 absolute record pointers
    /// (slot `id - start`, 0 = empty), then the records — the captured page
    /// shape. `fix` turns a record's relative pointers absolute once its
    /// place (`at`, datagram offset) is known.
    fn legacy_flow_page(start: u16, records: Vec<(u16, Vec<u8>)>, fix: impl Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
        let cap = usize::from(LEGACY_FLOW_WINDOW);
        let mut b = vec![cap as u8, records.len() as u8];
        let mut at = HEADER + 2 + 2 * cap;
        let mut table = vec![0u16; cap];
        let mut data = Vec::new();
        for (id, mut r) in records {
            fix(&mut r, at);
            table[usize::from(id - start)] = at as u16;
            at += r.len();
            data.extend(r);
        }
        for p in table {
            put16(&mut b, p);
        }
        b.extend(data);
        b
    }

    /// The flows in the legacy window from `start`, and whether any lie past it.
    fn window_of<T>(flows: &BTreeMap<u16, T>, start: u16) -> (Vec<&T>, bool) {
        let end = start.saturating_add(LEGACY_FLOW_WINDOW);
        let inside = flows.range(start..end).map(|(_, f)| f).collect();
        (inside, flows.range(end..).next().is_some())
    }

    /// 0x2200 page (upstream legacy TX layout): id, type (0x0002 multicast /
    /// 0x0011 unicast), rate, encoding, one endpoint pointer, channel count,
    /// the pointer, the channels, then the `08 02 port ip` it points at.
    fn legacy_tx_flow_page(&self, start: u16) -> (Vec<u8>, bool) {
        let (flows, more) = Self::window_of(&self.tx_flows, start);
        let records = flows
            .iter()
            .map(|f| {
                let channels = if f.channels.is_empty() { vec![0] } else { f.channels.clone() };
                let mut r = Vec::new();
                put16(&mut r, f.id);
                put16(&mut r, if f.multicast { 0x0002 } else { 0x0011 });
                put32(&mut r, self.sample_rate);
                put32(&mut r, u32::from(self.encoding));
                put16(&mut r, 1);
                put16(&mut r, channels.len() as u16);
                put16(&mut r, 0); // endpoint pointer, made absolute below
                for c in &channels {
                    put16(&mut r, *c);
                }
                r.extend(endpoint8(f.address, f.port));
                (f.id, r)
            })
            .collect();
        let body = Self::legacy_flow_page(start, records, |r, at| {
            let endpoint = at + r.len() - 8;
            set16(r, 16, endpoint as u16);
        });
        (body, more)
    }

    /// 0x3200 page (the captured shipping-controller layout): id, flags 1,
    /// rate, encoding, 1 endpoint, n slots, bitmap words, then pointers to
    /// endpoint, slot bitmaps and a 16-byte status — laid out bitmaps first,
    /// then endpoint, then status, as captured. Status carries the latency.
    fn legacy_rx_flow_page(&self, start: u16) -> (Vec<u8>, bool) {
        let (flows, more) = Self::window_of(&self.rx_flows, start);
        let records = flows
            .iter()
            .map(|f| {
                let top = f.slots.iter().flat_map(|(_, fed)| fed.iter().copied()).max().unwrap_or(1);
                let words = usize::from(top).div_ceil(16).max(8);
                let n = f.slots.len().max(1);
                let mut r = Vec::new();
                put16(&mut r, f.id);
                put16(&mut r, 0x0001);
                put32(&mut r, self.sample_rate);
                put32(&mut r, u32::from(self.encoding));
                put16(&mut r, 1);
                put16(&mut r, n as u16);
                put16(&mut r, words as u16);
                let table = r.len();
                r.resize(table + 2 * (n + 2), 0);
                let mut targets = Vec::new();
                for s in 0..n {
                    let mut bitmap = vec![0u16; words];
                    for c in f.slots.get(s).map(|(_, fed)| fed.as_slice()).unwrap_or(&[]) {
                        let i = usize::from(c.saturating_sub(1));
                        bitmap[i / 16] |= 1 << (i % 16);
                    }
                    targets.push(r.len());
                    for w in bitmap {
                        put16(&mut r, w);
                    }
                }
                let endpoint = r.len();
                r.extend(endpoint8(f.address, f.port));
                let status = r.len();
                for v in [0x0009u16, 1, 0x0800, 0] {
                    put16(&mut r, v);
                }
                put32(&mut r, self.latency_ns);
                put32(&mut r, 0);
                // Table order: endpoints, slots, status (record-relative here).
                let order = std::iter::once(endpoint).chain(targets).chain(std::iter::once(status));
                for (i, t) in order.enumerate() {
                    set16(&mut r, table + 2 * i, t as u16);
                }
                (f.id, r)
            })
            .collect();
        let body = Self::legacy_flow_page(start, records, |r, at| {
            let n = usize::from(rd16(r, 14).unwrap_or(0));
            for i in 0..n + 2 {
                let rel = rd16(r, 18 + 2 * i).unwrap_or(0);
                set16(r, 18 + 2 * i, (at + usize::from(rel)) as u16);
            }
        });
        (body, more)
    }

    /// Each flow's name (its id, as the captures name them) and format
    /// (rate, encoding) — laid out BEFORE the records, as captured. Returns
    /// the bytes and each flow's (name, format) pointers.
    fn modern_flow_names(&self, ids: &[u16], at: usize) -> (Vec<u8>, Vec<(u16, u16)>) {
        let mut pre = Vec::new();
        let mut ptrs = Vec::new();
        for id in ids {
            let name = at + pre.len();
            pre.extend(z(&id.to_string()));
            if pre.len() % 2 == 1 {
                pre.push(0);
            }
            let format = at + pre.len();
            put32(&mut pre, self.sample_rate);
            put32(&mut pre, u32::from(self.encoding));
            ptrs.push((name as u16, format as u16));
        }
        (pre, ptrs)
    }

    /// 0x2600 body — the captured 2.8.9 TX flow status layout: 6 reserved,
    /// capacity 32, count, record pointers at 18; names/formats; then each
    /// record as five segments `[words to next, words to record end]` —
    /// identity (id, media 3, type, name/format pointers), peer (receiver
    /// name pointer), endpoint pointer, the channel slots `count ids… 0`,
    /// terminator — and the endpoints and receiver names after the records.
    /// One page: all upstream verified.
    fn modern_tx_flow_body(&self) -> Vec<u8> {
        let flows: Vec<&SimTxFlow> = self.tx_flows.values().collect();
        let ids: Vec<u16> = flows.iter().map(|f| f.id).collect();
        let (pre, names) = self.modern_flow_names(&ids, HEADER + 8 + 2 * flows.len());
        let record_len = |f: &SimTxFlow| 40 + 16 + 8 + (6 + 2 * f.channels.len()) + 4;
        let records_at = HEADER + 8 + 2 * flows.len() + pre.len();
        let post_at = records_at + flows.iter().map(|f| record_len(f)).sum::<usize>();
        let mut post = Vec::new();
        let mut far = Vec::new();
        for f in &flows {
            let endpoint = post_at + post.len();
            post.extend(endpoint8(f.address, f.port));
            let peer = match (&f.receiver, f.multicast) {
                (Some(r), false) => {
                    let at = post_at + post.len();
                    post.extend(z(r));
                    if post.len() % 2 == 1 {
                        post.push(0);
                    }
                    at
                }
                _ => 0,
            };
            far.push((endpoint as u16, peer as u16));
        }
        let mut b = vec![0u8; 6];
        b.push(MAX_FLOWS as u8);
        b.push(flows.len() as u8);
        let mut at = records_at;
        for f in &flows {
            put16(&mut b, at as u16);
            at += record_len(f);
        }
        b.extend(pre);
        for (i, f) in flows.iter().enumerate() {
            let len = record_len(f);
            let (name, format) = names[i];
            let (endpoint, peer) = far[i];
            let words = |from: usize| ((len - from) / 2) as u8;
            // Identity.
            b.extend([20, words(0)]);
            for v in [f.id, 0, 3, 1, 0, 0, if f.multicast { 0x0002 } else { 0x0011 }, 0, 0, name, format] {
                put16(&mut b, v);
            }
            b.extend([0u8; 16]);
            // Peer.
            b.extend([8, words(40)]);
            for v in [0, peer, if f.multicast { 0 } else { 0x0081 }, 1, 0, 0, 0] {
                put16(&mut b, v);
            }
            // Endpoint.
            b.extend([4, words(56)]);
            for v in [0x0101, endpoint, 0] {
                put16(&mut b, v);
            }
            // Slots: [w, w+2] count ids… 0.
            let w = 3 + f.channels.len() as u8;
            b.extend([w, w + 2]);
            put16(&mut b, f.channels.len() as u16);
            for c in &f.channels {
                put16(&mut b, *c);
            }
            put16(&mut b, 0);
            // End.
            b.extend([2, 0, 0, 0]);
        }
        b.extend(post);
        if flows.is_empty() {
            b.extend([0u8; 4]); // the captured empty status is 12 bytes of body
        }
        b
    }

    /// 0x3600 page from flow `start` — the captured fixed records: 84 bytes
    /// of kind 0x1422 on 0x2809 (92 / 0x1626 on 0x280F), name and format
    /// before the records, latency (ns) at +24, the endpoint inline, and the
    /// undecoded "receiver mapping" copied from the capture. Like the real
    /// thing it names no channels.
    fn modern_rx_flow_page(&self, pid: u16, start: u16) -> (Vec<u8>, bool) {
        let (size, kind, mapping_off, endpoint_off) =
            if pid == PROTOCOL_ARC_280F { (92, 0x1626u16, 58, 76) } else { (84, 0x1422u16, 54, 68) };
        let all: Vec<&SimRxFlow> = self.rx_flows.range(start..).map(|(_, f)| f).collect();
        let more = all.len() > MODERN_RX_FLOWS_PER_PAGE;
        let flows = &all[..all.len().min(MODERN_RX_FLOWS_PER_PAGE)];
        let ids: Vec<u16> = flows.iter().map(|f| f.id).collect();
        let (pre, names) = self.modern_flow_names(&ids, HEADER + 8 + 2 * flows.len());
        let records_at = HEADER + 8 + 2 * flows.len() + pre.len();
        let mut b = vec![0u8; 6];
        b.push(MAX_FLOWS as u8);
        b.push(flows.len() as u8);
        for i in 0..flows.len() {
            put16(&mut b, (records_at + i * size) as u16);
        }
        b.extend(pre);
        for (i, f) in flows.iter().enumerate() {
            let at = records_at + i * size;
            let (name, format) = names[i];
            let mapping = size - 8;
            let mut r = vec![0u8; size];
            for (off, v) in [
                (0, kind),
                (2, f.id),
                (6, 3),
                (8, 1),
                (14, 0x0001),
                (20, name),
                (22, format),
                (40, 0x0a0e),
                (mapping_off - 2, 0x0001),
                (mapping_off, (at + mapping) as u16),
                (endpoint_off - 8, 0x0400),
                (endpoint_off - 6, 0x0101),
                (endpoint_off - 4, (at + endpoint_off) as u16),
            ] {
                set16(&mut r, off, v);
            }
            r[24..28].copy_from_slice(&self.latency_ns.to_be_bytes());
            r[endpoint_off..endpoint_off + 8].copy_from_slice(&endpoint8(f.address, f.port));
            r[mapping..].copy_from_slice(&[0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x01, 0x00]);
            b.extend(r);
        }
        (b, more)
    }

    // ── CMC (0x1200 on 8800) ───────────────────────────────────────────────

    /// CMC registration (0x1001): the upstream sim's advertisement answer —
    /// device id, then the settings endpoint.
    fn handle_cmc(&mut self, data: &[u8]) -> Vec<u8> {
        let txn = rd16(data, 4).unwrap_or(0);
        let opcode = rd16(data, 6).unwrap_or(0);
        let mut body = vec![0, 0];
        body.extend_from_slice(&self.mac);
        body.extend_from_slice(&[0, 0]);
        put16(&mut body, 1);
        put16(&mut body, 0);
        body.extend_from_slice(&[127, 0, 0, 1]);
        put16(&mut body, DEVICE_SETTINGS_PORT);
        put16(&mut body, 0);
        arc_reply(PROTOCOL_CMC, txn, opcode, RESULT_SUCCESS, &body)
    }

    // ── Conmon / settings (0xFFFF + "Audinate") ────────────────────────────

    /// Settings/conmon requests. Each answers unicast (so a request/reply
    /// controller works) AND queues the publication a real device would
    /// multicast (so a send-and-listen controller works — see `outbox`).
    fn handle_conmon(&mut self, message_type: u16, data: &[u8]) -> Option<Vec<u8>> {
        let seq = rd16(data, 4).unwrap_or(0);
        let reply = match message_type {
            CONMON_IDENTIFY => {
                self.identify_count += 1;
                // Captured from an AVIO: message 0x0062, version 0x0738.
                self.conmon_packet(seq, [0x07, 0x38], CONMON_IDENTIFY_ACK, &[])
            }
            CONMON_SAMPLE_RATE_CONTROL => {
                let (mode, value) = (rd32(data, 32)?, rd32(data, 36)?);
                if mode == 1 && self.supported_sample_rates.contains(&value) {
                    self.sample_rate = value;
                }
                self.sample_rate_status(seq)
            }
            CONMON_ENCODING_CONTROL => {
                let (mode, value) = (rd32(data, 32)?, rd32(data, 36)?);
                if mode == 1 {
                    if let Ok(v) = u8::try_from(value) {
                        if self.supported_encodings.contains(&v) {
                            self.encoding = v;
                        }
                    }
                }
                self.encoding_status(seq)
            }
            CONMON_CLOCK_CONFIG => {
                // record at 24: rev, 0x0021, 100u32, primary flags @32, preferred @36
                let flags = rd16(data, 32).unwrap_or(0);
                if flags & 2 != 0 {
                    self.preferred_leader = data.get(36).copied().unwrap_or(0) == 1;
                }
                self.clock_status(seq)
            }
            CONMON_AES67_SET => {
                // tail: 00 00 00 64 | 00 01 present | 00 0x enabled
                if rd16(data, 32) == Some(1) {
                    self.aes67 = rd16(data, 34) == Some(1);
                }
                self.aes67_status(seq)
            }
            CONMON_LOCK_QUERY => self.lock_status(seq),
            CONMON_BOARD_QUERY => self.conmon_packet(seq, [0x07, 0x2A], CONMON_BOARD_INFO, &self.board_info()),
            CONMON_PRODUCT_QUERY => self.conmon_packet(seq, [0x07, 0x2A], CONMON_PRODUCT_INFO, &self.product_info()),
            _ => return None,
        };
        self.outbox.push(reply.clone());
        Some(reply)
    }

    /// Queue a bare change publication (as `conmon::encode_notification`
    /// shapes it: version 0x0724, four zero bytes).
    fn publish(&mut self, message_type: u16) {
        let seq = self.next_seq();
        let packet = self.bare_notification(seq, message_type);
        self.outbox.push(packet);
    }

    fn bare_notification(&self, seq: u16, message_type: u16) -> Vec<u8> {
        let v = VERSION_DEVICE.to_be_bytes();
        let mut p = self.conmon_packet(seq, [v[0], v[1]], message_type, &[]);
        // conmon_packet writes 4 zero bytes after the type — exactly the
        // bare publication's tail — so nothing more to add.
        p.truncate(CONMON_HEADER);
        p
    }

    /// Lock status (0x1009): record at 24 is exactly 24 bytes — state @8
    /// (0 = unlocked), status @10, holder count @12, id width 8 @14, table
    /// pointer @16 (0 when no holders). The sim is never locked.
    pub fn lock_status(&self, seq: u16) -> Vec<u8> {
        let mut c = vec![0u8; 16];
        c[6..8].copy_from_slice(&8u16.to_be_bytes());
        self.conmon_packet(seq, [0x07, 0x24], CONMON_LOCK_STATUS, &c)
    }

    /// A conmon packet: FFFF, length, seq, 0, MAC + 0000 (device id),
    /// "Audinate", 2-byte class, message type, 4 zero bytes, content @32.
    pub fn conmon_packet(&self, seq: u16, class: [u8; 2], message_type: u16, content: &[u8]) -> Vec<u8> {
        let mut p = Vec::with_capacity(CONMON_HEADER + content.len());
        put16(&mut p, PROTOCOL_SETTINGS);
        put16(&mut p, (CONMON_HEADER + content.len()) as u16);
        put16(&mut p, seq);
        put16(&mut p, 0);
        p.extend_from_slice(&self.mac);
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(b"Audinate");
        p.extend_from_slice(&class);
        put16(&mut p, message_type);
        p.extend_from_slice(&[0; 4]);
        p.extend_from_slice(content);
        p
    }

    /// Configurable-value status (0x0080 / 0x0082): the upstream sim's
    /// `_build_audio_capability_status_packet` content.
    fn capability_status(&self, seq: u16, message_type: u16, current: u32, supported: &[u32]) -> Vec<u8> {
        let mut c = Vec::new();
        put16(&mut c, 0x0018);
        put16(&mut c, supported.len() as u16);
        put32(&mut c, current);
        put32(&mut c, 0);
        put32(&mut c, 0x0002_0000);
        for v in supported {
            put32(&mut c, *v);
        }
        self.conmon_packet(seq, [0x07, 0x24], message_type, &c)
    }

    pub fn sample_rate_status(&self, seq: u16) -> Vec<u8> {
        self.capability_status(seq, CONMON_SAMPLE_RATE_STATUS, self.sample_rate, &self.supported_sample_rates)
    }

    pub fn encoding_status(&self, seq: u16) -> Vec<u8> {
        let supported: Vec<u32> = self.supported_encodings.iter().map(|e| u32::from(*e)).collect();
        self.capability_status(seq, CONMON_ENCODING_STATUS, u32::from(self.encoding), &supported)
    }

    /// PTP clock status (0x0020), record revision 0x072A as the upstream sim
    /// sends it: clock state 3 (disciplined) @8, servo 3 (synchronized) @10,
    /// source 0 (internal) @12, preferred leader @14, stratum @15, the
    /// device's own PTPv1 UUID (its MAC) @0x14, one base port @0x30 whose
    /// state is 6 (master = leader) or 9 (slave = follower).
    pub fn clock_status(&self, seq: u16) -> Vec<u8> {
        // content = record from byte 8 on (bytes 0..8 of the record are the
        // class/type/zero words conmon_packet writes).
        let mut c = vec![0u8; 120];
        c[0..8].copy_from_slice(&[0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00, 0x9F]);
        c[6] = u8::from(self.preferred_leader);
        c[12..18].copy_from_slice(&self.mac); // record 0x14
        let leader_mac = if self.clock_leader { self.mac } else { [0x02, 0, 0, 0, 0, 1] };
        c[20..26].copy_from_slice(&leader_mac); // record 0x1c master
        c[28..34].copy_from_slice(&leader_mac); // record 0x24 grandmaster
        c[36..38].copy_from_slice(&1u16.to_be_bytes()); // record 0x2c port count
        let state: u16 = if self.clock_leader { 6 } else { 9 };
        c[40..42].copy_from_slice(&state.to_be_bytes()); // record 0x30 port 0
        self.conmon_packet(seq, [0x07, 0x2A], CONMON_CLOCK_STATUS, &c)
    }

    pub fn aes67_status(&self, seq: u16) -> Vec<u8> {
        // one state byte @0x21: bit 0 running now, bit 1 configured
        let mut c = vec![0u8; 4];
        c[1] = u8::from(self.aes67) | (u8::from(self.aes67) << 1);
        self.conmon_packet(seq, [0x07, 0x2A], CONMON_AES67_STATUS, &c)
    }

    fn board_info(&self) -> Vec<u8> {
        let mut c = vec![0u8; 200];
        c[0..4].copy_from_slice(&[4, 1, 0, 6]);
        c[4..8].copy_from_slice(&[4, 1, 0, 3]);
        c[0x16] = 0x10;
        c[0x23] = 2;
        c[0x27] = 1;
        c[0x28..0x2C].copy_from_slice(&[1, 0, 0, 0]);
        c[0xBB] = 0x1F;
        let board = self.name.as_bytes();
        let n = board.len().min(8);
        c[12..12 + n].copy_from_slice(&board[..n]);
        c[0x38..0x38 + n].copy_from_slice(&board[..n]);
        c
    }

    fn product_info(&self) -> Vec<u8> {
        let mut c = vec![0u8; 336];
        let mf = self.manufacturer.as_bytes();
        let model = self.model.as_bytes();
        let board = self.name.as_bytes();
        c[0..mf.len().min(8)].copy_from_slice(&mf[..mf.len().min(8)]);
        c[8..8 + board.len().min(8)].copy_from_slice(&board[..board.len().min(8)]);
        c[0x2C..0x2C + mf.len().min(16)].copy_from_slice(&mf[..mf.len().min(16)]);
        c[0xAC..0xAC + model.len().min(16)].copy_from_slice(&model[..model.len().min(16)]);
        c[0x1C..0x20].copy_from_slice(&[0, 1, 0, 0]);
        c
    }

    // ── Unsolicited packets ───────────────────────────────────────────────

    fn next_seq(&mut self) -> u16 {
        let s = self.notification_seq;
        self.notification_seq = self.notification_seq.wrapping_add(1).max(1);
        s
    }

    /// A conmon notification as the device multicasts it to
    /// 224.0.0.231:8702. Known types carry their real content; any other type
    /// carries an empty body.
    pub fn notification(&mut self, message_type: u16) -> Vec<u8> {
        let seq = self.next_seq();
        match message_type {
            CONMON_SAMPLE_RATE_STATUS => self.sample_rate_status(seq),
            CONMON_ENCODING_STATUS => self.encoding_status(seq),
            CONMON_CLOCK_STATUS => self.clock_status(seq),
            CONMON_AES67_STATUS => self.aes67_status(seq),
            CONMON_LOCK_STATUS => self.lock_status(seq),
            other => self.bare_notification(seq, other),
        }
    }

    /// A heartbeat as the device multicasts it to 224.0.0.233:8708 — the
    /// upstream sim's `_send_heartbeat`: start code 0xFFFE, class 0x0008,
    /// a 16-byte 0x8001 record and a 0x8002 peak record (one 0xFF byte per
    /// channel = "signal present").
    pub fn heartbeat(&mut self) -> Vec<u8> {
        let ctr = self.next_seq();
        let tx = self.tx.len();
        let rx = self.rx.len();
        let mut c = Vec::new();
        for v in [16u16, 0x8001, 4, 4, ctr, 0] {
            put16(&mut c, v);
        }
        put32(&mut c, 0);
        let peaks = tx + rx;
        let payload = (12 + peaks + 3) & !3;
        let record = 12 + payload;
        let padding = record.saturating_sub(24 + peaks);
        for v in [record as u16, 0x8002, 4, payload as u16, ctr, 0, tx as u16, 0, rx as u16, 0, 24, 0] {
            put16(&mut c, v);
        }
        c.extend(std::iter::repeat_n(0xFFu8, peaks));
        c.extend(std::iter::repeat_n(0u8, padding));
        let mut p = self.conmon_packet(ctr, [0x00, 0x08], 0x0001, &c);
        p[0..2].copy_from_slice(&0xFFFEu16.to_be_bytes());
        // class/type bytes 24..32 exactly as upstream: 00 08 00 01 10 00 00 00
        p[28] = 0x10;
        p
    }
}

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

// ════════════════════════════════════════════════════════════════════════════
// PortMapTransport
// ════════════════════════════════════════════════════════════════════════════

/// Wraps a transport and rewrites (address, default port) to the port a sim
/// actually bound. Unmapped destinations pass through untouched — so a sim's
/// ARC port, already advertised over "mDNS", needs no entry.
pub struct PortMapTransport {
    inner: Arc<dyn Transport>,
    map: RwLock<HashMap<(IpAddr, u16), u16>>,
}

impl PortMapTransport {
    pub fn new(inner: Arc<dyn Transport>) -> Self {
        Self { inner, map: RwLock::new(HashMap::new()) }
    }

    /// Send `default_port` on `addr` to `actual_port` instead.
    pub fn map(&self, addr: IpAddr, default_port: u16, actual_port: u16) {
        self.map.write().unwrap_or_else(|p| p.into_inner()).insert((addr, default_port), actual_port);
    }

    /// Map every default port of `device`.
    pub fn add(&self, device: &VirtualDevice) {
        for (from, to) in device.port_map() {
            self.map(device.address(), from, to);
        }
    }

    /// Where a packet for `addr:port` really goes.
    pub fn resolve(&self, addr: IpAddr, port: u16) -> u16 {
        self.map.read().unwrap_or_else(|p| p.into_inner()).get(&(addr, port)).copied().unwrap_or(port)
    }
}

impl Transport for PortMapTransport {
    fn request(
        &self,
        addr: IpAddr,
        port: u16,
        transaction_id: u16,
        packet: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        self.inner.request(addr, self.resolve(addr, port), transaction_id, packet, timeout)
    }

    fn send(&self, addr: IpAddr, port: u16, packet: &[u8]) -> Result<(), TransportError> {
        self.inner.send(addr, self.resolve(addr, port), packet)
    }
}

/// Convenience for callers that want the socket address a sim answers ARC on.
pub fn arc_endpoint(device: &VirtualDevice) -> SocketAddr {
    SocketAddr::new(device.address(), device.arc_port())
}

// ════════════════════════════════════════════════════════════════════════════
// Byte helpers (local on purpose — see "WHY ITS OWN ENCODERS")
// ════════════════════════════════════════════════════════════════════════════

/// An ARC reply: protocol, length, transaction, opcode, result, body.
pub fn arc_reply(protocol_id: u16, txn: u16, opcode: u16, result: u16, body: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(HEADER + body.len());
    put16(&mut p, protocol_id);
    put16(&mut p, (HEADER + body.len()) as u16);
    put16(&mut p, txn);
    put16(&mut p, opcode);
    put16(&mut p, result);
    p.extend_from_slice(body);
    p
}

/// Page window: channels `from..to` (0-based) starting at 1-based `start`,
/// at most `per_page`, and whether more follow.
fn window(start: u16, total: usize, per_page: usize) -> (usize, usize, bool) {
    let from = usize::from(start.max(1)) - 1;
    if from >= total {
        return (0, 0, false);
    }
    let to = (from + per_page).min(total);
    (from, to, to < total)
}

/// Starting and ending channel from a channel query: [0,0,0,1,start,end] at 8.
fn page_query(data: &[u8]) -> (u16, u16) {
    (rd16(data, 12).unwrap_or(1).max(1), rd16(data, 14).unwrap_or(0))
}

fn valid_device_name(name: &str) -> bool {
    !name.starts_with('-')
        && !name.ends_with('-')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn property_directory_body() -> Vec<u8> {
    let props: [(u16, u16); 6] =
        [(0x8020, 1), (0x8204, 3), (0x8205, 3), (0x8301, 3), (0x8302, 1), (0x8306, 1)];
    let mut b = Vec::new();
    put16(&mut b, props.len() as u16);
    for (id, flags) in props {
        put16(&mut b, id);
        put16(&mut b, flags);
    }
    b
}

/// `08 02 port ipv4` — the endpoint descriptor every flow capture carries
/// (0.0.0.0 when the sim has no address yet).
fn endpoint8(address: Option<Ipv4Addr>, port: u16) -> [u8; 8] {
    let ip = address.unwrap_or(Ipv4Addr::UNSPECIFIED).octets();
    let p = port.to_be_bytes();
    [8, 2, p[0], p[1], ip[0], ip[1], ip[2], ip[3]]
}

fn z(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}
fn rd16(d: &[u8], at: usize) -> Option<u16> {
    d.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}
fn rd32(d: &[u8], at: usize) -> Option<u32> {
    d.get(at..at + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}
fn put16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}
fn put32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_be_bytes());
}
fn set16(v: &mut [u8], at: usize, x: u16) {
    v[at..at + 2].copy_from_slice(&x.to_be_bytes());
}
/// NUL-terminated string at `at`; `None` if `at` is 0 or out of range.
fn cstr(d: &[u8], at: usize) -> Option<String> {
    if at == 0 || at >= d.len() {
        return None;
    }
    let end = d[at..].iter().position(|b| *b == 0).map(|p| at + p).unwrap_or(d.len());
    Some(String::from_utf8_lossy(&d[at..end]).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(pid: u16, txn: u16, opcode: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        put16(&mut p, pid);
        put16(&mut p, (8 + payload.len()) as u16);
        put16(&mut p, txn);
        put16(&mut p, opcode);
        p.extend_from_slice(payload);
        p
    }

    fn page(start: u16) -> [u8; 8] {
        let s = start.to_be_bytes();
        [0, 0, 0, 1, s[0], s[1], 0, 0]
    }

    fn state(tx: u16, rx: u16) -> DeviceState {
        DeviceState::new(&VirtualDeviceConfig::new("Sim-A", tx, rx))
    }

    /// Upstream `build_device_name(0x1234)` bytes; reply must echo the id and
    /// carry the NUL-terminated name, with a length field that agrees.
    #[test]
    fn device_name_round_trip_matches_the_upstream_request() {
        let mut s = state(2, 2);
        let r = s.handle(&[0x27, 0xFF, 0x00, 0x0A, 0x12, 0x34, 0x10, 0x02, 0x00, 0x00]).unwrap();
        assert_eq!(&r[..10], &[0x27, 0xFF, 0x00, 0x10, 0x12, 0x34, 0x10, 0x02, 0x00, 0x01]);
        assert_eq!(&r[10..], b"Sim-A\0");
    }

    #[test]
    fn channel_count_sits_at_the_offsets_the_parser_reads() {
        let mut s = state(40, 20);
        let r = s.handle(&req(PROTOCOL_ARC, 7, OP_CHANNEL_COUNT, &[0, 0])).unwrap();
        assert_eq!(rd16(&r, 12), Some(40));
        assert_eq!(rd16(&r, 14), Some(20));
    }

    /// Captured `build_set_device_name("AVIO", 0)` bytes (protocol.rs test).
    #[test]
    fn set_device_name_accepts_the_captured_request_and_validates() {
        let mut s = state(1, 1);
        let captured = [0x28, 0x09, 0x00, 0x0F, 0x00, 0x00, 0x10, 0x01, 0x00, 0x00, 0x41, 0x56, 0x49, 0x4F, 0x00];
        let r = s.handle(&captured).unwrap();
        assert_eq!(rd16(&r, 8), Some(RESULT_SUCCESS));
        assert_eq!(s.name, "AVIO");
        let bad = req(PROTOCOL_ARC_2809, 1, OP_DEVICE_NAME_SET, b"\0\0bad name\0");
        assert_eq!(rd16(&s.handle(&bad).unwrap(), 8), Some(RESULT_ERROR));
        let reset = req(PROTOCOL_ARC, 2, OP_DEVICE_NAME_SET, &[0, 0]);
        s.handle(&reset).unwrap();
        assert_eq!(s.name, "Sim-A");
    }

    #[test]
    fn rx_pages_are_sixteen_and_say_more_only_when_full() {
        let mut s = state(2, 20);
        let r1 = s.handle(&req(PROTOCOL_ARC, 1, OP_RX_CHANNELS, &page(1))).unwrap();
        assert_eq!(rd16(&r1, 8), Some(RESULT_MORE_PAGES));
        assert_eq!(&r1[10..12], &[16, 16]);
        let r2 = s.handle(&req(PROTOCOL_ARC, 2, OP_RX_CHANNELS, &page(17))).unwrap();
        assert_eq!(rd16(&r2, 8), Some(RESULT_SUCCESS));
        assert_eq!(&r2[10..12], &[4, 4]);
        assert_eq!(rd16(&r2, 12), Some(17), "first record is channel 17");
    }

    #[test]
    fn subscribe_then_read_back_then_unsubscribe() {
        let mut s = state(2, 4);
        // Upstream build_add_subscriptions([(2, "01", "Sim-B")]) layout:
        // [0,0,2,1] + (0,2,chptr,devptr) + pad to 44 + strings at 8+44 = 52.
        let mut payload = vec![0, 0, 2, 1, 0, 2, 0, 52, 0, 55];
        payload.resize(44, 0);
        payload.extend_from_slice(b"01\0Sim-B\0");
        s.handle(&req(PROTOCOL_ARC, 3, OP_SUBSCRIPTION_ADD, &payload)).unwrap();
        assert_eq!(s.subscriptions.get(&2), Some(&("01".to_string(), "Sim-B".to_string())));

        let r = s.handle(&req(PROTOCOL_ARC, 4, OP_RX_CHANNELS, &page(1))).unwrap();
        let rec = HEADER + 2 + 20; // channel 2
        assert_eq!(rd16(&r, rec), Some(2));
        assert_eq!(cstr(&r, usize::from(rd16(&r, rec + 6).unwrap())).as_deref(), Some("01"));
        assert_eq!(cstr(&r, usize::from(rd16(&r, rec + 8).unwrap())).as_deref(), Some("Sim-B"));
        assert_eq!(rd16(&r, rec + 14), Some(0x0009));

        // build_remove_subscriptions(&[2]): u32 count, u32 channel.
        s.handle(&req(PROTOCOL_ARC, 5, OP_SUBSCRIPTION_REMOVE, &[0, 0, 0, 1, 0, 0, 0, 2])).unwrap();
        assert!(s.subscriptions.is_empty());
    }

    #[test]
    fn tx_info_reports_factory_names_and_tx_names_report_labels() {
        let mut s = state(3, 1);
        // Upstream channel_name_payload(Tx, 2, Some("Kick")).
        let mut payload = vec![0, 0, 2, 1, 0, 0, 0, 2, 0x00, 0x18, 0, 0, 0, 0, 0, 0];
        payload.extend_from_slice(b"Kick\0");
        s.handle(&req(PROTOCOL_ARC_2729, 6, OP_TX_CHANNEL_NAME_SET, &payload)).unwrap();
        assert_eq!(s.tx[1].name(), "Kick");

        let info = s.handle(&req(PROTOCOL_ARC, 7, OP_TX_CHANNELS, &page(1))).unwrap();
        let second = HEADER + 2 + 8;
        assert_eq!(cstr(&info, usize::from(rd16(&info, second + 6).unwrap())).as_deref(), Some("02"));
        let names = s.handle(&req(PROTOCOL_ARC, 8, OP_TX_CHANNEL_NAMES, &[0, 0, 0, 1, 0, 1, 0, 3])).unwrap();
        let second = HEADER + 2 + 6;
        assert_eq!(rd16(&names, second + 2), Some(2));
        assert_eq!(cstr(&names, usize::from(rd16(&names, second + 4).unwrap())).as_deref(), Some("Kick"));
        // strings are 4-aligned, as upstream pads them
        assert_eq!(usize::from(rd16(&names, HEADER + 2 + 4).unwrap()) % 4, 0);
    }

    #[test]
    fn tx_info_pages_at_thirty_two() {
        let mut s = state(40, 1);
        let r = s.handle(&req(PROTOCOL_ARC, 1, OP_TX_CHANNELS, &page(1))).unwrap();
        assert_eq!(rd16(&r, 8), Some(RESULT_MORE_PAGES));
        assert_eq!(r[10], 32);
        let r = s.handle(&req(PROTOCOL_ARC, 2, OP_TX_CHANNELS, &page(33))).unwrap();
        assert_eq!((rd16(&r, 8), r[10]), (Some(RESULT_SUCCESS), 8));
    }

    /// Upstream `build_set_latency(2.0)` — preamble + 2_000_000 ns twice.
    #[test]
    fn latency_write_uses_the_upstream_record_walk() {
        let mut s = state(1, 1);
        let mut payload = vec![0, 0];
        payload.extend_from_slice(&[
            0x05, 0x04, 0x82, 0x05, 0x00, 0x20, 0x02, 0x11, 0x00, 0x04, 0x83, 0x01, 0x00, 0x24, 0x03, 0x10,
            0x00, 0x04, 0x83, 0x02, 0x83, 0x06,
        ]);
        payload.extend_from_slice(&2_000_000u32.to_be_bytes());
        payload.extend_from_slice(&2_000_000u32.to_be_bytes());
        let r = s.handle(&req(PROTOCOL_ARC, 9, OP_DEVICE_SETTINGS_SET, &payload)).unwrap();
        assert_eq!(rd16(&r, 8), Some(RESULT_SUCCESS));
        assert_eq!(s.latency_ns, 2_000_000);
        let settings = s.handle(&req(PROTOCOL_ARC, 10, OP_DEVICE_SETTINGS, &[0, 0])).unwrap();
        // 0x8205 is the third record; its pointer leads to the value.
        assert_eq!(rd16(&settings, HEADER + 2 + 8), Some(0x8205));
        let ptr = usize::from(rd16(&settings, HEADER + 2 + 10).unwrap());
        assert_eq!(rd32(&settings, ptr), Some(2_000_000));
    }

    fn settings_req(seq: u16, suffix: u8, tail: &[u8]) -> Vec<u8> {
        let mut body = vec![0, 0, b'R', b'T', 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(b"Audinate");
        body.push(0x07);
        body.push(suffix);
        body.extend_from_slice(tail);
        let mut p = Vec::new();
        put16(&mut p, PROTOCOL_SETTINGS);
        put16(&mut p, (6 + body.len()) as u16);
        put16(&mut p, seq);
        p.extend(body);
        p
    }

    /// Upstream `build_set_sample_rate(96000)` / `build_identify`.
    #[test]
    fn sample_rate_and_identify_over_settings() {
        let mut s = state(1, 1);
        let mut tail = vec![0x00, 0x81, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x01];
        tail.extend_from_slice(&96_000u32.to_be_bytes());
        let r = s.handle(&settings_req(0x44, 0x27, &tail)).unwrap();
        assert_eq!(s.sample_rate, 96_000);
        assert_eq!(rd16(&r, 4), Some(0x44), "sequence echoed for the transport");
        assert_eq!(rd16(&r, 26), Some(CONMON_SAMPLE_RATE_STATUS));
        assert_eq!(rd32(&r, 36), Some(96_000));
        assert_eq!(usize::from(rd16(&r, 2).unwrap()), r.len());

        let r = s.handle(&settings_req(0x45, 0x31, &[0x00, 0x63, 0x00, 0x00, 0x00, 0x64])).unwrap();
        assert_eq!(s.identify_count, 1);
        assert_eq!(&r[16..24], b"Audinate");
    }

    #[test]
    fn heartbeat_matches_the_upstream_shape() {
        let mut s = state(2, 2);
        let hb = s.heartbeat();
        assert_eq!(rd16(&hb, 0), Some(0xFFFE));
        assert_eq!(usize::from(rd16(&hb, 2).unwrap()), hb.len());
        assert_eq!(&hb[24..32], &[0, 8, 0, 1, 0x10, 0, 0, 0]);
        assert_eq!(&hb[8..14], &s.mac);
    }

    #[test]
    fn hostile_bytes_never_panic() {
        let mut s = state(3, 3);
        for len in 0..200usize {
            let mut d: Vec<u8> = (0..len).map(|i| ((i * 73 + len * 19) & 0xFF) as u8).collect();
            let _ = s.handle(&d);
            if len >= 4 {
                d[2..4].copy_from_slice(&(len as u16).to_be_bytes());
                for pid in [PROTOCOL_ARC, PROTOCOL_CMC, PROTOCOL_SETTINGS] {
                    d[0..2].copy_from_slice(&pid.to_be_bytes());
                    let _ = s.handle(&d);
                }
            }
        }
    }

    #[test]
    fn a_virtual_device_answers_over_loopback_and_the_port_map_routes_to_it() {
        let dev = VirtualDevice::start(VirtualDeviceConfig::new("Loop", 2, 2)).expect("bind loopback");
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        sock.send_to(&req(PROTOCOL_ARC, 0x0101, OP_DEVICE_NAME, &[0, 0]), arc_endpoint(&dev)).unwrap();
        let mut buf = [0u8; 512];
        let (n, from) = sock.recv_from(&mut buf).unwrap();
        assert_eq!(from.ip(), dev.address());
        assert_eq!(&buf[10..n], b"Loop\0");

        let map = PortMapTransport::new(Arc::new(crate::transport::MockTransport::new()));
        map.add(&dev);
        assert_eq!(map.resolve(dev.address(), DEVICE_CONTROL_PORT), dev.control_port());
        assert_eq!(map.resolve(dev.address(), 9999), 9999);
        assert!(dev.advertisements().iter().any(|a| matches!(a,
            Advertisement::Resolved { service, port, .. } if service == "arc" && *port == dev.arc_port())));
        dev.stop();
    }

    // ── Flows ──────────────────────────────────────────────────────────────
    // The sim's flow pages are checked with the PROTOCOL parsers (which are
    // pinned to upstream's captured bytes) — the two were written apart.

    use crate::protocol::flows::{self, FlowGeneration};

    /// A desk routing Kick → rx 1 and 3, Snare → rx 2 from "Stage", and the
    /// stage those routes were negotiated with.
    fn routed_pair(modern: bool) -> (DeviceState, DeviceState) {
        let mut desk = VirtualDeviceConfig::new("Desk", 2, 4)
            .with_subscription(1, "Kick", "Stage")
            .with_subscription(2, "Snare", "Stage")
            .with_subscription(3, "Kick", "Stage")
            .with_subscription(4, "01", "Desk"); // to itself: no network flow
        let mut stage = VirtualDeviceConfig::new("Stage", 3, 0).with_tx_names(&["Kick", "Snare", "Hat"]);
        if modern {
            desk = desk.modern_flows();
            stage = stage.modern_flows();
        }
        let mut desk = DeviceState::new(&desk);
        desk.set_address(Ipv4Addr::new(127, 0, 0, 20));
        let mut stage = DeviceState::new(&stage);
        for op in std::mem::take(&mut desk.peer_ops) {
            stage.apply_peer_op(&op);
        }
        (desk, stage)
    }

    fn ask(s: &mut DeviceState, r: crate::protocol::Request) -> Vec<u8> {
        s.handle(&r.bytes).expect("an answer")
    }

    #[test]
    fn legacy_flow_pages_carry_the_routes_on_both_ends() {
        let (mut desk, mut stage) = routed_pair(false);
        let rx = flows::parse_rx_flows(&ask(&mut desk, flows::request_rx_flows(1, 0))).unwrap();
        assert!(!rx.more);
        assert_eq!(rx.items.len(), 1, "one flow per transmitter; the self-route has none");
        let f = &rx.items[0];
        assert_eq!((f.id, f.multicast, f.port), (1, false, Some(0x3801)));
        assert_eq!(f.address, Some("127.0.0.20".parse().unwrap()));
        assert_eq!(f.channels, vec![1, 3, 2], "slot 1 (Kick) feeds rx 1 and 3, slot 2 (Snare) rx 2");
        assert_eq!((f.sample_rate, f.encoding, f.latency_us), (Some(48_000), Some(24), Some(1000)));

        let tx = flows::parse_tx_flows(&ask(&mut stage, flows::request_tx_flows(2, 0))).unwrap();
        let t = &tx.items[0];
        assert_eq!((t.id, t.multicast, t.address, t.port), (1, false, f.address, f.port), "same destination on both ends");
        assert!(t.channels.is_empty(), "legacy unicast TX records' channels are not decoded upstream");
        assert_eq!(stage.tx_flows[&1].channels, vec![1, 2]);
        // A modern query to a legacy device is refused, not answered empty.
        let r = ask(&mut stage, flows::request_tx_flows_2809(PROTOCOL_ARC_2809, 3).unwrap());
        assert_eq!(rd16(&r, 8), Some(RESULT_FRONTEND_UNAVAILABLE));
        // Past the window: empty.
        assert!(flows::parse_tx_flows(&ask(&mut stage, flows::request_tx_flows(4, 1))).unwrap().items.is_empty());
    }

    #[test]
    fn modern_flow_pages_carry_the_routes_and_refuse_legacy() {
        let (mut desk, mut stage) = routed_pair(true);
        let count = ask(&mut stage, crate::protocol::arc::request_channel_count(1));
        assert!(crate::protocol::arc::parse_channel_count_detail(&count).unwrap().modern_flow_authoring);
        let g = FlowGeneration::Modern(PROTOCOL_ARC_2809);
        let tx = flows::parse_tx_flows(&ask(&mut stage, flows::request_tx_flows_in(g, 1, 1).unwrap().unwrap())).unwrap();
        let t = &tx.items[0];
        assert_eq!((t.id, t.multicast, t.peer.as_deref()), (1, false, Some("Desk")));
        assert_eq!(t.channels, vec![1, 2], "Kick, Snare in slot order");
        assert_eq!((t.address, t.port), (Some("127.0.0.20".parse().unwrap()), Some(0x3801)));

        let rx = flows::parse_rx_flows(&ask(&mut desk, flows::request_rx_flows_in(g, 2, 1).unwrap())).unwrap();
        let f = &rx.items[0];
        assert_eq!((f.id, f.address, f.port, f.latency_us), (1, t.address, t.port, Some(1000)));
        assert!(f.channels.is_empty(), "the modern receiver mapping is undecoded");
        let r = ask(&mut desk, flows::request_rx_flows(3, 0));
        assert_eq!(rd16(&r, 8), Some(RESULT_FRONTEND_UNAVAILABLE));
        // The 0x280F records (92 bytes) parse too.
        desk.modern_flows = Some(PROTOCOL_ARC_280F);
        let g = FlowGeneration::Modern(PROTOCOL_ARC_280F);
        let rx = flows::parse_rx_flows(&ask(&mut desk, flows::request_rx_flows_in(g, 4, 1).unwrap())).unwrap();
        assert_eq!(rx.items[0].port, Some(0x3801));
    }

    #[test]
    fn unsubscribing_tears_the_transmitters_flow_down() {
        let (mut desk, mut stage) = routed_pair(true);
        // Unsubscribe rx 2 (Snare): the stage's flow shrinks to Kick.
        desk.handle(&req(PROTOCOL_ARC, 5, OP_SUBSCRIPTION_REMOVE, &[0, 0, 0, 1, 0, 0, 0, 2])).unwrap();
        assert!(desk.outbox.len() >= 2, "rx channel + rx flow change published");
        for op in std::mem::take(&mut desk.peer_ops) {
            assert!(stage.apply_peer_op(&op));
        }
        assert_eq!(stage.tx_flows[&1].channels, vec![1]);
        desk.handle(&req(PROTOCOL_ARC, 6, OP_SUBSCRIPTION_REMOVE, &[0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 3])).unwrap();
        assert!(desk.rx_flows.is_empty());
        for op in std::mem::take(&mut desk.peer_ops) {
            stage.apply_peer_op(&op);
        }
        assert!(stage.tx_flows.is_empty());
        let tx = flows::parse_tx_flows(&ask(&mut stage, flows::request_tx_flows_2809(PROTOCOL_ARC_2809, 7).unwrap())).unwrap();
        assert!(tx.items.is_empty());
    }

    #[test]
    fn modern_rx_flows_page_past_sixteen() {
        let mut config = VirtualDeviceConfig::new("Big", 0, 20).modern_flows();
        for n in 1..=20u16 {
            config = config.with_subscription(n, "01", &format!("Tx{n}"));
        }
        let mut s = DeviceState::new(&config);
        let g = FlowGeneration::Modern(PROTOCOL_ARC_2809);
        let p1 = flows::parse_rx_flows(&ask(&mut s, flows::request_rx_flows_in(g, 1, 1).unwrap())).unwrap();
        assert!(p1.more);
        assert_eq!(p1.items.len(), 16);
        let p2 = flows::parse_rx_flows(&ask(&mut s, flows::request_rx_flows_in(g, 2, 17).unwrap())).unwrap();
        assert!(!p2.more);
        assert_eq!(p2.items.iter().map(|f| f.id).collect::<Vec<_>>(), vec![17, 18, 19, 20]);
    }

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
