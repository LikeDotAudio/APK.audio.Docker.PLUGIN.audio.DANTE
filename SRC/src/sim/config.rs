// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! What a sim is before anything changes it: [`VirtualDeviceConfig`], its
//! builders, and the stable name-derived MAC.

use crate::protocol::PROTOCOL_ARC_2809;
use std::net::Ipv4Addr;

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
