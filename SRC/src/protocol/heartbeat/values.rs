// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The shapes a heartbeat decodes into. No logic lives here.

use crate::model::{ClockStatus, Direction};

/// Traffic on one network interface (0 = primary, 1 = secondary…).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InterfaceTraffic {
    pub index: u16,
    pub tx_bits_per_second: u64,
    pub rx_bits_per_second: u64,
    /// Cumulative since the device's last counter reset.
    pub tx_errors: u32,
    pub rx_errors: u32,
    /// Link speed, Mbit/s — only the conmon 0x0040 message reports it.
    pub speed_mbps: Option<u32>,
}

/// Health of one receive flow (0-based flow index, as the device numbers
/// them). Latency and late packets arrive in separate records; either may be
/// missing from a given heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FlowHealth {
    pub flow_index: u16,
    pub latency_samples: Option<u32>,
    pub sample_rate: Option<u32>,
    /// `round(samples * 1e9 / rate)` — the reference's formula.
    pub latency_ns: Option<u64>,
    /// Cumulative late packets.
    pub late_packets: Option<u32>,
}

/// One decoded heartbeat.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Heartbeat {
    /// Heartbeat sequence number (bytes 4..6).
    pub sequence: u16,
    /// The device's EUI-64 as 16 lower-case hex digits, when it is real
    /// (not all-zero / all-FF).
    pub device_id: Option<String>,
    /// MAC derived from the EUI-64 (see [`super::mac_from_eui64`]).
    pub mac: Option<[u8; 6]>,
    /// ALWAYS `None` today: no heartbeat record observed so far carries clock
    /// role / lock / leader — only the frequency offset below. Kept so the
    /// shape matches the contract and a future record decoder can fill it;
    /// clock role comes from `protocol::conmon::parse_clock_status`.
    pub clock: Option<ClockStatus>,
    /// Clock frequency offset against the leader, signed ppb (record 0x8001).
    /// The last valid record wins.
    pub clock_offset_ppb: Option<i32>,
    /// `(direction, 1-based channel, has signal)`; channels whose byte is
    /// 0xFF ("unknown") are left out.
    pub signal: Vec<(Direction, u16, bool)>,
    /// The raw presence byte per channel, nothing left out.
    pub signal_raw: Vec<(Direction, u16, u8)>,
    pub interfaces: Vec<InterfaceTraffic>,
    /// Per receive flow, sorted by flow index.
    pub health: Vec<FlowHealth>,
}
