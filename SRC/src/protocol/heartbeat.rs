// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The Dante heartbeat — the multicast every Dante device sends to
//! `224.0.0.233:8708` about once a second, WITHOUT being asked. SANS-IO.
//!
//! WHY IT MATTERS. It is free, passive telemetry: listening costs nothing and
//! transmits nothing, so it is the safe way to learn a device's clock drift,
//! per-channel signal presence, link traffic and receive-flow health while
//! real gear is live. The controller also uses it as a liveness signal.
//!
//! # Packet layout
//!
//! ```text
//! 0      2      4      6      8               16          24          32
//! +------+------+------+------+---------------+-----------+-----------+
//! |FFFE  |length| seq  | 0000 | device EUI-64 | "Audinate"| family... |
//! +------+------+------+------+---------------+-----------+-----------+
//! then records, back to back, each:  length:u16 | type:u16 | ...
//!   (length includes the 4-byte record header, multiple of 4)
//! ```
//!
//! | Record | What it carries                                               |
//! |--------|---------------------------------------------------------------|
//! | 0x8000 | interface traffic: per-NIC tx/rx byte rate + error counters   |
//! | 0x8001 | clock frequency offset, signed parts-per-billion              |
//! | 0x8002 | signal presence: one byte per TX then RX channel              |
//! | 0x8003 | receive-flow latency, in samples, + the sample rate           |
//! | 0x8004 | receive-flow late-packet counters (cumulative)                |
//!
//! Unknown record types are skipped; a malformed known record is dropped
//! WHOLE (never a partial value) and the rest of the packet still counts.
//! Only a broken outer envelope or record chain fails the parse.
//!
//! The interface-statistics conmon message (`0xFFFF` family, message type
//! `0x0040`) carries the same traffic numbers plus link speed; its parser
//! lives here too ([`parse_interface_statistics`]) so both sources produce
//! the one [`InterfaceTraffic`] shape.
//!
//! Reference (public domain): chris-ritsen/network-audio-controller —
//! `netaudio-core/src/{heartbeat,heartbeat_clock,heartbeat_connection_health,
//! heartbeat_interface_traffic,signal_presence}.rs`, `responses/conmon.rs`
//! (`parse_interface_statistics_status`), and the Python
//! `dante/{metering,heartbeat_connection_health,interface_statistics}.py`.
//! Every test below uses bytes captured from real devices by that project.

use super::ProtocolError;
use crate::model::{ClockStatus, Direction};
use std::collections::BTreeMap;

pub const HEARTBEAT_PROTOCOL: u16 = 0xFFFE;
pub const HEARTBEAT_HEADER_SIZE: usize = 0x20;

pub const RECORD_INTERFACE_TRAFFIC: u16 = 0x8000;
pub const RECORD_CLOCK_OFFSET: u16 = 0x8001;
pub const RECORD_SIGNAL_PRESENCE: u16 = 0x8002;
pub const RECORD_FLOW_LATENCY: u16 = 0x8003;
pub const RECORD_LATE_PACKETS: u16 = 0x8004;

/// Conmon message type of the interface-statistics status.
pub const CONMON_INTERFACE_STATISTICS: u16 = 0x0040;

// ── tiny local readers (independent of sibling-module build state) ────────
fn be16(d: &[u8], off: usize) -> Option<u16> {
    let b = d.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}
fn be32(d: &[u8], off: usize) -> Option<u32> {
    let b = d.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

// ── values ────────────────────────────────────────────────────────────────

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

/// What a signal-presence byte means (Audinate's bands, per the reference).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalPresence {
    /// `0x00`
    Clipping,
    /// `0x01..=0x7B`
    Present,
    /// `0x7C..=0xFD`
    BelowThreshold,
    /// `0xFE`
    Muted,
    /// `0xFF`
    Unknown,
}

impl SignalPresence {
    pub fn classify(raw: u8) -> Self {
        match raw {
            0x00 => Self::Clipping,
            0x01..=0x7B => Self::Present,
            0x7C..=0xFD => Self::BelowThreshold,
            0xFE => Self::Muted,
            0xFF => Self::Unknown,
        }
    }
    /// Is there audio? `None` when the device does not know.
    pub fn has_signal(self) -> Option<bool> {
        match self {
            Self::Clipping | Self::Present => Some(true),
            Self::BelowThreshold | Self::Muted => Some(false),
            Self::Unknown => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Clipping => "clipping",
            Self::Present => "signal_present",
            Self::BelowThreshold => "below_threshold",
            Self::Muted => "muted",
            Self::Unknown => "unknown",
        }
    }
}

/// One decoded heartbeat.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Heartbeat {
    /// Heartbeat sequence number (bytes 4..6).
    pub sequence: u16,
    /// The device's EUI-64 as 16 lower-case hex digits, when it is real
    /// (not all-zero / all-FF).
    pub device_id: Option<String>,
    /// MAC derived from the EUI-64 (see [`mac_from_eui64`]).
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

// ── envelope + record chain ───────────────────────────────────────────────

/// One raw record: its type and all its bytes (header included).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    pub record_type: u16,
    pub bytes: &'a [u8],
}

/// Validate the envelope and split the record chain.
pub fn records(data: &[u8]) -> Result<Vec<Record<'_>>, ProtocolError> {
    if data.len() < HEARTBEAT_HEADER_SIZE {
        return Err(ProtocolError::Truncated { needed: HEARTBEAT_HEADER_SIZE, got: data.len() });
    }
    let protocol = be16(data, 0).unwrap_or(0);
    if protocol != HEARTBEAT_PROTOCOL {
        return Err(ProtocolError::Unexpected { protocol_id: protocol, opcode: 0 });
    }
    if be16(data, 2).map(usize::from) != Some(data.len()) {
        return Err(ProtocolError::BadLength);
    }
    let mut out = Vec::new();
    let mut off = HEARTBEAT_HEADER_SIZE;
    while off < data.len() {
        let len = usize::from(be16(data, off).ok_or(ProtocolError::Truncated { needed: off + 2, got: data.len() })?);
        if len < 4 || len % 4 != 0 {
            return Err(ProtocolError::Malformed(format!("heartbeat record length {len} at {off}")));
        }
        let bytes = data
            .get(off..off + len)
            .ok_or(ProtocolError::Truncated { needed: off + len, got: data.len() })?;
        out.push(Record { record_type: be16(bytes, 2).unwrap_or(0), bytes });
        off += len;
    }
    Ok(out)
}

/// A device's MAC from its 64-bit identifier. Two encodings are seen on the
/// wire: the IEEE `OUI:FFFE:NIC` form (`001dc1fffe50368b` → `00:1d:c1:50:36:8b`,
/// AVIO adapters) and `MAC:0000` (`001dc10812580000` → `00:1d:c1:08:12:58`,
/// Brooklyn/Ultimo cards and the Shure AD4D). Anything else → `None`.
pub fn mac_from_eui64(eui: &[u8; 8]) -> Option<[u8; 6]> {
    if eui.iter().all(|b| *b == 0) || eui.iter().all(|b| *b == 0xFF) {
        return None;
    }
    if eui[3] == 0xFF && eui[4] == 0xFE {
        return Some([eui[0], eui[1], eui[2], eui[5], eui[6], eui[7]]);
    }
    if eui[6] == 0 && eui[7] == 0 {
        return Some([eui[0], eui[1], eui[2], eui[3], eui[4], eui[5]]);
    }
    None
}

fn eui_of(data: &[u8]) -> Option<[u8; 8]> {
    let mut e = [0u8; 8];
    e.copy_from_slice(data.get(8..16)?);
    (!e.iter().all(|b| *b == 0) && !e.iter().all(|b| *b == 0xFF)).then_some(e)
}

fn hex_id(e: &[u8; 8]) -> String {
    e.iter().map(|b| format!("{b:02x}")).collect()
}

/// `length | type | ext_len=4 | payload_len` with `8 + ext + payload == len`.
fn standard_geometry(r: &[u8]) -> bool {
    let (Some(len), Some(ext), Some(payload)) = (be16(r, 0), be16(r, 4), be16(r, 6)) else {
        return false;
    };
    usize::from(len) == r.len()
        && len % 4 == 0
        && ext == 4
        && payload % 4 == 0
        && 8 + usize::from(ext) + usize::from(payload) == r.len()
}

// ── per-record decoders (None = drop this record whole) ───────────────────

fn clock_offset(r: &[u8]) -> Option<i32> {
    if r.len() < 0x10 || !standard_geometry(r) || be16(r, 6)? < 4 {
        return None;
    }
    Some(be32(r, 12)? as i32)
}

fn interface_traffic(r: &[u8]) -> Option<Vec<InterfaceTraffic>> {
    const HEADER: usize = 20;
    if r.len() < HEADER {
        return None;
    }
    let count = be16(r, 16)?;
    let width = be16(r, 18)?;
    if usize::from(be16(r, 0)?) != r.len()
        || !r.len().is_multiple_of(4)
        || be16(r, 4)? != 4
        || be16(r, 6)? != 4
        || width != 16
        || HEADER + usize::from(count) * 16 != r.len()
    {
        return None;
    }
    (0..count)
        .map(|i| {
            let at = HEADER + usize::from(i) * 16;
            Some(InterfaceTraffic {
                index: i,
                tx_bits_per_second: u64::from(be32(r, at)?) * 8,
                rx_bits_per_second: u64::from(be32(r, at + 4)?) * 8,
                tx_errors: be32(r, at + 8)?,
                rx_errors: be32(r, at + 12)?,
                speed_mbps: None,
            })
        })
        .collect()
}

fn signal_presence(r: &[u8]) -> Option<Vec<(Direction, u16, u8)>> {
    const FIXED: usize = 0x18;
    if r.len() < FIXED || !standard_geometry(r) || be16(r, 10)? != 0 || be16(r, 22)? != 0 {
        return None;
    }
    let (tx_n, tx_first, rx_n, rx_first) = (be16(r, 12)?, be16(r, 14)?, be16(r, 16)?, be16(r, 18)?);
    let fits = |first: u16, n: u16| u32::from(first) + u32::from(n) <= u32::from(u16::MAX);
    if !fits(tx_first, tx_n) || !fits(rx_first, rx_n) {
        return None;
    }
    let start = usize::from(be16(r, 20)?);
    if start < FIXED || start > r.len() {
        return None;
    }
    let tx_end = start + usize::from(tx_n);
    let rx_end = tx_end + usize::from(rx_n);
    if (rx_end + 3) & !3 != r.len() {
        return None;
    }
    let mut out = Vec::with_capacity(usize::from(tx_n) + usize::from(rx_n));
    for (i, v) in r.get(start..tx_end)?.iter().enumerate() {
        out.push((Direction::Tx, tx_first + i as u16 + 1, *v));
    }
    for (i, v) in r.get(tx_end..rx_end)?.iter().enumerate() {
        out.push((Direction::Rx, rx_first + i as u16 + 1, *v));
    }
    Some(out)
}

/// Common vector geometry of 0x8003 / 0x8004: count at 12, first flow at 14,
/// vector offset at 16, 4-byte entries to the end of the record.
fn flow_vector(r: &[u8], min_len: usize, vector_at: u16) -> Option<(u16, u16)> {
    if r.len() < min_len || !standard_geometry(r) {
        return None;
    }
    let (count, first, off) = (be16(r, 12)?, be16(r, 14)?, be16(r, 16)?);
    if off != vector_at
        || count == 0
        || usize::from(off) + usize::from(count) * 4 != r.len()
        || u32::from(first) + u32::from(count) > u32::from(u16::MAX) + 1
    {
        return None;
    }
    Some((count, first))
}

fn flow_latency(r: &[u8]) -> Option<(u32, Vec<(u16, u32)>)> {
    let (count, first) = flow_vector(r, 24, 24)?;
    let rate = be32(r, 20)?;
    if rate == 0 {
        return None;
    }
    let entries = (0..count)
        .map(|i| Some((first.checked_add(i)?, be32(r, 24 + usize::from(i) * 4)?)))
        .collect::<Option<Vec<_>>>()?;
    Some((rate, entries))
}

fn late_packets(r: &[u8]) -> Option<Vec<(u16, u32)>> {
    let (count, first) = flow_vector(r, 20, 20)?;
    (0..count)
        .map(|i| Some((first.checked_add(i)?, be32(r, 20 + usize::from(i) * 4)?)))
        .collect()
}

// ── the parser ────────────────────────────────────────────────────────────

/// Decode one heartbeat datagram. Fails only on a broken envelope or record
/// chain; every malformed record inside is dropped whole.
pub fn parse_heartbeat(data: &[u8]) -> Result<Heartbeat, ProtocolError> {
    let recs = records(data)?;
    let eui = eui_of(data);
    let mut hb = Heartbeat {
        sequence: be16(data, 4).unwrap_or(0),
        device_id: eui.as_ref().map(hex_id),
        mac: eui.as_ref().and_then(mac_from_eui64),
        ..Heartbeat::default()
    };
    let mut flows: BTreeMap<u16, FlowHealth> = BTreeMap::new();
    let mut health_ok = true;
    for rec in recs {
        match rec.record_type {
            RECORD_INTERFACE_TRAFFIC => {
                if let Some(list) = interface_traffic(rec.bytes) {
                    hb.interfaces = list; // last valid record wins
                }
            }
            RECORD_CLOCK_OFFSET => {
                if let Some(ppb) = clock_offset(rec.bytes) {
                    hb.clock_offset_ppb = Some(ppb);
                }
            }
            RECORD_SIGNAL_PRESENCE => {
                if let Some(chs) = signal_presence(rec.bytes) {
                    hb.signal_raw.extend(chs);
                }
            }
            RECORD_FLOW_LATENCY => match flow_latency(rec.bytes) {
                Some((rate, entries)) => {
                    for (idx, samples) in entries {
                        let f = flows.entry(idx).or_insert_with(|| FlowHealth { flow_index: idx, ..Default::default() });
                        f.latency_samples = Some(samples);
                        f.sample_rate = Some(rate);
                        f.latency_ns = Some(((u64::from(samples) * 1_000_000_000) + u64::from(rate) / 2) / u64::from(rate));
                    }
                }
                None => health_ok = false,
            },
            RECORD_LATE_PACKETS => match late_packets(rec.bytes) {
                Some(entries) => {
                    for (idx, n) in entries {
                        flows.entry(idx).or_insert_with(|| FlowHealth { flow_index: idx, ..Default::default() }).late_packets = Some(n);
                    }
                }
                None => health_ok = false,
            },
            _ => {}
        }
    }
    // Connection health is only trusted whole and only with a real identity
    // (the reference refuses partial vectors and anonymous health).
    if health_ok && hb.device_id.is_some() {
        hb.health = flows.into_values().collect();
    }
    hb.signal = hb
        .signal_raw
        .iter()
        .filter_map(|(d, ch, raw)| SignalPresence::classify(*raw).has_signal().map(|s| (*d, *ch, s)))
        .collect();
    Ok(hb)
}

// ── conmon 0x0040 interface statistics ────────────────────────────────────

/// Decode the conmon interface-statistics status (message type `0x0040`):
/// one [`InterfaceTraffic`] per interface group, taken from the group's
/// first record whose discriminator's high half is zero (the "selected"
/// record — the others describe switch ports). Groups with no such record
/// are left out; `index` keeps the group's position.
pub fn parse_interface_statistics(data: &[u8]) -> Result<Vec<InterfaceTraffic>, ProtocolError> {
    const BODY: usize = 0x18;
    const MIN_RECORD: usize = 24;
    let bad = |why: &str| ProtocolError::Malformed(format!("interface statistics: {why}"));
    if data.len() < 28 {
        return Err(ProtocolError::Truncated { needed: 28, got: data.len() });
    }
    let protocol = be16(data, 0).unwrap_or(0);
    let msg = be16(data, 26).unwrap_or(0);
    if protocol != 0xFFFF || data.get(16..24) != Some(b"Audinate".as_slice()) || msg != CONMON_INTERFACE_STATISTICS {
        return Err(ProtocolError::Unexpected { protocol_id: protocol, opcode: msg });
    }
    if be16(data, 2).map(usize::from) != Some(data.len()) {
        return Err(ProtocolError::BadLength);
    }
    let body = &data[BODY..];
    let groups = be16(body, 8).ok_or_else(|| bad("no group count"))?;
    if groups == 0 {
        return Err(bad("zero interface groups"));
    }
    let ptrs_end = 10 + usize::from(groups) * 2;
    let outer_end = ptrs_end + 2;
    if outer_end > body.len() {
        return Err(bad("group table overruns the message"));
    }
    let header_at = usize::from(be16(body, ptrs_end).ok_or_else(|| bad("no header pointer"))?);
    if header_at < outer_end || header_at >= body.len() {
        return Err(bad("header pointer out of range"));
    }
    // Every structural start, so each record ends where the next thing begins.
    let mut starts = vec![header_at, body.len()];
    let mut group_records: Vec<Vec<usize>> = Vec::with_capacity(usize::from(groups));
    for g in 0..usize::from(groups) {
        let gp = usize::from(be16(body, 10 + g * 2).ok_or_else(|| bad("group pointer"))?);
        if gp < outer_end || starts.contains(&gp) {
            return Err(bad("group pointer out of range or repeated"));
        }
        let n = usize::from(be16(body, gp).ok_or_else(|| bad("group overruns"))?);
        if gp + 2 + n * 2 > body.len() {
            return Err(bad("record table overruns"));
        }
        starts.push(gp);
        let mut recs = Vec::with_capacity(n);
        for k in 0..n {
            let rp = usize::from(be16(body, gp + 2 + k * 2).ok_or_else(|| bad("record pointer"))?);
            if rp < outer_end || rp + MIN_RECORD > body.len() {
                return Err(bad("record pointer out of range"));
            }
            recs.push(rp);
        }
        group_records.push(recs);
    }
    for recs in &group_records {
        starts.extend(recs.iter().copied());
    }
    starts.sort_unstable();
    starts.dedup();
    let mut out = Vec::new();
    for (g, recs) in group_records.iter().enumerate() {
        let selected = recs.iter().find_map(|&rp| {
            let end = starts.iter().copied().find(|s| *s > rp)?;
            let r = body.get(rp..end)?;
            if r.len() < MIN_RECORD || be32(r, 16)? & 0xFFFF_0000 != 0 {
                return None;
            }
            Some(InterfaceTraffic {
                index: g as u16,
                tx_bits_per_second: u64::from(be32(r, 0)?) * 8,
                rx_bits_per_second: u64::from(be32(r, 4)?) * 8,
                tx_errors: be32(r, 8)?,
                rx_errors: be32(r, 12)?,
                speed_mbps: Some(be32(r, 20)?),
            })
        });
        out.extend(selected);
    }
    Ok(out)
}

// ── encoder for the simulator ─────────────────────────────────────────────

/// Build a heartbeat carrying a clock-offset record and (when any channels
/// are given) a signal-presence record — the two records the reference
/// captures show on every AVIO heartbeat. Byte-compatible with
/// [`parse_heartbeat`].
pub fn encode_heartbeat(sequence: u16, eui64: [u8; 8], clock_offset_ppb: i32, tx_presence: &[u8], rx_presence: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; HEARTBEAT_HEADER_SIZE];
    d[0..2].copy_from_slice(&HEARTBEAT_PROTOCOL.to_be_bytes());
    d[4..6].copy_from_slice(&sequence.to_be_bytes());
    d[8..16].copy_from_slice(&eui64);
    d[16..24].copy_from_slice(b"Audinate");
    d[24..32].copy_from_slice(&[0x00, 0x08, 0x00, 0x01, 0x10, 0x00, 0x00, 0x00]);
    // 0x8001: len 0x10, ext 4, payload 4, seq, 0, ppb
    for w in [0x0010u16, RECORD_CLOCK_OFFSET, 4, 4, sequence, 0] {
        d.extend_from_slice(&w.to_be_bytes());
    }
    d.extend_from_slice(&clock_offset_ppb.to_be_bytes());
    let tx = &tx_presence[..tx_presence.len().min(1024)];
    let rx = &rx_presence[..rx_presence.len().min(1024)];
    if !tx.is_empty() || !rx.is_empty() {
        let len = (0x18 + tx.len() + rx.len() + 3) & !3;
        for w in [len as u16, RECORD_SIGNAL_PRESENCE, 4, (len - 12) as u16, sequence, 0, tx.len() as u16, 0, rx.len() as u16, 0, 0x18, 0] {
            d.extend_from_slice(&w.to_be_bytes());
        }
        d.extend_from_slice(tx);
        d.extend_from_slice(rx);
        d.resize(HEARTBEAT_HEADER_SIZE + 0x10 + len, 0);
    }
    let n = d.len() as u16;
    d[2..4].copy_from_slice(&n.to_be_bytes());
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn packet(records: &[u8]) -> Vec<u8> {
        let mut d = vec![0u8; HEARTBEAT_HEADER_SIZE];
        d[0..2].copy_from_slice(&HEARTBEAT_PROTOCOL.to_be_bytes());
        d[2..4].copy_from_slice(&((HEARTBEAT_HEADER_SIZE + records.len()) as u16).to_be_bytes());
        d[8..16].copy_from_slice(&hex("001dc1fffe50368b"));
        d.extend_from_slice(records);
        d
    }

    // Full captured heartbeats (upstream tests/fixtures/signal_presence/*.bin
    // and heartbeat_connection_health/sequence-41132.json).
    const AVIO_BLUETOOTH: &str = "fffe00b851520000001dc1fffe5279b6417564696e6174650008000110000000001c8001000400104dec0000ffff9c3f00000000000000000000000000248000000400044dec00000010000000010010000deb27000dbaef0000000000000000001c8002000400104dec0000000200000001000000180000fefe6d0000208003000400144dec000000020000001800000000bb800000001300000000001c8004000400104dec000000020000001400000000065f00000000";
    const AVIO_INPUT: &str = "fffe007c4a190000001dc1fffe50692e417564696e6174650008000110000000001c800100040010473d0000ffffb21f0000000000000000000000000024800000040004473d00000010000000010010000000aa0007efaf0000000000000000001c800200040010473d0000000200000000000000180000a3a40000";
    const AVIO_AES3: &str = "fffe00b8a43b0000001dc1fffe53ef37417564696e6174650008000110000000001c8001000400107bb20000ffff74de00000000000000000000000000248000000400047bb2000000100000000100100000023a0007f6860000000000000000001c8002000400107bb20000000200000002000000180000c1c1fdfd00208003000400147bb2000000020000001800000000bb800000000000000000001c8004000400107bb2000000020000001400000000000000000000";
    const CONGESTION_41132: &str = "fffe00b824fb0000001dc1fffe50368b417564696e6174650008000110000000001c800100040010a0ac0000ffffa8720000000000000000000000000024800000040004a0ac00000010000000010010000858f6000998fd0000000000000000001c800200040010a0ac0000000200000002000000180000fefefefe0020800300040014a0ac000000020000001800000000bb80000003ee00000000001c800400040010a0ac000000020000001400000000033900000000";
    // upstream heartbeat_cross_family/a32-1032.json frame 1345
    const A32_TRAFFIC: &str = "fffe00542dc50000001dc119245c0000417564696e6174650008000110000000002480000004000416e600000010000000010010000b55cc002023f00000000000000000001080010004000416e60000ffff9223";
    // upstream heartbeat_cross_family/lx-dante-1031.json frame 11
    const LX_TRAFFIC: &str = "fffe006478590000001dc10812580000417564696e6174650008000110000000003480000004000443190000001000000002001000197eb5001bb62100000000000000000000000000000000000000000000000000108001000400044319000000000000";

    #[test]
    fn avio_bluetooth_capture_decodes_every_family() {
        let hb = parse_heartbeat(&hex(AVIO_BLUETOOTH)).unwrap();
        assert_eq!(hb.sequence, 0x5152);
        assert_eq!(hb.device_id.as_deref(), Some("001dc1fffe5279b6"));
        assert_eq!(hb.mac, Some([0x00, 0x1D, 0xC1, 0x52, 0x79, 0xB6]));
        assert_eq!(hb.clock, None);
        assert_eq!(hb.clock_offset_ppb, Some(0xFFFF_9C3Fu32 as i32));
        assert_eq!(hb.signal_raw, vec![(Direction::Tx, 1, 0xFE), (Direction::Tx, 2, 0xFE), (Direction::Rx, 1, 0x6D)]);
        assert_eq!(hb.signal, vec![(Direction::Tx, 1, false), (Direction::Tx, 2, false), (Direction::Rx, 1, true)]);
        assert_eq!(hb.interfaces.len(), 1);
        assert_eq!(hb.interfaces[0].tx_bits_per_second, 0x000D_EB27 * 8);
        assert_eq!(hb.interfaces[0].rx_bits_per_second, 0x000D_BAEF * 8);
        assert_eq!(hb.health.len(), 2);
        assert_eq!(hb.health[0].latency_samples, Some(0x13));
        assert_eq!(hb.health[0].sample_rate, Some(48_000));
        assert_eq!(hb.health[0].latency_ns, Some(395_833)); // 19 / 48k s, rounded
        assert_eq!(hb.health[0].late_packets, Some(0x065F));
        assert_eq!(hb.health[1].late_packets, Some(0));
    }

    #[test]
    fn signal_presence_vectors_match_the_reference() {
        let hb = parse_heartbeat(&hex(AVIO_INPUT)).unwrap();
        assert_eq!(hb.signal_raw, vec![(Direction::Tx, 1, 0xA3), (Direction::Tx, 2, 0xA4)]);
        assert!(hb.health.is_empty());
        let hb = parse_heartbeat(&hex(AVIO_AES3)).unwrap();
        assert_eq!(
            hb.signal_raw,
            vec![(Direction::Tx, 1, 0xC1), (Direction::Tx, 2, 0xC1), (Direction::Rx, 1, 0xFD), (Direction::Rx, 2, 0xFD)]
        );
        assert_eq!(SignalPresence::classify(0x00).label(), "clipping");
        assert_eq!(SignalPresence::classify(0x7B), SignalPresence::Present);
        assert_eq!(SignalPresence::classify(0x7C), SignalPresence::BelowThreshold);
        assert_eq!(SignalPresence::classify(0xFE), SignalPresence::Muted);
        assert_eq!(SignalPresence::classify(0xFF).has_signal(), None);
    }

    #[test]
    fn congestion_capture_reports_latency_and_cumulative_late_packets() {
        let hb = parse_heartbeat(&hex(CONGESTION_41132)).unwrap();
        assert_eq!(hb.sequence, 0x24FB);
        assert_eq!(hb.health[0].latency_samples, Some(1006));
        assert_eq!(hb.health[0].late_packets, Some(825));
        assert_eq!(hb.health[1].latency_samples, Some(0));
    }

    #[test]
    fn cross_family_traffic_and_eui_forms() {
        let a32 = parse_heartbeat(&hex(A32_TRAFFIC)).unwrap();
        assert_eq!(a32.mac, Some([0x00, 0x1D, 0xC1, 0x19, 0x24, 0x5C]));
        assert_eq!(a32.interfaces.len(), 1);
        assert_eq!(a32.interfaces[0].tx_bits_per_second, 0x000B_55CC * 8);
        assert_eq!(a32.clock_offset_ppb, Some(0xFFFF_9223u32 as i32));
        let lx = parse_heartbeat(&hex(LX_TRAFFIC)).unwrap();
        assert_eq!(lx.device_id.as_deref(), Some("001dc10812580000"));
        assert_eq!(lx.mac, Some([0x00, 0x1D, 0xC1, 0x08, 0x12, 0x58]));
        assert_eq!(lx.interfaces.len(), 2);
        assert_eq!(lx.interfaces[0].tx_bits_per_second, 0x0019_7EB5 * 8);
        assert_eq!(lx.interfaces[1].rx_bits_per_second, 0);
        assert_eq!(lx.clock_offset_ppb, Some(0));
    }

    #[test]
    fn clock_offset_records_are_signed_ppb() {
        for (rec, ppb) in [("001080010004000419f80000fff9f9fb", -394_757), ("00108001000400041a1c0000fffc9bf2", -222_222)] {
            assert_eq!(parse_heartbeat(&packet(&hex(rec))).unwrap().clock_offset_ppb, Some(ppb));
        }
        let long = hex("001c800100040010b5300000ffffb393000000000000000000000000");
        assert_eq!(parse_heartbeat(&packet(&long)).unwrap().clock_offset_ppb, Some(-19_565));
        let bad_ext = hex("001080010004000819f80000fff9f9fb");
        assert_eq!(parse_heartbeat(&packet(&bad_ext)).unwrap().clock_offset_ppb, None);
    }

    #[test]
    fn two_interface_lx_record() {
        let r = hex("00348000000400045dcf00000010000000020010002067a20014ccb2000000000000000000000000000000000000000000000000");
        let hb = parse_heartbeat(&packet(&r)).unwrap();
        assert_eq!(hb.interfaces.len(), 2);
        assert_eq!(hb.interfaces[0].tx_bits_per_second, 2_123_682 * 8);
        assert_eq!(hb.interfaces[0].rx_bits_per_second, 1_363_122 * 8);
        for (off, v) in [(16usize, 2u16), (18, 12)] {
            let mut m = hex("0024800000040004a3e6000000100000000100100008562f000988fd0000000000000000");
            m[off..off + 2].copy_from_slice(&v.to_be_bytes());
            assert!(parse_heartbeat(&packet(&m)).unwrap().interfaces.is_empty());
        }
    }

    fn paired(seq: u16, lat: [u32; 2], late: [u32; 2]) -> Vec<u8> {
        let mut a = hex("00208003000400140000000000020000001800000000bb800000000000000000");
        a[8..10].copy_from_slice(&seq.to_be_bytes());
        a[24..28].copy_from_slice(&lat[0].to_be_bytes());
        a[28..32].copy_from_slice(&lat[1].to_be_bytes());
        let mut b = hex("001c8004000400100000000000020000001400000000000000000000");
        b[8..10].copy_from_slice(&seq.to_be_bytes());
        b[20..24].copy_from_slice(&late[0].to_be_bytes());
        b[24..28].copy_from_slice(&late[1].to_be_bytes());
        a.extend_from_slice(&b);
        a
    }

    #[test]
    fn health_keeps_zero_based_flow_indices_and_refuses_partial_values() {
        let mut r = paired(0x406F, [0, 18], [0, 7]);
        r[14..16].copy_from_slice(&7u16.to_be_bytes());
        r[32 + 14..32 + 16].copy_from_slice(&7u16.to_be_bytes());
        let hb = parse_heartbeat(&packet(&r)).unwrap();
        assert_eq!(hb.health.iter().map(|f| f.flow_index).collect::<Vec<_>>(), vec![7, 8]);
        assert_eq!(hb.health[1].late_packets, Some(7));

        let valid = paired(41132, [1006, 0], [825, 0]);
        for (off, v) in [(16usize, 20u16), (32 + 12, 3), (32 + 16, 24), (12, 0)] {
            let mut m = valid.clone();
            m[off..off + 2].copy_from_slice(&v.to_be_bytes());
            assert!(parse_heartbeat(&packet(&m)).unwrap().health.is_empty(), "offset {off}");
        }
        let mut zero_rate = valid.clone();
        zero_rate[20..24].fill(0);
        assert!(parse_heartbeat(&packet(&zero_rate)).unwrap().health.is_empty());

        let latency_only = parse_heartbeat(&packet(&valid[..32])).unwrap();
        assert_eq!(latency_only.health[0].late_packets, None);
        assert_eq!(latency_only.health[0].latency_samples, Some(1006));

        let mut anonymous = packet(&valid);
        anonymous[8..16].fill(0);
        let hb = parse_heartbeat(&anonymous).unwrap();
        assert!(hb.health.is_empty() && hb.mac.is_none() && hb.device_id.is_none());
    }

    #[test]
    fn broken_envelopes_fail_and_unknown_records_are_skipped() {
        let good = packet(&hex("00048000"));
        assert!(parse_heartbeat(&good).is_ok());
        for n in 0..HEARTBEAT_HEADER_SIZE {
            assert!(parse_heartbeat(&good[..n]).is_err());
        }
        let mut wrong_len = good.clone();
        wrong_len[2..4].copy_from_slice(&0x20u16.to_be_bytes());
        assert!(parse_heartbeat(&wrong_len).is_err());
        for rl in [0u16, 3, 8] {
            let mut m = good.clone();
            m[32..34].copy_from_slice(&rl.to_be_bytes());
            assert!(parse_heartbeat(&m).is_err());
        }
        let mut conmon = good.clone();
        conmon[1] = 0xFF;
        assert!(matches!(parse_heartbeat(&conmon), Err(ProtocolError::Unexpected { .. })));
    }

    #[test]
    fn eui_to_mac() {
        let f = |s: &str| {
            let v = hex(s);
            let mut e = [0u8; 8];
            e.copy_from_slice(&v);
            mac_from_eui64(&e)
        };
        assert_eq!(f("001dc1fffe50368b"), Some([0x00, 0x1D, 0xC1, 0x50, 0x36, 0x8B]));
        assert_eq!(f("000eddfd4e130000"), Some([0x00, 0x0E, 0xDD, 0xFD, 0x4E, 0x13]));
        assert_eq!(f("0000000000000000"), None);
        assert_eq!(f("ffffffffffffffff"), None);
        assert_eq!(f("0102030405060708"), None);
    }

    // upstream responses/tests/conmon.rs + tests/fixtures/interface_statistics
    const STATS_A32: &str = "ffff008c001400000200000000010000417564696e6174650724004000000000000100240010000000140000000000010000000000000000000000070003002c0044005c0000000000000000000000000000000000000001000003e80000000000000000000000000000000001000001000003e8000000000000000000000000000000000101000000000000";
    const STATS_LX: &str = "ffff0074688a0000001dc10812580000417564696e61746507240040000000000002002400400010001400000000000100000000000000000000000700010028002067380014cba8000000000000000000000001000003e800010044000000000000000000000000000000000000000000000000";
    const STATS_AVIO: &str = "ffff00589ed40000001dc1fffe50368b417564696e6174650738004000000000000100240010000000140000000000010000000000000000000000030001002800085fd80009926d00000000000000000000000100000064";
    const STATS_AD4D: &str = "ffff005800220000000eddfd4e130000417564696e617465072e004000000000000100240010000000140000000000010000000000000000000000070001002800169e8c00070964000000000000000000000001000003e8";

    #[test]
    fn interface_statistics_captures() {
        let a32 = parse_interface_statistics(&hex(STATS_A32)).unwrap();
        assert_eq!(a32, vec![InterfaceTraffic { index: 0, speed_mbps: Some(1000), ..Default::default() }]);
        let lx = parse_interface_statistics(&hex(STATS_LX)).unwrap();
        assert_eq!(lx.len(), 2);
        assert_eq!(lx[0].tx_bits_per_second, 0x0020_6738 * 8);
        assert_eq!(lx[0].rx_bits_per_second, 0x0014_CBA8 * 8);
        assert_eq!(lx[0].speed_mbps, Some(1000));
        assert_eq!((lx[1].index, lx[1].speed_mbps), (1, Some(0)));
        let avio = parse_interface_statistics(&hex(STATS_AVIO)).unwrap();
        assert_eq!(avio[0].tx_bits_per_second, 0x0008_5FD8 * 8);
        assert_eq!(avio[0].speed_mbps, Some(100));
        let ad4d = parse_interface_statistics(&hex(STATS_AD4D)).unwrap();
        assert_eq!(ad4d[0].rx_bits_per_second, 0x0007_0964 * 8);
        // Not the 0x0040 message → Unexpected; a heartbeat → Unexpected.
        let mut other = hex(STATS_AD4D);
        other[27] = 0x41;
        assert!(parse_interface_statistics(&other).is_err());
        assert!(parse_interface_statistics(&hex(AVIO_INPUT)).is_err());
    }

    #[test]
    fn interface_statistics_skips_group_without_selected_record() {
        let mut d = hex(STATS_A32);
        d[84] = 1; // selected record's discriminator gains a high half
        let parsed = parse_interface_statistics(&d).unwrap();
        assert!(parsed.is_empty());
    }

    #[test]
    fn simulator_encoder_round_trips() {
        let eui = [0x00, 0x1D, 0xC1, 0xFF, 0xFE, 0x50, 0x36, 0x8B];
        let d = encode_heartbeat(9, eui, -222_222, &[0x6D, 0xFE], &[0x00]);
        let hb = parse_heartbeat(&d).unwrap();
        assert_eq!(hb.sequence, 9);
        assert_eq!(hb.mac, Some([0x00, 0x1D, 0xC1, 0x50, 0x36, 0x8B]));
        assert_eq!(hb.clock_offset_ppb, Some(-222_222));
        assert_eq!(hb.signal, vec![(Direction::Tx, 1, true), (Direction::Tx, 2, false), (Direction::Rx, 1, true)]);
        let bare = encode_heartbeat(1, eui, 0, &[], &[]);
        assert!(parse_heartbeat(&bare).unwrap().signal.is_empty());
    }

    #[test]
    fn garbage_never_panics() {
        let seeds = [hex(AVIO_BLUETOOTH), hex(STATS_LX), hex(LX_TRAFFIC)];
        let mut x = 0x9E37_79B9u32;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        for _ in 0..4000 {
            let mut d = seeds[(rnd() % 3) as usize].clone();
            for _ in 0..(rnd() % 6) {
                let i = rnd() as usize % d.len();
                d[i] = rnd() as u8;
            }
            if rnd() % 3 == 0 {
                d.truncate(rnd() as usize % (d.len() + 1));
                let n = d.len() as u16;
                if d.len() >= 4 {
                    d[2..4].copy_from_slice(&n.to_be_bytes());
                }
            }
            let _ = parse_heartbeat(&d);
            let _ = parse_interface_statistics(&d);
            let _ = super::super::metering::parse_levels(&d);
        }
        for len in 0..64 {
            let d = vec![0xFFu8; len];
            let _ = parse_heartbeat(&d);
            let _ = parse_interface_statistics(&d);
        }
    }
}
