// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Dante metering — asking a device to stream its channel levels at us, and
//! reading the level frames it then sends. SANS-IO: bytes in, values out.
//!
//! # The two halves
//!
//! * **Subscribe / unsubscribe** — a CMC packet (protocol `0x1200`, sent to
//!   the device's control port 8800) naming the TARGET device, the
//!   controller's MAC and the IPv4:port the levels should be sent to. The stop
//!   packet is the same packet with the 16-byte destination block zeroed —
//!   that is exactly what Dante Controller sends (proved below against a
//!   captured start/stop pair from a Shure AD4D).
//! * **Level frames** — conmon-shaped datagrams (`0xFFFF`, `"Audinate"` at
//!   16..24) arriving on 8751 (unicast to the controller) or 8752
//!   (multicast). One byte per channel, TX first then RX; the counts are in
//!   the frame itself, so no device inventory is needed to read one.
//!
//! # Level byte → dBFS
//!
//! `0x01` is 0 dBFS, `0x02..=0xFD` step down in half-dB (`-(v-1)/2`), which
//! is Audinate's scale as the reference implementation decodes it.
//! `0x00` is clipping (reported as 0.0 — at or over full scale), and
//! `0xFE` (muted / no signal) and `0xFF` (unknown) are reported as
//! `f32::NEG_INFINITY` so a channel is never dropped from the vector — the
//! caller maps non-finite to "no level" (`Channel.level_dbfs = None`).
//! Note serde_json writes a non-finite f32 as `null`, which is the honest
//! JSON for it.
//!
//! Reference (public domain): chris-ritsen/network-audio-controller —
//! `netaudio-core/src/commands/metering.rs`, `responses/device.rs`
//! (`parse_metering_frame`) and `netaudio/dante/metering.py`.

use super::{
    CONTROLLER_METERING_PORT, DEVICE_CONTROL_PORT, PROTOCOL_CMC, ProtocolError, Request,
};
use std::net::Ipv4Addr;

/// CMC opcode of the metering subscription (first word of the body).
pub const OPCODE_METERING_SUBSCRIBE: u16 = 0x3010;
/// Longest device name Dante accepts.
pub const DANTE_NAME_MAX_LENGTH: usize = 31;

const METERING_V2_HEADER_SIZE: usize = 27;
const METERING_FAMILY_OFFSET: usize = 24;
const METERING_V2_TX_COUNT_OFFSET: usize = 25;
const METERING_V2_RX_COUNT_OFFSET: usize = 26;
const METERING_V2_LEVELS_OFFSET: usize = 27;
const METERING_V3_HEADER_SIZE: usize = 30;
const METERING_V3_TX_COUNT_OFFSET: usize = 26;
const METERING_V3_RX_COUNT_OFFSET: usize = 28;
const METERING_V3_LEVELS_OFFSET: usize = 30;
/// Size of the trailing destination block the stop packet zeroes.
const DESTINATION_BLOCK: usize = 16;

// Private big-endian readers — kept local so this file never depends on the
// build state of a sibling module.
fn be16(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

/// Dante device-name rule: 1..=31 chars, ASCII alphanumerics and `-`, not
/// starting or ending with `-`. The device refuses anything else, so refuse
/// it here with a sentence instead of a silent no-op on the wire.
fn validate_device_name(name: &str) -> Result<(), ProtocolError> {
    if name.is_empty() || name.chars().count() > DANTE_NAME_MAX_LENGTH {
        return Err(ProtocolError::Malformed(format!(
            "device name must be 1..={DANTE_NAME_MAX_LENGTH} characters"
        )));
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err(ProtocolError::Malformed("device name may not start or end with '-'".into()));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(ProtocolError::Malformed("device name may only hold A-Z a-z 0-9 '-'".into()));
    }
    Ok(())
}

/// The metering subscription packet. `device_name` is the TARGET device's
/// Dante name (the device checks it is addressed to itself); `host_ip:port`
/// is where it should stream levels (normally [`CONTROLLER_METERING_PORT`]).
fn encode_metering(
    txn: u16,
    host_mac: [u8; 6],
    host_ip: Ipv4Addr,
    port: u16,
    device_name: &str,
) -> Result<Vec<u8>, ProtocolError> {
    validate_device_name(device_name)?;
    let mut name_bytes = device_name.as_bytes().to_vec();
    name_bytes.push(0);
    if !name_bytes.len().is_multiple_of(2) {
        name_bytes.push(0);
    }
    let padded = name_bytes.len(); // ≤ 32, so every offset below fits a u16
    let offset_field_1 = (padded + 0x0A) as u16;
    let offset_field_2 = (padded + 0x0C) as u16;
    let tail_offset = offset_field_2 + 4;

    let mut body = Vec::with_capacity(64);
    for w in [OPCODE_METERING_SUBSCRIBE, 0, 0] {
        body.extend_from_slice(&w.to_be_bytes());
    }
    body.extend_from_slice(&host_mac);
    for w in [0u16, 4, offset_field_1, 2, offset_field_2, 0x000A] {
        body.extend_from_slice(&w.to_be_bytes());
    }
    body.extend_from_slice(&name_bytes);
    for w in [1u16, 1, tail_offset, 1, port, 1, 0] {
        body.extend_from_slice(&w.to_be_bytes());
    }
    // Destination block (16 bytes): ipv4, port, 6 zero, port, 2 zero.
    body.extend_from_slice(&host_ip.octets());
    body.extend_from_slice(&port.to_be_bytes());
    body.extend_from_slice(&[0; 6]);
    body.extend_from_slice(&port.to_be_bytes());
    body.extend_from_slice(&[0; 2]);

    let length = 6 + body.len();
    let mut packet = Vec::with_capacity(length);
    packet.extend_from_slice(&PROTOCOL_CMC.to_be_bytes());
    packet.extend_from_slice(&(length as u16).to_be_bytes());
    packet.extend_from_slice(&txn.to_be_bytes());
    packet.extend_from_slice(&body);
    Ok(packet)
}

fn wrap(txn: u16, bytes: Vec<u8>) -> Request {
    Request {
        port: DEVICE_CONTROL_PORT,
        protocol_id: PROTOCOL_CMC,
        opcode: OPCODE_METERING_SUBSCRIBE,
        transaction_id: txn,
        bytes,
    }
}

/// Ask `device_name` to stream levels to `host_ip:port`. Sent to the
/// device's control port (8800). Errors only on an invalid device name.
///
/// DEVIATION from the first contract draft: the device name is required —
/// the packet carries it and a device ignores a request naming another.
pub fn request_metering_start(
    txn: u16,
    host_mac: [u8; 6],
    host_ip: Ipv4Addr,
    port: u16,
    device_name: &str,
) -> Result<Request, ProtocolError> {
    Ok(wrap(txn, encode_metering(txn, host_mac, host_ip, port, device_name)?))
}

/// Stop the stream started by [`request_metering_start`]: the identical
/// subscription (name, MAC, port) with the destination block zeroed.
/// `host_ip` is accepted for symmetry and ignored — the capture shows it
/// zeroed on stop.
pub fn request_metering_stop(
    txn: u16,
    host_mac: [u8; 6],
    _host_ip: Ipv4Addr,
    port: u16,
    device_name: &str,
) -> Result<Request, ProtocolError> {
    let mut bytes = encode_metering(txn, host_mac, Ipv4Addr::UNSPECIFIED, port, device_name)?;
    let start = bytes.len().saturating_sub(DESTINATION_BLOCK);
    bytes[start..].fill(0);
    Ok(wrap(txn, bytes))
}

/// The default port a controller listens on for unicast levels.
pub const fn default_metering_port() -> u16 {
    CONTROLLER_METERING_PORT
}

/// Channel levels, dBFS, keyed by 1-based channel number.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Levels {
    pub tx: Vec<(u16, f32)>,
    pub rx: Vec<(u16, f32)>,
}

/// A level frame with nothing interpreted away — raw bytes per channel and
/// the sender's identity, for callers that want more than dBFS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeteringFrame {
    /// 1 or 2 (8-bit counts) or 3 (16-bit counts).
    pub version: u8,
    pub sequence: u16,
    /// The sender's 64-bit identifier (bytes 8..16).
    pub source_eui64: [u8; 8],
    pub tx_raw: Vec<u8>,
    pub rx_raw: Vec<u8>,
}

impl MeteringFrame {
    /// The sender's MAC, derived from its EUI-64 (see
    /// [`super::heartbeat::mac_from_eui64`]).
    pub fn mac(&self) -> Option<[u8; 6]> {
        super::heartbeat::mac_from_eui64(&self.source_eui64)
    }

    pub fn levels(&self) -> Levels {
        let map = |raw: &[u8]| {
            raw.iter()
                .enumerate()
                .map(|(i, v)| ((i + 1).min(u16::MAX as usize) as u16, level_dbfs(*v)))
                .collect()
        };
        Levels { tx: map(&self.tx_raw), rx: map(&self.rx_raw) }
    }
}

/// Audinate's level byte → dBFS (see the module doc for the special values).
pub fn level_dbfs(raw: u8) -> f32 {
    match raw {
        0x00 | 0x01 => 0.0,
        0x02..=0xFD => -((raw as f32 - 1.0) / 2.0),
        _ => f32::NEG_INFINITY,
    }
}

/// Parse a level frame, keeping the raw bytes. Trailing bytes after the
/// declared levels are tolerated (devices pad).
pub fn parse_metering_frame(data: &[u8]) -> Result<MeteringFrame, ProtocolError> {
    if data.len() < METERING_V2_HEADER_SIZE {
        return Err(ProtocolError::Truncated { needed: METERING_V2_HEADER_SIZE, got: data.len() });
    }
    let protocol = be16(data, 0).unwrap_or(0);
    if protocol != 0xFFFF || data.get(16..24) != Some(b"Audinate".as_slice()) {
        return Err(ProtocolError::Unexpected { protocol_id: protocol, opcode: be16(data, 26).unwrap_or(0) });
    }
    if be16(data, 2).map(usize::from) != Some(data.len()) {
        return Err(ProtocolError::BadLength);
    }
    if be16(data, 6) != Some(0) {
        return Err(ProtocolError::Malformed("metering frame reserved word is not zero".into()));
    }
    let version = data[METERING_FAMILY_OFFSET];
    let (tx_count, rx_count, levels_at) = match version {
        0x01 | 0x02 => (
            u16::from(data[METERING_V2_TX_COUNT_OFFSET]),
            u16::from(data[METERING_V2_RX_COUNT_OFFSET]),
            METERING_V2_LEVELS_OFFSET,
        ),
        0x03 => {
            if data.len() < METERING_V3_HEADER_SIZE {
                return Err(ProtocolError::Truncated { needed: METERING_V3_HEADER_SIZE, got: data.len() });
            }
            (
                be16(data, METERING_V3_TX_COUNT_OFFSET).unwrap_or(0),
                be16(data, METERING_V3_RX_COUNT_OFFSET).unwrap_or(0),
                METERING_V3_LEVELS_OFFSET,
            )
        }
        other => return Err(ProtocolError::Malformed(format!("unknown metering frame version {other}"))),
    };
    let tx_end = levels_at + usize::from(tx_count);
    let rx_end = tx_end + usize::from(rx_count);
    if rx_end > data.len() {
        return Err(ProtocolError::Truncated { needed: rx_end, got: data.len() });
    }
    let mut source_eui64 = [0u8; 8];
    source_eui64.copy_from_slice(&data[8..16]);
    Ok(MeteringFrame {
        version,
        sequence: be16(data, 4).unwrap_or(0),
        source_eui64,
        tx_raw: data[levels_at..tx_end].to_vec(),
        rx_raw: data[tx_end..rx_end].to_vec(),
    })
}

/// Parse a level frame straight to dBFS per channel.
pub fn parse_levels(data: &[u8]) -> Result<Levels, ProtocolError> {
    parse_metering_frame(data).map(|f| f.levels())
}

/// Encoder for the simulator: a version-2 frame (8-bit counts, ≤255 per
/// direction) — the family the captured AVIO/A32 frames use.
pub fn encode_levels_frame(sequence: u16, source_eui64: [u8; 8], tx_raw: &[u8], rx_raw: &[u8]) -> Vec<u8> {
    let tx = &tx_raw[..tx_raw.len().min(255)];
    let rx = &rx_raw[..rx_raw.len().min(255)];
    let mut data = vec![0u8; METERING_V2_HEADER_SIZE];
    data[0..2].copy_from_slice(&0xFFFFu16.to_be_bytes());
    data[4..6].copy_from_slice(&sequence.to_be_bytes());
    data[8..16].copy_from_slice(&source_eui64);
    data[16..24].copy_from_slice(b"Audinate");
    data[METERING_FAMILY_OFFSET] = 0x02;
    data[METERING_V2_TX_COUNT_OFFSET] = tx.len() as u8;
    data[METERING_V2_RX_COUNT_OFFSET] = rx.len() as u8;
    data.extend_from_slice(tx);
    data.extend_from_slice(rx);
    let len = data.len() as u16;
    data[2..4].copy_from_slice(&len.to_be_bytes());
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Captured Dante Controller → Shure AD4D start (frame 32, upstream
    /// fixture `tests/fixtures/metering/controller_start.bin`; bytes 10..18
    /// synthetic client id, destination rewritten to 192.0.2.10).
    const CAPTURED_START: &str = "1200004225c730100000020000000000000100000004001000020012000a6164346400300001000100160001222f00010000c000020a222f000000000000222f0000";
    const CAPTURED_STOP: &str = "1200004225c830100000020000000000000100000004001000020012000a6164346400300001000100160001222f0001000000000000000000000000000000000000";

    #[test]
    fn generated_start_matches_captured_controller_request() {
        let captured = hex(CAPTURED_START);
        let req = request_metering_start(0x25C7, [2, 0, 0, 0, 0, 1], Ipv4Addr::new(192, 0, 2, 10), 8751, "ad4d").unwrap();
        assert_eq!(req.port, DEVICE_CONTROL_PORT);
        assert_eq!(req.protocol_id, PROTOCOL_CMC);
        assert_eq!(req.transaction_id, 0x25C7);
        assert_eq!(req.bytes.len(), captured.len());
        for (i, (g, c)) in req.bytes.iter().zip(captured.iter()).enumerate() {
            // 10..18: synthetic client id in the fixture; 0x23: name padding
            // byte the capturing controller left non-zero.
            if (10..18).contains(&i) || i == 0x23 {
                continue;
            }
            assert_eq!(g, c, "byte 0x{i:02x}");
        }
    }

    #[test]
    fn generated_stop_matches_captured_stop_outside_the_synthetic_bytes() {
        let captured = hex(CAPTURED_STOP);
        let req = request_metering_stop(0x25C8, [2, 0, 0, 0, 0, 1], Ipv4Addr::new(192, 0, 2, 10), 8751, "ad4d").unwrap();
        assert_eq!(req.bytes.len(), captured.len());
        for (i, (g, c)) in req.bytes.iter().zip(captured.iter()).enumerate() {
            if (10..18).contains(&i) || i == 0x23 {
                continue;
            }
            assert_eq!(g, c, "byte 0x{i:02x}");
        }
    }

    #[test]
    fn stop_is_start_with_destinations_cleared() {
        for name in ["ad4d", "a32", "lx-dante"] {
            let start = request_metering_start(0, [2, 0, 0, 0, 0, 1], Ipv4Addr::new(192, 0, 2, 10), 8752, name).unwrap();
            let stop = request_metering_stop(0, [2, 0, 0, 0, 0, 1], Ipv4Addr::new(192, 0, 2, 10), 8752, name).unwrap();
            let cut = start.bytes.len() - 16;
            assert_eq!(start.bytes[..cut], stop.bytes[..cut]);
            assert!(stop.bytes[cut..].iter().all(|b| *b == 0));
            assert!(start.bytes[cut..].iter().any(|b| *b != 0));
            // length field agrees with the datagram
            assert_eq!(usize::from(u16::from_be_bytes([start.bytes[2], start.bytes[3]])), start.bytes.len());
        }
    }

    #[test]
    fn invalid_device_names_are_refused() {
        let ip = Ipv4Addr::LOCALHOST;
        for bad in ["", "-a", "a-", "has space", "x".repeat(32).as_str(), "ü"] {
            assert!(request_metering_start(1, [0; 6], ip, 8751, bad).is_err(), "{bad:?}");
        }
        assert!(request_metering_start(1, [0; 6], ip, 8751, &"x".repeat(31)).is_ok());
    }

    /// Upstream `test_metering.py::METERING_FRAME` (captured A32).
    const METERING_FRAME: &str = "ffff00211f810000001dc119245c0000417564696e617465020302fefe7da08800";

    #[test]
    fn captured_frame_uses_embedded_channel_counts() {
        let f = parse_metering_frame(&hex(METERING_FRAME)).unwrap();
        assert_eq!(f.version, 2);
        assert_eq!(f.sequence, 0x1F81);
        assert_eq!(f.tx_raw, vec![0xFE, 0xFE, 0x7D]);
        assert_eq!(f.rx_raw, vec![0xA0, 0x88]);
        assert_eq!(f.mac(), Some([0x00, 0x1D, 0xC1, 0x19, 0x24, 0x5C]));
        let l = parse_levels(&hex(METERING_FRAME)).unwrap();
        assert_eq!(l.tx.iter().map(|(c, _)| *c).collect::<Vec<_>>(), vec![1, 2, 3]);
        assert_eq!(l.tx[0].1, f32::NEG_INFINITY);
        assert_eq!(l.tx[2].1, -62.0); // 0x7D = 125 → -(124/2)
        assert_eq!(l.rx, vec![(1, -79.5), (2, -67.5)]);
    }

    #[test]
    fn trailing_byte_is_used_when_counts_claim_it() {
        let l = parse_levels(&hex("ffff00211f810000001dc119245c0000417564696e617465020402fefe7da08800")).unwrap();
        assert_eq!(l.tx.len(), 4);
        assert_eq!(l.rx, vec![(1, -67.5), (2, 0.0)]);
    }

    #[test]
    fn versions_one_and_two_ignore_trailing_bytes() {
        for version in [1u8, 2] {
            let mut d = hex(METERING_FRAME);
            d[24] = version;
            d.extend_from_slice(&[0xAA, 0xBB]);
            let n = d.len() as u16;
            d[2..4].copy_from_slice(&n.to_be_bytes());
            let l = parse_levels(&d).unwrap();
            assert_eq!((l.tx.len(), l.rx.len()), (3, 2));
        }
    }

    #[test]
    fn v3_uses_sixteen_bit_counts_and_ignores_reserved_byte() {
        let mut d = hex("ffff011eddfb0000001dc10812580000417564696e617465030000800080");
        d.extend(std::iter::repeat_n(0xFE, 256));
        assert_eq!(d.len(), 286);
        let l = parse_levels(&d).unwrap();
        assert_eq!((l.tx.len(), l.rx.len()), (128, 128));
        assert_eq!(l.tx[127].0, 128);
        d[25] = 0xA5;
        assert_eq!(parse_levels(&d).unwrap().tx.len(), 128);
    }

    #[test]
    fn rejects_bad_envelopes_and_truncated_levels() {
        let orig = hex(METERING_FRAME);
        for (off, v) in [(0usize, 0x12u8), (6, 0x01), (16, b'X'), (24, 0x07)] {
            let mut d = orig.clone();
            d[off] = v;
            assert!(parse_levels(&d).is_err(), "offset {off}");
        }
        let mut d = orig.clone();
        d[25] = 4;
        d[26] = 3;
        assert!(parse_levels(&d).is_err());
        assert!(parse_levels(&orig[..orig.len() - 1]).is_err()); // length disagrees
    }

    #[test]
    fn dbfs_scale_matches_reference() {
        assert_eq!(level_dbfs(0x01), 0.0);
        assert_eq!(level_dbfs(0x02), -0.5);
        assert_eq!(level_dbfs(0xFD), -126.0);
        assert_eq!(level_dbfs(0x00), 0.0);
        assert!(level_dbfs(0xFE).is_infinite());
        assert!(level_dbfs(0xFF).is_infinite());
    }

    #[test]
    fn simulator_encoder_round_trips() {
        let eui = [0x00, 0x1D, 0xC1, 0xFF, 0xFE, 0x50, 0x36, 0x8B];
        let d = encode_levels_frame(7, eui, &[0x01, 0x21], &[0xFE]);
        let f = parse_metering_frame(&d).unwrap();
        assert_eq!((f.sequence, f.tx_raw.clone(), f.rx_raw.clone()), (7, vec![0x01, 0x21], vec![0xFE]));
        assert_eq!(f.mac(), Some([0x00, 0x1D, 0xC1, 0x50, 0x36, 0x8B]));
        assert_eq!(d, hex("ffff001e00070000001dc1fffe50368b417564696e617465020201012\
1fe"));
    }

    #[test]
    fn garbage_never_panics() {
        let mut seed = 0x1234_5678u32;
        for len in 0..400 {
            let mut d: Vec<u8> = (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    seed as u8
                })
                .collect();
            let _ = parse_levels(&d);
            if d.len() >= 27 {
                d[0] = 0xFF;
                d[1] = 0xFF;
                let n = d.len() as u16;
                d[2..4].copy_from_slice(&n.to_be_bytes());
                d[6] = 0;
                d[7] = 0;
                d[16..24].copy_from_slice(b"Audinate");
                d[24] = (len % 4) as u8;
                let _ = parse_levels(&d);
            }
        }
    }
}
