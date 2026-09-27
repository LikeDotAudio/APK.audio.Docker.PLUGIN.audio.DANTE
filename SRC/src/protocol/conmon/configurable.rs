// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The "configurable u32" record: sample rate (0x0080), encoding (0x0082)
//! and pull-up (0x0084) status, and the simulator's encoder.

use super::super::ProtocolError;
use super::super::bytes::{read_u16, read_u32};
use super::super::wire::errors::{malformed, truncated};
use super::consts::{MSG_ENCODING_STATUS, MSG_SAMPLE_RATE_PULLUP_STATUS, MSG_SAMPLE_RATE_STATUS, VERSION_AT, VERSION_DEVICE};
use super::header::{encode_packet, expect};
use super::identity::device_id_from_mac;

/// The shared "configurable u32" record. Port of upstream
/// `parse_configurable_u32_status`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigurableStatus {
    pub record_version: u16,
    pub current: u32,
    /// Pending value (0 = none) — applies after `update_mode` says how.
    pub requested: u32,
    /// 1 = needs a reboot, 2 = immediate (as devices report it).
    pub update_mode: u16,
    /// What the device itself offers.
    pub available: Vec<u32>,
}

const CONFIG_VECTOR_PTR: usize = 0x08;
const CONFIG_VECTOR_COUNT: usize = 0x0A;
const CONFIG_CURRENT: usize = 0x0C;
const CONFIG_REQUESTED: usize = 0x10;
const CONFIG_UPDATE_MODE: usize = 0x14;
const CONFIG_MIN_VECTOR: usize = 0x18;
const CONFIG_PULLUP_FLAGS_VERSION: u16 = 0x070F;

fn parse_configurable(data: &[u8], message_type: u16) -> Result<ConfigurableStatus, ProtocolError> {
    expect(data, message_type)?;
    let r = &data[VERSION_AT..];
    let short = |need: usize| truncated(VERSION_AT + need, data.len());
    let version = read_u16(r, 0).ok_or_else(|| short(2))?;
    let ptr = usize::from(read_u16(r, CONFIG_VECTOR_PTR).ok_or_else(|| short(CONFIG_VECTOR_PTR + 2))?);
    let count = usize::from(read_u16(r, CONFIG_VECTOR_COUNT).ok_or_else(|| short(CONFIG_VECTOR_COUNT + 2))?);
    let pullup = message_type == MSG_SAMPLE_RATE_PULLUP_STATUS;
    let min_vector = if pullup && version >= CONFIG_PULLUP_FLAGS_VERSION { 0x20 } else { CONFIG_MIN_VECTOR };
    if ptr % 4 != 0 || (count != 0 && ptr < min_vector) {
        return Err(malformed("value vector misaligned or overlapping the record header"));
    }
    let end = ptr + count * 4;
    if end > r.len() {
        return Err(short(end));
    }
    let update_mode = if !pullup && version < 0x0501 {
        1
    } else {
        read_u16(r, CONFIG_UPDATE_MODE).ok_or_else(|| short(CONFIG_UPDATE_MODE + 2))?
    };
    Ok(ConfigurableStatus {
        record_version: version,
        current: read_u32(r, CONFIG_CURRENT).ok_or_else(|| short(CONFIG_CURRENT + 4))?,
        requested: read_u32(r, CONFIG_REQUESTED).ok_or_else(|| short(CONFIG_REQUESTED + 4))?,
        update_mode,
        available: (0..count).filter_map(|i| read_u32(r, ptr + i * 4)).collect(),
    })
}

pub fn parse_sample_rate_status(data: &[u8]) -> Result<ConfigurableStatus, ProtocolError> {
    parse_configurable(data, MSG_SAMPLE_RATE_STATUS)
}
pub fn parse_encoding_status(data: &[u8]) -> Result<ConfigurableStatus, ProtocolError> {
    parse_configurable(data, MSG_ENCODING_STATUS)
}
pub fn parse_sample_rate_pullup_status(data: &[u8]) -> Result<ConfigurableStatus, ProtocolError> {
    parse_configurable(data, MSG_SAMPLE_RATE_PULLUP_STATUS)
}

/// Encode a sample-rate (`MSG_SAMPLE_RATE_STATUS`) or encoding
/// (`MSG_ENCODING_STATUS`) publication for the simulator — the captured layout.
pub fn encode_configurable_status(mac: [u8; 6], message_id: u16, message_type: u16, s: &ConfigurableStatus) -> Vec<u8> {
    let mut r = vec![0u8; CONFIG_MIN_VECTOR];
    r[CONFIG_VECTOR_PTR..CONFIG_VECTOR_PTR + 2].copy_from_slice(&(CONFIG_MIN_VECTOR as u16).to_be_bytes());
    r[CONFIG_VECTOR_COUNT..CONFIG_VECTOR_COUNT + 2].copy_from_slice(&(s.available.len().min(1024) as u16).to_be_bytes());
    r[CONFIG_CURRENT..CONFIG_CURRENT + 4].copy_from_slice(&s.current.to_be_bytes());
    r[CONFIG_REQUESTED..CONFIG_REQUESTED + 4].copy_from_slice(&s.requested.to_be_bytes());
    r[CONFIG_UPDATE_MODE..CONFIG_UPDATE_MODE + 2].copy_from_slice(&s.update_mode.to_be_bytes());
    for v in s.available.iter().take(1024) {
        r.extend_from_slice(&v.to_be_bytes());
    }
    let version = if s.record_version >= 0x0501 { s.record_version } else { VERSION_DEVICE };
    encode_packet(message_id, device_id_from_mac(mac), version, message_type, &r[4..])
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::super::*;
    use super::*;
    use crate::protocol::wire::test_support::hex;

    #[test]
    fn sample_rate_and_encoding_status_captures() {
        let s = parse_sample_rate_status(&hex(SAMPLE_RATE_28101)).unwrap();
        assert_eq!(s.record_version, 0x0724);
        assert_eq!(s.current, 44_100);
        assert_eq!(s.requested, 0);
        assert_eq!(s.update_mode, 2);
        assert_eq!(s.available, vec![44_100, 48_000, 88_200, 96_000, 176_400, 192_000]);
        let e = parse_encoding_status(&hex(ENCODING_204720)).unwrap();
        assert_eq!((e.current, e.update_mode), (24, 2));
        assert_eq!(e.available, vec![24, 16, 32]);
        assert!(parse_encoding_status(&hex(SAMPLE_RATE_28101)).is_err());
        let n = parse_notification(&hex(SAMPLE_RATE_28101)).unwrap();
        assert!(matches!(&n, Notification::SampleRate { status, .. } if status.current == 44_100));
        assert!(n.invalidates().settings && !n.invalidates().rx);
        assert_eq!(n.device_mac(), Some([0x00, 0x1D, 0xC1, 0x08, 0x12, 0x58]));
    }

    #[test]
    fn configurable_rejects_bad_vectors() {
        let good = hex(SAMPLE_RATE_28101);
        for ptr in [0x0014u16, 0x0019] {
            let mut bad = good.clone();
            bad[32..34].copy_from_slice(&ptr.to_be_bytes());
            assert!(parse_sample_rate_status(&bad).is_err());
        }
        let mut bad = good;
        bad[34..36].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(parse_sample_rate_status(&bad).is_err());
    }

    #[test]
    fn configurable_encoder_round_trips() {
        let mac = [0x00, 0x1D, 0xC1, 0xAA, 0xBB, 0xCC];
        let sr = ConfigurableStatus { record_version: 0x0724, current: 48_000, requested: 96_000, update_mode: 2, available: vec![48_000, 96_000] };
        assert_eq!(parse_sample_rate_status(&encode_configurable_status(mac, 1, MSG_SAMPLE_RATE_STATUS, &sr)).unwrap(), sr);
        let enc = ConfigurableStatus { available: vec![16, 24, 32], current: 24, requested: 0, ..sr.clone() };
        assert_eq!(parse_encoding_status(&encode_configurable_status(mac, 1, MSG_ENCODING_STATUS, &enc)).unwrap(), enc);
    }
}
