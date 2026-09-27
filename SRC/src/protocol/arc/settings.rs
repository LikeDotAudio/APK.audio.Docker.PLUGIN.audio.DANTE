// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Device settings (0x1100) and the latency write (0x1101).

use super::super::bytes::{put_u16, put_u32, read_u16, read_u32, read_u8};
use super::super::wire::envelope::{HEADER_SIZE, build, expect_family as expect};
use super::super::wire::errors::{malformed, truncated};
use super::super::{PROTOCOL_ARC, ProtocolError, Request};
use super::consts::{
    DEVICE_SETTINGS_ARC_PROTOCOL_IDS, LATENCY_SET_PREAMBLE, OPCODE_DEVICE_SETTINGS, OPCODE_DEVICE_SETTINGS_SET,
    legacy_or_2809,
};
use crate::model::DeviceSettings;
use std::collections::HashSet;

// ── Settings property ids (0x8000 bit = value is behind a pointer) ─────────
pub const SETTING_SAMPLE_RATE: u16 = 0x8020;
pub const SETTING_AES67_CONFIGURED: u16 = 0x0063;
pub const SETTING_AES67_MULTICAST_PREFIX: u16 = 0x8060;
pub const SETTING_DEFAULT_LATENCY_NS: u16 = 0x8204;
pub const SETTING_CONFIGURED_LATENCY_NS: u16 = 0x8205;
pub const SETTING_ACTIVE_LATENCY_NS: u16 = 0x8301;
pub const SETTING_MAX_LATENCY_NS: u16 = 0x8302;
pub const SETTING_MIN_LATENCY_NS: u16 = 0x8306;

pub fn request_device_settings(txn: u16) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_DEVICE_SETTINGS, &[])
}

/// Every settings value ARC reports that this crate understands, in the
/// device's own units. [`parse_device_settings`] folds this into the model.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SettingsDetail {
    pub sample_rate: Option<u32>,
    pub configured_latency_ns: Option<u32>,
    pub active_latency_ns: Option<u32>,
    pub default_latency_ns: Option<u32>,
    pub min_latency_ns: Option<u32>,
    pub max_latency_ns: Option<u32>,
    pub aes67_configured: Option<bool>,
    pub aes67_multicast_prefix: Option<std::net::Ipv4Addr>,
    /// Property ids the device listed as unavailable (info code 0 records).
    pub unavailable: Vec<u16>,
}

/// The settings body: `[0, count]`, then `count` records of
/// `(info_code u16, value_or_pointer u16)`. A set 0x8000 bit means the second
/// word points at a 32-bit value; otherwise it IS the value. Info code 0 is a
/// placeholder for an unavailable property (and may repeat); any other
/// repeated info code makes the reply ambiguous and it is rejected.
pub fn parse_device_settings_detail(data: &[u8]) -> Result<SettingsDetail, ProtocolError> {
    let env = expect(data, OPCODE_DEVICE_SETTINGS, &DEVICE_SETTINGS_ARC_PROTOCOL_IDS)?;
    let body = env.body;
    let count = usize::from(read_u8(body, 1).ok_or(truncated(HEADER_SIZE + 2, data.len()))?);
    let values_offset = 2 + count * 4;
    if body.len() < values_offset {
        return Err(truncated(HEADER_SIZE + values_offset, data.len()));
    }
    let min_value_ptr = HEADER_SIZE + values_offset;
    let mut seen = HashSet::with_capacity(count);
    let mut out = SettingsDetail::default();
    for index in 0..count {
        let at = 2 + index * 4;
        let code = read_u16(body, at).ok_or(truncated(HEADER_SIZE + at + 2, data.len()))?;
        let value = read_u16(body, at + 2).ok_or(truncated(HEADER_SIZE + at + 4, data.len()))?;
        if code == 0 {
            out.unavailable.push(value);
            continue;
        }
        if !seen.insert(code) {
            return Err(malformed(format!("settings property 0x{code:04X} repeated")));
        }
        if code & 0x8000 == 0 {
            if code == SETTING_AES67_CONFIGURED {
                out.aes67_configured = match value {
                    0x0003 => Some(true),
                    0x0001 => Some(false),
                    _ => None,
                };
            }
            continue;
        }
        let p = usize::from(value);
        if p < min_value_ptr {
            return Err(malformed(format!("settings value pointer 0x{p:04X} is inside the record table")));
        }
        let v = read_u32(data, p).ok_or_else(|| malformed(format!("settings value pointer 0x{p:04X} runs off the datagram")))?;
        match code {
            SETTING_SAMPLE_RATE => out.sample_rate = Some(v),
            SETTING_DEFAULT_LATENCY_NS => out.default_latency_ns = Some(v),
            SETTING_CONFIGURED_LATENCY_NS => out.configured_latency_ns = Some(v),
            SETTING_ACTIVE_LATENCY_NS => out.active_latency_ns = Some(v),
            SETTING_MIN_LATENCY_NS => out.min_latency_ns = Some(v),
            SETTING_MAX_LATENCY_NS => out.max_latency_ns = Some(v),
            SETTING_AES67_MULTICAST_PREFIX => out.aes67_multicast_prefix = Some(std::net::Ipv4Addr::from(v)),
            _ => {}
        }
    }
    Ok(out)
}

/// Settings as the model holds them. Latency: the ACTIVE value when the
/// device reports a non-zero one, else the CONFIGURED one (a device that has
/// just rebooted reports active 0 with the retained configuration — captured
/// in the tests), converted ns → µs rounding to nearest.
pub fn parse_device_settings(data: &[u8]) -> Result<DeviceSettings, ProtocolError> {
    let d = parse_device_settings_detail(data)?;
    let latency_ns = d.active_latency_ns.filter(|&ns| ns != 0).or(d.configured_latency_ns);
    Ok(DeviceSettings {
        sample_rate: d.sample_rate,
        pull_up: None,
        encoding: None,
        latency_us: latency_ns.map(|ns| ((u64::from(ns) + 500) / 1000) as u32),
        aes67_enabled: d.aes67_configured,
        locked: None,
    })
}

/// Simulator: a settings reply body carrying what the model holds.
pub fn encode_device_settings_body(settings: &DeviceSettings) -> Vec<u8> {
    let latency_ns = settings.latency_us.map(|us| us.saturating_mul(1000));
    let mut pointed: Vec<(u16, u32)> = Vec::new();
    if let Some(rate) = settings.sample_rate {
        pointed.push((SETTING_SAMPLE_RATE, rate));
    }
    if let Some(ns) = latency_ns {
        pointed.push((SETTING_CONFIGURED_LATENCY_NS, ns));
        pointed.push((SETTING_ACTIVE_LATENCY_NS, ns));
    }
    let inline: Vec<(u16, u16)> = settings
        .aes67_enabled
        .map(|on| vec![(SETTING_AES67_CONFIGURED, if on { 0x0003 } else { 0x0001 })])
        .unwrap_or_default();
    let count = pointed.len() + inline.len();
    let mut body = vec![0u8, count as u8];
    let first_value = HEADER_SIZE + 2 + count * 4;
    for (i, (code, _)) in pointed.iter().enumerate() {
        put_u16(&mut body, *code);
        put_u16(&mut body, (first_value + i * 4) as u16);
    }
    for (code, value) in &inline {
        put_u16(&mut body, *code);
        put_u16(&mut body, *value);
    }
    for (_, value) in &pointed {
        put_u32(&mut body, *value);
    }
    body
}

/// Set the device latency, µs. Written in nanoseconds (saturating at
/// `u32::MAX` ns ≈ 4.29 s — far beyond anything Dante accepts).
pub fn request_set_latency(txn: u16, latency_us: u32) -> Request {
    request_set_latency_ns(txn, latency_us.saturating_mul(1000))
}

pub fn request_set_latency_ns(txn: u16, latency_ns: u32) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_DEVICE_SETTINGS_SET, &latency_body(latency_ns))
}

/// Latency on a chosen family (`0x27FF` or `0x2809` only).
pub fn request_set_latency_for(protocol_id: u16, txn: u16, latency_ns: u32) -> Result<Request, ProtocolError> {
    legacy_or_2809(protocol_id)?;
    Ok(build(protocol_id, txn, OPCODE_DEVICE_SETTINGS_SET, &latency_body(latency_ns)))
}

fn latency_body(ns: u32) -> Vec<u8> {
    let mut body = LATENCY_SET_PREAMBLE.to_vec();
    put_u32(&mut body, ns);
    put_u32(&mut body, ns);
    body
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::super::*;
    use super::*;
    use crate::protocol::wire::test_support::*;
    use crate::protocol::*;

    #[test]
    fn latency_matches_golden_bytes() {
        assert_eq!(
            request_set_latency(0, 250).bytes,
            hex("27ff0028000011010000050482050020021100048301002403100004830283060003d0900003d090")
        );
        assert_eq!(
            request_set_latency(0, 5_000).bytes,
            hex("27ff002800001101000005048205002002110004830100240310000483028306004c4b40004c4b40")
        );
        let modern = request_set_latency_for(PROTOCOL_ARC_2809, 0x4C11, 2_000_000).unwrap().bytes;
        assert_eq!(&modern[..10], &[0x28, 0x09, 0x00, 0x28, 0x4C, 0x11, 0x11, 0x01, 0x00, 0x00]);
        assert_eq!(&modern[32..40], &[0x00, 0x1E, 0x84, 0x80, 0x00, 0x1E, 0x84, 0x80]);
        assert!(request_set_latency_for(PROTOCOL_ARC_2729, 0, 1).is_err());
        assert_eq!(read_u32(&request_set_latency(0, u32::MAX).bytes, 32), Some(u32::MAX));
    }

    #[test]
    fn device_settings_captured() {
        let avio = parse_device_settings_detail(&hex(SETTINGS_AVIO_AES3)).unwrap();
        assert_eq!(avio.sample_rate, Some(48_000));
        assert_eq!((avio.configured_latency_ns, avio.active_latency_ns), (Some(1_000_000), Some(1_000_000)));
        assert_eq!((avio.default_latency_ns, avio.min_latency_ns), (Some(1_000_000), Some(1_000_000)));
        assert_eq!(avio.max_latency_ns, Some(20_312_500));
        assert_eq!(avio.aes67_multicast_prefix, Some("239.69.0.0".parse().unwrap()));
        assert_eq!(avio.aes67_configured, Some(false));
        let m = parse_device_settings(&hex(SETTINGS_AVIO_AES3)).unwrap();
        assert_eq!((m.sample_rate, m.latency_us, m.aes67_enabled), (Some(48_000), Some(1_000), Some(false)));

        let lx = parse_device_settings_detail(&hex(SETTINGS_LX_DANTE)).unwrap();
        assert_eq!(lx.sample_rate, Some(48_000));
        assert_eq!((lx.min_latency_ns, lx.max_latency_ns), (Some(150_000), Some(21_333_334)));
        assert_eq!(lx.aes67_multicast_prefix, None);
        assert!(lx.unavailable.is_empty());
    }

    #[test]
    fn device_settings_retained_latency_after_reboot_uses_configured() {
        let d = parse_device_settings_detail(&hex(SETTINGS_2729_RETAINED)).unwrap();
        assert_eq!((d.configured_latency_ns, d.active_latency_ns), (Some(250_000), Some(0)));
        assert_eq!((d.min_latency_ns, d.default_latency_ns), (Some(250_000), Some(1_000_000)));
        assert_eq!(parse_device_settings(&hex(SETTINGS_2729_RETAINED)).unwrap().latency_us, Some(250));
    }

    #[test]
    fn device_settings_modern_and_2801_captures() {
        let d = parse_device_settings_detail(&hex(SETTINGS_2809_AES67_PREFIX)).unwrap();
        assert_eq!(d.aes67_multicast_prefix, Some("239.69.0.0".parse().unwrap()));
        assert_eq!(d.aes67_configured, Some(false));
        // Reference capture 87509 (0x2801 family).
        let p87509 = [
            0x28, 0x01, 0x00, 0x94, 0x14, 0x21, 0x11, 0x00, 0x00, 0x01, 0x17, 0x17, 0x02, 0x01, 0x00, 0x01, 0x82, 0x04,
            0x00, 0x68, 0x82, 0x05, 0x00, 0x6C, 0x02, 0x10, 0x00, 0x10, 0x02, 0x11, 0x00, 0x10, 0x00, 0x00, 0x82, 0x18,
            0x00, 0x00, 0x82, 0x19, 0x83, 0x01, 0x00, 0x70, 0x83, 0x02, 0x00, 0x74, 0x83, 0x06, 0x00, 0x78, 0x03, 0x10,
            0x00, 0x10, 0x03, 0x11, 0x00, 0x02, 0x03, 0x03, 0x00, 0x04, 0x80, 0x21, 0x00, 0x7C, 0x00, 0xF0, 0x00, 0x00,
            0x80, 0x60, 0x00, 0x8C, 0x00, 0x22, 0x00, 0x01, 0x00, 0x63, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00,
            0x00, 0x65, 0x02, 0x22, 0x13, 0x8C, 0x02, 0x12, 0x00, 0x30, 0x83, 0x21, 0x00, 0x90, 0x00, 0x0F, 0x42, 0x40,
            0x00, 0x0F, 0x42, 0x40, 0x00, 0x0F, 0x42, 0x40, 0x14, 0x58, 0x55, 0x56, 0x00, 0x03, 0xD0, 0x90, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xEF, 0x45, 0x00, 0x00,
            0x00, 0x1E, 0x84, 0x80,
        ];
        let d = parse_device_settings_detail(&p87509).unwrap();
        assert_eq!((d.default_latency_ns, d.configured_latency_ns), (Some(1_000_000), Some(1_000_000)));
        assert_eq!((d.min_latency_ns, d.max_latency_ns), (Some(250_000), Some(341_333_334)));
        assert_eq!(d.aes67_configured, Some(false));
        // Duplicate non-placeholder info code → ambiguous → rejected.
        let mut dup = p87509.to_vec();
        dup[32..34].copy_from_slice(&SETTING_CONFIGURED_LATENCY_NS.to_be_bytes());
        assert!(parse_device_settings(&dup).is_err());
        // The same structure under 0x280F is not one the reference accepts.
        let mut modern = p87509.to_vec();
        modern[0..2].copy_from_slice(&PROTOCOL_ARC_280F.to_be_bytes());
        assert!(parse_device_settings(&modern).is_err());
    }

    #[test]
    fn device_settings_aes67_inline_values() {
        let body = |v: u16| {
            let mut b = vec![0, 2];
            for (c, x) in [(0x0211u16, 4u16), (SETTING_AES67_CONFIGURED, v)] {
                put_u16(&mut b, c);
                put_u16(&mut b, x);
            }
            encode_reply(PROTOCOL_ARC_2809, 0, OPCODE_DEVICE_SETTINGS, RESULT_SUCCESS, &b)
        };
        assert_eq!(parse_device_settings(&body(3)).unwrap().aes67_enabled, Some(true));
        assert_eq!(parse_device_settings(&body(1)).unwrap().aes67_enabled, Some(false));
        assert_eq!(parse_device_settings(&body(9)).unwrap().aes67_enabled, None);
    }

    #[test]
    fn device_settings_encoder_round_trips() {
        let s = DeviceSettings { sample_rate: Some(96_000), latency_us: Some(2_000), aes67_enabled: Some(true), ..Default::default() };
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_DEVICE_SETTINGS, RESULT_SUCCESS, &encode_device_settings_body(&s));
        assert_eq!(parse_device_settings(&r), Ok(s));
        let none = DeviceSettings::default();
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_DEVICE_SETTINGS, RESULT_SUCCESS, &encode_device_settings_body(&none));
        assert_eq!(parse_device_settings(&r), Ok(none));
    }
}
