// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The 0x0020 clock record: `ClockDetail`, its parser, its collapse into the
//! model, and the simulator's encoder (kept together — they must agree
//! byte-for-byte, and the round-trip test sits between them).

use super::super::ProtocolError;
use super::super::bytes::{read_u16, read_u32};
use super::super::wire::errors::{malformed, truncated};
use super::clock_control::clock_revision_supported;
use super::consts::{MSG_CLOCK_STATUS, VERSION_AT, VERSION_DEVICE};
use super::header::{encode_packet, expect};
use super::identity::{device_id_from_mac, mac_at};
use crate::model::ClockStatus;

/// The clock record, as far as a controller needs it. Port of upstream
/// `parse_ptp_clock_status` minus the per-port vector tables.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClockDetail {
    pub record_revision: u16,
    /// False for record revisions this parser does not understand.
    pub supported: bool,
    /// 0 none, 1 passive, 2 undisciplined, 3 disciplined.
    pub clock_state_code: u16,
    /// 0 faulty, 1 reset, 2 synchronizing, 3 synchronized, 4 unknown, 5 delay reset, 6 none.
    pub servo_state_code: u16,
    /// 0 internal, 1 external/BNC, 2 AES.
    pub clock_source_code: u16,
    pub preferred_leader: Option<bool>,
    pub stratum: u8,
    pub frequency_offset_ppb: i32,
    pub device_uuid: Option<[u8; 6]>,
    pub master_uuid: Option<[u8; 6]>,
    pub grandmaster_uuid: Option<[u8; 6]>,
    /// PTP port states (6 = leader, 9 = follower, 7 passive, 4 listening …).
    pub port_states: Vec<u16>,
    pub clock_capabilities: Option<u16>,
    pub extension_flags: Option<u16>,
    pub ptpv2_domain: Option<u8>,
    pub preferred_leader_locked: Option<bool>,
    pub subdomain: Option<String>,
    pub mute_flags: Option<u16>,
    /// `synchronized` | `synchronizing` | `lost` | `unknown`.
    pub synchronization: &'static str,
}

fn clock_source_label(code: u16) -> Option<&'static str> {
    ["internal", "external/BNC", "AES"].get(usize::from(code)).copied()
}

impl ClockDetail {
    /// Collapse into the controller's model.
    pub fn to_model(&self) -> ClockStatus {
        let role = match self.port_states.first() {
            Some(6) => "leader",
            Some(9) => "follower",
            Some(7) | Some(10) => "passive",
            _ if self.clock_state_code == 1 => "passive",
            _ => "unknown",
        };
        let locked = match self.synchronization {
            "synchronized" => Some(true),
            "lost" | "synchronizing" => Some(false),
            _ => None,
        };
        let leader_id = self.grandmaster_uuid.filter(|m| *m != [0; 6]).map(|m| apkaudio_maclookup::Mac::from_octets(m).lower());
        ClockStatus {
            role: role.to_owned(),
            preferred_leader: self.preferred_leader,
            locked: if self.supported { locked } else { None },
            leader_id,
            domain: self.ptpv2_domain,
            source: clock_source_label(self.clock_source_code).map(str::to_owned),
        }
    }
}

fn clock_extension_size(rev: u16, r: &[u8], e: usize) -> Result<usize, ProtocolError> {
    Ok(if rev >= 0x0726 {
        let marker = read_u16(r, e + 38).ok_or_else(|| truncated(VERSION_AT + e + 40, VERSION_AT + r.len()))?;
        if marker > 11 { 44 } else { 40 }
    } else if rev >= 0x071C {
        36
    } else if rev >= 0x0705 {
        32
    } else if rev >= 0x0704 {
        30
    } else {
        28
    })
}

/// Full clock record.
pub fn parse_clock_detail(data: &[u8]) -> Result<ClockDetail, ProtocolError> {
    expect(data, MSG_CLOCK_STATUS)?;
    let r = &data[VERSION_AT..];
    let short = |need: usize| truncated(VERSION_AT + need, data.len());
    if r.len() < 20 {
        return Err(short(20));
    }
    let rev = read_u16(r, 0).ok_or_else(|| short(2))?;
    let clock_state_code = read_u16(r, 8).ok_or_else(|| short(10))?;
    let servo_state_code = read_u16(r, 10).ok_or_else(|| short(12))?;
    let mut d = ClockDetail {
        record_revision: rev,
        supported: clock_revision_supported(rev),
        clock_state_code,
        servo_state_code,
        clock_source_code: read_u16(r, 12).ok_or_else(|| short(14))?,
        preferred_leader: match r[14] {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        },
        stratum: r[15],
        frequency_offset_ppb: read_u32(r, 16).ok_or_else(|| short(20))? as i32,
        synchronization: "unknown",
        ..ClockDetail::default()
    };
    if !d.supported {
        return Ok(d);
    }
    let mut extension = 0usize;
    let (count_at, ports_at) = if rev == 0x0100 {
        (0x14, 0x18)
    } else {
        if r.len() < 0x30 {
            return Err(short(0x30));
        }
        d.device_uuid = mac_at(r, 0x14);
        d.master_uuid = mac_at(r, 0x1C);
        d.grandmaster_uuid = mac_at(r, 0x24);
        extension = usize::from(read_u16(r, 0x2E).ok_or_else(|| short(0x30))?);
        (0x2C, 0x30)
    };
    let count = usize::from(read_u16(r, count_at).ok_or_else(|| short(count_at + 2))?);
    let ports_end = ports_at + count * 4;
    if ports_end > r.len() {
        return Err(short(ports_end));
    }
    d.port_states = (0..count).filter_map(|i| read_u16(r, ports_at + i * 4)).collect();
    d.synchronization = if servo_state_code == 3 {
        "synchronized"
    } else if clock_state_code == 3 || (d.stratum == 255 && d.port_states.contains(&4)) {
        "lost"
    } else if servo_state_code == 2 {
        "synchronizing"
    } else {
        "unknown"
    };
    let e = extension;
    if rev < 0x0400 || e == 0 || e >= r.len() {
        return Ok(d);
    }
    if e < ports_end {
        return Err(malformed("clock extension overlaps the port table"));
    }
    let size = clock_extension_size(rev, r, e)?;
    if e + size > r.len() {
        return Err(short(e + size));
    }
    d.clock_capabilities = read_u16(r, e);
    let flags = read_u16(r, e + 10).unwrap_or(0);
    d.extension_flags = Some(flags);
    d.preferred_leader_locked = (rev >= 0x072E).then_some(flags & 0x1000 != 0);
    d.ptpv2_domain = (rev >= 0x0728 && flags & 0x0800 != 0).then_some(r[e + 9]);
    let name = &r[e + 12..e + 28];
    let Some(nul) = name.iter().position(|b| *b == 0) else {
        return Err(malformed("clock subdomain is not NUL-terminated"));
    };
    d.subdomain = Some(String::from_utf8_lossy(&name[..nul]).into_owned());
    if rev >= 0x0704 {
        d.mute_flags = read_u16(r, e + 28);
    }
    Ok(d)
}

/// Clock status → the model's [`ClockStatus`].
pub fn parse_clock_status(data: &[u8]) -> Result<ClockStatus, ProtocolError> {
    parse_clock_detail(data).map(|d| d.to_model())
}

/// Encode a clock status publication (simulator). Modern layout, no port
/// vectors; the extension is written when `clock_capabilities` is set.
pub fn encode_clock_status(mac: [u8; 6], message_id: u16, d: &ClockDetail) -> Vec<u8> {
    let rev = if clock_revision_supported(d.record_revision) && d.record_revision != 0x0100 { d.record_revision } else { VERSION_DEVICE };
    let ports_at = 0x30;
    let ext = ports_at + d.port_states.len() * 4;
    let size = if d.clock_capabilities.is_some() && rev >= 0x0400 {
        if rev >= 0x0726 { 40 } else { clock_extension_size(rev, &[], 0).unwrap_or(28) }
    } else {
        0
    };
    let mut r = vec![0u8; ext + size];
    r[0..2].copy_from_slice(&rev.to_be_bytes());
    r[2..4].copy_from_slice(&MSG_CLOCK_STATUS.to_be_bytes());
    r[8..10].copy_from_slice(&d.clock_state_code.to_be_bytes());
    r[10..12].copy_from_slice(&d.servo_state_code.to_be_bytes());
    r[12..14].copy_from_slice(&d.clock_source_code.to_be_bytes());
    r[14] = match d.preferred_leader {
        Some(true) => 1,
        Some(false) => 0,
        None => 0xFF,
    };
    r[15] = d.stratum;
    r[16..20].copy_from_slice(&d.frequency_offset_ppb.to_be_bytes());
    r[0x14..0x1A].copy_from_slice(&d.device_uuid.unwrap_or([0; 6]));
    r[0x1C..0x22].copy_from_slice(&d.master_uuid.unwrap_or([0; 6]));
    r[0x24..0x2A].copy_from_slice(&d.grandmaster_uuid.unwrap_or([0; 6]));
    r[0x2C..0x2E].copy_from_slice(&(d.port_states.len() as u16).to_be_bytes());
    for (i, s) in d.port_states.iter().enumerate() {
        r[ports_at + i * 4..ports_at + i * 4 + 2].copy_from_slice(&s.to_be_bytes());
    }
    if size > 0 {
        r[0x2E..0x30].copy_from_slice(&(ext as u16).to_be_bytes());
        r[ext..ext + 2].copy_from_slice(&d.clock_capabilities.unwrap_or(0).to_be_bytes());
        let mut flags = d.extension_flags.unwrap_or(0);
        if let Some(domain) = d.ptpv2_domain {
            r[ext + 9] = domain;
            flags |= 0x0800;
        }
        if d.preferred_leader_locked == Some(true) {
            flags |= 0x1000;
        }
        r[ext + 10..ext + 12].copy_from_slice(&flags.to_be_bytes());
        if let Some(name) = &d.subdomain {
            let b = name.as_bytes();
            let n = b.len().min(15);
            r[ext + 12..ext + 12 + n].copy_from_slice(&b[..n]);
        }
        if rev >= 0x0704 {
            r[ext + 28..ext + 30].copy_from_slice(&d.mute_flags.unwrap_or(0).to_be_bytes());
        }
    }
    encode_packet(message_id, device_id_from_mac(mac), rev, MSG_CLOCK_STATUS, &r[4..])
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::super::*;
    use super::*;
    use crate::protocol::wire::test_support::hex;

    #[test]
    fn clock_follower_capture() {
        let d = parse_clock_detail(&hex(CLOCK_FOLLOWER)).unwrap();
        assert_eq!(d.record_revision, 0x0724);
        assert!(d.supported);
        assert_eq!(d.port_states, vec![9, 3]);
        assert_eq!(d.synchronization, "synchronized");
        assert_eq!(d.preferred_leader, Some(false));
        assert_eq!(d.grandmaster_uuid, Some([0x00, 0x1D, 0xC1, 0x19, 0x24, 0x5C]));
        assert_eq!(d.device_uuid, Some([0x00, 0x1D, 0xC1, 0x08, 0x12, 0x58]));
        assert!(d.clock_capabilities.is_some());
        let m = parse_clock_status(&hex(CLOCK_FOLLOWER)).unwrap();
        assert_eq!(m.role, "follower");
        assert_eq!(m.locked, Some(true));
        assert_eq!(m.leader_id.as_deref(), Some("00:1d:c1:19:24:5c"));
        assert_eq!(m.source.as_deref(), Some("internal"));
        assert_eq!(m.preferred_leader, Some(false));
    }

    #[test]
    fn clock_refresh_reply_capture() {
        let d = parse_clock_detail(&hex(CLOCK_REFRESH_REPLY)).unwrap();
        assert_eq!(d.record_revision, 0x0724);
        assert_eq!(d.clock_state_code, 1);
        let n = parse_notification(&hex(CLOCK_REFRESH_REPLY)).unwrap();
        assert!(matches!(n, Notification::Clock { .. }));
        assert!(n.invalidates().clock);
        assert_eq!(n.device_mac(), Some([2, 0, 0, 0, 0, 1]));
        assert!(n.clock().is_some());
    }

    #[test]
    fn clock_fails_closed_on_every_truncation_and_bad_regions() {
        let good = hex(CLOCK_FOLLOWER);
        for n in 0..good.len() {
            assert!(parse_clock_detail(&good[..n]).is_err(), "len {n}");
        }
        // port count past the end
        let mut bad = good.clone();
        bad[24 + 0x2C..24 + 0x2E].copy_from_slice(&0xFFFFu16.to_be_bytes());
        assert!(parse_clock_detail(&bad).is_err());
        // extension overlapping the port table
        let mut bad = good.clone();
        bad[24 + 0x2E..24 + 0x30].copy_from_slice(&0x0030u16.to_be_bytes());
        assert!(parse_clock_detail(&bad).is_err());
        // unsupported revision is Ok, just unsupported
        let mut old = good;
        old[24..26].copy_from_slice(&0x0101u16.to_be_bytes());
        let d = parse_clock_detail(&old).unwrap();
        assert!(!d.supported);
        assert_eq!(d.to_model().locked, None);
    }

    #[test]
    fn clock_encoder_round_trips() {
        let mac = [0x00, 0x1D, 0xC1, 0xAA, 0xBB, 0xCC];
        for rev in [0x0724u16, 0x0703, 0x0738] {
            let d = ClockDetail {
                record_revision: rev,
                supported: true,
                clock_state_code: 3,
                servo_state_code: 3,
                clock_source_code: 0,
                preferred_leader: Some(true),
                stratum: 1,
                frequency_offset_ppb: -1234,
                device_uuid: Some(mac),
                master_uuid: Some(mac),
                grandmaster_uuid: Some(mac),
                port_states: vec![6, 6],
                clock_capabilities: Some(0x0204),
                extension_flags: Some(0),
                ptpv2_domain: None,
                preferred_leader_locked: (rev >= 0x072E).then_some(false),
                subdomain: Some(String::new()),
                mute_flags: (rev >= 0x0704).then_some(0),
                synchronization: "synchronized",
            };
            let got = parse_clock_detail(&encode_clock_status(mac, 4, &d)).unwrap();
            assert_eq!(got, d, "rev {rev:#x}");
            let m = got.to_model();
            assert_eq!((m.role.as_str(), m.locked, m.preferred_leader), ("leader", Some(true), Some(true)));
        }
        let with_domain = ClockDetail {
            record_revision: 0x0738,
            supported: true,
            servo_state_code: 3,
            port_states: vec![9],
            clock_capabilities: Some(0),
            ptpv2_domain: Some(5),
            preferred_leader_locked: Some(true),
            subdomain: Some("lab".into()),
            ..Default::default()
        };
        let got = parse_clock_detail(&encode_clock_status(mac, 4, &with_domain)).unwrap();
        assert_eq!((got.ptpv2_domain, got.preferred_leader_locked, got.subdomain.as_deref()), (Some(5), Some(true), Some("lab")));
    }
}
