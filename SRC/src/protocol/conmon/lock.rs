// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The 0x1009 device-lock status record.

use super::super::ProtocolError;
use super::super::bytes::read_u16;
use super::super::wire::errors::{malformed, truncated};
use super::consts::{MSG_LOCK_STATUS, VERSION_AT, VERSION_DEVICE};
use super::header::{encode_packet, expect};
use super::identity::device_id_from_mac;

/// Device-lock state (message `0x1009`). Port of upstream `parse_lock_reset_status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockStatus {
    /// `None` when the device reports a state code this parser does not know.
    pub locked: Option<bool>,
    pub state_code: u16,
    pub status_code: u16,
    /// Identities (EUI-64) of the controllers holding the lock, as hex.
    pub lock_holders: Vec<String>,
}

const LOCK_FIXED: usize = 24;
const LOCK_ID_WIDTH: usize = 8;

pub fn parse_lock_status_detail(data: &[u8]) -> Result<LockStatus, ProtocolError> {
    expect(data, MSG_LOCK_STATUS)?;
    let r = &data[VERSION_AT..];
    if r.len() < LOCK_FIXED {
        return Err(truncated(VERSION_AT + LOCK_FIXED, data.len()));
    }
    let short = || truncated(VERSION_AT + LOCK_FIXED, data.len());
    let count = usize::from(read_u16(r, 12).ok_or_else(short)?);
    let width = usize::from(read_u16(r, 14).ok_or_else(short)?);
    let offset = usize::from(read_u16(r, 16).ok_or_else(short)?);
    if width != LOCK_ID_WIDTH {
        return Err(malformed("lock identifier width is not 8"));
    }
    if r.len() != LOCK_FIXED + count * LOCK_ID_WIDTH {
        return Err(malformed("lock record length disagrees with its identifier count"));
    }
    if (count == 0 && offset != 0) || (count != 0 && offset != LOCK_FIXED) {
        return Err(malformed("lock identifier table pointer is wrong"));
    }
    let state_code = read_u16(r, 8).ok_or_else(short)?;
    let lock_holders = (0..count)
        .filter_map(|i| r.get(LOCK_FIXED + i * LOCK_ID_WIDTH..LOCK_FIXED + (i + 1) * LOCK_ID_WIDTH))
        .map(|b| b.iter().map(|x| format!("{x:02x}")).collect())
        .collect();
    Ok(LockStatus {
        locked: match state_code {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        },
        state_code,
        status_code: read_u16(r, 10).ok_or_else(short)?,
        lock_holders,
    })
}

/// True = locked. An unknown state code is an error, never a guess.
pub fn parse_lock_status(data: &[u8]) -> Result<bool, ProtocolError> {
    let s = parse_lock_status_detail(data)?;
    s.locked.ok_or_else(|| ProtocolError::Malformed(format!("unknown lock state 0x{:04X}", s.state_code)))
}

pub fn encode_lock_status(mac: [u8; 6], message_id: u16, locked: bool) -> Vec<u8> {
    let mut tail = vec![0u8; LOCK_FIXED - 4];
    tail[4..6].copy_from_slice(&u16::from(locked).to_be_bytes());
    tail[10..12].copy_from_slice(&(LOCK_ID_WIDTH as u16).to_be_bytes());
    encode_packet(message_id, device_id_from_mac(mac), VERSION_DEVICE, MSG_LOCK_STATUS, &tail)
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::super::*;
    use super::*;
    use crate::protocol::wire::test_support::hex;

    #[test]
    fn lock_status_captures() {
        assert!(!parse_lock_status(&hex(LOCK_UNLOCKED_ZERO)).unwrap());
        let one = parse_lock_status_detail(&hex(LOCK_ONE)).unwrap();
        assert_eq!((one.locked, one.status_code), (Some(false), 1));
        let a32 = parse_lock_status_detail(&hex(A32_LOCKED)).unwrap();
        assert_eq!(a32.locked, Some(true));
        assert_eq!(a32.lock_holders.len(), 4);
        assert_eq!(a32.lock_holders[0], "001dc1fffe081258");
        assert!(parse_lock_status(&hex(AVIO_LOCKED)).unwrap());
        assert!(!parse_lock_status(&hex(AVIO_UNLOCKED)).unwrap());
        // count disagreeing with the length
        let mut bad = hex(A32_LOCKED);
        bad[24 + 13] = 3;
        assert!(parse_lock_status_detail(&bad).is_err());
        let n = parse_notification(&hex(AVIO_LOCKED)).unwrap();
        assert!(matches!(&n, Notification::Lock { status, .. } if status.locked == Some(true)));
        assert_eq!(n.device_mac(), Some([0x00, 0x1D, 0xC1, 0x53, 0xEF, 0x37]));
    }

    #[test]
    fn lock_encoder_round_trips() {
        let mac = [0x00, 0x1D, 0xC1, 0xAA, 0xBB, 0xCC];
        assert!(parse_lock_status(&encode_lock_status(mac, 1, true)).unwrap());
        assert!(!parse_lock_status(&encode_lock_status(mac, 1, false)).unwrap());
    }
}
