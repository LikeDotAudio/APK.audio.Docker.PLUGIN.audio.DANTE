// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The 0x0021 clock-control write (status refresh, clock source, preferred
//! leader) and the preferred-leader capability guard.

use super::super::ProtocolError;
use super::super::Request;
use super::super::wire::errors::malformed;
use super::clock_status::ClockDetail;
use super::consts::{DEFAULT_CLOCK_REVISION, MSG_CLOCK_CONTROL};
use super::header::settings_request;
#[cfg(doc)]
use super::{Notification, parse_clock_status};

/// What to change in a clock-control write. `None` = leave alone; all `None`
/// is a status refresh.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClockChange {
    pub preferred_leader: Option<bool>,
    /// 0 internal, 1 external/BNC, 2 AES.
    pub clock_source: Option<u16>,
}

pub(super) fn clock_revision_supported(rev: u16) -> bool {
    rev == 0x0100 || rev >= 0x0200
}

/// The clock-control record (message `0x0021`). Record length depends on the
/// revision exactly as the shipping controller sends it (68 bytes for
/// `0x0730..0x0740`, else 40). Port of upstream `build_clock_control`.
pub fn request_clock_control(txn: u16, host_mac: [u8; 6], revision: u16, change: ClockChange) -> Result<Request, ProtocolError> {
    if !clock_revision_supported(revision) {
        return Err(ProtocolError::Malformed(format!("unsupported clock record revision 0x{revision:04X}")));
    }
    if let Some(source) = change.clock_source
        && source > 2
    {
        return Err(ProtocolError::Malformed(format!("unknown clock source {source}")));
    }
    let record_len = if (0x0730..0x0740).contains(&revision) { 68 } else { 40 };
    // `tail` = the record after its first 4 bytes (revision + message type,
    // which the packet header carries).
    let mut tail = vec![0u8; record_len - 4];
    tail[0..4].copy_from_slice(&100u32.to_be_bytes());
    let mut primary = 0u16;
    if let Some(source) = change.clock_source {
        primary |= 1;
        tail[6..8].copy_from_slice(&source.to_be_bytes());
    }
    if let Some(preferred) = change.preferred_leader {
        primary |= 2;
        tail[8] = u8::from(preferred);
    }
    tail[4..6].copy_from_slice(&primary.to_be_bytes());
    Ok(settings_request(txn, host_mac, revision, MSG_CLOCK_CONTROL, &tail))
}

/// Refresh the clock status at the controller's default revision. The answer
/// is a [`Notification::Clock`] publication (parse with [`parse_clock_status`]).
pub fn request_clock_status(txn: u16, host_mac: [u8; 6]) -> Request {
    request_clock_status_with_revision(txn, host_mac, DEFAULT_CLOCK_REVISION)
        .unwrap_or_else(|_| settings_request(txn, host_mac, DEFAULT_CLOCK_REVISION, MSG_CLOCK_CONTROL, &[]))
}

/// Refresh the clock status at the device's own record revision.
pub fn request_clock_status_with_revision(txn: u16, host_mac: [u8; 6], revision: u16) -> Result<Request, ProtocolError> {
    request_clock_control(txn, host_mac, revision, ClockChange::default())
}

/// Set / clear "preferred leader" at the default revision, unchecked. Prefer
/// [`request_set_preferred_leader_checked`] once a clock status is in hand —
/// the device ignores the write when its capabilities forbid it.
pub fn request_set_preferred_leader(txn: u16, host_mac: [u8; 6], enabled: bool) -> Request {
    let change = ClockChange { preferred_leader: Some(enabled), ..ClockChange::default() };
    request_clock_control(txn, host_mac, DEFAULT_CLOCK_REVISION, change)
        .unwrap_or_else(|_| settings_request(txn, host_mac, DEFAULT_CLOCK_REVISION, MSG_CLOCK_CONTROL, &[]))
}

/// Set / clear "preferred leader" at the device's revision, refusing when the
/// device's own clock status says it cannot be changed (capability bits
/// `0x0120`, or the extension's "preferred leader locked" flag `0x1000`).
pub fn request_set_preferred_leader_checked(txn: u16, host_mac: [u8; 6], enabled: bool, status: &ClockDetail) -> Result<Request, ProtocolError> {
    if !status.supported {
        return Err(malformed("clock status record is unsupported; cannot change preferred leader"));
    }
    let rev = status.record_revision;
    let caps = status.clock_capabilities;
    let forbidden = match caps {
        None => true,
        Some(c) => c & 0x0120 != 0 || (rev >= 0x072E && status.extension_flags.is_none_or(|f| f & 0x1000 != 0)),
    };
    if forbidden {
        return Err(malformed("device does not permit changing preferred leader"));
    }
    request_clock_control(txn, host_mac, rev, ClockChange { preferred_leader: Some(enabled), ..ClockChange::default() })
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::super::*;
    use super::*;
    use crate::protocol::wire::test_support::hex;

    #[test]
    fn clock_refresh_matches_shipping_controller_frame_7536() {
        let r = request_clock_status_with_revision(0x0021, HOST, 0x073A).unwrap();
        assert_eq!(
            r.bytes,
            hex("ffff005c00210000842f5774e86d0000417564696e617465073a002100000064000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
        );
        assert_eq!(request_clock_status(0x0021, HOST), r);
        assert_eq!(request_clock_status_with_revision(9, HOST, 0x0724).unwrap().bytes.len(), 64);
        assert_eq!(request_clock_status_with_revision(9, HOST, 0x0738).unwrap().bytes.len(), 92);
        assert!(request_clock_status_with_revision(9, HOST, 0).is_err());
        assert!(request_clock_status_with_revision(9, HOST, 0x0101).is_err());
    }

    #[test]
    fn preferred_leader_sets_mask_and_value() {
        // python tests/test_clock_control.py: packet[32:40] == 0002000001000000
        let r = request_set_preferred_leader(7, [2, 0, 0, 0, 0, 1], true);
        assert_eq!(&r.bytes[32..40], &hex("0002000001000000")[..]);
        let off = request_set_preferred_leader(7, HOST, false);
        assert_eq!(&off.bytes[32..40], &hex("0002000000000000")[..]);
        assert!(
            request_clock_control(1, HOST, 0x073A, ClockChange { clock_source: Some(3), ..Default::default() }).is_err()
        );
    }

    #[test]
    fn preferred_leader_checked_honours_capabilities() {
        let ok = ClockDetail { record_revision: 0x073A, supported: true, clock_capabilities: Some(0x0204), extension_flags: Some(0), ..Default::default() };
        assert_eq!(request_set_preferred_leader_checked(3, HOST, true, &ok).unwrap().bytes[24..26], [0x07, 0x3A]);
        for bad in [
            ClockDetail { clock_capabilities: None, ..ok.clone() },
            ClockDetail { clock_capabilities: Some(0x0100), ..ok.clone() },
            ClockDetail { extension_flags: Some(0x1000), ..ok.clone() },
            ClockDetail { extension_flags: None, ..ok.clone() },
            ClockDetail { supported: false, ..ok.clone() },
        ] {
            assert!(request_set_preferred_leader_checked(3, HOST, true, &bad).is_err(), "{bad:?}");
        }
        // Before revision 0x072E the lock flag does not exist.
        let old = ClockDetail { record_revision: 0x0724, extension_flags: None, ..ok };
        assert!(request_set_preferred_leader_checked(3, HOST, true, &old).is_ok());
    }
}
