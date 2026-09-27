// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Who sent the heartbeat: the EUI-64 at bytes 8..16, as a hex id and a MAC.
//!
//! Near-duplicate of `conmon::device_mac_from_id`, kept apart on purpose:
//! for `000000fffe000000` this returns `Some([0; 6])` where conmon returns
//! `None`, so one cannot stand in for the other without changing an output.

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

/// The datagram's EUI-64, when it is real (not all-zero / all-FF).
pub(super) fn eui_of(data: &[u8]) -> Option<[u8; 8]> {
    let mut e = [0u8; 8];
    e.copy_from_slice(data.get(8..16)?);
    (!e.iter().all(|b| *b == 0) && !e.iter().all(|b| *b == 0xFF)).then_some(e)
}

/// 16 lower-case hex digits.
pub(super) fn hex_id(e: &[u8; 8]) -> String {
    e.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::wire::test_support::hex;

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
}
