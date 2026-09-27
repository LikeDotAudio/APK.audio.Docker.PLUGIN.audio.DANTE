// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The 8-byte sender field ⇄ MAC, and MAC formatting.

pub(super) fn mac_at(d: &[u8], at: usize) -> Option<[u8; 6]> {
    d.get(at..at.checked_add(6)?)?.try_into().ok()
}

/// `aa:bb:cc:dd:ee:ff`.
pub fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// The 8-byte sender field a controller (or the simulator) writes: MAC + `0000`.
pub fn device_id_from_mac(mac: [u8; 6]) -> [u8; 8] {
    [mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0, 0]
}

/// The MAC inside an 8-byte sender field: EUI-64 (`xx xx xx FF FE xx xx xx`)
/// or MAC + `0000`. All-zero means "no sender" and is `None`.
pub fn device_mac_from_id(id: [u8; 8]) -> Option<[u8; 6]> {
    let mac = if id[3] == 0xFF && id[4] == 0xFE {
        [id[0], id[1], id[2], id[5], id[6], id[7]]
    } else if id[6] == 0 && id[7] == 0 {
        [id[0], id[1], id[2], id[3], id[4], id[5]]
    } else {
        return None;
    };
    (mac != [0; 6]).then_some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::wire::test_support::hex;

    #[test]
    fn device_mac_extraction() {
        assert_eq!(device_mac_from_id(hex("001dc1fffe5279b6").try_into().unwrap()), Some([0, 0x1D, 0xC1, 0x52, 0x79, 0xB6]));
        assert_eq!(device_mac_from_id(hex("001dc10812580000").try_into().unwrap()), Some([0, 0x1D, 0xC1, 0x08, 0x12, 0x58]));
        assert_eq!(device_mac_from_id([0; 8]), None);
        assert_eq!(device_mac_from_id([1, 2, 3, 4, 5, 6, 7, 8]), None);
    }
}
