// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The 0x1007 AES67 status record.

use super::super::ProtocolError;
use super::super::wire::errors::truncated;
use super::consts::{HEADER_LEN, MSG_AES67_STATUS, VERSION_DEVICE};
use super::header::{encode_packet, expect};
use super::identity::device_id_from_mac;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aes67Status {
    /// Running now.
    pub current: bool,
    /// Will be running after the next reboot.
    pub configured: bool,
}

pub(super) const AES67_STATE_AT: usize = 0x21;

pub fn parse_aes67_status(data: &[u8]) -> Result<Aes67Status, ProtocolError> {
    expect(data, MSG_AES67_STATUS)?;
    let state = *data.get(AES67_STATE_AT).ok_or_else(|| truncated(AES67_STATE_AT + 1, data.len()))?;
    if state > 3 {
        return Err(ProtocolError::Malformed(format!("unknown AES67 state byte 0x{state:02X}")));
    }
    Ok(Aes67Status { current: state & 1 != 0, configured: state & 2 != 0 })
}

pub fn encode_aes67_status(mac: [u8; 6], message_id: u16, s: Aes67Status) -> Vec<u8> {
    let mut tail = vec![0u8; AES67_STATE_AT + 1 - HEADER_LEN + 2];
    tail[AES67_STATE_AT - HEADER_LEN] = u8::from(s.current) | (u8::from(s.configured) << 1);
    encode_packet(message_id, device_id_from_mac(mac), VERSION_DEVICE, MSG_AES67_STATUS, &tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes67_encoder_round_trips() {
        let mac = [0x00, 0x1D, 0xC1, 0xAA, 0xBB, 0xCC];
        for (c, f) in [(false, false), (true, false), (false, true), (true, true)] {
            let s = Aes67Status { current: c, configured: f };
            assert_eq!(parse_aes67_status(&encode_aes67_status(mac, 1, s)).unwrap(), s);
        }
    }
}
