// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The simulator's heartbeat: a clock-offset record and, when any channels
//! are given, a signal-presence record.

use super::consts::{HEARTBEAT_HEADER_SIZE, HEARTBEAT_PROTOCOL, RECORD_CLOCK_OFFSET, RECORD_SIGNAL_PRESENCE};
use crate::protocol::bytes::{patch_u16, put_u16, put_u32};

/// Build a heartbeat carrying a clock-offset record and (when any channels
/// are given) a signal-presence record — the two records the reference
/// captures show on every AVIO heartbeat. Byte-compatible with
/// [`super::parse_heartbeat`].
pub fn encode_heartbeat(sequence: u16, eui64: [u8; 8], clock_offset_ppb: i32, tx_presence: &[u8], rx_presence: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; HEARTBEAT_HEADER_SIZE];
    patch_u16(&mut d, 0, HEARTBEAT_PROTOCOL);
    patch_u16(&mut d, 4, sequence);
    d[8..16].copy_from_slice(&eui64);
    d[16..24].copy_from_slice(b"Audinate");
    d[24..32].copy_from_slice(&[0x00, 0x08, 0x00, 0x01, 0x10, 0x00, 0x00, 0x00]);
    // 0x8001: len 0x10, ext 4, payload 4, seq, 0, ppb
    for w in [0x0010u16, RECORD_CLOCK_OFFSET, 4, 4, sequence, 0] {
        put_u16(&mut d, w);
    }
    put_u32(&mut d, clock_offset_ppb as u32);
    let tx = &tx_presence[..tx_presence.len().min(1024)];
    let rx = &rx_presence[..rx_presence.len().min(1024)];
    if !tx.is_empty() || !rx.is_empty() {
        let len = (0x18 + tx.len() + rx.len() + 3) & !3;
        for w in [len as u16, RECORD_SIGNAL_PRESENCE, 4, (len - 12) as u16, sequence, 0, tx.len() as u16, 0, rx.len() as u16, 0, 0x18, 0] {
            put_u16(&mut d, w);
        }
        d.extend_from_slice(tx);
        d.extend_from_slice(rx);
        d.resize(HEARTBEAT_HEADER_SIZE + 0x10 + len, 0);
    }
    let n = d.len() as u16;
    patch_u16(&mut d, 2, n);
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Direction;
    use crate::protocol::heartbeat::parse_heartbeat;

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
}
