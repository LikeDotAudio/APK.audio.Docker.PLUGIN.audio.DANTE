// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Channel renames: 0x2013 (TX) and 0x3001 (RX) legacy, 0x3401 modern RX.

use super::super::bytes::put_u16;
use super::super::wire::envelope::build;
use super::super::wire::errors::malformed;
use super::super::wire::names::validate_channel_name;
use super::super::{PROTOCOL_ARC, PROTOCOL_ARC_2729, PROTOCOL_ARC_2809, PROTOCOL_ARC_280F, ProtocolError, Request};
use super::consts::{OPCODE_RX_CHANNEL_NAME_SET, OPCODE_RX_CHANNEL_NAME_SET_MODERN, OPCODE_TX_CHANNEL_NAME_SET};
use crate::model::Direction;

/// Legacy rename body. The word after the channel number is a pointer (from
/// the start of the datagram) to where the name starts: 0x14 for RX, 0x18
/// for TX — i.e. straight after this fixed part.
fn legacy_channel_name_body(direction: Direction, channel: u8, name: Option<&str>) -> Vec<u8> {
    let mut body = Vec::with_capacity(48);
    match direction {
        Direction::Rx => {
            body.extend_from_slice(&[0x02, 0x01, 0x00, channel]);
            put_u16(&mut body, 0x14);
            body.extend_from_slice(&[0; 4]);
        }
        Direction::Tx => {
            body.extend_from_slice(&[0x02, 0x01, 0x00, 0x00, 0x00, channel]);
            put_u16(&mut body, 0x18);
            body.extend_from_slice(&[0; 6]);
        }
    }
    if let Some(name) = name {
        body.extend_from_slice(name.as_bytes());
        body.push(0);
    }
    body
}

fn rename_opcode(direction: Direction) -> u16 {
    match direction {
        Direction::Rx => OPCODE_RX_CHANNEL_NAME_SET,
        Direction::Tx => OPCODE_TX_CHANNEL_NAME_SET,
    }
}

fn byte_channel(channel: u16) -> Result<u8, ProtocolError> {
    match u8::try_from(channel) {
        Ok(c) if c != 0 => Ok(c),
        _ => Err(malformed(format!("channel {channel} is outside 1..=255 for this command"))),
    }
}

/// Rename a channel (`Some`) or reset it to its factory name (`None`).
/// Renames go on `0x2729`, resets on `0x27FF` — both as captured from the
/// shipping controller. Legacy commands carry the channel in one byte.
pub fn request_set_channel_name(
    txn: u16,
    direction: Direction,
    channel: u16,
    name: Option<&str>,
) -> Result<Request, ProtocolError> {
    let ch = byte_channel(channel)?;
    match name {
        None => Ok(build(PROTOCOL_ARC, txn, rename_opcode(direction), &legacy_channel_name_body(direction, ch, None))),
        Some(name) => request_set_channel_name_for(PROTOCOL_ARC_2729, txn, direction, channel, name),
    }
}

/// Rename on a chosen family: `0x2729` (legacy) or `0x2809`/`0x280F`
/// (modern — RX uses the 16-bit-channel `0x3401` command, TX keeps the
/// legacy body under the modern id, as the reference's captures show).
pub fn request_set_channel_name_for(
    protocol_id: u16,
    txn: u16,
    direction: Direction,
    channel: u16,
    name: &str,
) -> Result<Request, ProtocolError> {
    if channel == 0 {
        return Err(malformed("channel numbers start at 1"));
    }
    validate_channel_name(name)?;
    match (protocol_id, direction) {
        (PROTOCOL_ARC_2729, _) | (PROTOCOL_ARC_2809 | PROTOCOL_ARC_280F, Direction::Tx) => {
            let ch = byte_channel(channel)?;
            Ok(build(protocol_id, txn, rename_opcode(direction), &legacy_channel_name_body(direction, ch, Some(name))))
        }
        (PROTOCOL_ARC_2809 | PROTOCOL_ARC_280F, Direction::Rx) => {
            let mut body = vec![0u8; 6];
            for w in [0x0600, 0x0101, channel, 0x0003, 0x001A] {
                put_u16(&mut body, w);
            }
            body.extend_from_slice(name.as_bytes());
            body.push(0);
            Ok(build(protocol_id, txn, OPCODE_RX_CHANNEL_NAME_SET_MODERN, &body))
        }
        _ => Err(malformed(format!("protocol 0x{protocol_id:04X} cannot rename channels"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::wire::test_support::*;

    #[test]
    fn channel_rename_matches_golden_bytes() {
        let r = |d, c, n| request_set_channel_name(0, d, c, n).unwrap().bytes;
        assert_eq!(r(Direction::Rx, 5, None), hex("27ff001400003001000002010005001400000000"));
        assert_eq!(r(Direction::Tx, 12, None), hex("27ff001800002013000002010000000c0018000000000000"));
        assert_eq!(r(Direction::Rx, 3, Some("mic-mix-1")), hex("2729001e000030010000020100030014000000006d69632d6d69782d3100"));
        assert_eq!(
            r(Direction::Tx, 8, Some("out-left")),
            hex("2729002100002013000002010000000800180000000000006f75742d6c65667400")
        );
        let f = |p, d, c, n, t| request_set_channel_name_for(p, t, d, c, n).unwrap().bytes;
        assert_eq!(
            f(PROTOCOL_ARC_2809, Direction::Rx, 1, "01", 0x2849),
            hex("2809001d2849340100000000000000000600010100010003001a303100")
        );
        assert_eq!(
            f(PROTOCOL_ARC_2809, Direction::Rx, 1, "mic-mix", 0x284C),
            hex("28090022284c340100000000000000000600010100010003001a6d69632d6d697800")
        );
        assert_eq!(
            f(PROTOCOL_ARC_2809, Direction::Tx, 2, "tv-probe2", 0x0411),
            hex("28090022041120130000020100000002001800000000000074762d70726f62653200")
        );
    }

    #[test]
    fn channel_rename_rejects_bad_input() {
        assert!(request_set_channel_name(0, Direction::Rx, 0, None).is_err());
        assert!(request_set_channel_name(0, Direction::Rx, 256, Some("a")).is_err());
        assert!(request_set_channel_name(0, Direction::Tx, 1, Some(&"a".repeat(32))).is_err());
        assert!(request_set_channel_name(0, Direction::Tx, 1, Some("-a")).is_err());
        assert!(request_set_channel_name(0, Direction::Tx, 1, Some(":a")).is_err());
        assert!(request_set_channel_name(0, Direction::Tx, 1, Some("a b")).is_err());
        assert!(request_set_channel_name_for(PROTOCOL_ARC_2809, 0, Direction::Rx, 0, "rx-a").is_err());
        assert!(request_set_channel_name_for(PROTOCOL_ARC, 0, Direction::Rx, 1, "rx-a").is_err());
        // Modern RX carries a 16-bit channel; legacy cannot.
        assert!(request_set_channel_name_for(PROTOCOL_ARC_2809, 0, Direction::Rx, 300, "rx-a").is_ok());
        assert!(request_set_channel_name_for(PROTOCOL_ARC_2729, 0, Direction::Rx, 300, "rx-a").is_err());
    }
}
