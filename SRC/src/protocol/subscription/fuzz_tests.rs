// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Cross-parser robustness: every parser here fed truncated and corrupted
//! captured bytes — `Err` or `Ok`, never a panic.

use super::fixtures::avio_bt_rx;
use super::super::ProtocolError;
use super::*;

#[test]
fn legacy_rx_parser_survives_hostile_input() {
    let good = avio_bt_rx();
    for len in 0..good.len() {
        assert!(parse_rx_channels(&good[..len], "x").is_err(), "len {len}");
    }
    // Every single-byte corruption: Ok or Err, never a panic.
    for at in 0..good.len() {
        for v in [0x00, 0x01, 0x7f, 0xff] {
            let mut b = good.clone();
            b[at] = v;
            let _ = parse_rx_channels(&b, "x");
            let _ = parse_rx_channel_status_2809(&b, "x");
            let _ = parse_subscribe_request(&b);
            let _ = parse_unsubscribe_request(&b);
            let _ = parse_ack(&b);
        }
    }
    let mut wrong_op = good.clone();
    wrong_op[6] = 0x20;
    assert!(matches!(parse_rx_channels(&wrong_op, "x"), Err(ProtocolError::Unexpected { .. })));
    let mut locked = good.clone();
    locked[8..10].copy_from_slice(&0x0600u16.to_be_bytes());
    assert_eq!(parse_rx_channels(&locked, "x"), Err(ProtocolError::Rejected { code: 0x0600 }));
    // Pointers into the fixed record block are refused.
    let mut into_records = good;
    into_records[20..22].copy_from_slice(&12u16.to_be_bytes());
    assert!(parse_rx_channels(&into_records, "x").is_err());
}
