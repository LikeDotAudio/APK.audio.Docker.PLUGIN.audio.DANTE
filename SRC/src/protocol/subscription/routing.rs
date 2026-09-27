// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Routing writes: subscribe / unsubscribe, legacy (0x3010 / 0x3014) and
//! modern (0x3410 subscription pages), and the ack check that answers both.

use super::super::wire::envelope::{HEADER_SIZE, build, envelope, is_arc_protocol, is_modern};
use super::super::wire::errors::malformed;
use super::super::wire::names::{validate_channel_reference, validate_device_name};
use super::super::wire::records::MEDIA_TYPE_AUDIO;
use super::super::wire::strings::push_cstr;
use super::super::{ProtocolError, Request};
use super::consts::{OPCODE_SUBSCRIPTION_2809, OPCODE_SUBSCRIPTION_ADD, OPCODE_SUBSCRIPTION_REMOVE};

/// Legacy subscribe (0x27FF / 0x3010): route `tx_channel@tx_device` into
/// `rx_channel`. The legacy record holds the rx channel in ONE byte, so
/// channels above 255 need the modern form. `tx_device` may be `.` (this
/// device). Layout = upstream `build_add_subscriptions` with one record:
/// `00 00 02 01 | 00 rx txch-ptr txdev-ptr | pad to 52 | strings`.
pub fn request_subscribe(txn: u16, rx_channel: u16, tx_channel: &str, tx_device: &str) -> Result<Request, ProtocolError> {
    let rx = u8::try_from(rx_channel).ok().filter(|c| *c != 0).ok_or_else(|| malformed("legacy subscriptions address rx channels 1-255"))?;
    validate_channel_reference(tx_channel)?;
    if tx_device != "." {
        validate_device_name(tx_device)?;
    }
    const STRINGS_AT: u16 = 52; // 10-byte header + 42-byte aligned record block
    let device_at = STRINGS_AT + tx_channel.len() as u16 + 1; // ≤ 31 bytes: no overflow
    let mut body = vec![0x02, 0x01, 0x00, rx];
    body.extend_from_slice(&STRINGS_AT.to_be_bytes());
    body.extend_from_slice(&device_at.to_be_bytes());
    body.resize(usize::from(STRINGS_AT) - HEADER_SIZE, 0);
    push_cstr(&mut body, tx_channel);
    push_cstr(&mut body, tx_device);
    Ok(build(super::super::PROTOCOL_ARC, txn, OPCODE_SUBSCRIPTION_ADD, &body))
}

/// Legacy unsubscribe (0x27FF / 0x3014): `count u32, channel u32…` after the
/// 8-byte request head — the count's zero high word is the header's result slot.
pub fn request_unsubscribe(txn: u16, rx_channel: u16) -> Request {
    let mut body = Vec::with_capacity(6);
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&u32::from(rx_channel).to_be_bytes());
    build(super::super::PROTOCOL_ARC, txn, OPCODE_SUBSCRIPTION_REMOVE, &body)
}

/// One record of a modern subscription page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionRecord {
    Set { rx_channel: u16, tx_channel: String, tx_device: String },
    Clear { rx_channel: u16 },
}

/// Modern subscription page (0x3410) — sets and clears in one packet.
/// `page_capacity` is the device's page size (its RX count on AVIOs; 1–32).
/// 0x2809 carries audio only and no `.` shorthand; 0x280F interns repeated
/// strings. Port of upstream `build_modern_arc_subscription_page`, verified
/// against captured Dante Controller requests.
pub fn request_subscription_page_2809(
    protocol_id: u16,
    txn: u16,
    page_capacity: u8,
    records: &[SubscriptionRecord],
) -> Result<Request, ProtocolError> {
    if !is_modern(protocol_id) || page_capacity == 0 || page_capacity > 32 || records.is_empty() || records.len() > usize::from(page_capacity) {
        return Err(malformed("subscription page needs 1..=capacity records, capacity 1-32, ARC 0x2809/0x280F"));
    }
    let strings_at = 20 + usize::from(page_capacity) * 8;
    let mut heap: Vec<u8> = Vec::new();
    let mut interned: Vec<(String, u16)> = Vec::new();
    let mut seen = Vec::with_capacity(records.len());
    let mut encoded = Vec::with_capacity(records.len());
    for record in records {
        let (rx, ch_ptr, dev_ptr) = match record {
            SubscriptionRecord::Set { rx_channel, tx_channel, tx_device } => {
                validate_channel_reference(tx_channel)?;
                if tx_device == "." {
                    if protocol_id == super::super::PROTOCOL_ARC_2809 {
                        return Err(malformed("ARC 0x2809 has no verified same-device shorthand"));
                    }
                } else {
                    validate_device_name(tx_device)?;
                }
                let mut intern = |s: &str| -> Result<u16, ProtocolError> {
                    if protocol_id == super::super::PROTOCOL_ARC_280F
                        && let Some((_, p)) = interned.iter().find(|(v, _)| v == s)
                    {
                        return Ok(*p);
                    }
                    let p = u16::try_from(strings_at + heap.len()).map_err(|_| malformed("subscription page too large"))?;
                    push_cstr(&mut heap, s);
                    interned.push((s.to_owned(), p));
                    Ok(p)
                };
                let c = intern(tx_channel)?;
                let d = intern(tx_device)?;
                (*rx_channel, c, d)
            }
            SubscriptionRecord::Clear { rx_channel } => (*rx_channel, 0, 0),
        };
        if rx == 0 || seen.contains(&rx) {
            return Err(malformed("subscription page rx channels must be unique and nonzero"));
        }
        seen.push(rx);
        encoded.push((rx, ch_ptr, dev_ptr));
    }
    let mut body = vec![0u8; 6];
    body.extend_from_slice(&0x0800u16.to_be_bytes());
    body.push(page_capacity);
    body.push(records.len() as u8); // ≤ 32, checked above
    for (rx, c, d) in encoded {
        body.extend_from_slice(&rx.to_be_bytes());
        body.extend_from_slice(&MEDIA_TYPE_AUDIO.to_be_bytes());
        body.extend_from_slice(&c.to_be_bytes());
        body.extend_from_slice(&d.to_be_bytes());
    }
    body.resize(strings_at - HEADER_SIZE, 0);
    body.extend_from_slice(&heap);
    if body.len() + HEADER_SIZE > usize::from(u16::MAX) {
        return Err(malformed("subscription page too large"));
    }
    Ok(build(protocol_id, txn, OPCODE_SUBSCRIPTION_2809, &body))
}

/// Modern single subscribe — one `Set` record on a page of `page_capacity`.
pub fn request_subscribe_2809(
    protocol_id: u16,
    txn: u16,
    page_capacity: u8,
    rx_channel: u16,
    tx_channel: &str,
    tx_device: &str,
) -> Result<Request, ProtocolError> {
    let record = SubscriptionRecord::Set { rx_channel, tx_channel: tx_channel.to_owned(), tx_device: tx_device.to_owned() };
    request_subscription_page_2809(protocol_id, txn, page_capacity, &[record])
}

/// Modern single unsubscribe — one `Clear` record.
pub fn request_unsubscribe_2809(protocol_id: u16, txn: u16, page_capacity: u8, rx_channel: u16) -> Result<Request, ProtocolError> {
    request_subscription_page_2809(protocol_id, txn, page_capacity, &[SubscriptionRecord::Clear { rx_channel }])
}

/// Did the device accept a mutation (subscribe, unsubscribe, flow create or
/// delete)? Any ARC protocol id; success or more-pages is `Ok`, any other
/// result code is `Rejected { code }`.
pub fn parse_ack(bytes: &[u8]) -> Result<(), ProtocolError> {
    let env = envelope(bytes)?;
    if !is_arc_protocol(env.protocol_id) {
        return Err(ProtocolError::Unexpected { protocol_id: env.protocol_id, opcode: env.opcode });
    }
    match env.result_code {
        super::super::RESULT_SUCCESS | super::super::RESULT_MORE_PAGES => Ok(()),
        code => Err(ProtocolError::Rejected { code }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{encode_ack, parse_subscribe_request, parse_unsubscribe_request};
    use crate::protocol::wire::test_support::hex;
    use crate::protocol::{PROTOCOL_ARC_2809, PROTOCOL_ARC_280F};

    #[test]
    fn legacy_subscribe_matches_upstream_layout() {
        let r = request_subscribe(0x1234, 1, "Output 01", "A32-000005").unwrap();
        assert_eq!(&r.bytes[0..2], &[0x27, 0xff]);
        assert_eq!(&r.bytes[6..8], &OPCODE_SUBSCRIPTION_ADD.to_be_bytes());
        assert_eq!(&r.bytes[8..12], &[0, 0, 2, 1]);
        assert_eq!(&r.bytes[12..18], &[0, 1, 0, 52, 0, 62]);
        assert!(r.bytes[18..52].iter().all(|b| *b == 0));
        assert_eq!(&r.bytes[52..], b"Output 01\0A32-000005\0");
        assert_eq!(usize::from(u16::from_be_bytes([r.bytes[2], r.bytes[3]])), r.bytes.len());
        assert_eq!(parse_subscribe_request(&r.bytes).unwrap(), vec![(1, "Output 01".into(), "A32-000005".into())]);
        assert!(request_subscribe(1, 0, "a", "b").is_err());
        assert!(request_subscribe(1, 256, "a", "b").is_err());
        assert!(request_subscribe(1, 1, "tx\0a", "b").is_err());
        assert!(request_subscribe(1, 1, "a", "-bad").is_err());
        assert!(request_subscribe(1, 1, &"x".repeat(32), "b").is_err());
        assert!(request_subscribe(1, 1, "a", ".").is_ok());
    }

    #[test]
    fn legacy_unsubscribe_bytes() {
        let r = request_unsubscribe(7, 3);
        assert_eq!(r.bytes, hex("27ff0010 0007 3014 00000001 00000003"));
        assert_eq!(parse_unsubscribe_request(&r.bytes).unwrap(), vec![3]);
    }

    #[test]
    fn modern_subscription_pages_match_captures() {
        // subscription_add_request.bin / subscription_remove_request.bin
        let add = request_subscribe_2809(PROTOCOL_ARC_2809, 0x3b99, 2, 1, "mic-mix-high", "lx-dante").unwrap();
        assert_eq!(add.bytes, hex("2809003a3b99341000000000000000000800020100010003002400310000000000000000 6d69632d6d69782d68696768006c782d64616e746500"));
        let clear = request_unsubscribe_2809(PROTOCOL_ARC_2809, 0x3b87, 2, 1).unwrap();
        assert_eq!(clear.bytes, hex("280900243b87341000000000000000000800020100010003000000000000000000000000"));
        // subscription_2809.json: two clears on AVIO AES3.
        let two = request_subscription_page_2809(
            PROTOCOL_ARC_2809,
            18777,
            2,
            &[SubscriptionRecord::Clear { rx_channel: 1 }, SubscriptionRecord::Clear { rx_channel: 2 }],
        )
        .unwrap();
        assert_eq!(two.bytes, hex("280900244959341000000000000000000800020200010003000000000002000300000000"));
        // 280F audio with interning, and the 0x2809 same-device refusal.
        assert!(request_subscribe_2809(PROTOCOL_ARC_2809, 1, 1, 1, "a", ".").is_err());
        assert!(request_subscribe_2809(PROTOCOL_ARC_280F, 1, 1, 1, "a", ".").is_ok());
        let dup = request_subscription_page_2809(PROTOCOL_ARC_280F, 1, 2, &[
            SubscriptionRecord::Set { rx_channel: 1, tx_channel: "x".into(), tx_device: "d".into() },
            SubscriptionRecord::Set { rx_channel: 2, tx_channel: "x".into(), tx_device: "d".into() },
        ]).unwrap();
        assert_eq!(&dup.bytes[36..].len(), &4, "strings interned once on 0x280F");
        assert!(request_subscription_page_2809(PROTOCOL_ARC_2809, 1, 1, &[]).is_err());
        assert!(request_unsubscribe_2809(PROTOCOL_ARC_2809, 1, 0, 1).is_err());
        assert!(request_unsubscribe_2809(PROTOCOL_ARC_2809, 1, 33, 1).is_err());
    }

    #[test]
    fn acks() {
        assert_eq!(parse_ack(&hex("28090014 3b87 3410 0001 000000000000 01000000")), Ok(()));
        assert_eq!(parse_ack(&hex("28090016495934100001000000000000020000000000")), Ok(()));
        assert_eq!(parse_ack(&hex("2809000a285636000030")), Err(ProtocolError::Rejected { code: 0x30 }));
        assert_eq!(parse_ack(&hex("27ff000a000130100600")), Err(ProtocolError::Rejected { code: 0x0600 }));
        assert!(matches!(parse_ack(&hex("ffff000a000130100001")), Err(ProtocolError::Unexpected { .. })));
        assert_eq!(parse_ack(&hex("27ff000b000130100001")), Err(ProtocolError::BadLength));
        assert!(matches!(parse_ack(&[0x27]), Err(ProtocolError::Truncated { .. })));
        let req = request_unsubscribe(9, 2);
        assert_eq!(parse_ack(&encode_ack(&req.bytes, 1).unwrap()), Ok(()));
    }
}
