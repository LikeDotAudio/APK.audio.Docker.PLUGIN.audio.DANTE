// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The legacy RX channel page (0x27FF / opcode 0x3000): request and parse.

use super::super::bytes::{read_u16, read_u32};
use super::super::wire::envelope::{HEADER_SIZE, build, expect};
use super::super::wire::errors::malformed;
use super::super::wire::format::CHANNEL_FORMAT_SIZE;
use super::super::wire::paging::{channel_query_body, page_start};
use super::super::wire::strings::{cstr_at, optional_cstr_at};
use super::super::{Page, ProtocolError, Request};
use super::consts::{LEGACY_RX_RECORD_SIZE, OPCODE_RX_CHANNELS, RX_CHANNELS_PER_PAGE};
use super::entry::{RxEntry, resolve_self};
use crate::model::{Channel, SubscriptionStatus};

/// Legacy RX channel page `page` (0-based; 16 channels a page, channel
/// `page*16+1` first). Protocol 0x27FF, opcode 0x3000.
pub fn request_rx_channels(txn: u16, page: u16) -> Request {
    // `00 01 <start> 00 00` after the header — upstream `channel_query_payload`.
    build(super::super::PROTOCOL_ARC, txn, OPCODE_RX_CHANNELS, &channel_query_body(page_start(page, RX_CHANNELS_PER_PAGE), 0))
}

/// Parse a legacy RX channel page (opcode 0x3000 on 0x27FF/0x2729/0x2809).
///
/// Layout (offsets into the datagram; pointers are absolute): header 10,
/// `max`, `count`, then `count` × 20-byte records — channel u16, flags u16,
/// format ptr, tx-channel ptr, tx-device ptr, rx-name ptr, receiver health
/// u16, subscription status u16, 4 reserved — then the string heap.
pub fn parse_rx_channels(bytes: &[u8], rx_device: &str) -> Result<Page<RxEntry>, ProtocolError> {
    let env = expect(
        bytes,
        &[
            (super::super::PROTOCOL_ARC, OPCODE_RX_CHANNELS),
            (super::super::PROTOCOL_ARC_2729, OPCODE_RX_CHANNELS),
            (super::super::PROTOCOL_ARC_2809, OPCODE_RX_CHANNELS),
        ],
    )?;
    let more = env.result_code == super::super::RESULT_MORE_PAGES;
    let body = env.body;
    let (max, count) = match body {
        [m, c, ..] => (usize::from(*m), usize::from(*c)),
        _ => return Err(ProtocolError::Truncated { needed: HEADER_SIZE + 2, got: bytes.len() }),
    };
    if max > usize::from(RX_CHANNELS_PER_PAGE) || count > max {
        return Err(malformed("rx page count exceeds its capacity"));
    }
    if count == 0 {
        if more {
            return Err(malformed("empty rx page claims more pages"));
        }
        return Ok(Page { items: Vec::new(), more: false });
    }
    if count != max {
        return Err(malformed("rx page count differs from its capacity"));
    }
    if more && count != usize::from(RX_CHANNELS_PER_PAGE) {
        return Err(malformed("short rx page claims more pages"));
    }
    let records_end = HEADER_SIZE + 2 + count * LEGACY_RX_RECORD_SIZE;
    if bytes.len() < records_end {
        return Err(ProtocolError::Truncated { needed: records_end, got: bytes.len() });
    }

    let mut items = Vec::with_capacity(count);
    let mut expected: Option<u16> = None;
    for index in 0..count {
        let at = HEADER_SIZE + 2 + index * LEGACY_RX_RECORD_SIZE;
        let field = |off: usize| read_u16(bytes, at + off).ok_or(ProtocolError::Truncated { needed: at + off + 2, got: bytes.len() });
        let number = field(0)?;
        if number == 0 || expected.is_some_and(|e| e != number) {
            return Err(malformed("rx channel numbers are not consecutive"));
        }
        expected = number.checked_add(1);
        let format = channel_format(bytes, field(4)?, records_end);
        let tx_channel_ptr = field(6)?;
        let tx_device_ptr = field(8)?;
        let name = cstr_at(bytes, field(10)?, records_end)?;
        let health = field(12)?;
        let status = SubscriptionStatus::from_codes(field(14)?, Some(health));
        let tx_device = optional_cstr_at(bytes, tx_device_ptr, records_end)?.map(|d| resolve_self(d, rx_device));
        // Upstream: a zero tx-channel pointer means "same name as this rx
        // channel" — meaningful only when there IS a subscription.
        let tx_channel = match optional_cstr_at(bytes, tx_channel_ptr, records_end)? {
            Some(c) => Some(c),
            None if tx_device.is_some() => Some(name.clone()),
            None => None,
        };
        items.push(RxEntry {
            channel: Channel {
                number,
                name,
                sample_rate: format.map(|f| f.0),
                encoding: format.and_then(|f| f.1),
                status: Some(status),
                ..Channel::default()
            },
            tx_channel,
            tx_device,
        });
    }
    Ok(Page { items, more })
}

/// The 16-byte channel format descriptor: sample rate u32 @0, current
/// encoding u16 @6. Advisory — a bad pointer yields `None`, never an error.
fn channel_format(bytes: &[u8], ptr: u16, min: usize) -> Option<(u32, Option<u8>)> {
    let at = usize::from(ptr);
    if at < min || at + CHANNEL_FORMAT_SIZE > bytes.len() {
        return None;
    }
    let rate = read_u32(bytes, at)?;
    let encoding = read_u16(bytes, at + 6).and_then(|e| u8::try_from(e).ok()).filter(|e| *e != 0);
    (rate != 0).then_some((rate, encoding))
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::fixtures::avio_bt_rx;
    use super::super::subscriptions_of;
    use crate::protocol::wire::test_support::hex;

    #[test]
    fn legacy_rx_page_from_avio_bt() {
        let page = parse_rx_channels(&avio_bt_rx(), "avio-bt-1").unwrap();
        assert!(!page.more);
        assert_eq!(page.items.len(), 1);
        let e = &page.items[0];
        assert_eq!(e.channel.number, 1);
        assert_eq!(e.channel.name, "mic-mix");
        assert_eq!(e.channel.sample_rate, Some(48_000));
        assert_eq!(e.channel.encoding, Some(24));
        assert_eq!(e.tx_channel.as_deref(), Some("shelford-channel"));
        assert_eq!(e.tx_device.as_deref(), Some("a32"));
        assert_eq!(e.channel.status, Some(SubscriptionStatus::Unresolved));
        let subs = subscriptions_of("avio-bt-1", &page.items);
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].tx_device, "a32");
        assert_eq!(subs[0].rx_channel_name, "mic-mix");
    }

    /// Captured lx-dante legacy RX page 1 (16 channels, "more pages").
    const LX_DANTE_RX_PAGE_1: &str = "\
         27ff0384ad5d3000811210100001000f0154014c014f016400000001000000000002000f01540173014f017600000001\
         000000000003000f0154018501a001a400000001000000000004000f015401bf01a001d000000001000000000005000f\
         015401e501a001f300000001000000000006000f015401ff01a0020d00000001000000000007000f0154021a022e0239\
         01010009000000000008000f0154024d022e026201010009000000000009000f01540000000002770000000000000000\
         000a000f01540000000002820000000000000000000b000f0154028e02a402af0101000a00000000000c000f015402c5\
         02a402dc0101000a00000000000d000f01540000000002f30000000000000000000e000f015400000000030500000000\
         00000000000f000f015403170323032f01010009000000000010000f0154033b03230348010100090000000030310061\
         643464000000bb80010100180400001800180004776972656c6573732d6d69633a3100303200776972656c6573732d6d\
         69633a32007368656c666f72642d6368616e6e656c2d6d696e75732d36646200613332007368656c666f72642d636861\
         6e6e656c3a6d696e75732d366462007368656c666f72642d6368616e6e656c007368656c666f72642d6368616e6e656c\
         3a30644200616e616c6f672d6f75742d31390064692d626f783a6c65667400616e616c6f672d6f75742d32300064692d\
         626f783a72696768740077696e646f77732d67616d696e673a6c656674006176696f2d7573622d310077696e646f7773\
         2d67616d696e673a6c6566740077696e646f77732d67616d696e673a72696768740077696e646f77732d67616d696e67\
         3a72696768740064696e65743a6c6566740064696e65743a7269676874006d6163626f6f6b2d706572736f6e616c3a6c\
         656674006176696f2d7573622d32006d6163626f6f6b2d706572736f6e616c3a6c656674006d6163626f6f6b2d706572\
         736f6e616c3a7269676874006d6163626f6f6b2d706572736f6e616c3a72696768740073797374656d3a636170747572\
         655f31330073797374656d3a636170747572655f3134007672726f6f6d3a6c656674006176696f2d616573332d310076\
         72726f6f6d3a6c656674007672726f6f6d3a7269676874007672726f6f6d3a7269676874006d6163626f6f6b2d776f72\
         6b3a6c656674006176696f2d7573622d33006d6163626f6f6b2d776f726b3a6c65667400";

    #[test]
    fn legacy_rx_page_from_lx_dante_first_16() {
        let bytes = hex(LX_DANTE_RX_PAGE_1);
        assert_eq!(bytes.len(), 0x384);
        let page = parse_rx_channels(&bytes, "lx-dante").unwrap();
        assert!(page.more);
        assert_eq!(page.items.len(), 16);
        assert_eq!(page.items[0].channel.name, "wireless-mic:1");
        assert_eq!(page.items[0].tx_channel.as_deref(), Some("01"));
        assert_eq!(page.items[0].tx_device.as_deref(), Some("ad4d"));
        assert_eq!(page.items[0].channel.status, Some(SubscriptionStatus::Unresolved));
        assert_eq!(page.items[6].channel.status, Some(SubscriptionStatus::ConnectedUnicast));
        assert_eq!(page.items[6].tx_channel.as_deref(), Some("windows-gaming:left"));
        assert_eq!(page.items[6].tx_device.as_deref(), Some("avio-usb-1"));
        assert_eq!(page.items[8].tx_device, None);
        assert_eq!(page.items[8].tx_channel, None);
        assert_eq!(page.items[8].channel.status, Some(SubscriptionStatus::None));
        assert_eq!(subscriptions_of("lx-dante", &page.items).len(), 12);
    }

    #[test]
    fn captured_two_channel_avio_pages() {
        // avio-usb-3: both channels DYNAMIC from mic-mix-high@lx-dante.
        let usb3 = hex("27ff007b630930000001020200010006004c00340041005c010100090000000000020006004c00340041006b01010009000000006d69632d6d69782d68696768006c782d64616e7465003a720000bb800101001804000018001800046d69632d6d69782d31004c656674006d69632d6d69782d3200526967687400");
        let page = parse_rx_channels(&usb3, "avio-usb-3").unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(page.items.iter().all(|e| e.channel.status == Some(SubscriptionStatus::ConnectedUnicast)));
        assert!(page.items.iter().all(|e| e.tx_device.as_deref() == Some("lx-dante")));
        assert_eq!(page.items[1].channel.name, "mic-mix-2");
        // avio-aes3-1: subscribed to an absent transmitter (1 / health 0).
        let aes3 = hex("27ff007ab099300000010202000100060050003400470060000000010000000000020006005000340047006d00000001000000006c696e75782d6d69632d6d69783a68696768006c782d64616e7465000000bb8001010018040000180018000e756e757365642d310043483100756e757365642d320043483200");
        let page = parse_rx_channels(&aes3, "avio-aes3-1").unwrap();
        assert_eq!(page.items[0].channel.name, "unused-1");
        assert_eq!(page.items[0].tx_channel.as_deref(), Some("linux-mic-mix:high"));
        assert_eq!(page.items[0].channel.status, Some(SubscriptionStatus::Unresolved));
    }

    #[test]
    fn legacy_rx_request_bytes() {
        let r = request_rx_channels(0xac43, 0);
        assert_eq!(r.bytes, hex("27ff0010ac43300000000001000100 00"));
        assert_eq!(&request_rx_channels(1, 1).bytes[12..14], &17u16.to_be_bytes());
        assert_eq!(r.port, crate::protocol::DEVICE_ARC_PORT);
    }
}
