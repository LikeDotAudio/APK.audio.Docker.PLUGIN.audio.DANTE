// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The modern receiver channel status (0x2809 / 0x280F, opcode 0x3400):
//! request and parse.

use super::super::bytes::{read_u16, read_u32};
use super::super::wire::envelope::{build, expect, is_modern};
use super::super::wire::errors::malformed;
use super::super::wire::format::CHANNEL_FORMAT_SIZE;
use super::super::wire::records::{MEDIA_TYPE_AUDIO, QUERY_TRAILER_2809, modern_counts, no_overlap, pointer_table};
use super::super::wire::strings::{cstr_at, optional_cstr_at};
use super::super::{Page, ProtocolError, Request};
use super::consts::OPCODE_RX_CHANNEL_STATUS_2809;
use super::entry::{RxEntry, resolve_self};
use crate::model::{Channel, SubscriptionStatus};

/// Modern receiver channel status query from media-local channel `start`.
/// The first page (`start == 1`) uses media selector 1, byte-identical to
/// Dante Controller's captured 2.8.9 request; a continuation (after a
/// `more` page) asks for audio (selector 3) from the next unseen id — the
/// highest channel number seen + 1 on audio-only devices. Port of
/// upstream's `ChannelStatusPageAccumulator` continuation rule.
pub fn request_rx_channel_status_2809(protocol_id: u16, txn: u16, start: u16) -> Result<Request, ProtocolError> {
    let selector = if start == 1 { 1 } else { MEDIA_TYPE_AUDIO };
    status_query(protocol_id, txn, OPCODE_RX_CHANNEL_STATUS_2809, selector, start)
}

/// The modern 0x2809 / 0x280F status query (media selector, first channel).
fn status_query(protocol_id: u16, txn: u16, opcode: u16, selector: u16, start: u16) -> Result<Request, ProtocolError> {
    if !is_modern(protocol_id) {
        return Err(malformed("status queries need ARC 0x2809 or 0x280F"));
    }
    if start == 0 {
        return Err(malformed("status queries start at 1"));
    }
    // Upstream's 24-byte query block (the reserved word is the header's).
    let mut body = [0u8; 24];
    body[6..8].copy_from_slice(&1u16.to_be_bytes());
    body[8..10].copy_from_slice(&selector.to_be_bytes());
    body[10..12].copy_from_slice(&start.to_be_bytes());
    if protocol_id == super::super::PROTOCOL_ARC_2809 {
        body[18..24].copy_from_slice(&QUERY_TRAILER_2809);
    }
    Ok(build(protocol_id, txn, opcode, &body))
}

/// Parse a modern receiver channel status page (0x3400 on 0x2809/0x280F).
/// Body: 6 reserved, capacity u8, count u8, then a pointer table at datagram
/// offset 18 → records of type 0x141C/0x161C (56 B) or 0x161E (60 B).
/// `channel.name` is the local (renameable) name; `default_name` is the
/// device's fixed friendly label.
pub fn parse_rx_channel_status_2809(bytes: &[u8], rx_device: &str) -> Result<Page<RxEntry>, ProtocolError> {
    let env = expect(
        bytes,
        &[(super::super::PROTOCOL_ARC_2809, OPCODE_RX_CHANNEL_STATUS_2809), (super::super::PROTOCOL_ARC_280F, OPCODE_RX_CHANNEL_STATUS_2809)],
    )?;
    let more = env.result_code == super::super::RESULT_MORE_PAGES;
    let (capacity, count) = modern_counts(bytes)?;
    if capacity == 0 || count > capacity {
        return Err(malformed("status page count exceeds its capacity"));
    }
    let pointers = pointer_table(bytes, 18, count)?;
    let table_end = 18 + 2 * usize::from(count);
    let mut ranges = Vec::with_capacity(pointers.len());
    let mut items: Vec<RxEntry> = Vec::with_capacity(pointers.len());
    for ptr in pointers {
        let at = usize::from(ptr);
        let kind = read_u16(bytes, at).ok_or(ProtocolError::Truncated { needed: at + 2, got: bytes.len() })?;
        // (size, source channel, source device, sub status, rx health)
        let (size, src_ch, src_dev, sub, health) = match kind {
            0x141C => (56, 44, 46, 48, 50),
            0x161C => (56, 48, 50, 52, 54),
            0x161E => (60, 48, 50, 52, 54),
            _ => return Err(malformed("unknown receiver channel record type")),
        };
        let end = at + size;
        if end > bytes.len() {
            return Err(ProtocolError::Truncated { needed: end, got: bytes.len() });
        }
        let field = |off: usize| read_u16(bytes, at + off).unwrap_or(0); // in bounds: end checked
        let number = field(2);
        let media = field(6);
        if number == 0 || field(8) == 0 || !matches!(media, 3..=5) {
            return Err(malformed("receiver channel record has no identity"));
        }
        let name = cstr_at(bytes, field(20), table_end)?;
        let format_ptr = usize::from(field(22));
        if format_ptr < table_end || format_ptr + CHANNEL_FORMAT_SIZE > bytes.len() {
            return Err(malformed("receiver channel format pointer out of range"));
        }
        let (sample_rate, encoding) = if media == MEDIA_TYPE_AUDIO {
            let rate = read_u32(bytes, format_ptr).unwrap_or(0);
            let enc = read_u16(bytes, format_ptr + 6).unwrap_or(0);
            if rate == 0 || enc == 0 {
                return Err(malformed("audio channel without a format"));
            }
            (Some(rate), u8::try_from(enc).ok())
        } else {
            (None, None)
        };
        let friendly = cstr_at(bytes, field(30), table_end)?;
        let tx_channel = optional_cstr_at(bytes, field(src_ch), table_end)?;
        let tx_device = optional_cstr_at(bytes, field(src_dev), table_end)?.map(|d| resolve_self(d, rx_device));
        if items.iter().any(|i| i.channel.number == number) {
            return Err(malformed("duplicate receiver channel"));
        }
        ranges.push((at, end));
        items.push(RxEntry {
            channel: Channel {
                number,
                name,
                default_name: Some(friendly),
                sample_rate,
                encoding,
                status: Some(SubscriptionStatus::from_codes(field(sub), Some(field(health)))),
                ..Channel::default()
            },
            tx_channel,
            tx_device,
        });
    }
    no_overlap(ranges)?;
    Ok(Page { items, more })
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::subscriptions_of;
    use crate::protocol::wire::test_support::hex;
    use crate::protocol::{PROTOCOL_ARC_2809, PROTOCOL_ARC_280F};

    #[test]
    fn modern_rx_status_query_matches_dante_controller() {
        // Captured rx_channel_status_request.bin.
        let r = request_rx_channel_status_2809(PROTOCOL_ARC_2809, 0x3b8f, 1).unwrap();
        assert_eq!(r.bytes, hex("28090022 3b8f 3400 0000 0000 0000 0000 0001 0001 0001 0000 0000 0000 8302 8306 0310"));
        let next = request_rx_channel_status_2809(PROTOCOL_ARC_280F, 2, 17).unwrap();
        assert_eq!(&next.bytes[16..22], &[0, 1, 0, 3, 0, 17]);
        assert_eq!(next.bytes.len(), 0x22);
        assert!(request_rx_channel_status_2809(0x27ff, 1, 1).is_err());
        assert!(request_rx_channel_status_2809(PROTOCOL_ARC_2809, 1, 0).is_err());
    }

    /// Captured rx_channel_status_subscribed_response.bin.
    const SUBSCRIBED_2809: &str = "280900cc3b93340000010000000000000202004c00946d69632d6d69782d68696768006c782d64616e7465000000bb800101001804000018001800046d69632d6d69782d31004c6566740000141c000100000003000100000000000600000000003c002c00000000000000460000000000000000060800000016002300090101020200006d69632d6d69782d3200526967687400141c0002000000030002000000000006000000000084002c000000000000008e000000000000000006080000001600230009010102020000";
    /// Captured rx_channel_status_unsubscribed_response.bin (channel 1 free,
    /// channel 2 still routed).
    const UNSUBSCRIBED_2809: &str = "280900d03b8f3400000100000000000002020038009800000000bb800101001804000018001800046d69632d6d69782d31004c6566740000141c0001000000030001000000000006000000000028001800000000000000320000000000000000060800000000000000000000020200006d69632d6d69782d68696768006c782d64616e7465006d69632d6d69782d32005269676874000000141c0002000000030002000000000006000000000086001800000000000000900000000000000000060800000070007d0009010102020000";

    #[test]
    fn modern_rx_status_subscribed_capture() {
        let bytes = hex(SUBSCRIBED_2809);
        assert_eq!(bytes.len(), 0xcc);
        let page = parse_rx_channel_status_2809(&bytes, "avio").unwrap();
        assert!(!page.more);
        assert_eq!(page.items.len(), 2);
        let left = &page.items[0];
        assert_eq!(left.channel.number, 1);
        assert_eq!(left.channel.name, "mic-mix-1");
        assert_eq!(left.channel.default_name.as_deref(), Some("Left"));
        assert_eq!(left.channel.sample_rate, Some(48_000));
        assert_eq!(left.channel.encoding, Some(24));
        assert_eq!(left.tx_channel.as_deref(), Some("mic-mix-high"));
        assert_eq!(left.tx_device.as_deref(), Some("lx-dante"));
        assert_eq!(left.channel.status, Some(SubscriptionStatus::ConnectedUnicast));
        assert_eq!(page.items[1].channel.name, "mic-mix-2");
        assert_eq!(page.items[1].tx_device.as_deref(), Some("lx-dante"));
    }

    #[test]
    fn modern_rx_status_rename_readback_and_two_channel_pages() {
        let first = hex("2809007c284a34000001000000000000010100446d69632d6d69782d68696768006c782d64616e74650000000000bb800101001804000018001800043031004c65667400141c000100000003000100000000000600000000003c002c000000000000003f000000000000000006080000001400210010000002020000");
        let e = &parse_rx_channel_status_2809(&first, "a").unwrap().items[0];
        assert_eq!(e.channel.name, "01");
        assert_eq!(e.channel.default_name.as_deref(), Some("Left"));
        assert_eq!(e.channel.status, Some(SubscriptionStatus::Failed(0x10)));
        assert_eq!(e.channel.status.unwrap().label(), "Channel format mismatch");

        let two = hex("280900a801f13400000100000000000002020030007000030000bb8001010018040000200020000e303100434831006c141c00010000000300010000000000060000000000280018000000000000002b0000000000000000060800000000000000000000020200003032004348320032141c00020000000300020000000000060000000000680018000000000000006b000000000000000006080000000000000000000002020000");
        let page = parse_rx_channel_status_2809(&two, "a").unwrap();
        assert_eq!(page.items.iter().map(|e| e.channel.number).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(page.items[0].tx_device, None);
        assert_eq!(page.items[0].channel.encoding, Some(24));
        assert_eq!(page.items[1].channel.name, "02");
        for len in 0..two.len() {
            assert!(parse_rx_channel_status_2809(&two[..len], "a").is_err());
        }
        let mutate = |at: usize, v: u16| {
            let mut b = two.clone();
            b[at..at + 2].copy_from_slice(&v.to_be_bytes());
            parse_rx_channel_status_2809(&b, "a")
        };
        assert!(mutate(48, 0x9999).is_err(), "unknown record type");
        assert!(mutate(20, 48).is_err(), "duplicate record pointer");
        assert!(mutate(50, 0).is_err(), "channel zero");
        assert!(mutate(68, 0).is_err(), "no local name");
        assert!(mutate(70, u16::MAX).is_err(), "format out of range");
    }

    #[test]
    fn modern_rx_status_unsubscribed_capture() {
        let page = parse_rx_channel_status_2809(&hex(UNSUBSCRIBED_2809), "a").unwrap();
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].tx_device, None);
        assert_eq!(page.items[0].tx_channel, None);
        assert_eq!(page.items[0].channel.status, Some(SubscriptionStatus::None));
        assert_eq!(page.items[1].tx_channel.as_deref(), Some("mic-mix-high"));
        assert_eq!(page.items[1].channel.status, Some(SubscriptionStatus::ConnectedUnicast));
        assert_eq!(subscriptions_of("a", &page.items).len(), 1);
    }
}
