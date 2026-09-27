// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The simulator's half: decode routing requests, encode acks and legacy RX
//! channel pages — what a virtual device needs to answer a controller.

use super::super::bytes::{read_u16, read_u32};
use super::super::wire::envelope::{HEADER_SIZE, encode_reply, request_ids};
use super::super::wire::errors::malformed;
use super::super::wire::format::encode_channel_format;
use super::super::wire::strings::{cstr_at, push_cstr};
use super::super::ProtocolError;
use super::consts::{LEGACY_RX_RECORD_SIZE, OPCODE_RX_CHANNELS, OPCODE_SUBSCRIPTION_ADD, OPCODE_SUBSCRIPTION_REMOVE, RX_CHANNELS_PER_PAGE};
use super::entry::RxEntry;
use crate::model::SubscriptionStatus;

/// Decode a legacy subscribe request (0x3010) into `(rx, tx_channel,
/// tx_device)` records — what a virtual device needs to act on it.
pub fn parse_subscribe_request(bytes: &[u8]) -> Result<Vec<(u16, String, String)>, ProtocolError> {
    let (protocol_id, opcode) = request_ids(bytes)?;
    if opcode != OPCODE_SUBSCRIPTION_ADD {
        return Err(ProtocolError::Unexpected { protocol_id, opcode });
    }
    let count = usize::from(*bytes.get(11).ok_or(ProtocolError::Truncated { needed: 12, got: bytes.len() })?);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let at = 12 + i * 6;
        let rx = read_u16(bytes, at).ok_or(ProtocolError::Truncated { needed: at + 6, got: bytes.len() })?;
        let c = read_u16(bytes, at + 2).unwrap_or(0);
        let d = read_u16(bytes, at + 4).ok_or(ProtocolError::Truncated { needed: at + 6, got: bytes.len() })?;
        let min = 12 + count * 6;
        out.push((rx, cstr_at(bytes, c, min)?, cstr_at(bytes, d, min)?));
    }
    Ok(out)
}

/// Decode a legacy unsubscribe request (0x3014) into its rx channels.
pub fn parse_unsubscribe_request(bytes: &[u8]) -> Result<Vec<u16>, ProtocolError> {
    let (protocol_id, opcode) = request_ids(bytes)?;
    if opcode != OPCODE_SUBSCRIPTION_REMOVE {
        return Err(ProtocolError::Unexpected { protocol_id, opcode });
    }
    let count = read_u32(bytes, 8).ok_or(ProtocolError::Truncated { needed: 12, got: bytes.len() })? as usize;
    if 12 + count.saturating_mul(4) != bytes.len() {
        return Err(ProtocolError::BadLength);
    }
    (0..count)
        .map(|i| {
            let c = read_u32(bytes, 12 + i * 4).unwrap_or(0);
            u16::try_from(c).ok().filter(|c| *c != 0).ok_or_else(|| malformed("rx channel out of range"))
        })
        .collect()
}

/// A bodiless reply to `request` with `result_code` — the virtual device's
/// answer to subscribe / unsubscribe / flow mutations. `None` if `request`
/// has no readable header.
pub fn encode_ack(request: &[u8], result_code: u16) -> Option<Vec<u8>> {
    let (protocol_id, opcode) = request_ids(request).ok()?;
    let txn = read_u16(request, 4)?;
    Some(encode_reply(protocol_id, txn, opcode, result_code, &[]))
}

/// The BODY (everything after the 10-byte reply header) of a legacy RX
/// channel page (0x3000) for `entries` — at most 16, consecutive channel
/// numbers, as the parser demands. Pointers are absolute, so the body is
/// only valid behind a 10-byte header (`encode_rx_channels_reply` does it).
/// Every channel shares one format descriptor built from
/// `sample_rate`/`encoding` (Audinate's own layout, captured).
pub fn encode_rx_channels_body(entries: &[RxEntry], sample_rate: u32, encoding: u8) -> Vec<u8> {
    let entries = &entries[..entries.len().min(usize::from(RX_CHANNELS_PER_PAGE))];
    let n = entries.len();
    let mut records: Vec<u8> = Vec::with_capacity(n * LEGACY_RX_RECORD_SIZE);
    let mut heap: Vec<u8> = Vec::new();
    let heap_at = HEADER_SIZE + 2 + n * LEGACY_RX_RECORD_SIZE;
    let format_at = heap_at as u16;
    heap.extend_from_slice(&encode_channel_format(sample_rate, u16::from(encoding)));
    let put = |heap: &mut Vec<u8>, s: &str| -> u16 {
        let p = (heap_at + heap.len()).min(usize::from(u16::MAX)) as u16;
        push_cstr(heap, s);
        p
    };
    for e in entries {
        let status = e.channel.status.unwrap_or(SubscriptionStatus::None);
        let name_ptr = put(&mut heap, &e.channel.name);
        let (ch_ptr, dev_ptr) = match &e.tx_device {
            Some(dev) => {
                let c = match &e.tx_channel {
                    Some(c) if *c != e.channel.name => put(&mut heap, c),
                    _ => 0,
                };
                (c, put(&mut heap, dev))
            }
            None => (0, 0),
        };
        for word in [e.channel.number, 0x000f, format_at, ch_ptr, dev_ptr, name_ptr, status.receiver_status_code(), status.code(), 0, 0] {
            records.extend_from_slice(&word.to_be_bytes());
        }
    }
    let mut body = vec![n as u8, n as u8];
    body.extend_from_slice(&records);
    body.extend_from_slice(&heap);
    body
}

/// A whole legacy RX channel page reply (protocol 0x27FF, opcode 0x3000).
pub fn encode_rx_channels_reply(txn: u16, entries: &[RxEntry], more: bool, sample_rate: u32, encoding: u8) -> Vec<u8> {
    let result = if more { super::super::RESULT_MORE_PAGES } else { super::super::RESULT_SUCCESS };
    encode_reply(super::super::PROTOCOL_ARC, txn, OPCODE_RX_CHANNELS, result, &encode_rx_channels_body(entries, sample_rate, encoding))
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::super::Page;
    use super::super::parse_rx_channels;
    use crate::model::Channel;

    #[test]
    fn encoder_and_parser_agree() {
        let mut entries = Vec::new();
        for n in 1..=16u16 {
            let (tx_device, tx_channel, status) = match n % 4 {
                0 => (None, None, SubscriptionStatus::None),
                1 => (Some("Stagebox".to_owned()), Some(format!("Ch{n}")), SubscriptionStatus::ConnectedUnicast),
                2 => (Some("Gone".to_owned()), Some(format!("rx{n}")), SubscriptionStatus::Unresolved),
                _ => (Some("Stagebox".to_owned()), Some("Mix".to_owned()), SubscriptionStatus::Failed(0x1b)),
            };
            entries.push(RxEntry {
                channel: Channel {
                    number: n,
                    name: format!("rx{n}"),
                    sample_rate: Some(96_000),
                    encoding: Some(24),
                    status: Some(status),
                    ..Channel::default()
                },
                tx_channel,
                tx_device,
            });
        }
        let reply = encode_rx_channels_reply(0x42, &entries, true, 96_000, 24);
        let page = parse_rx_channels(&reply, "Desk").unwrap();
        assert!(page.more);
        assert_eq!(page.items, entries);
        let last = encode_rx_channels_reply(0x43, &entries[..3], false, 96_000, 24);
        assert_eq!(parse_rx_channels(&last, "Desk").unwrap().items, entries[..3].to_vec());
        let empty = encode_rx_channels_reply(0x44, &[], false, 48_000, 24);
        assert_eq!(parse_rx_channels(&empty, "Desk").unwrap(), Page { items: vec![], more: false });
    }
}
