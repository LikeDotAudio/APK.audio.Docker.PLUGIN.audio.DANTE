// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! TX channel pages (0x2000), both layouts, and the simulator's page body.
//!
//! # Pointers
//!
//! Replies are a record table followed by a string heap. Each record points
//! at its strings with a 16-bit offset from the START OF THE DATAGRAM (not
//! the body). Every parser here checks that each pointer lands after the
//! records it belongs to and that each string is NUL-terminated inside the
//! datagram; anything else is `ProtocolError`, never a panic and never a
//! half-parsed page.

use super::super::bytes::{put_u16, read_u16, read_u32};
use super::super::wire::envelope::{Envelope, HEADER_SIZE, build, expect_family as expect};
use super::super::wire::errors::{malformed, truncated};
use super::super::wire::format::{CHANNEL_FORMAT_SIZE, encode_channel_format};
use super::super::wire::paging::{channel_query_body, page_start};
use super::super::wire::strings::cstr_after_strict as string_after;
use super::super::{PROTOCOL_ARC, Page, ProtocolError, RESULT_MORE_PAGES, Request};
use super::consts::{BODY_HEADER_SIZE, COMMON_ARC_PROTOCOL_IDS, OPCODE_TX_CHANNELS, TX_CHANNELS_PER_PAGE, TX_RECORD_SIZE};
use crate::model::Channel;

/// TX channels `page*32+1 ..= page*32+32`.
pub fn request_tx_channels(txn: u16, page: u16) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_TX_CHANNELS, &channel_query_body(page_start(page, TX_CHANNELS_PER_PAGE), 0))
}

/// One TX record as the page parser found it.
struct TxRecord {
    number: u16,
    metadata_ptr: usize,
    name: String,
}

pub(super) fn expected_number(start: u16, index: usize) -> Result<u16, ProtocolError> {
    u16::try_from(index)
        .ok()
        .and_then(|i| start.checked_add(i))
        .ok_or_else(|| malformed("channel numbers wrap past 65535"))
}

/// Port of the reference `parse_tx_info_page`. Two layouts exist:
///
/// * body header `[0, 0]` — up to 32 records terminated by a zero channel
///   number, names directly after the terminator;
/// * body header `[max, count]` — `count` records, one 16-byte metadata
///   block, then names. Records whose metadata pointer differs from the
///   first block's belong to a secondary group and are skipped (reference
///   behaviour); a primary record AFTER a secondary one is rejected.
fn tx_records(data: &[u8], env: &Envelope<'_>) -> Result<Vec<TxRecord>, ProtocolError> {
    let body = env.body;
    let got = data.len();
    let header = body.get(..BODY_HEADER_SIZE).ok_or(truncated(HEADER_SIZE + BODY_HEADER_SIZE, got))?;
    let more = env.result_code == RESULT_MORE_PAGES;
    let per_page = usize::from(TX_CHANNELS_PER_PAGE);
    let record = |i: usize| -> Result<&[u8], ProtocolError> {
        let at = BODY_HEADER_SIZE + i * TX_RECORD_SIZE;
        body.get(at..at + TX_RECORD_SIZE).ok_or(truncated(HEADER_SIZE + at + TX_RECORD_SIZE, got))
    };
    let word = |r: &[u8], off: usize| read_u16(r, off).unwrap_or(0);
    // The page origin is the first record's channel number.
    let start = read_u16(body, BODY_HEADER_SIZE).unwrap_or(0);

    if header == [0, 0] {
        if body.len() == BODY_HEADER_SIZE || (body.len() == BODY_HEADER_SIZE + 4 && body[2..4] == [0, 0]) {
            return if more { Err(malformed("empty page cannot have more pages")) } else { Ok(Vec::new()) };
        }
        let mut first_meta: Option<u16> = None;
        let mut out = Vec::new();
        let mut name_ptrs = Vec::new();
        let mut min_name = usize::MAX;
        let mut terminator = None;
        for i in 0..per_page {
            let r = record(i)?;
            let number = word(r, 0);
            if number == 0 {
                terminator = Some(BODY_HEADER_SIZE + i * TX_RECORD_SIZE);
                break;
            }
            if number != expected_number(start, i)? {
                return Err(malformed("TX channel numbers are not contiguous"));
            }
            let meta = word(r, 4);
            if *first_meta.get_or_insert(meta) != meta {
                return Err(malformed("TX page changes metadata group mid-page"));
            }
            let name_ptr = usize::from(word(r, 6));
            if name_ptr == 0 || name_ptr >= data.len() {
                return Err(malformed("TX name pointer out of range"));
            }
            min_name = min_name.min(name_ptr);
            name_ptrs.push(name_ptr);
            out.push(number);
        }
        if out.is_empty() {
            return Err(malformed("zero channel number hides later records"));
        }
        if more && out.len() != per_page {
            return Err(malformed("partial page claims more pages"));
        }
        let records_end = HEADER_SIZE + BODY_HEADER_SIZE + out.len() * TX_RECORD_SIZE;
        if min_name < records_end {
            return Err(malformed("TX name points into the record table"));
        }
        if let Some(t) = terminator
            && min_name.checked_sub(HEADER_SIZE + t) != Some(4)
        {
            return Err(malformed("TX page terminator is not followed by the names"));
        }
        let meta = usize::from(first_meta.unwrap_or(0));
        return out
            .into_iter()
            .zip(name_ptrs)
            .map(|(number, p)| Ok(TxRecord { number, metadata_ptr: meta, name: string_after(data, p, min_name)? }))
            .collect();
    }

    let max = usize::from(header[0]);
    let count = usize::from(header[1]);
    if max > per_page || count > max {
        return Err(malformed("TX page header counts out of range"));
    }
    if more && (max == 0 || count != max) {
        return Err(malformed("partial page claims more pages"));
    }
    if count == 0 {
        return if !more && body.len() == BODY_HEADER_SIZE {
            Ok(Vec::new())
        } else {
            Err(malformed("empty TX page carries trailing bytes"))
        };
    }
    let records_end = BODY_HEADER_SIZE + count * TX_RECORD_SIZE;
    let primary_meta = HEADER_SIZE + records_end;
    let meta_end = primary_meta + CHANNEL_FORMAT_SIZE;
    if data.len() < meta_end {
        return Err(truncated(meta_end, got));
    }
    let mut out = Vec::with_capacity(count);
    let mut primary_ended = false;
    for i in 0..count {
        let r = record(i)?;
        let number = word(r, 0);
        if number != expected_number(start, i)? {
            return Err(malformed("TX channel numbers are not contiguous"));
        }
        let meta = usize::from(word(r, 4));
        if data.len() < meta + CHANNEL_FORMAT_SIZE {
            return Err(malformed("TX metadata pointer runs off the datagram"));
        }
        let name = string_after(data, usize::from(word(r, 6)), meta + CHANNEL_FORMAT_SIZE)?;
        if meta != primary_meta {
            primary_ended = true;
            continue;
        }
        if primary_ended {
            return Err(malformed("primary TX record after a secondary group"));
        }
        out.push(TxRecord { number, metadata_ptr: meta, name });
    }
    if out.is_empty() {
        return Err(malformed("TX page has no primary-group channels"));
    }
    Ok(out)
}

/// `(sample_rate, encoding)` from a 16-byte channel metadata block: rate u32
/// at 0, current PCM bit depth u16 at 6. Zero / non-PCM values are `None`.
fn channel_metadata(data: &[u8], ptr: usize) -> (Option<u32>, Option<u8>) {
    if ptr < HEADER_SIZE || data.len() < ptr.saturating_add(CHANNEL_FORMAT_SIZE) {
        return (None, None);
    }
    let rate = read_u32(data, ptr).filter(|&r| r != 0);
    let encoding = read_u16(data, ptr + 6).filter(|e| matches!(e, 16 | 24 | 32)).map(|e| e as u8);
    (rate, encoding)
}

/// One page of TX channels, with sample rate / encoding filled from the
/// page's metadata block. `more` is set when the device says
/// `RESULT_MORE_PAGES` OR the page is full (see the module docs).
pub fn parse_tx_channels(data: &[u8]) -> Result<Page<Channel>, ProtocolError> {
    let env = expect(data, OPCODE_TX_CHANNELS, &COMMON_ARC_PROTOCOL_IDS)?;
    let records = tx_records(data, &env)?;
    let items: Vec<Channel> = records
        .into_iter()
        .map(|r| {
            let (sample_rate, encoding) = channel_metadata(data, r.metadata_ptr);
            Channel { number: r.number, name: r.name, sample_rate, encoding, ..Channel::default() }
        })
        .collect();
    let more = env.result_code == RESULT_MORE_PAGES || items.len() == usize::from(TX_CHANNELS_PER_PAGE);
    Ok(Page { items, more })
}

/// Simulator: a TX page body in the `[count, count]` layout (the one the
/// captured 64-channel device sends). Channel numbers must be contiguous;
/// rate/encoding come from the first channel (48 kHz / 24-bit if absent).
pub fn encode_tx_channels_body(channels: &[Channel]) -> Vec<u8> {
    let channels = &channels[..channels.len().min(usize::from(TX_CHANNELS_PER_PAGE))];
    if channels.is_empty() {
        return vec![0, 0];
    }
    let n = channels.len();
    let meta_ptr = HEADER_SIZE + BODY_HEADER_SIZE + n * TX_RECORD_SIZE;
    let mut body = vec![n as u8, n as u8];
    let mut heap = Vec::new();
    let names_base = meta_ptr + CHANNEL_FORMAT_SIZE;
    for c in channels {
        put_u16(&mut body, c.number);
        put_u16(&mut body, 0x0107);
        put_u16(&mut body, meta_ptr as u16);
        put_u16(&mut body, (names_base + heap.len()) as u16);
        heap.extend(c.name.bytes().filter(|&b| b != 0));
        heap.push(0);
    }
    let rate = channels[0].sample_rate.unwrap_or(48_000);
    let enc = u16::from(channels[0].encoding.unwrap_or(24));
    body.extend_from_slice(&encode_channel_format(rate, enc));
    body.extend_from_slice(&heap);
    body
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::super::*;
    use super::*;
    use crate::protocol::wire::test_support::*;
    use crate::protocol::*;

    #[test]
    fn tx_page_requests_match_golden_bytes() {
        assert_eq!(request_tx_channels(0, 0).bytes, hex("27ff0010000020000000000100010000"));
        assert_eq!(request_tx_channels(9, 1).bytes, hex("27ff0010000920000000000100210000"), "issue-59 page 2 request");
        assert_eq!(
            request_tx_channel_names_range(PROTOCOL_ARC, 0, 1, 128).unwrap().bytes,
            hex("27ff0010000020100000000100010080")
        );
        assert_eq!(
            request_tx_channel_names_range(PROTOCOL_ARC_2809, 0x76, 1, 2).unwrap().bytes,
            hex("28090010007620100000000100010002")
        );
        assert_eq!(request_tx_channel_names(0, 1).bytes, hex("27ff0010000020100000000100210040"));
        assert!(request_tx_channel_names_range(PROTOCOL_ARC, 0, 0, 1).is_err());
        assert!(request_tx_channel_names_range(PROTOCOL_ARC, 0, 5, 4).is_err());
        // A page number past the u16 channel space saturates instead of wrapping.
        let far = request_tx_channels(0, u16::MAX);
        assert_eq!(read_u16(&far.bytes, 12), Some(u16::MAX));
    }

    #[test]
    fn tx_channels_captured_issue_59_page_two() {
        let d = hex(TX_INFO_ISSUE_59_PAGE_2);
        let page = parse_tx_channels(&d).unwrap();
        assert_eq!(page.items.len(), 32);
        assert!(page.more, "a full page means ask for the next one");
        for (i, c) in page.items.iter().enumerate() {
            assert_eq!(c.number, 33 + i as u16);
            assert_eq!(c.name, "XX", "names were redacted to XX in the fixture");
            assert_eq!((c.sample_rate, c.encoding), (Some(48_000), Some(24)));
        }
    }

    #[test]
    fn tx_channels_reject_group_change_zero_hiding_and_bad_pages() {
        // Reference: metadata group changing mid-page in the [0,0] layout.
        let mut r = vec![0u8; HEADER_SIZE + 2 + TX_RECORD_SIZE * 2];
        let strings = r.len() as u16;
        r.extend_from_slice(b"ch-1\0ch-2\0");
        let first = HEADER_SIZE + 2;
        r[first..first + 2].copy_from_slice(&1u16.to_be_bytes());
        r[first + 4..first + 6].copy_from_slice(&0x0100u16.to_be_bytes());
        r[first + 6..first + 8].copy_from_slice(&strings.to_be_bytes());
        let second = first + TX_RECORD_SIZE;
        r[second..second + 2].copy_from_slice(&2u16.to_be_bytes());
        r[second + 4..second + 6].copy_from_slice(&0x0200u16.to_be_bytes());
        r[second + 6..second + 8].copy_from_slice(&(strings + 5).to_be_bytes());
        let r = encode_reply(PROTOCOL_ARC, 0, OPCODE_TX_CHANNELS, RESULT_SUCCESS, &r[HEADER_SIZE..]);
        assert!(parse_tx_channels(&r).is_err());
        // Reference: a zero channel cannot hide a later record.
        let mut body = vec![0u8; 2 + TX_RECORD_SIZE * 2];
        body[2 + TX_RECORD_SIZE + 1] = 1;
        assert!(parse_tx_channels(&encode_reply(PROTOCOL_ARC, 0, OPCODE_TX_CHANNELS, RESULT_SUCCESS, &body)).is_err());
        // Reference: short empty shapes are fine on SUCCESS only.
        let empty = encode_reply(PROTOCOL_ARC, 0, OPCODE_TX_CHANNELS, RESULT_SUCCESS, &[0, 0]);
        assert_eq!(parse_tx_channels(&empty), Ok(Page { items: vec![], more: false }));
        let padded = encode_reply(PROTOCOL_ARC, 0, OPCODE_TX_CHANNELS, RESULT_SUCCESS, &[0, 0, 0, 0, 0xBB, 0x80]);
        assert_eq!(parse_tx_channels(&padded).map(|p| p.items.len()), Ok(0));
        let bad = encode_reply(PROTOCOL_ARC, 0, OPCODE_TX_CHANNELS, RESULT_SUCCESS, &[1, 0, 0, 0, 0xBB, 0x80]);
        assert!(parse_tx_channels(&bad).is_err());
        let lying = encode_reply(PROTOCOL_ARC, 0, OPCODE_TX_CHANNELS, RESULT_MORE_PAGES, &[0, 0]);
        assert!(parse_tx_channels(&lying).is_err());
        // A partial page cannot claim more pages.
        let mut partial = hex(TX_INFO_ISSUE_59_PAGE_2);
        partial[8..10].copy_from_slice(&RESULT_MORE_PAGES.to_be_bytes());
        assert!(parse_tx_channels(&partial).unwrap().more);
        partial[10] = 0x20;
        partial[11] = 0x1F;
        assert!(parse_tx_channels(&partial).is_err());
    }

    #[test]
    fn tx_channels_encoder_round_trips() {
        for n in [1u16, 7, 32] {
            let chans: Vec<Channel> = (0..n)
                .map(|i| Channel { number: 33 + i, name: format!("Ch{}", 33 + i), sample_rate: Some(96_000), encoding: Some(32), ..Channel::default() })
                .collect();
            let code = if n == 32 { RESULT_MORE_PAGES } else { RESULT_SUCCESS };
            let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_TX_CHANNELS, code, &encode_tx_channels_body(&chans));
            let page = parse_tx_channels(&r).unwrap();
            assert_eq!(page.items, chans);
            assert_eq!(page.more, n == 32);
        }
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_TX_CHANNELS, RESULT_SUCCESS, &encode_tx_channels_body(&[]));
        assert_eq!(parse_tx_channels(&r), Ok(Page { items: vec![], more: false }));
    }
}
