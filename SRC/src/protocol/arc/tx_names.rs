// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! TX friendly-name pages (0x2010): the requests, the page parser (both
//! layouts), and the simulator's page body.

use super::super::bytes::{put_u16, read_u16};
use super::super::wire::envelope::{HEADER_SIZE, build, expect_family as expect};
use super::super::wire::errors::{malformed, truncated};
use super::super::wire::paging::{channel_query_body, page_start};
use super::super::wire::strings::cstr_after_strict as string_after;
use super::super::{PROTOCOL_ARC, Page, ProtocolError, RESULT_MORE_PAGES, Request};
use super::consts::{
    BODY_HEADER_SIZE, COMMON_ARC_PROTOCOL_IDS, OPCODE_TX_CHANNEL_NAMES, TX_CHANNELS_PER_PAGE, TX_NAME_RECORD_SIZE,
    TX_RECORD_SIZE, legacy_or_2809,
};
use super::tx_channels::expected_number;
use std::collections::HashSet;

/// Friendly (user-assigned) TX names for one page of 32 channels.
pub fn request_tx_channel_names(txn: u16, page: u16) -> Request {
    let first = page_start(page, TX_CHANNELS_PER_PAGE);
    build(
        PROTOCOL_ARC,
        txn,
        OPCODE_TX_CHANNEL_NAMES,
        &channel_query_body(first, first.saturating_add(TX_CHANNELS_PER_PAGE - 1)),
    )
}

/// Friendly TX names for channels `first..=last` on a chosen family
/// (`0x27FF`/`0x2809`) — the reference asks `1..=tx_count` in one go.
pub fn request_tx_channel_names_range(
    protocol_id: u16,
    txn: u16,
    first: u16,
    last: u16,
) -> Result<Request, ProtocolError> {
    legacy_or_2809(protocol_id)?;
    if first == 0 || last < first {
        return Err(malformed("channel range must be 1-based and ascending"));
    }
    Ok(build(protocol_id, txn, OPCODE_TX_CHANNEL_NAMES, &channel_query_body(first, last)))
}

/// Port of the reference `parse_tx_friendly_page`. Two layouts, as for TX
/// channels; records are 6 bytes `(u16 reserved, u16 channel, u16 name_ptr)`.
/// In the `[max, named]` layout only channels WITH a friendly name appear.
pub fn parse_tx_channel_names(data: &[u8]) -> Result<Page<(u16, String)>, ProtocolError> {
    let env = expect(data, OPCODE_TX_CHANNEL_NAMES, &COMMON_ARC_PROTOCOL_IDS)?;
    let body = env.body;
    let got = data.len();
    let more = env.result_code == RESULT_MORE_PAGES;
    let per_page = usize::from(TX_CHANNELS_PER_PAGE);
    let header = body.get(..BODY_HEADER_SIZE).ok_or(truncated(HEADER_SIZE + BODY_HEADER_SIZE, got))?;
    let record = |i: usize| -> Result<(u16, usize), ProtocolError> {
        let at = BODY_HEADER_SIZE + i * TX_NAME_RECORD_SIZE;
        let r = body.get(at..at + TX_NAME_RECORD_SIZE).ok_or(truncated(HEADER_SIZE + at + TX_NAME_RECORD_SIZE, got))?;
        Ok((read_u16(r, 2).unwrap_or(0), usize::from(read_u16(r, 4).unwrap_or(0))))
    };
    let mut items = Vec::new();

    if header == [0, 0] {
        if body.len() == BODY_HEADER_SIZE {
            return if more { Err(malformed("empty page cannot have more pages")) } else { Ok(Page { items, more }) };
        }
        let (first_number, first_ptr) = record(0)?;
        if first_number == 0 {
            return if !more && body[BODY_HEADER_SIZE..].iter().all(|&b| b == 0) {
                Ok(Page { items, more })
            } else {
                Err(malformed("zero channel number with non-zero trailing records"))
            };
        }
        let records_start = HEADER_SIZE + BODY_HEADER_SIZE;
        let record_bytes = first_ptr.checked_sub(records_start).ok_or_else(|| malformed("TX name pointer before records"))?;
        if record_bytes == 0 || record_bytes % TX_NAME_RECORD_SIZE != 0 {
            return Err(malformed("TX name table size is not a whole number of records"));
        }
        let count = record_bytes / TX_NAME_RECORD_SIZE;
        if count > per_page || (more && count != per_page) {
            return Err(malformed("TX name page record count out of range"));
        }
        for i in 0..count {
            let (number, ptr) = record(i)?;
            if number != expected_number(first_number, i)? {
                return Err(malformed("TX name channel numbers are not contiguous"));
            }
            items.push((number, string_after(data, ptr, first_ptr)?));
        }
        return Ok(Page { items, more });
    }

    let max = usize::from(header[0]);
    let named = usize::from(header[1]);
    if max > per_page || named > max {
        return Err(malformed("TX name page header counts out of range"));
    }
    if named == 0 {
        // Reference: an unnamed page is padded with `max` 8-byte slots.
        return if body.len() == BODY_HEADER_SIZE + max * TX_RECORD_SIZE {
            Ok(Page { items, more })
        } else {
            Err(malformed("unnamed TX name page has the wrong padding"))
        };
    }
    let live_end = BODY_HEADER_SIZE + named * TX_NAME_RECORD_SIZE;
    if body.len() < live_end {
        return Err(truncated(HEADER_SIZE + live_end, got));
    }
    let min_name = HEADER_SIZE + live_end;
    let mut seen = HashSet::with_capacity(named);
    for i in 0..named {
        let (number, ptr) = record(i)?;
        if number == 0 || !seen.insert(number) {
            return Err(malformed("TX name record has a zero or repeated channel number"));
        }
        items.push((number, string_after(data, ptr, min_name)?));
    }
    Ok(Page { items, more })
}

/// Simulator: a TX-names body in the `[n, n]` layout of the captured
/// issue-59 reply.
pub fn encode_tx_channel_names_body(names: &[(u16, String)]) -> Vec<u8> {
    let names = &names[..names.len().min(usize::from(TX_CHANNELS_PER_PAGE))];
    let n = names.len();
    let mut body = vec![n as u8, n as u8];
    if n == 0 {
        return body;
    }
    let base = HEADER_SIZE + BODY_HEADER_SIZE + n * TX_NAME_RECORD_SIZE;
    let mut heap = Vec::new();
    for (number, name) in names {
        put_u16(&mut body, *number);
        put_u16(&mut body, *number);
        put_u16(&mut body, (base + heap.len()) as u16);
        heap.extend(name.bytes().filter(|&b| b != 0));
        heap.push(0);
    }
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
    fn tx_names_captured_issue_59() {
        let d = hex(TX_NAMES_ISSUE_59);
        assert_eq!(d.len(), 199);
        let page = parse_tx_channel_names(&d).unwrap();
        assert_eq!(page.items, (1..=16).map(|n| (n, format!("TX {n}"))).collect::<Vec<_>>());
        assert!(!page.more);
    }

    #[test]
    fn tx_names_reject_invalid_counts_channels_and_pointers() {
        let original = hex(TX_NAMES_ISSUE_59);
        for (offset, value) in [(10, 0), (10, 33), (11, 17), (14, 0), (20, 0), (20, 1), (16, 107), (16, 199), (16, u16::MAX)] {
            let mut r = original.clone();
            if offset < 12 {
                r[offset] = value as u8;
            } else {
                r[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
            }
            assert!(parse_tx_channel_names(&r).is_err(), "offset {offset} value {value}");
        }
        for len in 0..original.len() {
            assert!(parse_tx_channel_names(&fix_length(original[..len].to_vec())).is_err(), "len {len}");
        }
        let mut unterminated = original.clone();
        *unterminated.last_mut().unwrap() = b'X';
        assert!(parse_tx_channel_names(&unterminated).is_err());
    }

    #[test]
    fn tx_names_accept_bounded_padding() {
        let original = hex(TX_NAMES_ISSUE_59);
        for padding in [0usize, 1, 4, 28, 64] {
            let mut r = original[..108].to_vec();
            r.resize(108 + padding, 0);
            r.extend_from_slice(&original[112..]);
            for i in 0..16 {
                let off = 16 + i * TX_NAME_RECORD_SIZE;
                let p = read_u16(&original, off).unwrap() as usize - 4 + padding;
                r[off..off + 2].copy_from_slice(&(p as u16).to_be_bytes());
            }
            assert_eq!(parse_tx_channel_names(&fix_length(r)).unwrap().items.len(), 16);
        }
    }

    #[test]
    fn tx_names_encoder_round_trips() {
        let names: Vec<(u16, String)> = vec![(1, "Kick".into()), (4, "Snare".into())];
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_TX_CHANNEL_NAMES, RESULT_SUCCESS, &encode_tx_channel_names_body(&names));
        assert_eq!(parse_tx_channel_names(&r).unwrap().items, names);
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_TX_CHANNEL_NAMES, RESULT_SUCCESS, &encode_tx_channel_names_body(&[]));
        assert_eq!(parse_tx_channel_names(&r).unwrap().items, vec![]);
    }
}
