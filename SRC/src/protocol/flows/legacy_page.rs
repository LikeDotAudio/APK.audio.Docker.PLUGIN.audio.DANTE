// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The legacy flow page table — `max`, `count`, `max` absolute pointers —
//! read (record offsets) and write (capacity, assembly).

use super::super::ProtocolError;
use super::super::bytes::read_u16;
use super::super::wire::envelope::HEADER_SIZE;
use super::super::wire::errors::malformed;
use super::consts::FLOWS_PER_PAGE;

/// Legacy pages: `max`, `count`, `max` absolute pointers (0 = empty slot),
/// records after the table. Returns body-relative record offsets.
pub(super) fn legacy_record_offsets(body: &[u8], ascending: bool) -> Result<Vec<usize>, ProtocolError> {
    let (max, count) = match body {
        [m, c, ..] => (usize::from(*m), usize::from(*c)),
        _ => return Err(ProtocolError::Truncated { needed: HEADER_SIZE + 2, got: HEADER_SIZE + body.len() }),
    };
    if !(1..=32).contains(&max) || count > max {
        return Err(malformed("flow page count exceeds its capacity"));
    }
    let records_start = 2 + 2 * max;
    if body.len() < records_start {
        return Err(ProtocolError::Truncated { needed: HEADER_SIZE + records_start, got: HEADER_SIZE + body.len() });
    }
    let mut offsets: Vec<usize> = Vec::with_capacity(count);
    for i in 0..max {
        let p = usize::from(read_u16(body, 2 + 2 * i).unwrap_or(0));
        if p == 0 {
            continue;
        }
        let at = p.checked_sub(HEADER_SIZE).ok_or_else(|| malformed("flow record pointer inside the header"))?;
        let bad_order = if ascending { offsets.last().is_some_and(|l| at <= *l) } else { offsets.contains(&at) };
        if at < records_start || at >= body.len() || bad_order {
            return Err(malformed("flow record pointer out of range"));
        }
        offsets.push(at);
    }
    if offsets.len() != count {
        return Err(malformed("flow page count disagrees with its pointers"));
    }
    Ok(offsets)
}

/// Slots in the pointer table of a legacy page holding `n` records.
pub(super) fn capacity_for(n: usize) -> usize {
    n.clamp(usize::from(FLOWS_PER_PAGE), 32)
}

/// Lays records after a `cap`-slot pointer table and lets `fix` turn the
/// record-relative pointers into absolute ones.
pub(super) fn assemble_legacy_page(cap: usize, mut records: Vec<Vec<u8>>, fix: impl Fn(&mut Vec<u8>, usize, bool), flags: Vec<bool>) -> Vec<u8> {
    let mut body = vec![cap as u8, records.len() as u8];
    let mut at = 2 + 2 * cap;
    let mut table = Vec::with_capacity(cap);
    for (r, flag) in records.iter_mut().zip(flags) {
        fix(r, at, flag);
        table.push((HEADER_SIZE + at) as u16);
        at += r.len();
    }
    table.resize(cap, 0);
    for p in table {
        body.extend_from_slice(&p.to_be_bytes());
    }
    for r in records {
        body.extend_from_slice(&r);
    }
    body
}
