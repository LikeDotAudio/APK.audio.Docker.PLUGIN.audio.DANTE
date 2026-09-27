// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Modern-ARC (0x2809 / 0x280F) record pages: the page counts, the pointer
//! table, the no-overlap rule, and the media-type words those pages carry.

use super::super::ProtocolError;
use super::super::bytes::read_u16;
use super::envelope::HEADER_SIZE;
use super::errors::malformed;

/// Modern media type for audio.
#[allow(dead_code)] // adopted by flows/subscription (PLAN-3341.01, PLAN-3342.01)
pub(crate) const MEDIA_TYPE_AUDIO: u16 = 3;
/// Modern media type for video.
#[allow(dead_code)] // adopted by flows (PLAN-3341.01)
pub(crate) const MEDIA_TYPE_VIDEO: u16 = 4;
/// The 6 trailing bytes Dante Controller puts on every 2.8.9 status query.
#[allow(dead_code)] // adopted by subscription (PLAN-3342.01)
pub(crate) const QUERY_TRAILER_2809: [u8; 6] = [0x83, 0x02, 0x83, 0x06, 0x03, 0x10];

/// `(capacity, count)` — the two bytes after a modern page's 6 reserved ones.
pub(crate) fn modern_counts(bytes: &[u8]) -> Result<(u8, u8), ProtocolError> {
    match (bytes.get(HEADER_SIZE + 6), bytes.get(HEADER_SIZE + 7)) {
        (Some(c), Some(n)) => Ok((*c, *n)),
        _ => Err(ProtocolError::Truncated { needed: HEADER_SIZE + 8, got: bytes.len() }),
    }
}

/// `count` u16 record pointers at `table`; each past the table, distinct.
pub(crate) fn pointer_table(b: &[u8], table: usize, count: u8) -> Result<Vec<u16>, ProtocolError> {
    let end = table + 2 * usize::from(count);
    if b.len() < end {
        return Err(ProtocolError::Truncated { needed: end, got: b.len() });
    }
    let mut out: Vec<u16> = Vec::with_capacity(usize::from(count));
    for i in 0..usize::from(count) {
        let p = read_u16(b, table + 2 * i).unwrap_or(0);
        if usize::from(p) < end || out.contains(&p) {
            return Err(malformed("record pointer out of range or repeated"));
        }
        out.push(p);
    }
    Ok(out)
}

/// Records (start, end) must not overlap one another.
pub(crate) fn no_overlap(mut ranges: Vec<(usize, usize)>) -> Result<(), ProtocolError> {
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| w[0].1 > w[1].0) {
        return Err(malformed("records overlap"));
    }
    Ok(())
}
