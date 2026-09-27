// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The shape checks the record decoders share.

use crate::protocol::bytes::read_u16;

/// `length | type | ext_len=4 | payload_len` with `8 + ext + payload == len`.
pub(super) fn standard_geometry(r: &[u8]) -> bool {
    let (Some(len), Some(ext), Some(payload)) = (read_u16(r, 0), read_u16(r, 4), read_u16(r, 6)) else {
        return false;
    };
    usize::from(len) == r.len()
        && len % 4 == 0
        && ext == 4
        && payload % 4 == 0
        && 8 + usize::from(ext) + usize::from(payload) == r.len()
}

/// Common vector geometry of 0x8003 / 0x8004: count at 12, first flow at 14,
/// vector offset at 16, 4-byte entries to the end of the record.
pub(super) fn flow_vector(r: &[u8], min_len: usize, vector_at: u16) -> Option<(u16, u16)> {
    if r.len() < min_len || !standard_geometry(r) {
        return None;
    }
    let (count, first, off) = (read_u16(r, 12)?, read_u16(r, 14)?, read_u16(r, 16)?);
    if off != vector_at
        || count == 0
        || usize::from(off) + usize::from(count) * 4 != r.len()
        || u32::from(first) + u32::from(count) > u32::from(u16::MAX) + 1
    {
        return None;
    }
    Some((count, first))
}
