// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Record 0x8001: the clock frequency offset against the leader, signed ppb.

use super::geometry::standard_geometry;
use crate::protocol::bytes::{read_u16, read_u32};

pub(in crate::protocol::heartbeat) fn clock_offset(r: &[u8]) -> Option<i32> {
    if r.len() < 0x10 || !standard_geometry(r) || read_u16(r, 6)? < 4 {
        return None;
    }
    Some(read_u32(r, 12)? as i32)
}
