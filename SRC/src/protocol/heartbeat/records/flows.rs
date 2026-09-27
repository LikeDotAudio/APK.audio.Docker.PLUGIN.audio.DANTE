// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Records 0x8003 (receive-flow latency, in samples, + the sample rate) and
//! 0x8004 (cumulative late packets): `(flow index, value)` vectors.

use super::geometry::flow_vector;
use crate::protocol::bytes::read_u32;

/// `(sample rate, [(flow index, latency samples)])`.
pub(in crate::protocol::heartbeat) fn flow_latency(r: &[u8]) -> Option<(u32, Vec<(u16, u32)>)> {
    let (count, first) = flow_vector(r, 24, 24)?;
    let rate = read_u32(r, 20)?;
    if rate == 0 {
        return None;
    }
    let entries = (0..count)
        .map(|i| Some((first.checked_add(i)?, read_u32(r, 24 + usize::from(i) * 4)?)))
        .collect::<Option<Vec<_>>>()?;
    Some((rate, entries))
}

/// `[(flow index, cumulative late packets)]`.
pub(in crate::protocol::heartbeat) fn late_packets(r: &[u8]) -> Option<Vec<(u16, u32)>> {
    let (count, first) = flow_vector(r, 20, 20)?;
    (0..count)
        .map(|i| Some((first.checked_add(i)?, read_u32(r, 20 + usize::from(i) * 4)?)))
        .collect()
}
