// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Record 0x8000: per-interface tx/rx byte rate and error counters.

use crate::protocol::bytes::{read_u16, read_u32};
use crate::protocol::heartbeat::InterfaceTraffic;

pub(in crate::protocol::heartbeat) fn interface_traffic(r: &[u8]) -> Option<Vec<InterfaceTraffic>> {
    const HEADER: usize = 20;
    if r.len() < HEADER {
        return None;
    }
    let count = read_u16(r, 16)?;
    let width = read_u16(r, 18)?;
    if usize::from(read_u16(r, 0)?) != r.len()
        || !r.len().is_multiple_of(4)
        || read_u16(r, 4)? != 4
        || read_u16(r, 6)? != 4
        || width != 16
        || HEADER + usize::from(count) * 16 != r.len()
    {
        return None;
    }
    (0..count)
        .map(|i| {
            let at = HEADER + usize::from(i) * 16;
            Some(InterfaceTraffic {
                index: i,
                tx_bits_per_second: u64::from(read_u32(r, at)?) * 8,
                rx_bits_per_second: u64::from(read_u32(r, at + 4)?) * 8,
                tx_errors: read_u32(r, at + 8)?,
                rx_errors: read_u32(r, at + 12)?,
                speed_mbps: None,
            })
        })
        .collect()
}
