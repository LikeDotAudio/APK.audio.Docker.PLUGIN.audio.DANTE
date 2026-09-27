// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Record 0x8002: one presence byte per TX channel, then per RX channel.

use super::geometry::standard_geometry;
use crate::model::Direction;
use crate::protocol::bytes::read_u16;

/// `(direction, 1-based channel, raw presence byte)`.
pub(in crate::protocol::heartbeat) fn signal_presence(r: &[u8]) -> Option<Vec<(Direction, u16, u8)>> {
    const FIXED: usize = 0x18;
    if r.len() < FIXED || !standard_geometry(r) || read_u16(r, 10)? != 0 || read_u16(r, 22)? != 0 {
        return None;
    }
    let (tx_n, tx_first, rx_n, rx_first) = (read_u16(r, 12)?, read_u16(r, 14)?, read_u16(r, 16)?, read_u16(r, 18)?);
    let fits = |first: u16, n: u16| u32::from(first) + u32::from(n) <= u32::from(u16::MAX);
    if !fits(tx_first, tx_n) || !fits(rx_first, rx_n) {
        return None;
    }
    let start = usize::from(read_u16(r, 20)?);
    if start < FIXED || start > r.len() {
        return None;
    }
    let tx_end = start + usize::from(tx_n);
    let rx_end = tx_end + usize::from(rx_n);
    if (rx_end + 3) & !3 != r.len() {
        return None;
    }
    let mut out = Vec::with_capacity(usize::from(tx_n) + usize::from(rx_n));
    for (i, v) in r.get(start..tx_end)?.iter().enumerate() {
        out.push((Direction::Tx, tx_first + i as u16 + 1, *v));
    }
    for (i, v) in r.get(tx_end..rx_end)?.iter().enumerate() {
        out.push((Direction::Rx, rx_first + i as u16 + 1, *v));
    }
    Some(out)
}
