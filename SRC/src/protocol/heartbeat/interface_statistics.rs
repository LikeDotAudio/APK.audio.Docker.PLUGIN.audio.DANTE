// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The conmon interface-statistics status (`0xFFFF` family, message type
//! `0x0040`): the same traffic numbers as heartbeat record 0x8000, plus link
//! speed, in the one [`InterfaceTraffic`] shape.
//!
//! Its header check is close to `conmon::header::expect` but not the same:
//! a missing `Audinate` magic is `Unexpected` here (conmon says `Malformed`)
//! and the message type is checked before the length. Kept apart on purpose.

use super::{CONMON_INTERFACE_STATISTICS, InterfaceTraffic};
use crate::protocol::ProtocolError;
use crate::protocol::bytes::{read_u16, read_u32};

/// Decode the conmon interface-statistics status (message type `0x0040`):
/// one [`InterfaceTraffic`] per interface group, taken from the group's
/// first record whose discriminator's high half is zero (the "selected"
/// record — the others describe switch ports). Groups with no such record
/// are left out; `index` keeps the group's position.
pub fn parse_interface_statistics(data: &[u8]) -> Result<Vec<InterfaceTraffic>, ProtocolError> {
    const BODY: usize = 0x18;
    const MIN_RECORD: usize = 24;
    let bad = |why: &str| ProtocolError::Malformed(format!("interface statistics: {why}"));
    if data.len() < 28 {
        return Err(ProtocolError::Truncated { needed: 28, got: data.len() });
    }
    let protocol = read_u16(data, 0).unwrap_or(0);
    let msg = read_u16(data, 26).unwrap_or(0);
    if protocol != 0xFFFF || data.get(16..24) != Some(b"Audinate".as_slice()) || msg != CONMON_INTERFACE_STATISTICS {
        return Err(ProtocolError::Unexpected { protocol_id: protocol, opcode: msg });
    }
    if read_u16(data, 2).map(usize::from) != Some(data.len()) {
        return Err(ProtocolError::BadLength);
    }
    let body = &data[BODY..];
    let groups = read_u16(body, 8).ok_or_else(|| bad("no group count"))?;
    if groups == 0 {
        return Err(bad("zero interface groups"));
    }
    let ptrs_end = 10 + usize::from(groups) * 2;
    let outer_end = ptrs_end + 2;
    if outer_end > body.len() {
        return Err(bad("group table overruns the message"));
    }
    let header_at = usize::from(read_u16(body, ptrs_end).ok_or_else(|| bad("no header pointer"))?);
    if header_at < outer_end || header_at >= body.len() {
        return Err(bad("header pointer out of range"));
    }
    // Every structural start, so each record ends where the next thing begins.
    let mut starts = vec![header_at, body.len()];
    let mut group_records: Vec<Vec<usize>> = Vec::with_capacity(usize::from(groups));
    for g in 0..usize::from(groups) {
        let gp = usize::from(read_u16(body, 10 + g * 2).ok_or_else(|| bad("group pointer"))?);
        if gp < outer_end || starts.contains(&gp) {
            return Err(bad("group pointer out of range or repeated"));
        }
        let n = usize::from(read_u16(body, gp).ok_or_else(|| bad("group overruns"))?);
        if gp + 2 + n * 2 > body.len() {
            return Err(bad("record table overruns"));
        }
        starts.push(gp);
        let mut recs = Vec::with_capacity(n);
        for k in 0..n {
            let rp = usize::from(read_u16(body, gp + 2 + k * 2).ok_or_else(|| bad("record pointer"))?);
            if rp < outer_end || rp + MIN_RECORD > body.len() {
                return Err(bad("record pointer out of range"));
            }
            recs.push(rp);
        }
        group_records.push(recs);
    }
    for recs in &group_records {
        starts.extend(recs.iter().copied());
    }
    starts.sort_unstable();
    starts.dedup();
    let mut out = Vec::new();
    for (g, recs) in group_records.iter().enumerate() {
        let selected = recs.iter().find_map(|&rp| {
            let end = starts.iter().copied().find(|s| *s > rp)?;
            let r = body.get(rp..end)?;
            if r.len() < MIN_RECORD || read_u32(r, 16)? & 0xFFFF_0000 != 0 {
                return None;
            }
            Some(InterfaceTraffic {
                index: g as u16,
                tx_bits_per_second: u64::from(read_u32(r, 0)?) * 8,
                rx_bits_per_second: u64::from(read_u32(r, 4)?) * 8,
                tx_errors: read_u32(r, 8)?,
                rx_errors: read_u32(r, 12)?,
                speed_mbps: Some(read_u32(r, 20)?),
            })
        });
        out.extend(selected);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::heartbeat::fixtures::*;
    use crate::protocol::wire::test_support::hex;

    #[test]
    fn interface_statistics_captures() {
        let a32 = parse_interface_statistics(&hex(STATS_A32)).unwrap();
        assert_eq!(a32, vec![InterfaceTraffic { index: 0, speed_mbps: Some(1000), ..Default::default() }]);
        let lx = parse_interface_statistics(&hex(STATS_LX)).unwrap();
        assert_eq!(lx.len(), 2);
        assert_eq!(lx[0].tx_bits_per_second, 0x0020_6738 * 8);
        assert_eq!(lx[0].rx_bits_per_second, 0x0014_CBA8 * 8);
        assert_eq!(lx[0].speed_mbps, Some(1000));
        assert_eq!((lx[1].index, lx[1].speed_mbps), (1, Some(0)));
        let avio = parse_interface_statistics(&hex(STATS_AVIO)).unwrap();
        assert_eq!(avio[0].tx_bits_per_second, 0x0008_5FD8 * 8);
        assert_eq!(avio[0].speed_mbps, Some(100));
        let ad4d = parse_interface_statistics(&hex(STATS_AD4D)).unwrap();
        assert_eq!(ad4d[0].rx_bits_per_second, 0x0007_0964 * 8);
        // Not the 0x0040 message → Unexpected; a heartbeat → Unexpected.
        let mut other = hex(STATS_AD4D);
        other[27] = 0x41;
        assert!(parse_interface_statistics(&other).is_err());
        assert!(parse_interface_statistics(&hex(AVIO_INPUT)).is_err());
    }

    #[test]
    fn interface_statistics_skips_group_without_selected_record() {
        let mut d = hex(STATS_A32);
        d[84] = 1; // selected record's discriminator gains a high half
        let parsed = parse_interface_statistics(&d).unwrap();
        assert!(parsed.is_empty());
    }
}
