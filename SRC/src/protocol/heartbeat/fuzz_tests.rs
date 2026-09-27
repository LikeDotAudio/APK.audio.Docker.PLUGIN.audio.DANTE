// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Garbage never panics: mutated and truncated captures through the
//! heartbeat, interface-statistics and metering parsers.

use super::fixtures::*;
use super::*;
use crate::protocol::wire::test_support::hex;

#[test]
fn garbage_never_panics() {
    let seeds = [hex(AVIO_BLUETOOTH), hex(STATS_LX), hex(LX_TRAFFIC)];
    let mut x = 0x9E37_79B9u32;
    let mut rnd = || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    for _ in 0..4000 {
        let mut d = seeds[(rnd() % 3) as usize].clone();
        for _ in 0..(rnd() % 6) {
            let i = rnd() as usize % d.len();
            d[i] = rnd() as u8;
        }
        if rnd() % 3 == 0 {
            d.truncate(rnd() as usize % (d.len() + 1));
            let n = d.len() as u16;
            if d.len() >= 4 {
                d[2..4].copy_from_slice(&n.to_be_bytes());
            }
        }
        let _ = parse_heartbeat(&d);
        let _ = parse_interface_statistics(&d);
        let _ = crate::protocol::metering::parse_levels(&d);
    }
    for len in 0..64 {
        let d = vec![0xFFu8; len];
        let _ = parse_heartbeat(&d);
        let _ = parse_interface_statistics(&d);
    }
}
