// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The Dante heartbeat — the multicast every Dante device sends to
//! `224.0.0.233:8708` about once a second, WITHOUT being asked. SANS-IO.
//!
//! WHY IT MATTERS. It is free, passive telemetry: listening costs nothing and
//! transmits nothing, so it is the safe way to learn a device's clock drift,
//! per-channel signal presence, link traffic and receive-flow health while
//! real gear is live. The controller also uses it as a liveness signal.
//!
//! # Packet layout
//!
//! ```text
//! 0      2      4      6      8               16          24          32
//! +------+------+------+------+---------------+-----------+-----------+
//! |FFFE  |length| seq  | 0000 | device EUI-64 | "Audinate"| family... |
//! +------+------+------+------+---------------+-----------+-----------+
//! then records, back to back, each:  length:u16 | type:u16 | ...
//!   (length includes the 4-byte record header, multiple of 4)
//! ```
//!
//! | Record | What it carries                                               |
//! |--------|---------------------------------------------------------------|
//! | 0x8000 | interface traffic: per-NIC tx/rx byte rate + error counters   |
//! | 0x8001 | clock frequency offset, signed parts-per-billion              |
//! | 0x8002 | signal presence: one byte per TX then RX channel              |
//! | 0x8003 | receive-flow latency, in samples, + the sample rate           |
//! | 0x8004 | receive-flow late-packet counters (cumulative)                |
//!
//! Unknown record types are skipped; a malformed known record is dropped
//! WHOLE (never a partial value) and the rest of the packet still counts.
//! Only a broken outer envelope or record chain fails the parse.
//!
//! The interface-statistics conmon message (`0xFFFF` family, message type
//! `0x0040`) carries the same traffic numbers plus link speed; its parser
//! lives here too ([`parse_interface_statistics`]) so both sources produce
//! the one [`InterfaceTraffic`] shape.
//!
//! Reference (public domain): chris-ritsen/network-audio-controller —
//! `netaudio-core/src/{heartbeat,heartbeat_clock,heartbeat_connection_health,
//! heartbeat_interface_traffic,signal_presence}.rs`, `responses/conmon.rs`
//! (`parse_interface_statistics_status`), and the Python
//! `dante/{metering,heartbeat_connection_health,interface_statistics}.py`.
//! Every test below uses bytes captured from real devices by that project.

mod consts;
mod encode;
mod envelope;
mod health;
mod identity;
mod interface_statistics;
mod parse;
mod presence;
mod records;
mod values;
#[cfg(test)]
mod fixtures;

pub use consts::*;
pub use encode::encode_heartbeat;
pub use envelope::{Record, records};
pub use identity::mac_from_eui64;
pub use interface_statistics::parse_interface_statistics;
pub use parse::parse_heartbeat;
pub use presence::SignalPresence;
pub use values::{FlowHealth, Heartbeat, InterfaceTraffic};

#[cfg(test)]
mod tests {
    use super::*;
    use super::fixtures::*;
    use crate::model::Direction;
    use crate::protocol::ProtocolError;
    use crate::protocol::wire::test_support::hex;

    #[test]
    fn avio_bluetooth_capture_decodes_every_family() {
        let hb = parse_heartbeat(&hex(AVIO_BLUETOOTH)).unwrap();
        assert_eq!(hb.sequence, 0x5152);
        assert_eq!(hb.device_id.as_deref(), Some("001dc1fffe5279b6"));
        assert_eq!(hb.mac, Some([0x00, 0x1D, 0xC1, 0x52, 0x79, 0xB6]));
        assert_eq!(hb.clock, None);
        assert_eq!(hb.clock_offset_ppb, Some(0xFFFF_9C3Fu32 as i32));
        assert_eq!(hb.signal_raw, vec![(Direction::Tx, 1, 0xFE), (Direction::Tx, 2, 0xFE), (Direction::Rx, 1, 0x6D)]);
        assert_eq!(hb.signal, vec![(Direction::Tx, 1, false), (Direction::Tx, 2, false), (Direction::Rx, 1, true)]);
        assert_eq!(hb.interfaces.len(), 1);
        assert_eq!(hb.interfaces[0].tx_bits_per_second, 0x000D_EB27 * 8);
        assert_eq!(hb.interfaces[0].rx_bits_per_second, 0x000D_BAEF * 8);
        assert_eq!(hb.health.len(), 2);
        assert_eq!(hb.health[0].latency_samples, Some(0x13));
        assert_eq!(hb.health[0].sample_rate, Some(48_000));
        assert_eq!(hb.health[0].latency_ns, Some(395_833)); // 19 / 48k s, rounded
        assert_eq!(hb.health[0].late_packets, Some(0x065F));
        assert_eq!(hb.health[1].late_packets, Some(0));
    }

    #[test]
    fn signal_presence_vectors_match_the_reference() {
        let hb = parse_heartbeat(&hex(AVIO_INPUT)).unwrap();
        assert_eq!(hb.signal_raw, vec![(Direction::Tx, 1, 0xA3), (Direction::Tx, 2, 0xA4)]);
        assert!(hb.health.is_empty());
        let hb = parse_heartbeat(&hex(AVIO_AES3)).unwrap();
        assert_eq!(
            hb.signal_raw,
            vec![(Direction::Tx, 1, 0xC1), (Direction::Tx, 2, 0xC1), (Direction::Rx, 1, 0xFD), (Direction::Rx, 2, 0xFD)]
        );
        assert_eq!(SignalPresence::classify(0x00).label(), "clipping");
        assert_eq!(SignalPresence::classify(0x7B), SignalPresence::Present);
        assert_eq!(SignalPresence::classify(0x7C), SignalPresence::BelowThreshold);
        assert_eq!(SignalPresence::classify(0xFE), SignalPresence::Muted);
        assert_eq!(SignalPresence::classify(0xFF).has_signal(), None);
    }

    #[test]
    fn congestion_capture_reports_latency_and_cumulative_late_packets() {
        let hb = parse_heartbeat(&hex(CONGESTION_41132)).unwrap();
        assert_eq!(hb.sequence, 0x24FB);
        assert_eq!(hb.health[0].latency_samples, Some(1006));
        assert_eq!(hb.health[0].late_packets, Some(825));
        assert_eq!(hb.health[1].latency_samples, Some(0));
    }

    #[test]
    fn cross_family_traffic_and_eui_forms() {
        let a32 = parse_heartbeat(&hex(A32_TRAFFIC)).unwrap();
        assert_eq!(a32.mac, Some([0x00, 0x1D, 0xC1, 0x19, 0x24, 0x5C]));
        assert_eq!(a32.interfaces.len(), 1);
        assert_eq!(a32.interfaces[0].tx_bits_per_second, 0x000B_55CC * 8);
        assert_eq!(a32.clock_offset_ppb, Some(0xFFFF_9223u32 as i32));
        let lx = parse_heartbeat(&hex(LX_TRAFFIC)).unwrap();
        assert_eq!(lx.device_id.as_deref(), Some("001dc10812580000"));
        assert_eq!(lx.mac, Some([0x00, 0x1D, 0xC1, 0x08, 0x12, 0x58]));
        assert_eq!(lx.interfaces.len(), 2);
        assert_eq!(lx.interfaces[0].tx_bits_per_second, 0x0019_7EB5 * 8);
        assert_eq!(lx.interfaces[1].rx_bits_per_second, 0);
        assert_eq!(lx.clock_offset_ppb, Some(0));
    }

    #[test]
    fn clock_offset_records_are_signed_ppb() {
        for (rec, ppb) in [("001080010004000419f80000fff9f9fb", -394_757), ("00108001000400041a1c0000fffc9bf2", -222_222)] {
            assert_eq!(parse_heartbeat(&packet(&hex(rec))).unwrap().clock_offset_ppb, Some(ppb));
        }
        let long = hex("001c800100040010b5300000ffffb393000000000000000000000000");
        assert_eq!(parse_heartbeat(&packet(&long)).unwrap().clock_offset_ppb, Some(-19_565));
        let bad_ext = hex("001080010004000819f80000fff9f9fb");
        assert_eq!(parse_heartbeat(&packet(&bad_ext)).unwrap().clock_offset_ppb, None);
    }

    #[test]
    fn two_interface_lx_record() {
        let r = hex("00348000000400045dcf00000010000000020010002067a20014ccb2000000000000000000000000000000000000000000000000");
        let hb = parse_heartbeat(&packet(&r)).unwrap();
        assert_eq!(hb.interfaces.len(), 2);
        assert_eq!(hb.interfaces[0].tx_bits_per_second, 2_123_682 * 8);
        assert_eq!(hb.interfaces[0].rx_bits_per_second, 1_363_122 * 8);
        for (off, v) in [(16usize, 2u16), (18, 12)] {
            let mut m = hex("0024800000040004a3e6000000100000000100100008562f000988fd0000000000000000");
            m[off..off + 2].copy_from_slice(&v.to_be_bytes());
            assert!(parse_heartbeat(&packet(&m)).unwrap().interfaces.is_empty());
        }
    }

    #[test]
    fn health_keeps_zero_based_flow_indices_and_refuses_partial_values() {
        let mut r = paired(0x406F, [0, 18], [0, 7]);
        r[14..16].copy_from_slice(&7u16.to_be_bytes());
        r[32 + 14..32 + 16].copy_from_slice(&7u16.to_be_bytes());
        let hb = parse_heartbeat(&packet(&r)).unwrap();
        assert_eq!(hb.health.iter().map(|f| f.flow_index).collect::<Vec<_>>(), vec![7, 8]);
        assert_eq!(hb.health[1].late_packets, Some(7));

        let valid = paired(41132, [1006, 0], [825, 0]);
        for (off, v) in [(16usize, 20u16), (32 + 12, 3), (32 + 16, 24), (12, 0)] {
            let mut m = valid.clone();
            m[off..off + 2].copy_from_slice(&v.to_be_bytes());
            assert!(parse_heartbeat(&packet(&m)).unwrap().health.is_empty(), "offset {off}");
        }
        let mut zero_rate = valid.clone();
        zero_rate[20..24].fill(0);
        assert!(parse_heartbeat(&packet(&zero_rate)).unwrap().health.is_empty());

        let latency_only = parse_heartbeat(&packet(&valid[..32])).unwrap();
        assert_eq!(latency_only.health[0].late_packets, None);
        assert_eq!(latency_only.health[0].latency_samples, Some(1006));

        let mut anonymous = packet(&valid);
        anonymous[8..16].fill(0);
        let hb = parse_heartbeat(&anonymous).unwrap();
        assert!(hb.health.is_empty() && hb.mac.is_none() && hb.device_id.is_none());
    }

    #[test]
    fn broken_envelopes_fail_and_unknown_records_are_skipped() {
        let good = packet(&hex("00048000"));
        assert!(parse_heartbeat(&good).is_ok());
        for n in 0..HEARTBEAT_HEADER_SIZE {
            assert!(parse_heartbeat(&good[..n]).is_err());
        }
        let mut wrong_len = good.clone();
        wrong_len[2..4].copy_from_slice(&0x20u16.to_be_bytes());
        assert!(parse_heartbeat(&wrong_len).is_err());
        for rl in [0u16, 3, 8] {
            let mut m = good.clone();
            m[32..34].copy_from_slice(&rl.to_be_bytes());
            assert!(parse_heartbeat(&m).is_err());
        }
        let mut conmon = good.clone();
        conmon[1] = 0xFF;
        assert!(matches!(parse_heartbeat(&conmon), Err(ProtocolError::Unexpected { .. })));
    }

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
            let _ = super::super::metering::parse_levels(&d);
        }
        for len in 0..64 {
            let d = vec![0xFFu8; len];
            let _ = parse_heartbeat(&d);
            let _ = parse_interface_statistics(&d);
        }
    }
}
