// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! RX flow parsing, both generations: the legacy page of endpoints + slot
//! bitmaps (0x2729 · 0x3200) and the modern fixed records (0x2809 / 0x280F
//! · 0x3600). `parse_rx_flows` picks by the reply's own header.

use std::net::IpAddr;

use super::super::bytes::{read_u16, read_u32};
use super::super::wire::envelope::{HEADER_SIZE, envelope, expect, is_modern};
use super::super::wire::errors::malformed;
use super::super::wire::records::{MEDIA_TYPE_AUDIO, MEDIA_TYPE_VIDEO, modern_counts, no_overlap, pointer_table};
use super::super::wire::strings::cstr_at;
use super::super::{Page, ProtocolError};
use super::consts::{FLOW_TYPE_MULTICAST, OPCODE_RX_FLOW_STATUS_2809, OPCODE_RX_FLOWS};
use super::endpoint::endpoint;
use super::legacy_page::legacy_record_offsets;
use crate::model::{Direction, Flow};

/// Parse RX flows — legacy (0x2729 · 0x3200) or modern (0x2809/0x280F ·
/// 0x3600). Legacy `channels` are the local receive channels per flow slot
/// in slot order (0 = slot feeds nothing; a slot feeding several channels
/// contributes each). Modern RX flows leave `channels` empty — upstream
/// has not decoded the modern receiver mapping.
pub fn parse_rx_flows(bytes: &[u8]) -> Result<Page<Flow>, ProtocolError> {
    let env = envelope(bytes)?;
    if is_modern(env.protocol_id) && env.opcode == OPCODE_RX_FLOW_STATUS_2809 {
        return parse_rx_flows_2809(bytes);
    }
    let env = expect(bytes, &[(super::super::PROTOCOL_ARC_2729, OPCODE_RX_FLOWS)])?;
    let more = env.result_code == super::super::RESULT_MORE_PAGES;
    let body = env.body;
    let offsets = legacy_record_offsets(body, false)?;
    let mut flows: Vec<Flow> = Vec::with_capacity(offsets.len());
    for at in offsets.iter().copied() {
        let end = offsets.iter().copied().filter(|o| *o > at).min().unwrap_or(body.len());
        let flow = legacy_rx_record(body, at, end)?;
        if !(1..=32).contains(&flow.id) || flows.iter().any(|f| f.id == flow.id) {
            return Err(malformed("rx flow id out of range or repeated"));
        }
        flows.push(flow);
    }
    flows.sort_by_key(|f| f.id);
    Ok(Page { items: flows, more })
}

/// Legacy RX record: id, flags, rate u32, encoding u32, endpoint count,
/// slot count, bitmap words, then pointers (endpoints…, slot bitmaps…,
/// status) into the record's own data area.
fn legacy_rx_record(body: &[u8], at: usize, end: usize) -> Result<Flow, ProtocolError> {
    if at + 18 > end {
        return Err(malformed("rx flow record shorter than its fixed part"));
    }
    let f16 = |o: usize| read_u16(body, at + o).unwrap_or(0); // in bounds: checked above
    if f16(2) & 0x4000 != 0 {
        return Err(malformed("unsupported rx flow form"));
    }
    let (endpoints, slots, words) = (usize::from(f16(12)), usize::from(f16(14)), usize::from(f16(16)));
    if endpoints == 0 || slots == 0 || words == 0 {
        return Err(malformed("rx flow with no endpoints, slots or bitmap"));
    }
    let table = at + 18;
    let data = table + 2 * (endpoints + slots + 1);
    if data > end {
        return Err(malformed("rx flow pointer table overruns its record"));
    }
    let target = |index: usize, size: usize| -> Result<(usize, usize), ProtocolError> {
        let p = usize::from(read_u16(body, table + 2 * index).unwrap_or(0));
        let off = p.checked_sub(HEADER_SIZE).filter(|o| *o >= data && o + size <= end);
        off.map(|o| (o, o + size)).ok_or_else(|| malformed("rx flow pointer out of range"))
    };
    let mut ranges = Vec::new();
    let mut address = None;
    let mut port = None;
    for i in 0..endpoints {
        let (o, _) = target(i, 4)?;
        let size = usize::from(body[o]); // o < end <= body.len()
        let range = target(i, size)?;
        let (a, p) = endpoint(body, o).ok_or_else(|| malformed("rx flow endpoint descriptor malformed"))?;
        if port.is_none() {
            (address, port) = (a, Some(p));
        }
        ranges.push(range);
    }
    let mut channels = Vec::new();
    for s in 0..slots {
        let (o, e) = target(endpoints + s, 2 * words)?;
        let before = channels.len();
        for (w, pair) in body[o..e].chunks_exact(2).enumerate() {
            let word = u16::from_be_bytes([pair[0], pair[1]]);
            for bit in 0..16 {
                if word & (1 << bit) != 0 {
                    channels.push(u16::try_from(w * 16 + bit + 1).map_err(|_| malformed("rx bitmap too large"))?);
                }
            }
        }
        if channels.len() == before {
            channels.push(0);
        }
        ranges.push((o, e));
    }
    let (status, status_end) = target(endpoints + slots, 16)?;
    ranges.push((status, status_end));
    no_overlap(ranges)?;
    let latency_ns = read_u32(body, status + 8).unwrap_or(0);
    let rate = read_u32(body, at + 4).unwrap_or(0);
    Ok(Flow {
        id: f16(0),
        direction: Direction::Rx,
        multicast: address.is_some_and(|a: IpAddr| a.is_multicast()),
        address,
        port,
        channels,
        sample_rate: (rate != 0).then_some(rate),
        encoding: read_u32(body, at + 8).and_then(|e| u8::try_from(e).ok()).filter(|e| *e != 0),
        latency_us: (latency_ns != 0).then_some(latency_ns / 1000),
        peer: None,
    })
}

/// Modern RX flow status (0x3600): fixed records, 0x1422 (84 B, 0x2809) or
/// 0x1626 (92 B, 0x280F), endpoint descriptor inline.
fn parse_rx_flows_2809(bytes: &[u8]) -> Result<Page<Flow>, ProtocolError> {
    let env = expect(bytes, &[(super::super::PROTOCOL_ARC_2809, OPCODE_RX_FLOW_STATUS_2809), (super::super::PROTOCOL_ARC_280F, OPCODE_RX_FLOW_STATUS_2809)])?;
    let more = env.result_code == super::super::RESULT_MORE_PAGES;
    let (max, count) = modern_counts(bytes)?;
    if !(1..=32).contains(&max) || count > max || (count == 0 && more) {
        return Err(malformed("rx flow status count exceeds its capacity"));
    }
    let (size, kind, mapping_off, endpoint_off) = if env.protocol_id == super::super::PROTOCOL_ARC_2809 {
        (84, 0x1422, 54, 68)
    } else {
        (92, 0x1626, 58, 76)
    };
    let pointers = pointer_table(bytes, 18, count)?;
    let min = 18 + 2 * usize::from(count);
    let mut flows: Vec<Flow> = Vec::with_capacity(pointers.len());
    let mut ranges = Vec::with_capacity(pointers.len());
    for ptr in pointers {
        let at = usize::from(ptr);
        let end = at + size;
        if end > bytes.len() {
            return Err(ProtocolError::Truncated { needed: end, got: bytes.len() });
        }
        let f16 = |o: usize| read_u16(bytes, at + o).unwrap_or(0); // in bounds: end checked
        let id = f16(2);
        let media = f16(6);
        if f16(0) != kind || id == 0 || f16(8) == 0 || f16(mapping_off - 2) == 0 || !matches!(media, MEDIA_TYPE_AUDIO | MEDIA_TYPE_VIDEO) {
            return Err(malformed("rx flow status record malformed"));
        }
        if id > u16::from(max) || flows.iter().any(|f| f.id == id) {
            return Err(malformed("rx flow id out of range or repeated"));
        }
        cstr_at(bytes, f16(20), min)?;
        let format_at = usize::from(f16(22));
        let format_size = if media == MEDIA_TYPE_AUDIO { 8 } else { 16 };
        if format_at < min || format_at + format_size > at {
            return Err(malformed("rx flow format pointer out of range"));
        }
        let mapping_at = usize::from(f16(mapping_off));
        if mapping_at < min || mapping_at + 8 > bytes.len() {
            return Err(malformed("rx flow mapping pointer out of range"));
        }
        let (sample_rate, encoding, latency_us) = if media == MEDIA_TYPE_AUDIO {
            let rate = read_u32(bytes, format_at).unwrap_or(0);
            let enc = read_u32(bytes, format_at + 4).unwrap_or(0);
            if rate == 0 || enc == 0 {
                return Err(malformed("audio flow without a format"));
            }
            (Some(rate), u8::try_from(enc).ok(), read_u32(bytes, at + 24).map(|ns| ns / 1000))
        } else {
            (None, None, None)
        };
        let (address, port) = endpoint(bytes, at + endpoint_off).map_or((None, None), |(a, p)| (a, Some(p)));
        ranges.push((at, end));
        flows.push(Flow {
            id,
            direction: Direction::Rx,
            multicast: f16(14) == FLOW_TYPE_MULTICAST || address.is_some_and(|a| a.is_multicast()),
            address,
            port,
            channels: Vec::new(),
            sample_rate,
            encoding,
            latency_us,
            peer: None,
        });
    }
    no_overlap(ranges)?;
    Ok(Page { items: flows, more })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::wire::test_support::hex;

    /// Captured legacy RX flow page (shipping controller, 4 flows).
    const RX_FLOWS: &str = "2729017c033a320000011004002c008000d40128000000000000000000000000000000000000000000000000000100010000bb80000000180001000200080068\
         0046005600700000001000000000000000000000000000000020000000000000000000000000000008023813c0a8016c0009000108000000000f424000000000\
         000200010000bb800000001800010002000800bc009a00aa00c40000000100000000000000000000000000000002000000000000000000000000000008023803\
         c0a8016c0009000108000000000f424000000000000300010000bb8000000018000100020008011000ee00fe0118400000000000000000000000000000008000\
         0000000000000000000000000000000008023829c0a8016c0009000108000000001e848000000000000500010000bb8000000018000100020008016401420152\
         016c04000000000000000000000000000000080000000000000000000000000000000000080210e1efffff38000a000008000000000f424000000000";

    #[test]
    fn legacy_rx_flows_from_capture() {
        let page = parse_rx_flows(&hex(RX_FLOWS)).unwrap();
        assert!(!page.more);
        assert_eq!(page.items.iter().map(|f| f.id).collect::<Vec<_>>(), vec![1, 2, 3, 5]);
        let first = &page.items[0];
        assert_eq!(first.direction, Direction::Rx);
        assert!(!first.multicast);
        assert_eq!(first.address, Some("192.168.1.108".parse().unwrap()));
        assert_eq!(first.port, Some(0x3813));
        assert_eq!(first.channels, vec![21, 22]);
        assert_eq!(first.sample_rate, Some(48_000));
        assert_eq!(first.encoding, Some(24));
        assert_eq!(first.latency_us, Some(1000));
        assert_eq!(page.items[2].latency_us, Some(2000));
        assert_eq!(page.items[2].channels, vec![15, 16]);
        let multicast = &page.items[3];
        assert!(multicast.multicast);
        assert_eq!(multicast.address, Some("239.255.255.56".parse().unwrap()));
        assert_eq!(multicast.port, Some(0x10e1));
        assert_eq!(multicast.channels, vec![11, 12]);
    }

    #[test]
    fn legacy_rx_flows_reject_bad_pointers_and_truncation() {
        let good = hex(RX_FLOWS);
        for p in [0u16, 43, u16::MAX] {
            let mut b = good.clone();
            b[12..14].copy_from_slice(&p.to_be_bytes());
            assert!(parse_rx_flows(&b).is_err(), "{p}");
        }
        for len in 0..good.len() {
            assert!(parse_rx_flows(&good[..len]).is_err());
        }
        for at in 10..good.len() {
            for v in [0x00, 0x40, 0xff] {
                let mut b = good.clone();
                b[at] = v;
                let _ = parse_rx_flows(&b);
            }
        }
    }

    const RX_2809: &str = "2809007401c93600000100000000000002010020000231000000bb8000000018142200010000000300010000000000010000000000160018000f42400000000000000000000000000a0e000000000000000000000001006c00000000040001010064000008023801c0a8013d0001000200000100";

    #[test]
    fn modern_rx_flow_status_captures() {
        let empty = parse_rx_flows(&hex("28090016285636000001000000000000020000020002")).unwrap();
        assert!(empty.items.is_empty());
        let f = &parse_rx_flows(&hex(RX_2809)).unwrap().items[0];
        assert_eq!((f.id, f.direction, f.multicast), (1, Direction::Rx, false));
        assert_eq!(f.sample_rate, Some(48_000));
        assert_eq!(f.encoding, Some(24));
        assert_eq!(f.latency_us, Some(1000));
        assert_eq!(f.address, Some("192.168.1.61".parse().unwrap()));
        assert_eq!(f.port, Some(0x3801));
        // subscription/rx_flow_status_response.bin
        let g = &parse_rx_flows(&hex("280900743b903600000100000000000002010020009831000000bb8000000018142200010000000300010000000000010000000000160018000f42400000000000000000000000000a0e000000000000000000000002006c0000000004000101006400000802380fc0a8015e0002000200000100")).unwrap().items[0];
        assert_eq!(g.address, Some("192.168.1.94".parse().unwrap()));
    }

    #[test]
    fn modern_rx_flow_status_rejects_malformed() {
        let good = hex(RX_2809);
        for len in 0..good.len() {
            assert!(parse_rx_flows(&good[..len]).is_err());
        }
        let cases: [(usize, Vec<u8>); 13] = [
            (32, vec![0x99, 0x99]),
            (16, vec![0]),
            (17, vec![3]),
            (18, vec![0, 18]),
            (34, vec![0, 0]),
            (34, vec![0, 3]),
            (40, vec![0, 0]),
            (52, vec![0, 0]),
            (54, vec![0xff, 0xff]),
            (24, vec![0, 0, 0, 0]),
            (28, vec![0, 0, 0, 0]),
            (84, vec![0, 0]),
            (86, vec![0xff, 0xff]),
        ];
        for (at, v) in cases {
            let mut b = good.clone();
            b[at..at + v.len()].copy_from_slice(&v);
            assert!(parse_rx_flows(&b).is_err(), "mutation at {at}");
        }
        assert_eq!(parse_rx_flows(&hex("2809000a285636000030")), Err(ProtocolError::Rejected { code: 0x30 }));
    }
}
