// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! TX flow parsing, both generations: the legacy pointer-table page
//! (0x2729 / 0x2801 · 0x2200) and the modern segmented page (0x2809 /
//! 0x280F · 0x2600). `parse_tx_flows` picks by the reply's own header.

use super::super::bytes::{read_u16, read_u32};
use super::super::wire::envelope::{HEADER_SIZE, envelope, expect, is_modern};
use super::super::wire::errors::malformed;
use super::super::wire::records::{MEDIA_TYPE_AUDIO, MEDIA_TYPE_VIDEO, modern_counts, no_overlap, pointer_table};
use super::super::wire::strings::cstr_at;
use super::super::{Page, ProtocolError};
use super::consts::{FLOW_TYPE_MULTICAST, FLOW_TYPE_UNICAST, LEGACY_FLOW_FIXED, OPCODE_TX_FLOWS_2809};
use super::endpoint::endpoint;
use super::legacy_page::legacy_record_offsets;
use super::requests::legacy_flow_ids;
use super::segments::Segments;
use crate::model::{Direction, Flow};

/// Parse TX flows — legacy (0x2729/0x2801 · 0x2200) or modern
/// (0x2809/0x280F · 0x2600), whichever the reply is.
pub fn parse_tx_flows(bytes: &[u8]) -> Result<Page<Flow>, ProtocolError> {
    let env = envelope(bytes)?;
    if is_modern(env.protocol_id) && env.opcode == OPCODE_TX_FLOWS_2809 {
        return parse_tx_flows_2809(bytes);
    }
    let env = expect(bytes, &legacy_flow_ids())?;
    let more = env.result_code == super::super::RESULT_MORE_PAGES;
    let body = env.body;
    let offsets = legacy_record_offsets(body, true)?;
    let mut flows: Vec<Flow> = Vec::with_capacity(offsets.len());
    for (i, at) in offsets.iter().copied().enumerate() {
        let end = offsets.get(i + 1).copied().unwrap_or(body.len());
        let flow = legacy_tx_record(body, at, end)?;
        if !(1..=32).contains(&flow.id) || flows.iter().any(|f| f.id == flow.id) {
            return Err(malformed("tx flow id out of range or repeated"));
        }
        flows.push(flow);
    }
    Ok(Page { items: flows, more })
}

/// Legacy TX record: id, type, rate u32, encoding u32, endpoint-pointer
/// count, channel count, endpoint pointers, channel list (0 = empty slot).
fn legacy_tx_record(body: &[u8], at: usize, end: usize) -> Result<Flow, ProtocolError> {
    if at + LEGACY_FLOW_FIXED > end {
        return Err(malformed("tx flow record shorter than its fixed part"));
    }
    let f16 = |o: usize| read_u16(body, at + o).unwrap_or(0); // in bounds: checked above
    let id = f16(0);
    let kind = f16(2);
    let rate = read_u32(body, at + 4).unwrap_or(0);
    let encoding = read_u32(body, at + 8).unwrap_or(0);
    let pointer_words = usize::from(f16(12));
    let count = usize::from(f16(14));
    if count == 0 {
        return Err(malformed("tx flow with no channels"));
    }
    let channels_at = at + LEGACY_FLOW_FIXED + 2 * pointer_words;
    let channels_end = channels_at + 2 * count;
    if channels_end > end {
        return Err(malformed("tx flow channel list overruns its record"));
    }
    let multicast = match kind {
        FLOW_TYPE_MULTICAST => true,
        FLOW_TYPE_UNICAST => false,
        _ => return Err(malformed("unknown legacy flow type")),
    };
    let mut channels = Vec::new();
    if multicast {
        for i in 0..count {
            let c = read_u16(body, channels_at + 2 * i).unwrap_or(0);
            if c != 0 && channels.contains(&c) {
                return Err(malformed("tx flow names a channel twice"));
            }
            channels.push(c);
        }
    }
    // The endpoint pointers name `08 02 port ip` descriptors (captured:
    // 239.255.69.103:4321); advisory, so a bad one is simply not an address.
    let (address, port) = (0..pointer_words)
        .filter_map(|i| {
            let p = usize::from(read_u16(body, at + LEGACY_FLOW_FIXED + 2 * i)?).checked_sub(HEADER_SIZE)?;
            (p >= at && p + 8 <= end).then(|| endpoint(body, p)).flatten()
        })
        .next()
        .map_or((None, None), |(a, p)| (a, Some(p)));
    Ok(Flow {
        id,
        direction: Direction::Tx,
        multicast,
        address,
        port,
        channels,
        sample_rate: (rate != 0).then_some(rate),
        encoding: u8::try_from(encoding).ok().filter(|e| *e != 0),
        latency_us: None,
        peer: None,
    })
}

/// Modern TX flow status (0x2600): capacity + count, pointer table at 18,
/// then SEGMENTED records — each segment starts `[words to next, words to
/// end]`, a zero second byte ends the record.
fn parse_tx_flows_2809(bytes: &[u8]) -> Result<Page<Flow>, ProtocolError> {
    let env = expect(bytes, &[(super::super::PROTOCOL_ARC_2809, OPCODE_TX_FLOWS_2809), (super::super::PROTOCOL_ARC_280F, OPCODE_TX_FLOWS_2809)])?;
    let more = env.result_code == super::super::RESULT_MORE_PAGES;
    if env.body.len() < 12 {
        return Err(ProtocolError::Truncated { needed: HEADER_SIZE + 12, got: bytes.len() });
    }
    let (max, count) = modern_counts(bytes)?;
    if !(1..=32).contains(&max) || count > max {
        return Err(malformed("flow status count exceeds its capacity"));
    }
    let pointers = pointer_table(bytes, 18, count)?;
    let mut flows: Vec<Flow> = Vec::with_capacity(pointers.len());
    let mut ranges = Vec::with_capacity(pointers.len());
    for ptr in pointers {
        let at = usize::from(ptr);
        let geometry = Segments::walk(bytes, at)?;
        let flow = modern_tx_record(bytes, at, &geometry)?;
        if flow.id > u16::from(max) || flows.iter().any(|f| f.id == flow.id) {
            return Err(malformed("tx flow id out of range or repeated"));
        }
        ranges.push((at, geometry.end));
        flows.push(flow);
    }
    no_overlap(ranges)?;
    Ok(Page { items: flows, more })
}

fn modern_tx_record(b: &[u8], at: usize, g: &Segments) -> Result<Flow, ProtocolError> {
    let field = |seg: usize, off: usize| g.u16(b, seg, off).ok_or_else(|| malformed("flow segment too short"));
    let id = field(0, 2)?;
    let media = field(0, 6)?;
    if id == 0 || media == 0 || field(0, 8)? == 0 {
        return Err(malformed("flow record has no identity"));
    }
    let kind = field(0, 14)?;
    let name_ptr = field(0, 20)?;
    cstr_at(b, name_ptr, 0)?; // the flow's name must be readable, as upstream demands
    let format_at = usize::from(field(0, 22)?);
    let format_size = match media {
        MEDIA_TYPE_AUDIO => 8,
        MEDIA_TYPE_VIDEO => 16,
        _ => return Err(malformed("unknown flow media type")),
    };
    if format_at + format_size > at || format_at + format_size > b.len() {
        return Err(malformed("flow format pointer out of range"));
    }
    let (sample_rate, encoding) = if media == MEDIA_TYPE_AUDIO {
        let rate = read_u32(b, format_at).unwrap_or(0);
        let enc = read_u32(b, format_at + 4).unwrap_or(0);
        if rate == 0 || enc == 0 {
            return Err(malformed("audio flow without a format"));
        }
        (Some(rate), u8::try_from(enc).ok())
    } else {
        (None, None)
    };
    let peer_ptr = field(1, 4)?;
    let peer = if peer_ptr == 0 { None } else { Some(cstr_at(b, peer_ptr, 0)?) };
    let endpoint_at = usize::from(field(2, 4)?);
    if endpoint_at + 8 > b.len() {
        return Err(malformed("flow endpoint pointer out of range"));
    }
    let (address, port) = endpoint(b, endpoint_at).map_or((None, None), |(a, p)| (a, Some(p)));
    let channels = if media == MEDIA_TYPE_AUDIO { g.slots(b)? } else { Vec::new() };
    Ok(Flow {
        id,
        direction: Direction::Tx,
        multicast: kind == FLOW_TYPE_MULTICAST || address.is_some_and(|a| a.is_multicast()),
        address,
        port,
        channels,
        sample_rate,
        encoding,
        latency_us: None,
        peer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::consts::OPCODE_TX_FLOWS;
    use crate::protocol::wire::envelope::encode_reply;
    use crate::protocol::wire::test_support::hex;
    use crate::protocol::{PROTOCOL_ARC_2729, PROTOCOL_ARC_2801, PROTOCOL_ARC_2809};

    /// Upstream's synthetic legacy TX page (unicast #1, multicast #17 → 1,2).
    fn tx_flow_page() -> Vec<u8> {
        let mut body = vec![0x10, 0x02];
        body.extend_from_slice(&44u16.to_be_bytes());
        body.extend_from_slice(&112u16.to_be_bytes());
        body.extend(std::iter::repeat_n(0, 28));
        let mut uni = vec![0u8; 68];
        uni[0..2].copy_from_slice(&1u16.to_be_bytes());
        uni[2..4].copy_from_slice(&FLOW_TYPE_UNICAST.to_be_bytes());
        uni[4..8].copy_from_slice(&48_000u32.to_be_bytes());
        uni[8..12].copy_from_slice(&24u32.to_be_bytes());
        uni[12..14].copy_from_slice(&1u16.to_be_bytes());
        uni[14..16].copy_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&uni);
        let mut multi = vec![0u8; 64];
        multi[0..2].copy_from_slice(&17u16.to_be_bytes());
        multi[2..4].copy_from_slice(&FLOW_TYPE_MULTICAST.to_be_bytes());
        multi[4..8].copy_from_slice(&48_000u32.to_be_bytes());
        multi[8..12].copy_from_slice(&24u32.to_be_bytes());
        multi[12..14].copy_from_slice(&2u16.to_be_bytes());
        multi[14..16].copy_from_slice(&2u16.to_be_bytes());
        multi[20..22].copy_from_slice(&1u16.to_be_bytes());
        multi[22..24].copy_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&multi);
        encode_reply(PROTOCOL_ARC_2729, 0, OPCODE_TX_FLOWS, 1, &body)
    }

    #[test]
    fn legacy_tx_flows_upstream_vectors() {
        let page = parse_tx_flows(&tx_flow_page()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(!page.items[0].multicast && page.items[0].channels.is_empty());
        let m = &page.items[1];
        assert_eq!((m.id, m.multicast, m.sample_rate, m.encoding), (17, true, Some(48_000), Some(24)));
        assert_eq!(m.channels, vec![1, 2]);
        // 2801 + more-pages is fine; a 2809/0x2600 stamp is the modern parser's.
        let mut b = tx_flow_page();
        b[0..2].copy_from_slice(&PROTOCOL_ARC_2801.to_be_bytes());
        b[8..10].copy_from_slice(&0x8112u16.to_be_bytes());
        let p = parse_tx_flows(&b).unwrap();
        assert!(p.more && p.items.len() == 2);
        b[0..2].copy_from_slice(&PROTOCOL_ARC_2809.to_be_bytes());
        b[6..8].copy_from_slice(&OPCODE_TX_FLOWS_2809.to_be_bytes());
        assert!(parse_tx_flows(&b).is_err());
        let mut rejected = tx_flow_page();
        rejected[8..10].copy_from_slice(&0x0022u16.to_be_bytes());
        assert_eq!(parse_tx_flows(&rejected), Err(ProtocolError::Rejected { code: 0x22 }));
    }

    #[test]
    fn legacy_tx_flow_zero_placeholders_and_endpoint() {
        let b = hex("2729006f286c220000011001002c000000000000000000000000000000000000000000000000000000000000002000020002ee0000000018000100080050001000000000000000000000000000000058080210e1efff45670a000001000000000010006c000f424000000000333200");
        let f = &parse_tx_flows(&b).unwrap().items[0];
        assert_eq!(f.id, 32);
        assert_eq!(f.sample_rate, Some(192_000));
        assert_eq!(f.channels, vec![16, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(f.address, Some("239.255.69.103".parse().unwrap()));
        assert_eq!(f.port, Some(0x10e1));
        let mut dup = b.clone();
        dup[64..66].copy_from_slice(&16u16.to_be_bytes());
        assert!(parse_tx_flows(&dup).is_err());
        for len in 0..b.len() {
            assert!(parse_tx_flows(&b[..len]).is_err());
        }
    }

    const TX_2809_UNICAST: &str = "2809008329422600000100000000000002010020000031000000bb80000000181427000100000003000100000000001100000000001600180000000000000000000000000000000008130000007800810001000000000000040b0101007000000507000200010002000002000010000008023805c0a8016c6c782d64616e7465003300";

    #[test]
    fn modern_tx_flow_status_captures() {
        let zero = parse_tx_flows(&hex("28090016294126000001000000000000020000000000")).unwrap();
        assert!(zero.items.is_empty());

        let u = &parse_tx_flows(&hex(TX_2809_UNICAST)).unwrap().items[0];
        assert_eq!((u.id, u.multicast), (1, false));
        assert_eq!(u.sample_rate, Some(48_000));
        assert_eq!(u.encoding, Some(24));
        assert_eq!(u.channels, vec![1, 2]);
        assert_eq!(u.address, Some("192.168.1.108".parse().unwrap()));
        assert_eq!(u.port, Some(0x3805));
        assert_eq!(u.peer.as_deref(), Some("lx-dante"));

        let m = &parse_tx_flows(&hex("2809007802a02600000100000000000002010020000232000000bb8000000018142700020000000300020000000000020000000000160018000f424000000000000000000000000008130000000000000001000000000000040b01010070000005070002000100020000020000100000080210e1efffff38")).unwrap().items[0];
        assert_eq!((m.id, m.multicast), (2, true));
        assert_eq!(m.address, Some("239.255.255.56".parse().unwrap()));
        assert_eq!(m.port, Some(4321));
        assert_eq!(m.peer, None);
        assert_eq!(m.channels, vec![1, 2]);
    }

    #[test]
    fn modern_tx_flow_status_rejects_malformed() {
        let good = hex(TX_2809_UNICAST);
        for len in 0..good.len() {
            assert!(parse_tx_flows(&good[..len]).is_err(), "{len}");
        }
        let mutate = |at: usize, v: u16| {
            let mut b = good.clone();
            b[at..at + 2].copy_from_slice(&v.to_be_bytes());
            parse_tx_flows(&b)
        };
        assert!(mutate(18, 18).is_err(), "record pointer into the table");
        assert!(mutate(34, 3).is_err(), "flow id beyond capacity");
        assert!(mutate(52, 0).is_err(), "no flow name");
        assert!(mutate(92, u16::MAX).is_err(), "endpoint out of range");
        let unknown_type = mutate(46, 0x9999).unwrap();
        assert!(!unknown_type.items[0].multicast);
        for at in 10..good.len() {
            let mut b = good.clone();
            b[at] ^= 0xff;
            let _ = parse_tx_flows(&b);
        }
    }
}
