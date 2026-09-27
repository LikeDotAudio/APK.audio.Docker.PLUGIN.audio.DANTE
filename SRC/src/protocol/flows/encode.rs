// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The simulator's legacy TX / RX flow page encoders — the layouts
//! `parse_tx_flows` / `parse_rx_flows` read.

use std::net::IpAddr;

use super::super::wire::envelope::{HEADER_SIZE, encode_reply};
use super::consts::{FLOW_TYPE_MULTICAST, FLOW_TYPE_UNICAST, OPCODE_RX_FLOWS, OPCODE_TX_FLOWS};
use super::endpoint::put_endpoint;
use super::legacy_page::{assemble_legacy_page, capacity_for};
use crate::model::Flow;

/// BODY (after the 10-byte header) of a legacy TX flow page (0x2200) for
/// up to 32 `flows` — the layout `parse_tx_flows` reads, with one endpoint
/// descriptor when the flow has an IPv4 address.
pub fn encode_tx_flows_body(flows: &[Flow]) -> Vec<u8> {
    let flows = &flows[..flows.len().min(32)];
    let cap = capacity_for(flows.len());
    let mut records: Vec<Vec<u8>> = Vec::new();
    for f in flows {
        let channels: Vec<u16> = if f.channels.is_empty() { vec![0] } else { f.channels.clone() };
        let v4 = match f.address {
            Some(IpAddr::V4(a)) => Some(a),
            _ => None,
        };
        let mut r = Vec::new();
        r.extend_from_slice(&f.id.to_be_bytes());
        r.extend_from_slice(&(if f.multicast { FLOW_TYPE_MULTICAST } else { FLOW_TYPE_UNICAST }).to_be_bytes());
        r.extend_from_slice(&f.sample_rate.unwrap_or(48_000).to_be_bytes());
        r.extend_from_slice(&u32::from(f.encoding.unwrap_or(24)).to_be_bytes());
        r.extend_from_slice(&u16::from(v4.is_some()).to_be_bytes());
        r.extend_from_slice(&(channels.len() as u16).to_be_bytes());
        let pointer_at = r.len();
        if v4.is_some() {
            r.extend_from_slice(&[0, 0]); // patched once the record's place is known
        }
        for c in &channels {
            r.extend_from_slice(&c.to_be_bytes());
        }
        if let Some(a) = v4 {
            let descriptor = r.len();
            put_endpoint(&mut r, Some(a), f.port.unwrap_or(0));
            r[pointer_at..pointer_at + 2].copy_from_slice(&(descriptor as u16).to_be_bytes()); // relative for now
        }
        records.push(r);
    }
    assemble_legacy_page(cap, records, |r, at, has_v4| {
        if has_v4 {
            let rel = usize::from(u16::from_be_bytes([r[16], r[17]]));
            r[16..18].copy_from_slice(&((HEADER_SIZE + at + rel) as u16).to_be_bytes());
        }
    }, flows.iter().map(|f| matches!(f.address, Some(IpAddr::V4(_)))).collect())
}

/// BODY of a legacy RX flow page (0x3200): one endpoint per flow, one slot
/// per entry of `channels` (0 = unmapped slot), subscription status DYNAMIC
/// (unicast) or STATIC (multicast), latency from `latency_us` (default 1 ms).
pub fn encode_rx_flows_body(flows: &[Flow]) -> Vec<u8> {
    let flows = &flows[..flows.len().min(32)];
    let cap = capacity_for(flows.len());
    let mut records = Vec::new();
    for f in flows {
        let slots: Vec<u16> = if f.channels.is_empty() { vec![0] } else { f.channels.clone() };
        let top = slots.iter().copied().max().unwrap_or(0);
        let words = usize::from(top).div_ceil(16).max(8);
        let v4 = match f.address {
            Some(IpAddr::V4(a)) => Some(a),
            _ => None,
        };
        let mut r = Vec::new();
        r.extend_from_slice(&f.id.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&f.sample_rate.unwrap_or(48_000).to_be_bytes());
        r.extend_from_slice(&u32::from(f.encoding.unwrap_or(24)).to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&(slots.len() as u16).to_be_bytes());
        r.extend_from_slice(&(words as u16).to_be_bytes());
        let table = r.len();
        r.resize(table + 2 * (slots.len() + 2), 0);
        let mut targets = Vec::new();
        targets.push(r.len());
        put_endpoint(&mut r, v4, f.port.unwrap_or(0));
        for c in &slots {
            targets.push(r.len());
            let mut bitmap = vec![0u16; words];
            if *c != 0 {
                let i = usize::from(*c - 1);
                bitmap[i / 16] |= 1 << (i % 16);
            }
            for w in bitmap {
                r.extend_from_slice(&w.to_be_bytes());
            }
        }
        targets.push(r.len());
        r.extend_from_slice(&(if f.multicast { 0x000a_u16 } else { 0x0009 }).to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&0x0800u16.to_be_bytes());
        r.extend_from_slice(&0u16.to_be_bytes());
        r.extend_from_slice(&f.latency_us.unwrap_or(1000).saturating_mul(1000).to_be_bytes());
        r.extend_from_slice(&[0, 0, 0, 0]); // transport 0, no external identity
        for (i, t) in targets.iter().enumerate() {
            r[table + 2 * i..table + 2 * i + 2].copy_from_slice(&(*t as u16).to_be_bytes()); // relative
        }
        records.push((r, table, targets.len()));
    }
    let n = records.len();
    let (records, meta): (Vec<Vec<u8>>, Vec<(usize, usize)>) = records.into_iter().map(|(r, t, k)| (r, (t, k))).unzip();
    let mut body = vec![cap as u8, n as u8];
    let mut at = 2 + 2 * cap;
    let mut table_ptrs = Vec::new();
    let mut fixed = Vec::new();
    for (mut r, (table, k)) in records.into_iter().zip(meta) {
        for i in 0..k {
            let rel = usize::from(u16::from_be_bytes([r[table + 2 * i], r[table + 2 * i + 1]]));
            r[table + 2 * i..table + 2 * i + 2].copy_from_slice(&((HEADER_SIZE + at + rel) as u16).to_be_bytes());
        }
        table_ptrs.push((HEADER_SIZE + at) as u16);
        at += r.len();
        fixed.push(r);
    }
    table_ptrs.resize(cap, 0);
    for p in table_ptrs {
        body.extend_from_slice(&p.to_be_bytes());
    }
    for r in fixed {
        body.extend_from_slice(&r);
    }
    body
}

/// Whole legacy TX flow reply (0x2729 / 0x2200).
pub fn encode_tx_flows_reply(txn: u16, flows: &[Flow], more: bool) -> Vec<u8> {
    let result = if more { super::super::RESULT_MORE_PAGES } else { super::super::RESULT_SUCCESS };
    encode_reply(super::super::PROTOCOL_ARC_2729, txn, OPCODE_TX_FLOWS, result, &encode_tx_flows_body(flows))
}

/// Whole legacy RX flow reply (0x2729 / 0x3200).
pub fn encode_rx_flows_reply(txn: u16, flows: &[Flow], more: bool) -> Vec<u8> {
    let result = if more { super::super::RESULT_MORE_PAGES } else { super::super::RESULT_SUCCESS };
    encode_reply(super::super::PROTOCOL_ARC_2729, txn, OPCODE_RX_FLOWS, result, &encode_rx_flows_body(flows))
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{parse_rx_flows, parse_tx_flows};
    use crate::model::Direction;

    #[test]
    fn encoders_and_parsers_agree() {
        let tx = vec![
            Flow {
                id: 1,
                direction: Direction::Tx,
                multicast: true,
                address: Some("239.69.1.2".parse().unwrap()),
                port: Some(4321),
                channels: vec![3, 0, 4],
                sample_rate: Some(96_000),
                encoding: Some(32),
                latency_us: None,
                peer: None,
            },
            Flow {
                id: 17,
                direction: Direction::Tx,
                multicast: true,
                address: None,
                port: None,
                channels: vec![1, 2],
                sample_rate: Some(48_000),
                encoding: Some(24),
                latency_us: None,
                peer: None,
            },
        ];
        let page = parse_tx_flows(&encode_tx_flows_reply(9, &tx, false)).unwrap();
        assert_eq!(page.items, tx);

        let rx = vec![
            Flow {
                id: 2,
                direction: Direction::Rx,
                multicast: false,
                address: Some("192.168.1.108".parse().unwrap()),
                port: Some(0x3813),
                channels: vec![21, 0, 22],
                sample_rate: Some(48_000),
                encoding: Some(24),
                latency_us: Some(2000),
                peer: None,
            },
            Flow {
                id: 5,
                direction: Direction::Rx,
                multicast: true,
                address: Some("239.255.255.56".parse().unwrap()),
                port: Some(4321),
                channels: vec![200],
                sample_rate: Some(48_000),
                encoding: Some(24),
                latency_us: Some(1000),
                peer: None,
            },
        ];
        let page = parse_rx_flows(&encode_rx_flows_reply(9, &rx, true)).unwrap();
        assert!(page.more);
        assert_eq!(page.items, rx);
        assert!(parse_rx_flows(&encode_rx_flows_reply(9, &[], false)).unwrap().items.is_empty());
        assert!(parse_tx_flows(&encode_tx_flows_reply(9, &[], false)).unwrap().items.is_empty());
    }
}
