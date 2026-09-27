// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The legacy 0x2729 flow pages: 0x2200 (TX) and 0x3200 (RX), 16-slot windows.

use super::DeviceState;
use crate::sim::opcodes::*;
use crate::sim::wire::*;
use std::collections::BTreeMap;

impl DeviceState {
    /// Legacy flow page: capacity 16, count, 16 absolute record pointers
    /// (slot `id - start`, 0 = empty), then the records — the captured page
    /// shape. `fix` turns a record's relative pointers absolute once its
    /// place (`at`, datagram offset) is known.
    fn legacy_flow_page(start: u16, records: Vec<(u16, Vec<u8>)>, fix: impl Fn(&mut Vec<u8>, usize)) -> Vec<u8> {
        let cap = usize::from(LEGACY_FLOW_WINDOW);
        let mut b = vec![cap as u8, records.len() as u8];
        let mut at = HEADER + 2 + 2 * cap;
        let mut table = vec![0u16; cap];
        let mut data = Vec::new();
        for (id, mut r) in records {
            fix(&mut r, at);
            table[usize::from(id - start)] = at as u16;
            at += r.len();
            data.extend(r);
        }
        for p in table {
            put16(&mut b, p);
        }
        b.extend(data);
        b
    }

    /// The flows in the legacy window from `start`, and whether any lie past it.
    fn window_of<T>(flows: &BTreeMap<u16, T>, start: u16) -> (Vec<&T>, bool) {
        let end = start.saturating_add(LEGACY_FLOW_WINDOW);
        let inside = flows.range(start..end).map(|(_, f)| f).collect();
        (inside, flows.range(end..).next().is_some())
    }

    /// 0x2200 page (upstream legacy TX layout): id, type (0x0002 multicast /
    /// 0x0011 unicast), rate, encoding, one endpoint pointer, channel count,
    /// the pointer, the channels, then the `08 02 port ip` it points at.
    pub(super) fn legacy_tx_flow_page(&self, start: u16) -> (Vec<u8>, bool) {
        let (flows, more) = Self::window_of(&self.tx_flows, start);
        let records = flows
            .iter()
            .map(|f| {
                let channels = if f.channels.is_empty() { vec![0] } else { f.channels.clone() };
                let mut r = Vec::new();
                put16(&mut r, f.id);
                put16(&mut r, if f.multicast { 0x0002 } else { 0x0011 });
                put32(&mut r, self.sample_rate);
                put32(&mut r, u32::from(self.encoding));
                put16(&mut r, 1);
                put16(&mut r, channels.len() as u16);
                put16(&mut r, 0); // endpoint pointer, made absolute below
                for c in &channels {
                    put16(&mut r, *c);
                }
                r.extend(endpoint8(f.address, f.port));
                (f.id, r)
            })
            .collect();
        let body = Self::legacy_flow_page(start, records, |r, at| {
            let endpoint = at + r.len() - 8;
            set16(r, 16, endpoint as u16);
        });
        (body, more)
    }

    /// 0x3200 page (the captured shipping-controller layout): id, flags 1,
    /// rate, encoding, 1 endpoint, n slots, bitmap words, then pointers to
    /// endpoint, slot bitmaps and a 16-byte status — laid out bitmaps first,
    /// then endpoint, then status, as captured. Status carries the latency.
    pub(super) fn legacy_rx_flow_page(&self, start: u16) -> (Vec<u8>, bool) {
        let (flows, more) = Self::window_of(&self.rx_flows, start);
        let records = flows
            .iter()
            .map(|f| {
                let top = f.slots.iter().flat_map(|(_, fed)| fed.iter().copied()).max().unwrap_or(1);
                let words = usize::from(top).div_ceil(16).max(8);
                let n = f.slots.len().max(1);
                let mut r = Vec::new();
                put16(&mut r, f.id);
                put16(&mut r, 0x0001);
                put32(&mut r, self.sample_rate);
                put32(&mut r, u32::from(self.encoding));
                put16(&mut r, 1);
                put16(&mut r, n as u16);
                put16(&mut r, words as u16);
                let table = r.len();
                r.resize(table + 2 * (n + 2), 0);
                let mut targets = Vec::new();
                for s in 0..n {
                    let mut bitmap = vec![0u16; words];
                    for c in f.slots.get(s).map(|(_, fed)| fed.as_slice()).unwrap_or(&[]) {
                        let i = usize::from(c.saturating_sub(1));
                        bitmap[i / 16] |= 1 << (i % 16);
                    }
                    targets.push(r.len());
                    for w in bitmap {
                        put16(&mut r, w);
                    }
                }
                let endpoint = r.len();
                r.extend(endpoint8(f.address, f.port));
                let status = r.len();
                for v in [0x0009u16, 1, 0x0800, 0] {
                    put16(&mut r, v);
                }
                put32(&mut r, self.latency_ns);
                put32(&mut r, 0);
                // Table order: endpoints, slots, status (record-relative here).
                let order = std::iter::once(endpoint).chain(targets).chain(std::iter::once(status));
                for (i, t) in order.enumerate() {
                    set16(&mut r, table + 2 * i, t as u16);
                }
                (f.id, r)
            })
            .collect();
        let body = Self::legacy_flow_page(start, records, |r, at| {
            let n = usize::from(rd16(r, 14).unwrap_or(0));
            for i in 0..n + 2 {
                let rel = rd16(r, 18 + 2 * i).unwrap_or(0);
                set16(r, 18 + 2 * i, (at + usize::from(rel)) as u16);
            }
        });
        (body, more)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::test_support::*;
    use crate::protocol::flows;
    use crate::protocol::{PROTOCOL_ARC_2809, RESULT_FRONTEND_UNAVAILABLE};
    // ── Flows ──────────────────────────────────────────────────────────────
    // The sim's flow pages are checked with the PROTOCOL parsers (which are
    // pinned to upstream's captured bytes) — the two were written apart.

    #[test]
    fn legacy_flow_pages_carry_the_routes_on_both_ends() {
        let (mut desk, mut stage) = routed_pair(false);
        let rx = flows::parse_rx_flows(&ask(&mut desk, flows::request_rx_flows(1, 0))).unwrap();
        assert!(!rx.more);
        assert_eq!(rx.items.len(), 1, "one flow per transmitter; the self-route has none");
        let f = &rx.items[0];
        assert_eq!((f.id, f.multicast, f.port), (1, false, Some(0x3801)));
        assert_eq!(f.address, Some("127.0.0.20".parse().unwrap()));
        assert_eq!(f.channels, vec![1, 3, 2], "slot 1 (Kick) feeds rx 1 and 3, slot 2 (Snare) rx 2");
        assert_eq!((f.sample_rate, f.encoding, f.latency_us), (Some(48_000), Some(24), Some(1000)));

        let tx = flows::parse_tx_flows(&ask(&mut stage, flows::request_tx_flows(2, 0))).unwrap();
        let t = &tx.items[0];
        assert_eq!((t.id, t.multicast, t.address, t.port), (1, false, f.address, f.port), "same destination on both ends");
        assert!(t.channels.is_empty(), "legacy unicast TX records' channels are not decoded upstream");
        assert_eq!(stage.tx_flows[&1].channels, vec![1, 2]);
        // A modern query to a legacy device is refused, not answered empty.
        let r = ask(&mut stage, flows::request_tx_flows_2809(PROTOCOL_ARC_2809, 3).unwrap());
        assert_eq!(rd16(&r, 8), Some(RESULT_FRONTEND_UNAVAILABLE));
        // Past the window: empty.
        assert!(flows::parse_tx_flows(&ask(&mut stage, flows::request_tx_flows(4, 1))).unwrap().items.is_empty());
    }
}
