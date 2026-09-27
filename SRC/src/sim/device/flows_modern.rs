// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The modern flow status bodies: 0x2600 (TX) and 0x3600 (RX) under 0x2809
//! (2.8.9) and 0x280F (2.8.15).

use super::DeviceState;
use crate::sim::opcodes::*;
use crate::sim::wire::*;
use super::{SimRxFlow, SimTxFlow};
use crate::protocol::PROTOCOL_ARC_280F;

impl DeviceState {
    /// Each flow's name (its id, as the captures name them) and format
    /// (rate, encoding) — laid out BEFORE the records, as captured. Returns
    /// the bytes and each flow's (name, format) pointers.
    fn modern_flow_names(&self, ids: &[u16], at: usize) -> (Vec<u8>, Vec<(u16, u16)>) {
        let mut pre = Vec::new();
        let mut ptrs = Vec::new();
        for id in ids {
            let name = at + pre.len();
            pre.extend(z(&id.to_string()));
            if pre.len() % 2 == 1 {
                pre.push(0);
            }
            let format = at + pre.len();
            put32(&mut pre, self.sample_rate);
            put32(&mut pre, u32::from(self.encoding));
            ptrs.push((name as u16, format as u16));
        }
        (pre, ptrs)
    }

    /// 0x2600 body — the captured 2.8.9 TX flow status layout: 6 reserved,
    /// capacity 32, count, record pointers at 18; names/formats; then each
    /// record as five segments `[words to next, words to record end]` —
    /// identity (id, media 3, type, name/format pointers), peer (receiver
    /// name pointer), endpoint pointer, the channel slots `count ids… 0`,
    /// terminator — and the endpoints and receiver names after the records.
    /// One page: all upstream verified.
    pub(super) fn modern_tx_flow_body(&self) -> Vec<u8> {
        let flows: Vec<&SimTxFlow> = self.tx_flows.values().collect();
        let ids: Vec<u16> = flows.iter().map(|f| f.id).collect();
        let (pre, names) = self.modern_flow_names(&ids, HEADER + 8 + 2 * flows.len());
        let record_len = |f: &SimTxFlow| 40 + 16 + 8 + (6 + 2 * f.channels.len()) + 4;
        let records_at = HEADER + 8 + 2 * flows.len() + pre.len();
        let post_at = records_at + flows.iter().map(|f| record_len(f)).sum::<usize>();
        let mut post = Vec::new();
        let mut far = Vec::new();
        for f in &flows {
            let endpoint = post_at + post.len();
            post.extend(endpoint8(f.address, f.port));
            let peer = match (&f.receiver, f.multicast) {
                (Some(r), false) => {
                    let at = post_at + post.len();
                    post.extend(z(r));
                    if post.len() % 2 == 1 {
                        post.push(0);
                    }
                    at
                }
                _ => 0,
            };
            far.push((endpoint as u16, peer as u16));
        }
        let mut b = vec![0u8; 6];
        b.push(MAX_FLOWS as u8);
        b.push(flows.len() as u8);
        let mut at = records_at;
        for f in &flows {
            put16(&mut b, at as u16);
            at += record_len(f);
        }
        b.extend(pre);
        for (i, f) in flows.iter().enumerate() {
            let len = record_len(f);
            let (name, format) = names[i];
            let (endpoint, peer) = far[i];
            let words = |from: usize| ((len - from) / 2) as u8;
            // Identity.
            b.extend([20, words(0)]);
            for v in [f.id, 0, 3, 1, 0, 0, if f.multicast { 0x0002 } else { 0x0011 }, 0, 0, name, format] {
                put16(&mut b, v);
            }
            b.extend([0u8; 16]);
            // Peer.
            b.extend([8, words(40)]);
            for v in [0, peer, if f.multicast { 0 } else { 0x0081 }, 1, 0, 0, 0] {
                put16(&mut b, v);
            }
            // Endpoint.
            b.extend([4, words(56)]);
            for v in [0x0101, endpoint, 0] {
                put16(&mut b, v);
            }
            // Slots: [w, w+2] count ids… 0.
            let w = 3 + f.channels.len() as u8;
            b.extend([w, w + 2]);
            put16(&mut b, f.channels.len() as u16);
            for c in &f.channels {
                put16(&mut b, *c);
            }
            put16(&mut b, 0);
            // End.
            b.extend([2, 0, 0, 0]);
        }
        b.extend(post);
        if flows.is_empty() {
            b.extend([0u8; 4]); // the captured empty status is 12 bytes of body
        }
        b
    }

    /// 0x3600 page from flow `start` — the captured fixed records: 84 bytes
    /// of kind 0x1422 on 0x2809 (92 / 0x1626 on 0x280F), name and format
    /// before the records, latency (ns) at +24, the endpoint inline, and the
    /// undecoded "receiver mapping" copied from the capture. Like the real
    /// thing it names no channels.
    pub(super) fn modern_rx_flow_page(&self, pid: u16, start: u16) -> (Vec<u8>, bool) {
        let (size, kind, mapping_off, endpoint_off) =
            if pid == PROTOCOL_ARC_280F { (92, 0x1626u16, 58, 76) } else { (84, 0x1422u16, 54, 68) };
        let all: Vec<&SimRxFlow> = self.rx_flows.range(start..).map(|(_, f)| f).collect();
        let more = all.len() > MODERN_RX_FLOWS_PER_PAGE;
        let flows = &all[..all.len().min(MODERN_RX_FLOWS_PER_PAGE)];
        let ids: Vec<u16> = flows.iter().map(|f| f.id).collect();
        let (pre, names) = self.modern_flow_names(&ids, HEADER + 8 + 2 * flows.len());
        let records_at = HEADER + 8 + 2 * flows.len() + pre.len();
        let mut b = vec![0u8; 6];
        b.push(MAX_FLOWS as u8);
        b.push(flows.len() as u8);
        for i in 0..flows.len() {
            put16(&mut b, (records_at + i * size) as u16);
        }
        b.extend(pre);
        for (i, f) in flows.iter().enumerate() {
            let at = records_at + i * size;
            let (name, format) = names[i];
            let mapping = size - 8;
            let mut r = vec![0u8; size];
            for (off, v) in [
                (0, kind),
                (2, f.id),
                (6, 3),
                (8, 1),
                (14, 0x0001),
                (20, name),
                (22, format),
                (40, 0x0a0e),
                (mapping_off - 2, 0x0001),
                (mapping_off, (at + mapping) as u16),
                (endpoint_off - 8, 0x0400),
                (endpoint_off - 6, 0x0101),
                (endpoint_off - 4, (at + endpoint_off) as u16),
            ] {
                set16(&mut r, off, v);
            }
            r[24..28].copy_from_slice(&self.latency_ns.to_be_bytes());
            r[endpoint_off..endpoint_off + 8].copy_from_slice(&endpoint8(f.address, f.port));
            r[mapping..].copy_from_slice(&[0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x01, 0x00]);
            b.extend(r);
        }
        (b, more)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::test_support::*;
    use crate::protocol::flows::{self, FlowGeneration};
    use crate::protocol::{PROTOCOL_ARC_2809, RESULT_FRONTEND_UNAVAILABLE};
    use crate::sim::VirtualDeviceConfig;
    #[test]
    fn modern_flow_pages_carry_the_routes_and_refuse_legacy() {
        let (mut desk, mut stage) = routed_pair(true);
        let count = ask(&mut stage, crate::protocol::arc::request_channel_count(1));
        assert!(crate::protocol::arc::parse_channel_count_detail(&count).unwrap().modern_flow_authoring);
        let g = FlowGeneration::Modern(PROTOCOL_ARC_2809);
        let tx = flows::parse_tx_flows(&ask(&mut stage, flows::request_tx_flows_in(g, 1, 1).unwrap().unwrap())).unwrap();
        let t = &tx.items[0];
        assert_eq!((t.id, t.multicast, t.peer.as_deref()), (1, false, Some("Desk")));
        assert_eq!(t.channels, vec![1, 2], "Kick, Snare in slot order");
        assert_eq!((t.address, t.port), (Some("127.0.0.20".parse().unwrap()), Some(0x3801)));

        let rx = flows::parse_rx_flows(&ask(&mut desk, flows::request_rx_flows_in(g, 2, 1).unwrap())).unwrap();
        let f = &rx.items[0];
        assert_eq!((f.id, f.address, f.port, f.latency_us), (1, t.address, t.port, Some(1000)));
        assert!(f.channels.is_empty(), "the modern receiver mapping is undecoded");
        let r = ask(&mut desk, flows::request_rx_flows(3, 0));
        assert_eq!(rd16(&r, 8), Some(RESULT_FRONTEND_UNAVAILABLE));
        // The 0x280F records (92 bytes) parse too.
        desk.modern_flows = Some(PROTOCOL_ARC_280F);
        let g = FlowGeneration::Modern(PROTOCOL_ARC_280F);
        let rx = flows::parse_rx_flows(&ask(&mut desk, flows::request_rx_flows_in(g, 4, 1).unwrap())).unwrap();
        assert_eq!(rx.items[0].port, Some(0x3801));
    }

    #[test]
    fn modern_rx_flows_page_past_sixteen() {
        let mut config = VirtualDeviceConfig::new("Big", 0, 20).modern_flows();
        for n in 1..=20u16 {
            config = config.with_subscription(n, "01", &format!("Tx{n}"));
        }
        let mut s = DeviceState::new(&config);
        let g = FlowGeneration::Modern(PROTOCOL_ARC_2809);
        let p1 = flows::parse_rx_flows(&ask(&mut s, flows::request_rx_flows_in(g, 1, 1).unwrap())).unwrap();
        assert!(p1.more);
        assert_eq!(p1.items.len(), 16);
        let p2 = flows::parse_rx_flows(&ask(&mut s, flows::request_rx_flows_in(g, 2, 17).unwrap())).unwrap();
        assert!(!p2.more);
        assert_eq!(p2.items.iter().map(|f| f.id).collect::<Vec<_>>(), vec![17, 18, 19, 20]);
    }
}
