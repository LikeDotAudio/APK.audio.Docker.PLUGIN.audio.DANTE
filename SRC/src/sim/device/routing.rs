// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Subscribe/unsubscribe writes, and the RX-flow ↔ transmitter bookkeeping
//! ([`PeerOp`]) the routes they make ask for.

use super::DeviceState;
use crate::sim::opcodes::*;
use crate::sim::wire::*;
use super::{PeerOp, SimRxFlow, SimTxFlow};
use std::collections::BTreeMap;

impl DeviceState {
    /// 0x3010: [0,0,2,count] at 8, then count × (0, rx u8, tx ch ptr, tx dev
    /// ptr) at 12. Both pointers 0 clears the route.
    pub(super) fn apply_subscribe(&mut self, data: &[u8]) {
        let count = usize::from(data.get(11).copied().unwrap_or(0));
        for i in 0..count {
            let at = 12 + i * 6;
            let (Some(rx), Some(ch_ptr), Some(dev_ptr)) = (rd16(data, at), rd16(data, at + 2), rd16(data, at + 4))
            else {
                break;
            };
            if rx == 0 || usize::from(rx) > self.rx.len() {
                continue;
            }
            if ch_ptr == 0 && dev_ptr == 0 {
                self.subscriptions.remove(&rx);
                continue;
            }
            let ch = cstr(data, usize::from(ch_ptr)).unwrap_or_default();
            let mut dev = cstr(data, usize::from(dev_ptr)).unwrap_or_default();
            if dev == "." {
                dev = self.name.clone();
            }
            if !ch.is_empty() && !dev.is_empty() {
                self.subscriptions.insert(rx, (ch, dev));
            }
        }
    }

    /// 0x3014: u32 count @8, then count × u32 rx channel.
    pub(super) fn apply_unsubscribe(&mut self, data: &[u8]) {
        let count = rd32(data, 8).unwrap_or(0) as usize;
        for i in 0..count.min(512) {
            match rd32(data, 12 + i * 4) {
                Some(rx) => {
                    self.subscriptions.remove(&(rx as u16));
                }
                None => break,
            }
        }
    }

    // ── Flows ──────────────────────────────────────────────────────────────

    /// Recompute the RX flows from the routes: one unicast flow per remote
    /// transmitter, a slot per distinct TX channel (feeding every RX channel
    /// routed to it). A transmitter keeps its flow id while it stays routed.
    /// Each transmitter whose slot list changed is told ([`PeerOp`]). Routes
    /// to this device itself travel no network flow. Returns whether any RX
    /// flow changed.
    pub(super) fn rebuild_rx_flows(&mut self) -> bool {
        let mut wanted: BTreeMap<String, Vec<(String, Vec<u16>)>> = BTreeMap::new();
        for (rx, (ch, dev)) in &self.subscriptions {
            if *dev == self.name || dev == "." {
                continue;
            }
            let slots = wanted.entry(dev.clone()).or_default();
            match slots.iter_mut().find(|(name, _)| name == ch) {
                Some((_, fed)) => fed.push(*rx),
                None => slots.push((ch.clone(), vec![*rx])),
            }
        }
        let old = std::mem::take(&mut self.rx_flows);
        let kept: BTreeMap<&str, u16> =
            old.values().filter(|f| wanted.contains_key(&f.transmitter)).map(|f| (f.transmitter.as_str(), f.id)).collect();
        let mut used: Vec<u16> = kept.values().copied().collect();
        let mut next = BTreeMap::new();
        for (tx_device, slots) in wanted {
            let id = match kept.get(tx_device.as_str()) {
                Some(id) => *id,
                None => match (1..=MAX_FLOWS).find(|i| !used.contains(i)) {
                    Some(id) => id,
                    None => break, // a real device runs out of flows too
                },
            };
            used.push(id);
            let port = RX_FLOW_PORT_BASE + id;
            next.insert(id, SimRxFlow { id, transmitter: tx_device, address: self.address, port, slots });
        }
        self.rx_flows = next;
        // Tell every transmitter whose flow appeared, changed or went.
        let asks = |flows: &BTreeMap<u16, SimRxFlow>| -> BTreeMap<String, (u16, Vec<String>)> {
            flows.values().map(|f| (f.transmitter.clone(), (f.port, f.slots.iter().map(|(n, _)| n.clone()).collect()))).collect()
        };
        let (before, after) = (asks(&old), asks(&self.rx_flows));
        for (tx_device, (port, _)) in &before {
            if after.get(tx_device).is_none_or(|(p, _)| p != port) {
                self.peer_ops.push(self.unicast_op(tx_device, *port, Vec::new()));
            }
        }
        for (tx_device, (port, channels)) in &after {
            if before.get(tx_device) != Some(&(*port, channels.clone())) {
                self.peer_ops.push(self.unicast_op(tx_device, *port, channels.clone()));
            }
        }
        old != self.rx_flows
    }

    fn unicast_op(&self, tx_device: &str, port: u16, tx_channels: Vec<String>) -> PeerOp {
        PeerOp::UnicastFlow {
            tx_device: tx_device.to_string(),
            rx_device: self.name.clone(),
            address: self.address,
            port,
            tx_channels,
        }
    }

    /// Every flow request this device would make right now — what [`link`](crate::sim::link)
    /// replays so routes present at power-on get their TX flows.
    pub fn current_peer_ops(&self) -> Vec<PeerOp> {
        self.rx_flows
            .values()
            .map(|f| self.unicast_op(&f.transmitter, f.port, f.slots.iter().map(|(n, _)| n.clone()).collect()))
            .collect()
    }

    /// A receiver's request, on the transmitter's side: create, update or
    /// tear down the unicast TX flow to `address:port` (the flow's identity
    /// on both ends — it survives renames). Ignored unless it names this
    /// device. Publishes a TX flow change when anything changed.
    pub fn apply_peer_op(&mut self, op: &PeerOp) -> bool {
        let PeerOp::UnicastFlow { tx_device, rx_device, address, port, tx_channels } = op;
        if *tx_device != self.name {
            return false;
        }
        let existing = self.tx_flows.values().find(|f| !f.multicast && f.address == *address && f.port == *port).map(|f| f.id);
        let channels: Vec<u16> = tx_channels
            .iter()
            .map(|n| self.tx.iter().position(|c| c.name() == n).map(|i| i as u16 + 1).unwrap_or(0))
            .collect();
        let id = match (existing, channels.is_empty()) {
            (Some(id), true) => {
                self.tx_flows.remove(&id);
                self.publish(CONMON_TX_FLOW_CHANGE);
                return true;
            }
            (None, true) => return false,
            (Some(id), false) => id,
            (None, false) => match (1..=MAX_FLOWS).find(|i| !self.tx_flows.contains_key(i)) {
                Some(id) => id,
                None => return false,
            },
        };
        let flow = SimTxFlow { id, multicast: false, receiver: Some(rx_device.clone()), address: *address, port: *port, channels };
        let changed = self.tx_flows.insert(id, flow.clone()) != Some(flow);
        if changed {
            self.publish(CONMON_TX_FLOW_CHANGE);
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::test_support::*;
    use crate::protocol::flows;
    use crate::protocol::{PROTOCOL_ARC, PROTOCOL_ARC_2809};
    #[test]
    fn subscribe_then_read_back_then_unsubscribe() {
        let mut s = state(2, 4);
        // Upstream build_add_subscriptions([(2, "01", "Sim-B")]) layout:
        // [0,0,2,1] + (0,2,chptr,devptr) + pad to 44 + strings at 8+44 = 52.
        let mut payload = vec![0, 0, 2, 1, 0, 2, 0, 52, 0, 55];
        payload.resize(44, 0);
        payload.extend_from_slice(b"01\0Sim-B\0");
        s.handle(&req(PROTOCOL_ARC, 3, OP_SUBSCRIPTION_ADD, &payload)).unwrap();
        assert_eq!(s.subscriptions.get(&2), Some(&("01".to_string(), "Sim-B".to_string())));

        let r = s.handle(&req(PROTOCOL_ARC, 4, OP_RX_CHANNELS, &page(1))).unwrap();
        let rec = HEADER + 2 + 20; // channel 2
        assert_eq!(rd16(&r, rec), Some(2));
        assert_eq!(cstr(&r, usize::from(rd16(&r, rec + 6).unwrap())).as_deref(), Some("01"));
        assert_eq!(cstr(&r, usize::from(rd16(&r, rec + 8).unwrap())).as_deref(), Some("Sim-B"));
        assert_eq!(rd16(&r, rec + 14), Some(0x0009));

        // build_remove_subscriptions(&[2]): u32 count, u32 channel.
        s.handle(&req(PROTOCOL_ARC, 5, OP_SUBSCRIPTION_REMOVE, &[0, 0, 0, 1, 0, 0, 0, 2])).unwrap();
        assert!(s.subscriptions.is_empty());
    }

    #[test]
    fn unsubscribing_tears_the_transmitters_flow_down() {
        let (mut desk, mut stage) = routed_pair(true);
        // Unsubscribe rx 2 (Snare): the stage's flow shrinks to Kick.
        desk.handle(&req(PROTOCOL_ARC, 5, OP_SUBSCRIPTION_REMOVE, &[0, 0, 0, 1, 0, 0, 0, 2])).unwrap();
        assert!(desk.outbox.len() >= 2, "rx channel + rx flow change published");
        for op in std::mem::take(&mut desk.peer_ops) {
            assert!(stage.apply_peer_op(&op));
        }
        assert_eq!(stage.tx_flows[&1].channels, vec![1]);
        desk.handle(&req(PROTOCOL_ARC, 6, OP_SUBSCRIPTION_REMOVE, &[0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 3])).unwrap();
        assert!(desk.rx_flows.is_empty());
        for op in std::mem::take(&mut desk.peer_ops) {
            stage.apply_peer_op(&op);
        }
        assert!(stage.tx_flows.is_empty());
        let tx = flows::parse_tx_flows(&ask(&mut stage, flows::request_tx_flows_2809(PROTOCOL_ARC_2809, 7).unwrap())).unwrap();
        assert!(tx.items.is_empty());
    }
}
