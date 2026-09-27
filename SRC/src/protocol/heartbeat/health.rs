// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Receive-flow health: the 0x8003 latency and 0x8004 late-packet vectors
//! folded into one [`FlowHealth`] per flow index. Trusted only whole — one
//! malformed vector record and the heartbeat carries no health at all.

use super::FlowHealth;
use std::collections::BTreeMap;

/// Flows seen so far, by index, and whether every vector record was valid.
pub(super) struct FlowTable {
    flows: BTreeMap<u16, FlowHealth>,
    whole: bool,
}

impl FlowTable {
    pub(super) fn new() -> Self {
        Self { flows: BTreeMap::new(), whole: true }
    }

    fn flow(&mut self, idx: u16) -> &mut FlowHealth {
        self.flows.entry(idx).or_insert_with(|| FlowHealth { flow_index: idx, ..Default::default() })
    }

    /// A decoded 0x8003 record, or `None` when it was malformed.
    pub(super) fn latency(&mut self, decoded: Option<(u32, Vec<(u16, u32)>)>) {
        let Some((rate, entries)) = decoded else {
            self.whole = false;
            return;
        };
        for (idx, samples) in entries {
            let f = self.flow(idx);
            f.latency_samples = Some(samples);
            f.sample_rate = Some(rate);
            f.latency_ns = Some(((u64::from(samples) * 1_000_000_000) + u64::from(rate) / 2) / u64::from(rate));
        }
    }

    /// A decoded 0x8004 record, or `None` when it was malformed.
    pub(super) fn late_packets(&mut self, decoded: Option<Vec<(u16, u32)>>) {
        let Some(entries) = decoded else {
            self.whole = false;
            return;
        };
        for (idx, n) in entries {
            self.flow(idx).late_packets = Some(n);
        }
    }

    /// Sorted by flow index — or nothing, unless every vector was valid and
    /// the device has a real identity (the reference refuses partial vectors
    /// and anonymous health).
    pub(super) fn finish(self, identified: bool) -> Vec<FlowHealth> {
        if self.whole && identified { self.flows.into_values().collect() } else { Vec::new() }
    }
}
