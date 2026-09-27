// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Every device's `Flow/` leaves and the network `Flows` JSON; clearing the
//! flows that went.

use super::{BusHook, State};
use crate::bus::publication::Publication;
use crate::bus::flow_leaves::{flow_leaves, flow_summary, FLOW_SUMMARY_KEY};
use crate::bus::topics::{device_prefix, flows_topic};
use crate::flowview::{self, FlowView};
use crate::model::{Device, DeviceKey};
use std::collections::{BTreeSet, HashMap};

impl BusHook {
    /// Every device's flow leaves and the network `Flows` JSON, from the
    /// devices known now. Leaves are deduplicated like every other leaf; a
    /// flow (or slot) that is no longer there is CLEARED — a retained flow
    /// that outlives its flow would show audio that is not moving.
    pub(super) fn publish_flows(&self, st: &mut State) {
        let online: Vec<Device> = st.devices.values().filter(|d| d.online).cloned().collect();
        let views = flowview::resolve(&online);
        let mut wanted: HashMap<DeviceKey, Vec<(String, String)>> = HashMap::new();
        for v in &views {
            wanted.entry(v.device.clone()).or_default().extend(flow_leaves(v));
        }
        let names: BTreeSet<DeviceKey> = st.flow_topics.keys().chain(wanted.keys()).cloned().collect();
        let summaries: Vec<(String, String)> = online
            .iter()
            .map(|d| {
                let mine: Vec<&FlowView> = views.iter().filter(|v| v.device == d.name).collect();
                (format!("{}/{FLOW_SUMMARY_KEY}", device_prefix(&d.name)), flow_summary(&mine))
            })
            .collect();
        for (topic, line) in summaries {
            self.send_changed(st, Publication::retained(topic, line));
        }
        for name in names {
            let leaves = wanted.remove(&name).unwrap_or_default();
            let now: BTreeSet<String> = leaves.iter().map(|(t, _)| t.clone()).collect();
            for (topic, value) in leaves {
                self.send_changed(st, Publication::retained(topic, value));
            }
            let before = st.flow_topics.remove(&name).unwrap_or_default();
            for gone in before.difference(&now) {
                st.published.remove(gone);
                self.send(Publication::clear(gone.clone()));
            }
            if !now.is_empty() {
                st.flow_topics.insert(name, now);
            }
        }
        if let Ok(json) = serde_json::to_vec(&views) {
            self.send_changed(st, Publication::retained(flows_topic(), json));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::test_support::*;
    use crate::bus::topics::flow_prefix;
    use crate::hooks::{Event, Hook};
    use serde_json::Value;

    #[test]
    fn flows_publish_per_flow_and_per_slot_with_names_resolved() {
        let (h, rx) = hook();
        h.on_event(&Event::DeviceAppeared(stagebox()));
        h.on_event(&Event::DeviceAppeared(routed_desk()));
        let out = drain(&rx);
        let desk_flow = flow_prefix("Desk", "rx-4");
        assert_eq!(retained(&out, &format!("{desk_flow}/direction")).as_deref(), Some("rx"));
        assert_eq!(retained(&out, &format!("{desk_flow}/peer")).as_deref(), Some("Stagebox"));
        assert_eq!(retained(&out, &format!("{desk_flow}/latency_ms")).as_deref(), Some("1"));
        assert_eq!(retained(&out, &format!("{desk_flow}/channels")).as_deref(), Some("1,2"));
        assert_eq!(retained(&out, &format!("{desk_flow}/channel_names")).as_deref(), Some("-,-"), "desk() has no rx channel table");
        assert_eq!(retained(&out, &format!("{desk_flow}/Slot/2/source")).as_deref(), Some("Ch2@Stagebox"));
        let stage_flow = flow_prefix("Stagebox", "tx-1");
        assert_eq!(stage_flow, "APK.audio/System/Protocols/dante/Device/Stagebox/Flow/tx-1");
        assert_eq!(retained(&out, &format!("{stage_flow}/channel_names")).as_deref(), Some("Ch1,Ch2"));
        assert_eq!(retained(&out, &format!("{stage_flow}/Slot/1/name")).as_deref(), Some("Ch1"));
        assert_eq!(retained(&out, &format!("{stage_flow}/peer")).as_deref(), Some("Desk"));
        assert!(retained(&out, &format!("{stage_flow}/Slot/1/source")).is_none(), "tx slots have no source");
        assert_eq!(retained(&out, &format!("{}/flows", device_prefix("Desk"))).as_deref(), Some("1"));
        assert_eq!(retained(&out, &format!("{}/flow_summary", device_prefix("Desk"))).as_deref(), Some("rx-4←Stagebox: -,-"));
        assert_eq!(
            retained(&out, &format!("{}/flow_summary", device_prefix("Stagebox"))).as_deref(),
            Some("tx-1→Desk: Ch1,Ch2")
        );
        let all: Vec<FlowView> = serde_json::from_str(&retained(&out, &flows_topic()).unwrap()).unwrap();
        assert_eq!(all.len(), 2);
        let json: Value = serde_json::from_str(&retained(&out, &flows_topic()).unwrap()).unwrap();
        assert_eq!(json[0]["device"], "Desk");
        assert_eq!(json[0]["slots"][0]["source"], "Ch1@Stagebox");

        // Unchanged: nothing retained goes out again.
        h.on_event(&Event::DeviceUpdated(routed_desk()));
        assert!(drain(&rx).iter().all(|p| !p.retain));
    }

    #[test]
    fn a_flow_that_goes_is_cleared_and_so_are_a_leavers() {
        let (h, rx) = hook();
        h.on_event(&Event::DeviceAppeared(stagebox()));
        h.on_event(&Event::DeviceAppeared(routed_desk()));
        drain(&rx);
        let mut desk = routed_desk();
        desk.flows.clear();
        h.on_event(&Event::DeviceUpdated(desk.clone()));
        let out = drain(&rx);
        let desk_flow = flow_prefix("Desk", "rx-4");
        let cleared: Vec<&Publication> = out.iter().filter(|p| p.topic.starts_with(&desk_flow)).collect();
        assert!(!cleared.is_empty() && cleared.iter().all(|p| p.retain && p.payload.is_empty()), "{cleared:?}");
        assert!(cleared.iter().any(|p| p.topic.ends_with("/Slot/2/source")));
        assert_eq!(retained(&out, &format!("{}/flows", device_prefix("Desk"))).as_deref(), Some("0"));
        let json: Value = serde_json::from_str(&retained(&out, &flows_topic()).unwrap()).unwrap();
        assert_eq!(json.as_array().map(Vec::len), Some(1));

        // The flow comes back: republished, not deduplicated against the cleared state.
        h.on_event(&Event::DeviceUpdated(routed_desk()));
        assert!(retained(&drain(&rx), &format!("{desk_flow}/direction")).is_some());

        // The transmitter leaves: its flow leaves are cleared.
        h.on_event(&Event::DeviceLeft(stagebox()));
        let out = drain(&rx);
        let stage_flow = flow_prefix("Stagebox", "tx-1");
        assert!(out.iter().any(|p| p.topic == format!("{stage_flow}/channels") && p.payload.is_empty()));
        // …and the desk's flow can no longer name its peer.
        assert_eq!(retained(&out, &format!("{desk_flow}/peer")).as_deref(), Some("-"));
    }

    #[test]
    fn a_rename_clears_the_old_flow_tree() {
        let (h, rx) = hook();
        h.on_event(&Event::DeviceAppeared(stagebox()));
        h.on_event(&Event::DeviceAppeared(routed_desk()));
        drain(&rx);
        let mut renamed = routed_desk();
        renamed.name = "FOH".into();
        h.on_event(&Event::DeviceRenamed { old: "Desk".into(), device: renamed });
        let out = drain(&rx);
        let old = flow_prefix("Desk", "rx-4");
        assert!(out.iter().any(|p| p.topic == format!("{old}/channels") && p.payload.is_empty()));
        assert!(retained(&out, &format!("{}/channels", flow_prefix("FOH", "rx-4"))).is_some_and(|v| !v.is_empty()));
    }
}
