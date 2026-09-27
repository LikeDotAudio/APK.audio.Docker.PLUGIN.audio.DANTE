// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! A device's retained tree over its life: publish, departure, rename.

use super::{BusHook, State};
use crate::bus::publication::Publication;
use crate::bus::device_leaves::{control_leaves, device_leaves, sighting_of};
use crate::bus::topics::{device_prefix, snapshot_topic};
use crate::model::Device;

impl BusHook {
    pub(super) fn publish_device(&self, st: &mut State, device: &Device) {
        let d = self.enrich(st, device);
        let prefix = device_prefix(&d.name);
        let since = st.arrived.since(&prefix, crate::now_secs());
        let chans = st.chans.get(&d.name).map(|c| c.len()).unwrap_or(0);
        let mut wrote = 0;
        for (key, value) in device_leaves(&d, chans, since).into_iter().chain(control_leaves(&d)) {
            wrote += self.send_changed(st, Publication::retained(format!("{prefix}/{key}"), value)) as usize;
        }
        if let Ok(json) = serde_json::to_vec(&d) {
            self.send_changed(st, Publication::retained(snapshot_topic(&d.name), json));
        }
        if wrote > 0 {
            println!(
                "   ✅ [DANTE] {} @ {} — {} tx / {} rx, services: {}",
                d.name,
                d.endpoints.hostname,
                d.tx_count,
                d.rx_count,
                d.endpoints.services.join(", ")
            );
        }
        if self.config.presence && d.online {
            let sighting = sighting_of(&d);
            apk_plugin_runner::presence::seen(&sighting, Some(&prefix));
            let id = sighting.device_id();
            let ids = st.reported.entry(d.name.clone()).or_default();
            for old in ids.iter().filter(|old| **old != id) {
                apk_plugin_runner::presence::retire(old, &sighting);
            }
            ids.clear();
            ids.insert(id);
        }
        st.routing.insert(d.name.clone(), d.subscriptions.clone());
        self.publish_routing(st);
        st.devices.insert(d.name.clone(), d);
        self.publish_flows(st);
    }

    pub(super) fn device_left(&self, st: &mut State, device: &Device) {
        let mut d = device.clone();
        d.online = false;
        if d.last_seen == 0 {
            d.last_seen = crate::now_secs();
        }
        let d = self.enrich(st, &d);
        let prefix = device_prefix(&d.name);
        let since = st.arrived.since(&prefix, crate::now_secs());
        for (key, value) in device_leaves(&d, 0, since) {
            // Only the leaves that change meaning on departure — the identity
            // stays as it was, so a row that went dark still says what it was.
            if matches!(key, "status" | "last_online") {
                self.send_changed(st, Publication::retained(format!("{prefix}/{key}"), value));
            }
        }
        for cp in st.channel_prefixes.get(&d.name).cloned().unwrap_or_default() {
            self.send_changed(st, Publication::retained(format!("{cp}/last_online"), d.last_seen.to_string()));
            st.arrived.forget(&cp);
        }
        if let Ok(json) = serde_json::to_vec(&d) {
            self.send_changed(st, Publication::retained(snapshot_topic(&d.name), json));
        }
        st.arrived.forget(&prefix);
        st.chans.remove(&d.name);
        println!("   👋 [DANTE] {} stopped advertising", d.name);
        if self.config.presence {
            for id in st.reported.remove(&d.name).unwrap_or_default() {
                apk_plugin_runner::presence::gone(&id);
            }
        }
        // A receiver that left routes nothing anyone can hear; the matrix is
        // what is live. Its own snapshot still carries what it last had.
        st.routing.remove(&d.name);
        self.publish_routing(st);
        // Likewise its flows: cleared, and every other device's flows
        // re-resolved without it.
        st.devices.remove(&d.name);
        self.publish_flows(st);
        // The discovery engine may erase this device's retained tree once it
        // is dead. Forget what was published under it, so that when it comes
        // back every leaf goes out again instead of being deduplicated
        // against a broker state that no longer exists.
        let snap = snapshot_topic(&d.name);
        st.published.retain(|t, _| !t.starts_with(&format!("{prefix}/")) && *t != snap);
    }

    pub(super) fn renamed(&self, st: &mut State, old: &str, device: &Device) {
        // Everything retained under the old name is cleared, not left saying
        // online under a name that no longer exists.
        let old_prefix = device_prefix(old);
        let stale: Vec<String> = st
            .published
            .keys()
            .filter(|t| t.starts_with(&format!("{old_prefix}/")))
            .cloned()
            .collect();
        for topic in stale {
            st.published.remove(&topic);
            self.send(Publication::clear(topic));
        }
        self.send(Publication::clear(snapshot_topic(old)));
        st.arrived.forget(&old_prefix);
        if let Some(c) = st.chans.remove(old) {
            st.chans.insert(device.name.clone(), c);
        }
        st.channel_prefixes.remove(old);
        if let Some(m) = st.macs.remove(old) {
            st.macs.insert(device.name.clone(), m);
        }
        st.routing.remove(old);
        // Flow leaves under the old name went with the stale tree above.
        st.flow_topics.remove(old);
        st.devices.remove(old);
        if self.config.presence {
            // The name id is retired onto the new sighting; a MAC id carries over.
            let sighting = sighting_of(&self.enrich(st, device));
            for id in st.reported.remove(old).unwrap_or_default() {
                apk_plugin_runner::presence::retire(&id, &sighting);
            }
            apk_plugin_runner::presence::unlink(&old_prefix);
        }
        self.publish_device(st, device);
    }
}

#[cfg(test)]
mod tests {
    use crate::bus::test_support::*;
    use crate::bus::topics::routing_topic;
    use crate::hooks::{Event, Hook};
    use serde_json::Value;

    #[test]
    fn an_unchanged_device_publishes_nothing_the_second_time() {
        let (h, rx) = hook();
        h.on_event(&Event::DeviceAppeared(desk()));
        let first = drain(&rx);
        assert!(first.iter().any(|p| p.topic.ends_with("/Desk/snapshot") && p.retain));
        assert!(first.iter().any(|p| p.topic == routing_topic() && p.retain));
        assert!(first.iter().any(|p| p.topic.ends_with("/Desk/vendor") && p.payload_str() == "Audinate"));
        h.on_event(&Event::DeviceUpdated(desk()));
        let second = drain(&rx);
        // Only the (ephemeral) event itself — every retained leaf deduped.
        assert!(second.iter().all(|p| !p.retain), "{second:?}");
        assert_eq!(second.len(), 1);
    }

    #[test]
    fn departure_marks_the_snapshot_offline_and_leaves_identity() {
        let (h, rx) = hook();
        h.on_event(&Event::DeviceAppeared(desk()));
        drain(&rx);
        h.on_event(&Event::DeviceLeft(desk()));
        let out = drain(&rx);
        let snap = out.iter().find(|p| p.topic.ends_with("/snapshot")).expect("snapshot republished");
        let v: Value = serde_json::from_slice(&snap.payload).unwrap();
        assert_eq!(v["online"], false);
        assert!(out.iter().any(|p| p.topic.ends_with("/status") && p.payload_str() == "offline"));
        assert!(!out.iter().any(|p| p.topic.ends_with("/manufacturer")));
    }

    #[test]
    fn a_rename_clears_the_old_retained_tree() {
        let (h, rx) = hook();
        h.on_event(&Event::DeviceAppeared(desk()));
        drain(&rx);
        let mut renamed = desk();
        renamed.name = "FOH".into();
        h.on_event(&Event::DeviceRenamed { old: "Desk".into(), device: renamed });
        let out = drain(&rx);
        let old_snap = out.iter().find(|p| p.topic.ends_with("/Device/Desk/snapshot")).unwrap();
        assert!(old_snap.retain && old_snap.payload.is_empty());
        assert!(out.iter().any(|p| p.topic.ends_with("/Device/FOH/snapshot") && !p.payload.is_empty()));
    }
}
