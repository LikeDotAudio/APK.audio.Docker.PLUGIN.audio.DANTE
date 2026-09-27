// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The bus — the controller's findings onto MQTT, and MQTT's commands into the
//! controller.
//!
//! Owns: every topic this crate publishes under
//! `APK.audio/System/Protocols/dante/…`, what goes on each, and the decision
//! to publish it or not (dedup, rate limit, retain class). Also owns decoding a
//! command payload and the read-only veto. Must not: know how a device is
//! found or spoken to — it sees only [`Event`]s and [`Advertisement`]s.
//!
//! ```text
//!   APK.audio/System/Protocols/dante/
//!     Device/{name}/{device,manufacturer,…,online_since}   retained leaves (GUI)
//!     Device/{name}/Channel/{ch}/{channel,…}               retained, from mDNS TXT
//!     Device/{name}/snapshot                               retained JSON model::Device
//!     Device/{name}/meters                                 ephemeral, rate-limited
//!     Device/{name}/Flow/{tx|rx}-{id}/{direction,…}        retained, one per flow
//!     Device/{name}/Flow/{tx|rx}-{id}/Slot/{n}/{channel,…} retained, one per slot
//!     Routing                                              retained JSON [Subscription]
//!     Flows                                                retained JSON [FlowView]
//!     Event                                                ephemeral JSON, one per Event
//!     Command            ← JSON model::Command             (intake)
//!     outgoing/command   ← JSON model::Command             (house form, same thing)
//!     Command/result     → JSON CommandOutcome (+ "id")    ephemeral
//!   APK.audio/Discovery/dante/{deviceId}                   presence (runner)
//! ```
//!
//! WHY PURE BUILDERS AND A CHANNEL. Everything that decides a topic or a
//! payload is a plain function over model values ([`device_leaves`],
//! [`event_json`], [`parse_command`] …) so it is tested with no broker. The
//! [`BusHook`] itself only queues [`Publication`]s on an mpsc channel: a hook
//! runs on the controller's thread and must be quick, and rumqttc's `publish`
//! WAITS on a full queue — so the one thread that may block on the broker is
//! [`spawn_publisher`]'s, never the controller's.
//!
//! WHY THE OLD LEAVES STAY. The GUI panels (`gui/dante*.json`) and the
//! discovery engine's roster read the per-leaf tree today. The `snapshot` is
//! the whole truth for new readers; the leaves are kept, byte for byte where
//! the meaning did not change, so nothing downstream has to move at once.

mod channel_leaves;
mod command;
mod device_leaves;
mod events;
mod flow_leaves;
mod format;
mod meter_gate;
mod publication;
mod read_only;
#[cfg(test)]
mod test_support;
mod topics;

pub use channel_leaves::{channel_leaves, CHANNEL_KEYS};
pub use command::{parse_command, rejection_json, result_json};
pub use device_leaves::{control_leaves, device_leaves, manufacturer_of, model_of, sighting_of, CONTROL_KEYS, DEVICE_KEYS};
pub use events::{event_json, event_kind, meters_json};
pub use flow_leaves::{flow_leaves, flow_summary, FLOW_KEYS, FLOW_SUMMARY_KEY, SLOT_KEYS};
pub use format::latency_ms;
pub use meter_gate::MeterGate;
pub use publication::{spawn_publisher, Publication};
pub use read_only::{is_write, ReadOnly};
pub use topics::*;

use crate::flowview::{self, FlowView};
use crate::hooks::{Event, Hook};
use crate::model::{Advertisement, Device, DeviceKey, Direction, Subscription};
use apkaudio_contracts::presence;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

/// The whole routing matrix, one list, in a stable order so an unchanged
/// matrix serialises to the same bytes and dedups away.
pub fn routing_of<'a>(per_device: impl IntoIterator<Item = &'a Vec<Subscription>>) -> Vec<Subscription> {
    let mut all: Vec<Subscription> = per_device.into_iter().flatten().cloned().collect();
    all.sort_by(|a, b| (&a.rx_device, a.rx_channel).cmp(&(&b.rx_device, b.rx_channel)));
    all
}

// ── The hook ──────────────────────────────────────────────────────────────

/// Looks up `(mac, vendor)` for a device from its addresses — `MacVendors` in
/// production, a closure in tests (so no test reaches the ARP cache or network).
pub type MacResolver = Box<dyn Fn(&[String]) -> (Option<String>, Option<String>) + Send + Sync>;

/// What the hook remembers between events — all of it so the next publish can
/// be skipped when nothing changed.
#[derive(Default)]
struct State {
    /// Last payload per topic; an equal payload is not republished.
    published: HashMap<String, Vec<u8>>,
    arrived: presence::Presence,
    /// Presence ids said per device (name id, then MAC id).
    reported: HashMap<DeviceKey, BTreeSet<String>>,
    /// The first MAC a device answered with — the id must not follow a flaky lookup.
    macs: HashMap<DeviceKey, String>,
    /// `_netaudio-chan` instance names per device, for the channel count.
    chans: HashMap<DeviceKey, BTreeSet<String>>,
    /// Channel prefixes published per device, to stamp on departure.
    channel_prefixes: HashMap<DeviceKey, BTreeSet<String>>,
    /// Receive-side subscriptions per device; the Routing matrix is their union.
    routing: BTreeMap<DeviceKey, Vec<Subscription>>,
    /// The last state of every device on the network — flows are resolved
    /// ACROSS devices (`flowview`), so one device's change can rename the
    /// channels in another's flow.
    devices: BTreeMap<DeviceKey, Device>,
    /// Flow leaf topics published per device, to clear the ones that go.
    flow_topics: HashMap<DeviceKey, BTreeSet<String>>,
    meters: Option<MeterGate>,
}

/// Settings the hook reads (from config.ini via `crate::Settings`).
#[derive(Debug, Clone)]
pub struct BusConfig {
    pub meter_interval: Duration,
    /// Report devices through `apk_plugin_runner::presence`. Off in tests,
    /// where no tracker runs.
    pub presence: bool,
}

impl Default for BusConfig {
    fn default() -> Self {
        Self { meter_interval: Duration::from_secs(1), presence: true }
    }
}

/// The MQTT side of the controller, as a hook.
pub struct BusHook {
    out: Sender<Publication>,
    config: BusConfig,
    resolve: MacResolver,
    state: Mutex<State>,
}

impl BusHook {
    pub fn new(out: Sender<Publication>, config: BusConfig, resolve: MacResolver) -> Self {
        let state = State { meters: Some(MeterGate::new(config.meter_interval)), ..State::default() };
        Self { out, config, resolve, state: Mutex::new(state) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn send(&self, p: Publication) {
        let _ = self.out.send(p);
    }

    /// Publish unless the topic already carries exactly this payload.
    fn send_changed(&self, st: &mut State, p: Publication) -> bool {
        if st.published.get(&p.topic).is_some_and(|prev| *prev == p.payload) {
            return false;
        }
        st.published.insert(p.topic.clone(), p.payload.clone());
        self.send(p);
        true
    }

    /// An mDNS advertisement, seen BEFORE the controller gets it. Only the
    /// per-channel TXT is taken from here — it is the one thing the `Device`
    /// model does not keep per channel — and the channel count used until
    /// ARC answers.
    pub fn observe(&self, ad: &Advertisement) {
        let mut st = self.lock();
        let Advertisement::Resolved { device, channel: Some(ch), .. } = ad else {
            return;
        };
        st.chans.entry(device.clone()).or_default().insert(ch.clone());
        let prefix = channel_prefix(device, ch);
        let since = st.arrived.since(&prefix, crate::now_secs());
        if let Some((prefix, leaves)) = channel_leaves(ad, since) {
            st.channel_prefixes.entry(device.clone()).or_default().insert(prefix.clone());
            for (key, value) in leaves {
                self.send_changed(&mut st, Publication::retained(format!("{prefix}/{key}"), value));
            }
        }
    }

    /// Fill MAC and vendor from the resolver when the controller did not, and
    /// pin the first MAC found.
    fn enrich(&self, st: &mut State, device: &Device) -> Device {
        let mut d = device.clone();
        if d.mac.is_none() || d.vendor.is_none() {
            let addrs: Vec<String> = d.endpoints.addresses.iter().map(|a| a.to_string()).collect();
            let (mac, vendor) = (self.resolve)(&addrs);
            if d.mac.is_none() {
                d.mac = st.macs.get(&d.name).cloned().or(mac);
            }
            if d.vendor.is_none() {
                d.vendor = vendor;
            }
        }
        if let Some(mac) = &d.mac {
            st.macs.entry(d.name.clone()).or_insert_with(|| mac.clone());
        }
        d
    }

    fn publish_device(&self, st: &mut State, device: &Device) {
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

    /// Every device's flow leaves and the network `Flows` JSON, from the
    /// devices known now. Leaves are deduplicated like every other leaf; a
    /// flow (or slot) that is no longer there is CLEARED — a retained flow
    /// that outlives its flow would show audio that is not moving.
    fn publish_flows(&self, st: &mut State) {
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

    fn publish_routing(&self, st: &mut State) {
        let matrix = routing_of(st.routing.values());
        if let Ok(json) = serde_json::to_vec(&matrix) {
            self.send_changed(st, Publication::retained(routing_topic(), json));
        }
    }

    fn device_left(&self, st: &mut State, device: &Device) {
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

    fn renamed(&self, st: &mut State, old: &str, device: &Device) {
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

    fn subscription_changed(&self, st: &mut State, rx_device: &str, rx_channel: u16, now: Option<&Subscription>) {
        let list = st.routing.entry(rx_device.to_string()).or_default();
        list.retain(|s| s.rx_channel != rx_channel);
        if let Some(s) = now {
            list.push(s.clone());
        }
        self.publish_routing(st);
    }

    fn metering(&self, st: &mut State, device: &str, levels: &[(Direction, u16, f32)]) {
        let admit = st.meters.as_mut().is_none_or(|g| g.admit(device, Instant::now()));
        if admit {
            let body = meters_json(device, levels, crate::now_secs()).to_string();
            self.send(Publication { lossy: true, ..Publication::ephemeral(meters_topic(device), body) });
        }
    }
}

impl Hook for BusHook {
    fn name(&self) -> &str {
        "bus"
    }

    fn on_event(&self, event: &Event) {
        let mut st = self.lock();
        match event {
            Event::DeviceAppeared(d) | Event::DeviceUpdated(d) => self.publish_device(&mut st, d),
            Event::DeviceLeft(d) => self.device_left(&mut st, d),
            Event::DeviceRenamed { old, device } => self.renamed(&mut st, old, device),
            Event::SubscriptionChanged { now, rx_device, rx_channel, .. } => {
                self.subscription_changed(&mut st, rx_device, *rx_channel, now.as_ref())
            }
            Event::Metering { device, levels } => {
                self.metering(&mut st, device, levels);
                return;
            }
            Event::ChannelsChanged { .. } | Event::CommandCompleted(_) | Event::ControlError { .. } => {}
        }
        if let Some(body) = event_json(event, crate::now_secs()) {
            self.send(Publication::ephemeral(event_topic(), body.to_string()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::test_support::*;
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

    #[test]
    fn routing_is_the_whole_matrix_and_follows_subscription_changes() {
        let (h, rx) = hook();
        let mut d = desk();
        d.subscriptions = vec![sub(2), sub(1)];
        h.on_event(&Event::DeviceAppeared(d));
        let routing = drain(&rx).into_iter().find(|p| p.topic == routing_topic()).unwrap();
        let m: Vec<Subscription> = serde_json::from_slice(&routing.payload).unwrap();
        assert_eq!(m.iter().map(|s| s.rx_channel).collect::<Vec<_>>(), vec![1, 2]);
        h.on_event(&Event::SubscriptionChanged {
            before: Some(sub(1)),
            now: None,
            rx_device: "Desk".into(),
            rx_channel: 1,
        });
        let out = drain(&rx);
        let routing = out.iter().find(|p| p.topic == routing_topic()).unwrap();
        let m: Vec<Subscription> = serde_json::from_slice(&routing.payload).unwrap();
        assert_eq!(m.len(), 1);
        let ev = out.iter().find(|p| p.topic == event_topic()).unwrap();
        let v: Value = serde_json::from_slice(&ev.payload).unwrap();
        assert_eq!(v["kind"], "subscription_changed");
        assert_eq!(v["rx_channel"], 1);
        assert!(v["now"].is_null());
    }

    #[test]
    fn metering_is_rate_limited_and_never_an_event() {
        let (h, rx) = hook();
        let ev = Event::Metering { device: "Desk".into(), levels: vec![(Direction::Rx, 1, -18.0)] };
        h.on_event(&ev);
        h.on_event(&ev);
        let out = drain(&rx);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].topic, meters_topic("Desk"));
        assert!(!out[0].retain && out[0].lossy);
        let v: Value = serde_json::from_slice(&out[0].payload).unwrap();
        assert_eq!(v["levels"][0]["dbfs"], -18.0);
        assert!(event_json(&ev, 0).is_none());
    }

    // ── Flows ──────────────────────────────────────────────────────────────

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
