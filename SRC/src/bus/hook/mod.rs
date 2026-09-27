// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! [`BusHook`]: what the hook remembers ([`State`]), dedup, enrichment and the
//! event switch. What each event publishes lives in the child files.

mod device;
mod flows;
mod routing;

pub use routing::routing_of;

use super::channel_leaves::channel_leaves;
use super::events::{event_json, meters_json};
use super::meter_gate::MeterGate;
use super::publication::Publication;
use super::topics::{channel_prefix, event_topic, meters_topic};
use crate::hooks::{Event, Hook};
use crate::model::{Advertisement, Device, DeviceKey, Direction, Subscription};
use apkaudio_contracts::presence;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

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
    use crate::bus::test_support::*;
    use serde_json::Value;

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
}
