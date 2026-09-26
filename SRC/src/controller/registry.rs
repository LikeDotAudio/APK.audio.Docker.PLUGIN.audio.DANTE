// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The device registry — pure bookkeeping, no threads, no I/O.
//!
//! Owns: the set of known devices, which mDNS instances keep each one alive,
//! folding a fresh reading into a record, and turning "before vs after" into
//! the precise [`Event`]s hooks hear. Everything here runs under the
//! controller's one lock and returns events for the caller to emit AFTER the
//! lock is dropped — a hook that calls back into the controller must never
//! find the lock held.
//!
//! WHY AN INTERNAL ID. The public key is the device NAME (see `model`), but a
//! name can change under us — renamed by this controller, or by someone else's
//! Dante Controller. Workers and handles hold a stable `u64` so a rename moves
//! a record rather than killing one worker and starting another.

use super::io::{Identity, RxReading};
use crate::hooks::Event;
use crate::model::{Channel, ClockStatus, Device, DeviceKey, DeviceSettings, Direction, Flow, Subscription};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::mpsc::Sender;

/// What a worker thread can be asked to do.
pub(super) enum Job {
    Interrogate(super::io::Parts),
    Command(crate::model::Command, Option<Sender<crate::model::CommandOutcome>>),
    Stop,
}

pub(super) struct Entry {
    pub device: Device,
    /// Full mDNS instance names still advertised for this device. The device
    /// leaves when — and only when — this empties (the rule `lib.rs` learned).
    pub advertised: BTreeSet<String>,
    pub worker: Option<Sender<Job>>,
    pub metering_started: bool,
}

/// One interrogation's results. `None` means "not read (or failed) — keep
/// what we had", never "the device has none".
#[derive(Debug, Default)]
pub(super) struct Reading {
    pub counts: Option<(u16, u16)>,
    pub name: Option<String>,
    pub identity: Option<Identity>,
    pub settings: Option<DeviceSettings>,
    pub clock: Option<ClockStatus>,
    pub tx: Option<Vec<Channel>>,
    pub rx: Option<Vec<RxReading>>,
    pub flows: Option<Vec<Flow>>,
    /// The device answered at least once.
    pub reached: bool,
    pub errors: Vec<String>,
}

/// What a `Resolved` advertisement did.
pub(super) struct Resolved {
    pub id: u64,
    pub is_new: bool,
    pub events: Vec<Event>,
    /// The device just became reachable (first address / ARC port learned).
    pub interrogate: bool,
    /// Other records at the same address as a NEW name — probably the same
    /// box renamed elsewhere; their name is worth re-reading.
    pub siblings: Vec<u64>,
}

#[derive(Default)]
pub(super) struct Registry {
    next_id: u64,
    pub entries: BTreeMap<u64, Entry>,
    pub by_name: HashMap<DeviceKey, u64>,
}

/// The device part of a full mDNS instance name:
/// `Ch1@Desk._netaudio-chan._udp.local.` -> `Desk`.
pub(super) fn device_of_fullname(fullname: &str) -> &str {
    let instance = fullname.split_once("._").map(|(s, _)| s).unwrap_or(fullname);
    instance.split_once('@').map(|(_, d)| d).unwrap_or(instance)
}

pub(super) fn format_mac(mac: [u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// The part of a device that `DeviceUpdated` is about: everything except the
/// channel maps and routes (they have their own events) and the timestamps
/// that move on every sighting.
fn header(d: &Device) -> Device {
    let mut h = d.clone();
    h.tx.clear();
    h.rx.clear();
    h.subscriptions.clear();
    h.last_seen = 0;
    h.last_interrogated = 0;
    h
}

/// A channel map minus the live fields (status/signal/level), which change on
/// their own schedule and are reported by other events.
fn shape(map: &BTreeMap<u16, Channel>) -> Vec<Channel> {
    map.values()
        .map(|c| Channel { status: None, signal: None, level_dbfs: None, ..c.clone() })
        .collect()
}

/// Diff two states of one device into events. `after.name` names them all.
pub(super) fn diff(before: &Device, after: &Device) -> Vec<Event> {
    let mut events = Vec::new();
    let mut b = header(before);
    b.name = after.name.clone();
    if b != header(after) {
        events.push(Event::DeviceUpdated(after.clone()));
    }
    if shape(&before.tx) != shape(&after.tx) {
        events.push(Event::ChannelsChanged { device: after.name.clone(), direction: Direction::Tx });
    }
    if shape(&before.rx) != shape(&after.rx) {
        events.push(Event::ChannelsChanged { device: after.name.clone(), direction: Direction::Rx });
    }
    let old: BTreeMap<u16, &Subscription> = before.subscriptions.iter().map(|s| (s.rx_channel, s)).collect();
    let new: BTreeMap<u16, &Subscription> = after.subscriptions.iter().map(|s| (s.rx_channel, s)).collect();
    let channels: BTreeSet<u16> = old.keys().chain(new.keys()).copied().collect();
    for ch in channels {
        let (o, n) = (old.get(&ch).copied(), new.get(&ch).copied());
        // A rename rewrites `rx_device` without the route changing.
        let same = match (o, n) {
            (Some(o), Some(n)) => Subscription { rx_device: n.rx_device.clone(), ..o.clone() } == *n,
            (None, None) => true,
            _ => false,
        };
        if !same {
            events.push(Event::SubscriptionChanged {
                before: o.cloned(),
                now: n.cloned(),
                rx_device: after.name.clone(),
                rx_channel: ch,
            });
        }
    }
    events
}

impl Registry {
    pub fn id_of(&self, name: &str) -> Option<u64> {
        self.by_name.get(name).copied()
    }

    pub fn device(&self, id: u64) -> Option<&Device> {
        self.entries.get(&id).map(|e| &e.device)
    }

    pub fn find_by_addr(&self, addr: IpAddr) -> Option<u64> {
        self.entries.iter().find(|(_, e)| e.device.endpoints.addresses.contains(&addr)).map(|(id, _)| *id)
    }

    pub fn find_by_mac(&self, mac: [u8; 6]) -> Option<u64> {
        let text = format_mac(mac);
        self.entries
            .iter()
            .find(|(_, e)| e.device.mac.as_deref().is_some_and(|m| m.eq_ignore_ascii_case(&text)))
            .map(|(id, _)| *id)
    }

    /// Mac first (it survives DHCP), then source address.
    pub fn find(&self, mac: Option<[u8; 6]>, from: IpAddr) -> Option<u64> {
        mac.and_then(|m| self.find_by_mac(m)).or_else(|| self.find_by_addr(from))
    }

    /// The whole routing matrix, ordered by receiver then channel.
    pub fn routing(&self) -> Vec<Subscription> {
        let mut all: Vec<Subscription> =
            self.entries.values().flat_map(|e| e.device.subscriptions.iter().cloned()).collect();
        all.sort_by(|a, b| (&a.rx_device, a.rx_channel).cmp(&(&b.rx_device, b.rx_channel)));
        all
    }

    /// Fold one `Advertisement::Resolved` in.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve(
        &mut self,
        service: &str,
        fullname: &str,
        device: &str,
        hostname: &str,
        addresses: &[IpAddr],
        port: u16,
        txt: &BTreeMap<String, String>,
        now: u64,
    ) -> Resolved {
        let (id, is_new) = match self.by_name.get(device) {
            Some(id) => (*id, false),
            None => {
                self.next_id += 1;
                let id = self.next_id;
                let mut d = Device::new(device);
                d.online = true;
                d.first_seen = now;
                self.entries
                    .insert(id, Entry { device: d, advertised: BTreeSet::new(), worker: None, metering_started: false });
                self.by_name.insert(device.to_string(), id);
                (id, true)
            }
        };
        let Some(entry) = self.entries.get_mut(&id) else {
            return Resolved { id, is_new, events: Vec::new(), interrogate: false, siblings: Vec::new() };
        };
        entry.advertised.insert(fullname.to_string());
        let d = &mut entry.device;
        let before = d.clone();
        d.last_seen = now;
        d.online = true;
        for a in addresses {
            if !d.endpoints.addresses.contains(a) {
                d.endpoints.addresses.push(*a);
            }
        }
        let host = hostname.trim_end_matches('.');
        if !host.is_empty() {
            d.endpoints.hostname = host.to_string();
        }
        match service {
            "arc" => d.endpoints.arc_port = Some(port),
            "cmc" => d.endpoints.cmc_port = Some(port),
            "dbc" => d.endpoints.dbc_port = Some(port),
            _ => {}
        }
        if !service.is_empty() && !d.endpoints.services.iter().any(|s| s == service) {
            d.endpoints.services.push(service.to_string());
            d.endpoints.services.sort();
        }
        // Per-channel TXT would overwrite itself sixteen times; the device-level
        // services are the ones worth keeping verbatim.
        if service != "chan" && !txt.is_empty() {
            d.txt.insert(service.to_string(), txt.clone());
        }
        // Identity from TXT only fills gaps — ARC's own answer is better.
        let non_empty = |k: &str| txt.get(k).filter(|v| !v.is_empty()).cloned();
        if d.manufacturer.is_none() {
            d.manufacturer = non_empty("mf");
        }
        if d.model.is_none() {
            d.model = non_empty("router_info").or_else(|| non_empty("model"));
        }
        // `_netaudio-cmc` TXT `id` is the MAC + `0000` — a MAC without ARP.
        if d.mac.is_none() && service == "cmc" {
            d.mac = non_empty("id").and_then(|id| crate::browser::mac_from_cmc_id(&id)).map(format_mac);
        }
        let reachable_now = d.primary_address().is_some();
        let interrogate = reachable_now
            && (is_new
                || before.primary_address().is_none()
                || (service == "arc" && before.endpoints.arc_port != d.endpoints.arc_port));
        let events = if is_new {
            vec![Event::DeviceAppeared(d.clone())]
        } else {
            diff(&before, d)
        };
        let siblings = if is_new {
            self.entries
                .iter()
                .filter(|(other, e)| **other != id && e.device.endpoints.addresses.iter().any(|a| addresses.contains(a)))
                .map(|(other, _)| *other)
                .collect()
        } else {
            Vec::new()
        };
        Resolved { id, is_new, events, interrogate, siblings }
    }

    /// Fold one `Advertisement::Removed` in. Returns the entry when that was
    /// the device's LAST advertisement (it has been taken out of the registry).
    pub fn remove(&mut self, fullname: &str, device: &str) -> Option<Entry> {
        let id = self
            .by_name
            .get(device)
            .copied()
            .filter(|id| self.entries.get(id).is_some_and(|e| e.advertised.contains(fullname)))
            .or_else(|| {
                self.entries.iter().find(|(_, e)| e.advertised.contains(fullname)).map(|(id, _)| *id)
            })?;
        let entry = self.entries.get_mut(&id)?;
        entry.advertised.remove(fullname);
        if !entry.advertised.is_empty() {
            return None;
        }
        let mut entry = self.entries.remove(&id)?;
        self.by_name.retain(|_, v| *v != id);
        entry.device.online = false;
        Some(entry)
    }

    /// Rename record `id` to `new`. If an mDNS record under the new name
    /// already exists (the new advertisements beat our re-read), it is folded
    /// in and returned so the caller can stop its worker and announce it gone.
    fn rename(&mut self, id: u64, new: &str) -> (Option<String>, Option<Entry>) {
        let Some(old) = self.entries.get(&id).map(|e| e.device.name.clone()) else {
            return (None, None);
        };
        if old == new {
            return (None, None);
        }
        let absorbed = match self.by_name.get(new).copied() {
            Some(other) if other != id => self.entries.remove(&other),
            _ => None,
        };
        let Some(entry) = self.entries.get_mut(&id) else {
            return (None, absorbed);
        };
        entry.device.name = new.to_string();
        for s in &mut entry.device.subscriptions {
            s.rx_device = new.to_string();
        }
        // The old name's advertisements belong to the old name; their goodbyes
        // must not take the renamed device offline.
        entry.advertised.retain(|f| device_of_fullname(f) != old);
        if let Some(other) = &absorbed {
            entry.advertised.extend(other.advertised.iter().cloned());
            for a in &other.device.endpoints.addresses {
                if !entry.device.endpoints.addresses.contains(a) {
                    entry.device.endpoints.addresses.push(*a);
                }
            }
            for s in &other.device.endpoints.services {
                if !entry.device.endpoints.services.contains(s) {
                    entry.device.endpoints.services.push(s.clone());
                }
            }
            entry.device.endpoints.services.sort();
        }
        self.by_name.remove(&old);
        self.by_name.insert(new.to_string(), id);
        (Some(old), absorbed)
    }

    /// Fold an interrogation into record `id`. Returns the events (in the
    /// order hooks should hear them) and any record absorbed by a rename.
    pub fn apply(&mut self, id: u64, r: Reading, now: u64) -> (Vec<Event>, Option<Entry>) {
        let mut events = Vec::new();
        let Some(before) = self.entries.get(&id).map(|e| e.device.clone()) else {
            return (events, None);
        };
        let mut absorbed = None;
        if let Some(name) = r.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
            let (old, gone) = self.rename(id, name);
            if let Some(gone) = gone {
                let mut left = gone.device.clone();
                left.online = false;
                events.push(Event::DeviceLeft(left));
                absorbed = Some(gone);
            }
            if let Some(old) = old {
                if let Some(d) = self.device(id) {
                    events.push(Event::DeviceRenamed { old, device: d.clone() });
                }
            }
        }
        let Some(entry) = self.entries.get_mut(&id) else {
            return (events, absorbed);
        };
        let d = &mut entry.device;
        if let Some((tx, rx)) = r.counts {
            d.tx_count = tx;
            d.rx_count = rx;
        }
        if let Some(i) = r.identity {
            d.model_id = i.model_id.or(d.model_id.take());
            d.model = i.model.or(d.model.take());
            d.manufacturer = i.manufacturer.or(d.manufacturer.take());
            d.software_version = i.software_version.or(d.software_version.take());
            d.firmware_version = i.firmware_version.or(d.firmware_version.take());
            d.default_name = i.default_name.or(d.default_name.take());
        }
        if let Some(s) = r.settings {
            d.settings = s;
        }
        if let Some(c) = r.clock {
            d.clock = c;
        }
        // Signal and level come from heartbeat/metering, not from a read —
        // carry them across so a refresh does not blank the meters.
        let keep_live = |old: &BTreeMap<u16, Channel>, mut c: Channel| {
            if let Some(o) = old.get(&c.number) {
                c.signal = c.signal.or(o.signal);
                c.level_dbfs = c.level_dbfs.or(o.level_dbfs);
            }
            (c.number, c)
        };
        if let Some(tx) = r.tx {
            d.tx = tx.into_iter().map(|c| keep_live(&before.tx, c)).collect();
        }
        if let Some(rx) = r.rx {
            let mut subs = Vec::new();
            d.rx = rx
                .into_iter()
                .map(|e| {
                    if let Some(mut s) = e.subscription {
                        s.rx_device = d.name.clone();
                        subs.push(s);
                    }
                    keep_live(&before.rx, e.channel)
                })
                .collect();
            subs.sort_by_key(|s| s.rx_channel);
            subs.dedup_by_key(|s| s.rx_channel);
            d.subscriptions = subs;
        }
        if let Some(f) = r.flows {
            d.flows = f;
        }
        if r.reached {
            d.last_interrogated = now;
        }
        if r.errors.is_empty() {
            if r.reached {
                d.last_error = None;
            }
        } else {
            d.last_error = Some(r.errors.join("; "));
        }
        events.extend(diff(&before, d));
        (events, absorbed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SubscriptionStatus;

    fn sub(ch: u16, tx: &str) -> Subscription {
        Subscription {
            rx_device: "Desk".into(),
            rx_channel: ch,
            rx_channel_name: format!("{ch:02}"),
            tx_device: "Stage".into(),
            tx_channel_name: tx.into(),
            status: SubscriptionStatus::ConnectedUnicast,
        }
    }

    #[test]
    fn the_instance_name_yields_its_device() {
        assert_eq!(device_of_fullname("Ch1@Desk._netaudio-chan._udp.local."), "Desk");
        assert_eq!(device_of_fullname("Desk._netaudio-arc._udp.local."), "Desk");
    }

    #[test]
    fn a_diff_names_exactly_what_changed() {
        let mut a = Device::new("Desk");
        a.subscriptions = vec![sub(1, "Ch1"), sub(2, "Ch2")];
        let mut b = a.clone();
        b.subscriptions = vec![sub(1, "Ch1"), sub(3, "Ch3")];
        b.last_seen = 99; // timestamps alone are not news
        let ev = diff(&a, &b);
        assert_eq!(ev.len(), 2, "{ev:?}");
        assert!(ev.iter().all(|e| matches!(e, Event::SubscriptionChanged { .. })));
    }

    #[test]
    fn only_the_last_advertisement_removes_a_device() {
        let mut r = Registry::default();
        let a: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let t = BTreeMap::new();
        r.resolve("arc", "Desk._netaudio-arc._udp.local.", "Desk", "desk.local.", &a, 4440, &t, 1);
        r.resolve("chan", "Ch1@Desk._netaudio-chan._udp.local.", "Desk", "desk.local.", &a, 4440, &t, 1);
        assert!(r.remove("Desk._netaudio-arc._udp.local.", "Desk").is_none());
        assert!(r.remove("unknown", "Desk").is_none());
        let left = r.remove("Ch1@Desk._netaudio-chan._udp.local.", "Desk").expect("last one");
        assert!(!left.device.online);
        assert!(r.id_of("Desk").is_none());
    }
}
