// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Flows, as a person reads them: each flow of each device with the channels
//! inside it — slot, channel number, channel name, and for a receive flow the
//! route feeding each channel (`Kick@Stagebox`).
//!
//! Owns: turning the per-device `model::Flow` lists (numbers only, as the
//! wire gives them) into [`FlowView`]s with names resolved ACROSS devices.
//! Pure — the bus publishes the result, `dante-ctl flows` prints it.
//!
//! WHY ACROSS DEVICES. One flow has two ends and each device's reply tells
//! half the story: a legacy unicast TX record lists no channels (upstream
//! leaves them undecoded), a modern RX record names no channels at all (the
//! "receiver mapping" is undecoded too). But both ends of a unicast flow name
//! the SAME destination — the receiver's address and receive port — so the
//! other end is found by `(address, port)`, and the routes on the receiver
//! (`Subscription`: rx channel ← tx channel name @ tx device) translate its
//! channels into ours. Channels filled in that way are flagged `inferred`.

use crate::model::{Device, Direction, Flow, Subscription};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// One slot of a flow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlotView {
    /// 1-based position in the flow.
    pub slot: u16,
    /// This device's channel in the slot; 0 = empty slot.
    pub channel: u16,
    pub name: Option<String>,
    /// RX only: the route feeding the channel, `tx_channel@tx_device`.
    pub source: Option<String>,
}

/// One flow on one device, channels resolved.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowView {
    pub device: String,
    /// `tx-{id}` / `rx-{id}` — the flow's topic segment.
    pub key: String,
    pub id: u16,
    pub direction: Direction,
    pub multicast: bool,
    pub address: Option<IpAddr>,
    pub port: Option<u16>,
    pub sample_rate: Option<u32>,
    pub encoding: Option<u8>,
    pub latency_us: Option<u32>,
    /// The device at the other end, when the reply or the other end says.
    pub peer: Option<String>,
    /// Channel numbers on this device, slot order (0 = empty slot).
    pub channels: Vec<u16>,
    /// True when `channels` came from the other end + routes, not the reply.
    pub inferred: bool,
    pub slots: Vec<SlotView>,
}

/// `tx` / `rx` — the one spelling of a direction on the bus and in flow keys.
pub(crate) fn direction_word(d: Direction) -> &'static str {
    match d {
        Direction::Tx => "tx",
        Direction::Rx => "rx",
    }
}

/// `tx-3`, `rx-1` — stable per flow while the flow lives.
pub fn flow_key(f: &Flow) -> String {
    format!("{}-{}", direction_word(f.direction), f.id)
}

fn same_destination(a: &Flow, b: &Flow) -> bool {
    a.direction != b.direction && a.address.is_some() && a.port.is_some() && a.address == b.address && a.port == b.port
}

/// The other end of `f` (a flow of `owner`) among `devices`.
fn other_end<'a>(devices: &'a [Device], owner: &str, f: &Flow) -> Option<(&'a Device, &'a Flow)> {
    devices
        .iter()
        .filter(|d| d.name != owner)
        .find_map(|d| d.flows.iter().find(|o| same_destination(f, o)).map(|o| (d, o)))
}

/// The receiver `d`'s routes from transmitter `tx`.
fn routes_from<'a>(d: &'a Device, tx: &'a str) -> impl Iterator<Item = &'a Subscription> {
    d.subscriptions.iter().filter(move |s| s.tx_device == tx)
}

fn tx_number(d: &Device, name: &str) -> Option<u16> {
    d.tx.values().find(|c| c.name == name).map(|c| c.number)
}

/// Channels of `f` on `d`, and whether they were inferred.
fn channels_of(devices: &[Device], d: &Device, f: &Flow, peer: Option<&str>) -> (Vec<u16>, bool) {
    if !f.channels.is_empty() {
        return (f.channels.clone(), false);
    }
    let other = other_end(devices, &d.name, f);
    let mut out: Vec<u16> = Vec::new();
    match f.direction {
        Direction::Rx => {
            // Receiver: the transmitter's slots, each through our routes.
            match other {
                Some((t, tf)) if !tf.channels.is_empty() => {
                    for c in &tf.channels {
                        let name = t.tx.get(c).map(|ch| ch.name.as_str());
                        let rx = name.and_then(|n| routes_from(d, &t.name).find(|s| s.tx_channel_name == n)).map(|s| s.rx_channel);
                        out.push(rx.unwrap_or(0));
                    }
                }
                _ => {
                    if let Some(tx) = other.map(|(t, _)| t.name.as_str()).or(peer) {
                        let mut subs: Vec<u16> = routes_from(d, tx).map(|s| s.rx_channel).collect();
                        subs.sort_unstable();
                        out = subs;
                    }
                }
            }
        }
        Direction::Tx => {
            // Transmitter: the receiver's channels, through ITS routes.
            let receiver = other.map(|(r, _)| r).or_else(|| peer.and_then(|p| devices.iter().find(|x| x.name == p)));
            if let Some(r) = receiver {
                let mut rx_channels: Vec<u16> = match other {
                    Some((_, rf)) if !rf.channels.is_empty() => rf.channels.clone(),
                    _ => r.subscriptions.iter().filter(|s| s.tx_device == d.name).map(|s| s.rx_channel).collect(),
                };
                if other.is_none_or(|(_, rf)| rf.channels.is_empty()) {
                    rx_channels.sort_unstable();
                }
                for rx in rx_channels {
                    let tx = r
                        .subscriptions
                        .iter()
                        .find(|s| s.rx_channel == rx && s.tx_device == d.name)
                        .and_then(|s| tx_number(d, &s.tx_channel_name));
                    if let Some(tx) = tx.filter(|t| !out.contains(t)) {
                        out.push(tx);
                    }
                }
            }
        }
    }
    let inferred = !out.is_empty();
    (out, inferred)
}

/// One device's flow, resolved against the rest of the network.
fn view(devices: &[Device], d: &Device, f: &Flow) -> FlowView {
    let peer = f.peer.clone().or_else(|| other_end(devices, &d.name, f).map(|(o, _)| o.name.clone()));
    let (channels, inferred) = channels_of(devices, d, f, peer.as_deref());
    let slots = channels
        .iter()
        .enumerate()
        .map(|(i, ch)| {
            let map = match f.direction {
                Direction::Tx => &d.tx,
                Direction::Rx => &d.rx,
            };
            let source = match f.direction {
                Direction::Rx => d
                    .subscriptions
                    .iter()
                    .find(|s| s.rx_channel == *ch && *ch != 0)
                    .map(|s| format!("{}@{}", s.tx_channel_name, s.tx_device)),
                Direction::Tx => None,
            };
            SlotView { slot: i as u16 + 1, channel: *ch, name: map.get(ch).map(|c| c.name.clone()), source }
        })
        .collect();
    FlowView {
        device: d.name.clone(),
        key: flow_key(f),
        id: f.id,
        direction: f.direction,
        multicast: f.multicast,
        address: f.address,
        port: f.port,
        sample_rate: f.sample_rate,
        encoding: f.encoding,
        latency_us: f.latency_us,
        peer,
        channels,
        inferred,
        slots,
    }
}

/// Every flow of every device in `devices`, resolved, ordered by device,
/// then TX before RX, then id — stable, so an unchanged network serialises
/// to the same bytes.
pub fn resolve(devices: &[Device]) -> Vec<FlowView> {
    let mut out: Vec<FlowView> = devices.iter().flat_map(|d| d.flows.iter().map(move |f| view(devices, d, f))).collect();
    out.sort_by(|a, b| (&a.device, a.direction, a.id).cmp(&(&b.device, b.direction, b.id)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Channel, SubscriptionStatus};

    fn flow(id: u16, direction: Direction, addr: &str, port: u16, channels: Vec<u16>) -> Flow {
        Flow {
            id,
            direction,
            multicast: false,
            address: Some(addr.parse().unwrap()),
            port: Some(port),
            channels,
            sample_rate: Some(48_000),
            encoding: Some(24),
            latency_us: Some(1000),
            peer: None,
        }
    }

    fn channel(n: u16, name: &str) -> (u16, Channel) {
        (n, Channel { number: n, name: name.into(), ..Channel::default() })
    }

    fn route(rx: u16, tx: &str) -> Subscription {
        Subscription {
            rx_device: "Desk".into(),
            rx_channel: rx,
            rx_channel_name: format!("{rx:02}"),
            tx_device: "Stage".into(),
            tx_channel_name: tx.into(),
            status: SubscriptionStatus::ConnectedUnicast,
        }
    }

    /// Stage (Kick, Snare) → Desk rx 1 ← Kick, rx 2 ← Snare, one unicast
    /// flow to 10.0.0.2:0x3801; `tx`/`rx` are what each end's reply decoded.
    fn network(tx: Vec<u16>, rx: Vec<u16>) -> Vec<Device> {
        let mut stage = Device::new("Stage");
        stage.tx = [channel(1, "Kick"), channel(2, "Snare")].into();
        stage.flows = vec![flow(1, Direction::Tx, "10.0.0.2", 0x3801, tx)];
        let mut desk = Device::new("Desk");
        desk.rx = [channel(1, "01"), channel(2, "02")].into();
        desk.subscriptions = vec![route(1, "Kick"), route(2, "Snare")];
        desk.flows = vec![flow(4, Direction::Rx, "10.0.0.2", 0x3801, rx)];
        vec![stage, desk]
    }

    #[test]
    fn modern_rx_channels_come_from_the_transmitters_slots() {
        // Modern: TX names its slots, RX names none.
        let views = resolve(&network(vec![2, 1], vec![]));
        let rx = views.iter().find(|v| v.key == "rx-4").unwrap();
        assert_eq!((rx.device.as_str(), rx.peer.as_deref(), rx.inferred), ("Desk", Some("Stage"), true));
        assert_eq!(rx.channels, vec![2, 1], "slot order follows the transmitter");
        assert_eq!(rx.slots[0].source.as_deref(), Some("Snare@Stage"));
        assert_eq!(rx.slots[1].name.as_deref(), Some("01"));
        let tx = views.iter().find(|v| v.key == "tx-1").unwrap();
        assert!(!tx.inferred);
        assert_eq!(tx.peer.as_deref(), Some("Desk"));
        assert_eq!(tx.slots.iter().map(|s| s.name.as_deref()).collect::<Vec<_>>(), [Some("Snare"), Some("Kick")]);
        assert_eq!(tx.slots[0].source, None);
    }

    #[test]
    fn legacy_tx_channels_come_from_the_receivers_slots() {
        // Legacy: RX names its slots (rx channels), unicast TX none.
        let views = resolve(&network(vec![], vec![1, 2]));
        let tx = views.iter().find(|v| v.key == "tx-1").unwrap();
        assert_eq!((tx.channels.clone(), tx.inferred), (vec![1, 2], true));
        assert_eq!(tx.slots[1].name.as_deref(), Some("Snare"));
        let rx = views.iter().find(|v| v.key == "rx-4").unwrap();
        assert!(!rx.inferred);
        assert_eq!(rx.slots[0].source.as_deref(), Some("Kick@Stage"));
    }

    #[test]
    fn with_neither_end_decoded_the_routes_to_the_peer_are_used() {
        let mut net = network(vec![], vec![]);
        net[0].flows[0].peer = Some("Desk".into());
        let views = resolve(&net);
        assert_eq!(views.iter().find(|v| v.key == "tx-1").unwrap().channels, vec![1, 2]);
        assert_eq!(views.iter().find(|v| v.key == "rx-4").unwrap().channels, vec![1, 2]);
        // Alone on the network, nothing can be inferred — and nothing is made up.
        let alone = resolve(&net[1..]);
        assert!(alone[0].channels.is_empty() && !alone[0].inferred && alone[0].peer.is_none());
    }

    #[test]
    fn order_is_device_then_tx_before_rx_then_id() {
        let mut net = network(vec![1], vec![1]);
        net[0].flows.push(flow(2, Direction::Rx, "10.0.0.9", 1, vec![]));
        let keys: Vec<(String, String)> = resolve(&net).into_iter().map(|v| (v.device, v.key)).collect();
        assert_eq!(keys, [("Desk".into(), "rx-4".into()), ("Stage".into(), "tx-1".into()), ("Stage".into(), "rx-2".into())]);
    }
}
