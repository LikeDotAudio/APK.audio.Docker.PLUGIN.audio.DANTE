// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Shared test fixtures for `bus::*`: a hook on a channel, and the
//! desk/stagebox devices the tests route between. `#[cfg(test)]` only.

use super::{BusConfig, BusHook, Publication};
use crate::model::{Device, Direction, Subscription, SubscriptionStatus};
use std::sync::mpsc::Receiver;
use std::time::Duration;

pub(super) fn hook() -> (BusHook, Receiver<Publication>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let config = BusConfig { meter_interval: Duration::from_secs(3600), presence: false };
    (BusHook::new(tx, config, Box::new(|_: &[String]| (None, Some("Audinate".into())))), rx)
}

pub(super) fn drain(rx: &Receiver<Publication>) -> Vec<Publication> {
    rx.try_iter().collect()
}

pub(super) fn desk() -> Device {
    let mut d = Device::new("Desk");
    d.online = true;
    d.manufacturer = Some("Yamaha".into());
    d.model = Some("CL5".into());
    d.mac = Some("00:1d:c1:00:00:01".into());
    d.tx_count = 64;
    d.rx_count = 64;
    d.endpoints.addresses = vec!["10.0.0.5".parse().unwrap()];
    d.endpoints.hostname = "Desk.local".into();
    d.endpoints.arc_port = Some(4440);
    d.endpoints.services = vec!["arc".into(), "cmc".into()];
    d
}

pub(super) fn sub(ch: u16) -> Subscription {
    Subscription {
        rx_device: "Desk".into(),
        rx_channel: ch,
        rx_channel_name: format!("{ch:02}"),
        tx_device: "Stagebox".into(),
        tx_channel_name: "Ch1".into(),
        status: SubscriptionStatus::ConnectedUnicast,
    }
}

pub(super) fn flow(id: u16, direction: Direction, channels: Vec<u16>) -> crate::model::Flow {
    crate::model::Flow {
        id,
        direction,
        multicast: false,
        address: Some("10.0.0.5".parse().unwrap()),
        port: Some(0x3801),
        channels,
        sample_rate: Some(48_000),
        encoding: Some(24),
        latency_us: Some(1000),
        peer: None,
    }
}

/// Stagebox TX flow 1 (Kick, Ch2) → Desk RX flow 4 (modern: no channels).
pub(super) fn stagebox() -> Device {
    let mut d = Device::new("Stagebox");
    d.online = true;
    d.last_interrogated = 1;
    for (n, name) in [(1u16, "Ch1"), (2, "Ch2")] {
        d.tx.insert(n, crate::model::Channel { number: n, name: name.into(), ..Default::default() });
    }
    d.flows = vec![flow(1, Direction::Tx, vec![1, 2])];
    d
}

pub(super) fn routed_desk() -> Device {
    let mut d = desk();
    d.last_interrogated = 1;
    let mut s2 = sub(2);
    s2.tx_channel_name = "Ch2".into();
    d.subscriptions = vec![sub(1), s2];
    d.flows = vec![flow(4, Direction::Rx, vec![])];
    d
}

pub(super) fn retained(out: &[Publication], topic: &str) -> Option<String> {
    out.iter().rev().find(|p| p.topic == topic && p.retain).map(Publication::payload_str)
}
