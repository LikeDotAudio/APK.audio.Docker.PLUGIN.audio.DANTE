// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The Dante domain, as plain data — the ONE vocabulary every other module
//! speaks.
//!
//! Owns: what a Dante device, channel, subscription, flow and clock ARE, as
//! values. Nothing here touches a socket, a broker or a clock. The protocol
//! codec parses wire bytes INTO these; the controller keeps them; the hooks
//! hand snapshots of them out; the bus writes them onto MQTT; the discovery
//! engine reads them back. One shape, so nothing translates twice.
//!
//! WHY THE KEY IS THE DEVICE NAME. A Dante device is addressed by its name
//! everywhere Dante itself addresses it — a subscription on the wire names the
//! TRANSMITTER DEVICE by name (`Ch1@Stagebox`), not by IP. DHCP moves the
//! addresses; renaming is a deliberate act of the operator. So `DeviceKey` is
//! the name, and the MAC is carried beside it for presence (which prefers it).
//!
//! Reference: chris-ritsen/network-audio-controller (public domain), whose
//! Python `netaudio.dante` package and Rust `netaudio-core` crate this model
//! is shaped after — see `packages/netaudio/src/netaudio/dante/{device,channel,
//! subscription,flows}.py` there.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// A device's identity on the Dante network: its advertised name.
pub type DeviceKey = String;

/// Which way a channel carries audio, from the device's point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// A transmit (source) channel — `tx`.
    Tx,
    /// A receive (destination) channel — `rx`.
    Rx,
}

/// One channel on one device.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Channel {
    /// 1-based channel number as Dante numbers them on the wire.
    pub number: u16,
    /// The name the device reports now (the user label when one is set).
    pub name: String,
    /// The factory name, when the device reports it separately.
    pub default_name: Option<String>,
    /// Sample rate advertised for this channel, Hz.
    pub sample_rate: Option<u32>,
    /// PCM bit depth (16/24/32).
    pub encoding: Option<u8>,
    /// Receiver-side status of the subscription on this channel, when RX.
    pub status: Option<SubscriptionStatus>,
    /// Signal presence from heartbeat/metering, when known.
    pub signal: Option<bool>,
    /// Last metered level, dBFS, when metering is running.
    pub level_dbfs: Option<f32>,
}

/// What a receiver says about one of its subscriptions. The numeric codes are
/// Audinate's; `SubscriptionStatus::from_code` is the one translator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionStatus {
    /// No subscription on this channel.
    None,
    /// Subscribed, resolved and audio is flowing (unicast).
    ConnectedUnicast,
    /// Subscribed, resolved and audio is flowing (multicast).
    ConnectedMulticast,
    /// Subscribed to a channel on the same device.
    SelfLoop,
    /// Subscribed but the transmitter cannot be found.
    Unresolved,
    /// Resolved, flow set up in progress.
    InProgress,
    /// The subscription failed for a reason the device named — the code is kept.
    Failed(u16),
    /// A status code this build does not know; kept, never guessed at.
    Unknown(u16),
}

/// One RX -> TX route: "receiver channel `rx_channel` on `rx_device` listens to
/// `tx_channel` on `tx_device`".
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Subscription {
    pub rx_device: DeviceKey,
    pub rx_channel: u16,
    pub rx_channel_name: String,
    pub tx_device: DeviceKey,
    pub tx_channel_name: String,
    pub status: SubscriptionStatus,
}

/// An audio flow — the unit Dante actually puts on the wire.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Flow {
    pub id: u16,
    pub direction: Direction,
    pub multicast: bool,
    /// Destination address (multicast group, or the receiver for unicast).
    pub address: Option<IpAddr>,
    pub port: Option<u16>,
    /// Channel numbers on this device carried by the flow, in slot order.
    pub channels: Vec<u16>,
    pub sample_rate: Option<u32>,
    pub encoding: Option<u8>,
    pub latency_us: Option<u32>,
    /// Peer device name, when the flow names one.
    pub peer: Option<DeviceKey>,
}

/// Clock state as heartbeat/conmon reports it.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ClockStatus {
    /// `leader` | `follower` | `passive` | `unknown` — lower-case, stable words.
    pub role: String,
    pub preferred_leader: Option<bool>,
    pub locked: Option<bool>,
    /// PTP grandmaster / leader identity, as text.
    pub leader_id: Option<String>,
    pub domain: Option<u8>,
    pub source: Option<String>,
}

/// Settings a controller can read and write.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DeviceSettings {
    pub sample_rate: Option<u32>,
    pub pull_up: Option<String>,
    pub encoding: Option<u8>,
    pub latency_us: Option<u32>,
    pub aes67_enabled: Option<bool>,
    pub locked: Option<bool>,
}

/// Where and how to reach a device — filled from mDNS, never guessed.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Endpoints {
    pub addresses: Vec<IpAddr>,
    pub hostname: String,
    /// ARC port from `_netaudio-arc._udp` SRV (typically 4440).
    pub arc_port: Option<u16>,
    /// CMC port from `_netaudio-cmc._udp` SRV.
    pub cmc_port: Option<u16>,
    /// DBC port from `_netaudio-dbc._udp` SRV.
    pub dbc_port: Option<u16>,
    /// Which of arc/cmc/dbc/chan/video have been advertised.
    pub services: Vec<String>,
}

/// Everything known about one device — the controller's record, and the
/// snapshot handed to every hook. Cheap to clone on purpose.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Device {
    pub name: DeviceKey,
    /// The name the manufacturer shipped (`server_name` / default name).
    pub default_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub model_id: Option<String>,
    pub software_version: Option<String>,
    pub firmware_version: Option<String>,
    pub mac: Option<String>,
    /// IEEE OUI owner of `mac` (MacLookup), beside the device's own claim.
    pub vendor: Option<String>,
    pub endpoints: Endpoints,
    pub settings: DeviceSettings,
    pub clock: ClockStatus,
    pub tx_count: u16,
    pub rx_count: u16,
    pub tx: BTreeMap<u16, Channel>,
    pub rx: BTreeMap<u16, Channel>,
    pub subscriptions: Vec<Subscription>,
    pub flows: Vec<Flow>,
    /// Raw TXT records from mDNS, lower-cased keys, per service tag.
    pub txt: BTreeMap<String, BTreeMap<String, String>>,
    /// True while any advertisement is live.
    pub online: bool,
    /// Unix seconds.
    pub first_seen: u64,
    pub last_seen: u64,
    /// Unix seconds of the last successful ARC interrogation, 0 for never.
    pub last_interrogated: u64,
    /// The last control error, human words, for display.
    pub last_error: Option<String>,
}

impl Device {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), ..Self::default() }
    }

    /// The first IPv4 address, else the first of any family.
    pub fn primary_address(&self) -> Option<IpAddr> {
        self.endpoints
            .addresses
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| self.endpoints.addresses.first())
            .copied()
    }
}

/// A request to change something. The controller's ONE command vocabulary —
/// the bus decodes MQTT into these, the CLI builds them from argv, hooks may
/// veto them. Serde-tagged so a JSON payload `{"op":"subscribe",…}` is one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Command {
    /// Route `tx_channel@tx_device` into `rx_channel` on `rx_device`.
    Subscribe { rx_device: DeviceKey, rx_channel: u16, tx_device: DeviceKey, tx_channel: String },
    /// Clear the subscription on one receive channel.
    Unsubscribe { rx_device: DeviceKey, rx_channel: u16 },
    SetDeviceName { device: DeviceKey, name: String },
    /// `name: None` resets to the default name.
    SetChannelName { device: DeviceKey, direction: Direction, channel: u16, name: Option<String> },
    SetSampleRate { device: DeviceKey, sample_rate: u32 },
    SetEncoding { device: DeviceKey, encoding: u8 },
    SetLatency { device: DeviceKey, latency_us: u32 },
    SetAes67 { device: DeviceKey, enabled: bool },
    SetPreferredLeader { device: DeviceKey, enabled: bool },
    /// Flash the device's identify LED.
    Identify { device: DeviceKey },
    /// Re-read everything from the device now.
    Refresh { device: DeviceKey },
}

impl Command {
    /// The device this command acts on (the receiver, for routing).
    pub fn target(&self) -> &str {
        match self {
            Command::Subscribe { rx_device, .. } | Command::Unsubscribe { rx_device, .. } => rx_device,
            Command::SetDeviceName { device, .. }
            | Command::SetChannelName { device, .. }
            | Command::SetSampleRate { device, .. }
            | Command::SetEncoding { device, .. }
            | Command::SetLatency { device, .. }
            | Command::SetAes67 { device, .. }
            | Command::SetPreferredLeader { device, .. }
            | Command::Identify { device }
            | Command::Refresh { device } => device,
        }
    }
}

/// What came back from a command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandOutcome {
    pub command: Command,
    pub ok: bool,
    /// Human words — the device's result code named, or the transport error.
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_is_one_json_object_with_an_op() {
        let c: Command = serde_json::from_str(
            r#"{"op":"subscribe","rx_device":"Desk","rx_channel":3,"tx_device":"Stagebox","tx_channel":"Ch1"}"#,
        )
        .unwrap();
        assert_eq!(c.target(), "Desk");
        assert!(serde_json::to_string(&c).unwrap().contains(r#""op":"subscribe""#));
    }

    #[test]
    fn the_primary_address_prefers_ipv4() {
        let mut d = Device::new("x");
        d.endpoints.addresses = vec!["fe80::1".parse().unwrap(), "10.0.0.5".parse().unwrap()];
        assert_eq!(d.primary_address(), Some("10.0.0.5".parse().unwrap()));
    }
}

/// One mDNS observation, as the browser hands it to the controller. The
/// browser owns HOW these are heard (mdns-sd today); the controller only ever
/// sees these two shapes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Advertisement {
    Resolved {
        /// `arc` | `cmc` | `dbc` | `chan` | `video` — the short tag.
        service: String,
        /// The full mDNS instance name, the key a later `Removed` names.
        fullname: String,
        /// The device this advertisement belongs to (`Ch1@Desk` -> `Desk`).
        device: DeviceKey,
        /// The channel part of a `_netaudio-chan` instance, when there is one.
        channel: Option<String>,
        hostname: String,
        addresses: Vec<IpAddr>,
        port: u16,
        /// TXT, keys lower-cased.
        txt: BTreeMap<String, String>,
    },
    Removed { service: String, fullname: String, device: DeviceKey },
}
