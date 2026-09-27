// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The sans-IO device: its model (channels, flows, [`PeerOp`], [`Seen`],
//! [`DeviceState`]) and the protocol-id dispatch in [`DeviceState::handle`].
//! What each request answers lives in the sibling files.

mod arc;
mod channels;
mod conmon;
mod flows_legacy;
mod flows_modern;
mod info;
mod routing;
mod unsolicited;

use super::config::VirtualDeviceConfig;
use super::wire::rd16;
use crate::protocol::{
    PROTOCOL_ARC, PROTOCOL_ARC_2729, PROTOCOL_ARC_2801, PROTOCOL_ARC_2809, PROTOCOL_ARC_280F, PROTOCOL_CMC,
    PROTOCOL_SETTINGS,
};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// One channel as the sim holds it: the factory name and the user label.
#[derive(Debug, Clone, PartialEq)]
pub struct SimChannel {
    pub default_name: String,
    pub label: Option<String>,
}

impl SimChannel {
    fn new(name: &str) -> Self {
        Self { default_name: name.to_string(), label: None }
    }
    /// What the device calls this channel now.
    pub fn name(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.default_name)
    }
}

/// A transmit flow the sim is sending. Unicast ones exist because some
/// receiver routed from this device — the receiver's sim tells this one
/// ([`PeerOp`]), as a real receiver sets the flow up with its transmitter.
#[derive(Debug, Clone, PartialEq)]
pub struct SimTxFlow {
    pub id: u16,
    pub multicast: bool,
    /// The receiving device's name (unicast).
    pub receiver: Option<String>,
    /// Destination: the receiver's address and receive port (unicast), or
    /// the group (multicast).
    pub address: Option<Ipv4Addr>,
    pub port: u16,
    /// This device's TX channel per slot, slot order; 0 = unresolved slot.
    pub channels: Vec<u16>,
}

/// A receive flow: one per transmitting device this one routes from.
#[derive(Debug, Clone, PartialEq)]
pub struct SimRxFlow {
    pub id: u16,
    pub transmitter: String,
    /// Where the flow lands: this device's address, port 0x3800 + id.
    pub address: Option<Ipv4Addr>,
    pub port: u16,
    /// Per slot: the TX channel name it carries and the RX channels it feeds.
    pub slots: Vec<(String, Vec<u16>)>,
}

/// What a receiver asks of its transmitter when its routes change: "send me
/// these channels, in this slot order, to address:port" — an empty list
/// tears the flow down. Delivered between linked sims by [`link`](crate::sim::link).
#[derive(Debug, Clone, PartialEq)]
pub enum PeerOp {
    UnicastFlow { tx_device: String, rx_device: String, address: Option<Ipv4Addr>, port: u16, tx_channels: Vec<String> },
}

/// Which protocol and opcode (or conmon message type) the sim was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub protocol_id: u16,
    pub opcode: u16,
}

/// Everything the virtual device knows and can be told to change. Public so a
/// test can read it back, or set it behind the controller's back to prove a
/// refresh notices.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceState {
    pub name: String,
    pub default_name: String,
    pub manufacturer: String,
    pub model: String,
    pub model_id: String,
    pub software_version: String,
    pub mac: [u8; 6],
    pub tx: Vec<SimChannel>,
    pub rx: Vec<SimChannel>,
    /// rx channel -> (tx channel name, tx device name).
    pub subscriptions: BTreeMap<u16, (String, String)>,
    pub sample_rate: u32,
    pub supported_sample_rates: Vec<u32>,
    pub encoding: u8,
    pub supported_encodings: Vec<u8>,
    pub latency_ns: u32,
    pub clock_leader: bool,
    pub preferred_leader: bool,
    pub aes67: bool,
    /// How many identify requests arrived.
    pub identify_count: u32,
    /// Every request, in arrival order.
    pub seen: Vec<Seen>,
    /// Sequence counter for unsolicited (notification/heartbeat) packets.
    pub notification_seq: u16,
    /// Publications the device would multicast to 224.0.0.231:8702 as a
    /// result of the requests it handled — WHY: real Dante answers conmon
    /// writes by PUBLISHING the new status, not with a matched reply, and
    /// the controller confirms writes by hearing it. Drained by
    /// [`VirtualDevice`] into its notification sink (or `take_notifications`).
    pub outbox: Vec<Vec<u8>>,
    /// See [`VirtualDeviceConfig::modern_flows`].
    pub modern_flows: Option<u16>,
    pub advertise_flow_generation: bool,
    /// This device's own address (where its RX flows land), once bound.
    pub address: Option<Ipv4Addr>,
    pub tx_flows: BTreeMap<u16, SimTxFlow>,
    pub rx_flows: BTreeMap<u16, SimRxFlow>,
    /// Requests for transmitters, drained by [`VirtualDevice`] to linked sims.
    pub peer_ops: Vec<PeerOp>,
}

impl DeviceState {
    pub fn new(config: &VirtualDeviceConfig) -> Self {
        Self {
            name: config.name.clone(),
            default_name: config.name.clone(),
            manufacturer: config.manufacturer.clone(),
            model: config.model.clone(),
            model_id: config.model_id.clone(),
            software_version: config.software_version.clone(),
            mac: config.mac,
            tx: config.tx_channels.iter().map(|n| SimChannel::new(n)).collect(),
            rx: config.rx_channels.iter().map(|n| SimChannel::new(n)).collect(),
            subscriptions: config
                .subscriptions
                .iter()
                .map(|(rx, ch, dev)| (*rx, (ch.clone(), dev.clone())))
                .collect(),
            sample_rate: config.sample_rate,
            supported_sample_rates: config.supported_sample_rates.clone(),
            encoding: config.encoding,
            supported_encodings: config.supported_encodings.clone(),
            latency_ns: config.latency_us.saturating_mul(1_000),
            clock_leader: config.clock_leader,
            preferred_leader: config.preferred_leader,
            aes67: config.aes67,
            identify_count: 0,
            seen: Vec::new(),
            notification_seq: 1,
            outbox: Vec::new(),
            modern_flows: config.modern_flows,
            advertise_flow_generation: config.advertise_flow_generation,
            address: None,
            tx_flows: BTreeMap::new(),
            rx_flows: BTreeMap::new(),
            peer_ops: Vec::new(),
        }
        .with_rx_flows()
    }

    fn with_rx_flows(mut self) -> Self {
        self.rebuild_rx_flows();
        self
    }

    /// Where this device's RX flows land. Rebuilds them with the new address
    /// (tearing down the old ones at their transmitters first).
    pub fn set_address(&mut self, address: Ipv4Addr) {
        let before = std::mem::take(&mut self.subscriptions);
        self.rebuild_rx_flows();
        self.address = Some(address);
        self.subscriptions = before;
        self.rebuild_rx_flows();
    }

    /// Answer one datagram. `None` = the device stays silent (malformed or
    /// not addressed to anything the sim implements).
    pub fn handle(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let protocol_id = rd16(data, 0)?;
        if usize::from(rd16(data, 2)?) != data.len() || data.len() < 8 {
            return None; // the length field must agree, as on a real device
        }
        match protocol_id {
            PROTOCOL_ARC | PROTOCOL_ARC_2729 | PROTOCOL_ARC_2801 | PROTOCOL_ARC_2809
            | PROTOCOL_ARC_280F => {
                let opcode = rd16(data, 6)?;
                self.seen.push(Seen { protocol_id, opcode });
                Some(self.handle_arc(protocol_id, opcode, data))
            }
            PROTOCOL_CMC => {
                let opcode = rd16(data, 6)?;
                self.seen.push(Seen { protocol_id, opcode });
                Some(self.handle_cmc(data))
            }
            PROTOCOL_SETTINGS if data.get(16..24) == Some(b"Audinate") => {
                let message_type = rd16(data, 26)?;
                self.seen.push(Seen { protocol_id, opcode: message_type });
                self.handle_conmon(message_type, data)
            }
            _ => None,
        }
    }

    /// Has a request with this opcode arrived?
    pub fn saw(&self, opcode: u16) -> bool {
        self.seen.iter().any(|s| s.opcode == opcode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::test_support::*;

    #[test]
    fn hostile_bytes_never_panic() {
        let mut s = state(3, 3);
        for len in 0..200usize {
            let mut d: Vec<u8> = (0..len).map(|i| ((i * 73 + len * 19) & 0xFF) as u8).collect();
            let _ = s.handle(&d);
            if len >= 4 {
                d[2..4].copy_from_slice(&(len as u16).to_be_bytes());
                for pid in [PROTOCOL_ARC, PROTOCOL_CMC, PROTOCOL_SETTINGS] {
                    d[0..2].copy_from_slice(&pid.to_be_bytes());
                    let _ = s.handle(&d);
                }
            }
        }
    }
}
