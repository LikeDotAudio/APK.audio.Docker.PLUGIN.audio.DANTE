// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! `Change` and `Invalidation`: what a publication says changed, and what
//! the controller must therefore re-read. `from_message_type`, `label` and
//! `invalidates` stay together — three views of one closed enum.

use super::consts::*;

/// Which part of a device a publication says changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Change {
    Topology,
    Interface,
    SwitchConfiguration,
    InterfaceStatistics,
    Clock,
    ClockDiagnostics,
    Versions,
    ManufacturerVersions,
    Identify,
    ClearConfiguration,
    SampleRate,
    Encoding,
    SampleRatePullup,
    Reboot,
    RoutingReady,
    TxChannels,
    RxChannels,
    TxLabels,
    TxFlows,
    RxFlows,
    /// Latency / generic property — the device name travels here too.
    Property,
    /// A device this one routes from renamed or changed.
    RoutingDevice,
    Aes67,
    Lock,
    Codec,
    Settings,
}

impl Change {
    pub fn from_message_type(t: u16) -> Option<Self> {
        Some(match t {
            MSG_TOPOLOGY_CHANGE => Change::Topology,
            MSG_INTERFACE_STATUS => Change::Interface,
            MSG_SWITCH_CONFIGURATION => Change::SwitchConfiguration,
            MSG_INTERFACE_STATISTICS => Change::InterfaceStatistics,
            MSG_CLOCK_STATUS => Change::Clock,
            MSG_CLOCK_MASTER_STATUS | MSG_CLOCK_UNICAST_STATUS | MSG_CLOCK_IDENTIFIER_STATUS => Change::ClockDiagnostics,
            MSG_VERSIONS_STATUS => Change::Versions,
            MSG_MANUFACTURER_VERSIONS => Change::ManufacturerVersions,
            MSG_IDENTIFY_ACK => Change::Identify,
            MSG_CLEAR_CONFIG_STATUS => Change::ClearConfiguration,
            MSG_SAMPLE_RATE_STATUS => Change::SampleRate,
            MSG_ENCODING_STATUS => Change::Encoding,
            MSG_SAMPLE_RATE_PULLUP_STATUS => Change::SampleRatePullup,
            MSG_DEVICE_REBOOT => Change::Reboot,
            MSG_ROUTING_READY => Change::RoutingReady,
            MSG_TX_CHANNEL_CHANGE => Change::TxChannels,
            MSG_RX_CHANNEL_CHANGE => Change::RxChannels,
            MSG_TX_LABEL_CHANGE => Change::TxLabels,
            MSG_TX_FLOW_CHANGE => Change::TxFlows,
            MSG_RX_FLOW_CHANGE => Change::RxFlows,
            MSG_PROPERTY_CHANGE => Change::Property,
            MSG_ROUTING_DEVICE_CHANGE => Change::RoutingDevice,
            MSG_AES67_STATUS => Change::Aes67,
            MSG_LOCK_STATUS => Change::Lock,
            MSG_CODEC_STATUS => Change::Codec,
            MSG_SETTINGS_CHANGE => Change::Settings,
            _ => return None,
        })
    }

    /// Human words, for logs and the event stream.
    pub fn label(&self) -> &'static str {
        match self {
            Change::Topology => "topology change",
            Change::Interface => "interface status",
            Change::SwitchConfiguration => "switch configuration",
            Change::InterfaceStatistics => "interface statistics",
            Change::Clock => "clock status",
            Change::ClockDiagnostics => "clock diagnostics",
            Change::Versions => "versions status",
            Change::ManufacturerVersions => "manufacturer versions",
            Change::Identify => "identify",
            Change::ClearConfiguration => "clear configuration status",
            Change::SampleRate => "sample rate status",
            Change::Encoding => "encoding status",
            Change::SampleRatePullup => "sample rate pull-up status",
            Change::Reboot => "device reboot",
            Change::RoutingReady => "routing ready",
            Change::TxChannels => "tx channel change",
            Change::RxChannels => "rx channel change",
            Change::TxLabels => "tx label change",
            Change::TxFlows => "tx flow change",
            Change::RxFlows => "rx flow change",
            Change::Property => "property change",
            Change::RoutingDevice => "routing device change",
            Change::Aes67 => "aes67 status",
            Change::Lock => "lock status",
            Change::Codec => "codec status",
            Change::Settings => "settings change",
        }
    }

    /// What the controller must re-read.
    pub fn invalidates(&self) -> Invalidation {
        let none = Invalidation::default();
        match self {
            Change::Reboot | Change::ClearConfiguration => Invalidation::all(),
            Change::TxChannels | Change::TxLabels => Invalidation { tx: true, ..none },
            Change::RxChannels => Invalidation { rx: true, ..none },
            Change::TxFlows => Invalidation { flows: true, ..none },
            // RX subscription status is derived from the receive flows.
            Change::RxFlows => Invalidation { rx: true, flows: true, ..none },
            Change::RoutingReady => Invalidation { rx: true, tx: true, flows: true, ..none },
            Change::RoutingDevice => Invalidation { rx: true, ..none },
            Change::Property => Invalidation { name: true, settings: true, ..none },
            Change::Versions | Change::ManufacturerVersions => Invalidation { name: true, ..none },
            Change::Clock | Change::ClockDiagnostics => Invalidation { clock: true, ..none },
            Change::SampleRate
            | Change::Encoding
            | Change::SampleRatePullup
            | Change::Aes67
            | Change::Lock
            | Change::Settings
            | Change::Topology
            | Change::Interface
            | Change::SwitchConfiguration => Invalidation { settings: true, ..none },
            Change::Identify | Change::InterfaceStatistics | Change::Codec => none,
        }
    }
}

/// What a notification says is stale. `flows` is an addition to the team
/// contract's five fields (TX/RX flow-change publications).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Invalidation {
    pub rx: bool,
    pub tx: bool,
    pub settings: bool,
    pub name: bool,
    pub clock: bool,
    pub flows: bool,
}

impl Invalidation {
    pub fn all() -> Self {
        Self { rx: true, tx: true, settings: true, name: true, clock: true, flows: true }
    }
    pub fn any(&self) -> bool {
        self.rx || self.tx || self.settings || self.name || self.clock || self.flows
    }
    /// Union — fold a burst of notifications into one re-read.
    pub fn merge(self, o: Self) -> Self {
        Self {
            rx: self.rx || o.rx,
            tx: self.tx || o.tx,
            settings: self.settings || o.settings,
            name: self.name || o.name,
            clock: self.clock || o.clock,
            flows: self.flows || o.flows,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;

    #[test]
    fn id_only_notifications_map_to_invalidations() {
        let mac = [0x00, 0x1D, 0xC1, 1, 2, 3];
        type Check = fn(&Invalidation) -> bool;
        let cases: [(u16, Check); 7] = [
            (MSG_RX_CHANNEL_CHANGE, |i| i.rx && !i.tx),
            (MSG_TX_CHANNEL_CHANGE, |i| i.tx && !i.rx),
            (MSG_TX_LABEL_CHANGE, |i| i.tx),
            (MSG_RX_FLOW_CHANGE, |i| i.rx && i.flows),
            (MSG_PROPERTY_CHANGE, |i| i.name && i.settings),
            (MSG_DEVICE_REBOOT, |i| *i == Invalidation::all()),
            (MSG_SETTINGS_CHANGE, |i| i.settings && !i.rx),
        ];
        for (t, check) in cases {
            let n = parse_notification(&encode_notification(mac, 9, t)).unwrap();
            assert!(matches!(n, Notification::Changed { .. }), "{t:#x}");
            assert!(check(&n.invalidates()), "{t:#x}");
            assert_eq!(n.device_mac(), Some(mac));
        }
        let o = parse_notification(&encode_notification(mac, 9, 0x7777)).unwrap();
        assert!(matches!(o, Notification::Other { message_type: 0x7777, .. }));
        assert!(!o.invalidates().any());
    }
}
