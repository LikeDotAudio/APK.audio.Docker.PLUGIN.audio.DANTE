// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! `Notification` and `parse_notification`: turning anything heard on
//! 224.0.0.231:8702 (or a unicast reply from 8700) into a typed publication;
//! plus the simulator's bare publications (identify ack, "something changed").

use super::super::bytes::read_u16;
use super::super::{PROTOCOL_SETTINGS, ProtocolError};
use super::aes67::{Aes67Status, parse_aes67_status};
use super::change::{Change, Invalidation};
use super::clock_status::{ClockDetail, parse_clock_detail};
use super::configurable::{ConfigurableStatus, parse_encoding_status, parse_sample_rate_pullup_status, parse_sample_rate_status};
use super::consts::{
    MAGIC, MAGIC_AT, MSG_AES67_STATUS, MSG_CLOCK_STATUS, MSG_ENCODING_STATUS, MSG_IDENTIFY_ACK, MSG_LOCK_STATUS,
    MSG_ROUTING_READY, MSG_SAMPLE_RATE_PULLUP_STATUS, MSG_SAMPLE_RATE_STATUS, VERSION_DEVICE,
};
use super::header::{Origin, encode_packet, origin_of};
use super::identity::device_id_from_mac;
use super::lock::{LockStatus, parse_lock_status_detail};
use super::routing_ready::{RoutingReady, parse_routing_ready};
use crate::model::ClockStatus;
#[cfg(doc)]
use super::consts::MSG_RX_CHANNEL_CHANGE;

/// A device confirming identify (message `0x0062`, captured from an AVIO).
pub fn encode_identify_ack(mac: [u8; 6], message_id: u16) -> Vec<u8> {
    encode_packet(message_id, device_id_from_mac(mac), 0x0738, MSG_IDENTIFY_ACK, &[0; 4])
}

/// A bare "something changed" publication (`message_type` e.g.
/// [`MSG_RX_CHANNEL_CHANGE`]) for the simulator.
pub fn encode_notification(mac: [u8; 6], message_id: u16, message_type: u16) -> Vec<u8> {
    encode_packet(message_id, device_id_from_mac(mac), VERSION_DEVICE, message_type, &[0; 4])
}

/// One publication from a device. Every variant carries its [`Origin`]; match
/// with `..` (`Notification::Other { message_type, .. }`).
#[derive(Debug, Clone, PartialEq)]
pub enum Notification {
    IdentifyAck { origin: Origin },
    Clock { origin: Origin, status: ClockDetail },
    SampleRate { origin: Origin, status: ConfigurableStatus },
    Encoding { origin: Origin, status: ConfigurableStatus },
    SampleRatePullup { origin: Origin, status: ConfigurableStatus },
    Aes67 { origin: Origin, status: Aes67Status },
    Lock { origin: Origin, status: LockStatus },
    RoutingReady { origin: Origin, status: RoutingReady },
    /// A publication whose meaning is only "this changed — re-read it".
    Changed { origin: Origin, change: Change },
    /// A known status record whose body failed to parse. It still invalidates
    /// what it names — a broken clock record means the clock view is stale.
    Malformed { origin: Origin, change: Change, reason: String },
    Other { origin: Origin, message_type: u16 },
}

impl Notification {
    pub fn origin(&self) -> &Origin {
        match self {
            Notification::IdentifyAck { origin }
            | Notification::Clock { origin, .. }
            | Notification::SampleRate { origin, .. }
            | Notification::Encoding { origin, .. }
            | Notification::SampleRatePullup { origin, .. }
            | Notification::Aes67 { origin, .. }
            | Notification::Lock { origin, .. }
            | Notification::RoutingReady { origin, .. }
            | Notification::Changed { origin, .. }
            | Notification::Malformed { origin, .. }
            | Notification::Other { origin, .. } => origin,
        }
    }

    /// The sending device's MAC — the controller maps it (or the source IP)
    /// to a device.
    pub fn device_mac(&self) -> Option<[u8; 6]> {
        self.origin().device_mac()
    }

    pub fn message_type(&self) -> u16 {
        self.origin().message_type
    }

    /// What this publication is about.
    pub fn change(&self) -> Option<Change> {
        match self {
            Notification::IdentifyAck { .. } => Some(Change::Identify),
            Notification::Clock { .. } => Some(Change::Clock),
            Notification::SampleRate { .. } => Some(Change::SampleRate),
            Notification::Encoding { .. } => Some(Change::Encoding),
            Notification::SampleRatePullup { .. } => Some(Change::SampleRatePullup),
            Notification::Aes67 { .. } => Some(Change::Aes67),
            Notification::Lock { .. } => Some(Change::Lock),
            Notification::RoutingReady { .. } => Some(Change::RoutingReady),
            Notification::Changed { change, .. } | Notification::Malformed { change, .. } => Some(*change),
            Notification::Other { .. } => None,
        }
    }

    /// What the controller should re-read because of this publication.
    pub fn invalidates(&self) -> Invalidation {
        self.change().map(|c| c.invalidates()).unwrap_or_default()
    }

    /// The clock view this publication carries, if any.
    pub fn clock(&self) -> Option<ClockStatus> {
        match self {
            Notification::Clock { status, .. } => Some(status.to_model()),
            _ => None,
        }
    }
}

/// Parse anything heard on 224.0.0.231:8702 (or a unicast reply from 8700).
///
/// Settings-protocol records the module understands become typed variants;
/// other publications — any protocol id, as the reference treats them — carry
/// their message type at bytes 26..28 and become [`Notification::Changed`] or
/// [`Notification::Other`]. Errors only for datagrams too short to name
/// themselves, or whose length field disagrees with the datagram.
pub fn parse_notification(data: &[u8]) -> Result<Notification, ProtocolError> {
    let origin = origin_of(data)?;
    let t = origin.message_type;
    let is_settings = origin.protocol_id == PROTOCOL_SETTINGS;
    if is_settings && usize::from(read_u16(data, 2).unwrap_or(0)) != data.len() {
        return Err(ProtocolError::BadLength);
    }
    let change = Change::from_message_type(t);
    if !(is_settings && &data[MAGIC_AT..MAGIC_AT + 8] == MAGIC) {
        return Ok(match change {
            Some(change) => Notification::Changed { origin, change },
            None => Notification::Other { origin, message_type: t },
        });
    }
    fn typed<T>(origin: Origin, change: Change, r: Result<T, ProtocolError>, f: impl FnOnce(T) -> Notification) -> Notification {
        match r {
            Ok(v) => f(v),
            Err(e) => Notification::Malformed { origin, change, reason: e.to_string() },
        }
    }
    Ok(match t {
        MSG_IDENTIFY_ACK => Notification::IdentifyAck { origin },
        MSG_CLOCK_STATUS => typed(origin, Change::Clock, parse_clock_detail(data), |status| Notification::Clock { origin, status }),
        MSG_SAMPLE_RATE_STATUS => {
            typed(origin, Change::SampleRate, parse_sample_rate_status(data), |status| Notification::SampleRate { origin, status })
        }
        MSG_ENCODING_STATUS => typed(origin, Change::Encoding, parse_encoding_status(data), |status| Notification::Encoding { origin, status }),
        MSG_SAMPLE_RATE_PULLUP_STATUS => typed(origin, Change::SampleRatePullup, parse_sample_rate_pullup_status(data), |status| {
            Notification::SampleRatePullup { origin, status }
        }),
        MSG_AES67_STATUS => typed(origin, Change::Aes67, parse_aes67_status(data), |status| Notification::Aes67 { origin, status }),
        MSG_LOCK_STATUS => typed(origin, Change::Lock, parse_lock_status_detail(data), |status| Notification::Lock { origin, status }),
        MSG_ROUTING_READY => {
            typed(origin, Change::RoutingReady, parse_routing_ready(data), |status| Notification::RoutingReady { origin, status })
        }
        _ => match change {
            Some(change) => Notification::Changed { origin, change },
            None => Notification::Other { origin, message_type: t },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::super::*;
    use super::*;
    use crate::protocol::wire::test_support::hex;

    #[test]
    fn identify_ack_and_clear_config_and_diagnostics() {
        let n = parse_notification(&hex(IDENTIFY_ACK)).unwrap();
        assert!(matches!(n, Notification::IdentifyAck { .. }));
        assert_eq!(n.device_mac(), Some([0x00, 0x1D, 0xC1, 0x50, 0x7B, 0x8D]));
        assert!(!n.invalidates().any());
        let c = parse_notification(&hex(CLEAR_CONFIG)).unwrap();
        assert_eq!(c.change(), Some(Change::ClearConfiguration));
        assert_eq!(c.invalidates(), Invalidation::all());
        let d = parse_notification(&hex(CLOCK_UNICAST_DIAG)).unwrap();
        assert_eq!(d.change(), Some(Change::ClockDiagnostics));
        assert!(d.invalidates().clock && !d.invalidates().settings);
    }

    #[test]
    fn non_settings_protocol_uses_bytes_26_28() {
        let mut p = vec![0u8; 32];
        p[0..2].copy_from_slice(&0x2729u16.to_be_bytes());
        p[2..4].copy_from_slice(&999u16.to_be_bytes()); // not checked for non-FFFF
        p[26..28].copy_from_slice(&MSG_RX_CHANNEL_CHANGE.to_be_bytes());
        let n = parse_notification(&p).unwrap();
        assert_eq!(n.change(), Some(Change::RxChannels));
    }

    #[test]
    fn malformed_status_still_invalidates() {
        let mut bad = hex(CLOCK_FOLLOWER);
        bad[24 + 0x2C..24 + 0x2E].copy_from_slice(&0xFFFFu16.to_be_bytes());
        let n = parse_notification(&bad).unwrap();
        assert!(matches!(n, Notification::Malformed { change: Change::Clock, .. }));
        assert!(n.invalidates().clock);
        let mut aes = encode_aes67_status(HOST, 1, Aes67Status { current: true, configured: true });
        aes[AES67_STATE_AT] = 9;
        assert!(matches!(parse_notification(&aes).unwrap(), Notification::Malformed { change: Change::Aes67, .. }));
    }

    #[test]
    fn identify_ack_encoder_round_trips() {
        let mac = [0x00, 0x1D, 0xC1, 0xAA, 0xBB, 0xCC];
        let ack = parse_notification(&encode_identify_ack(mac, 3)).unwrap();
        assert!(matches!(ack, Notification::IdentifyAck { .. }));
        assert_eq!(ack.device_mac(), Some(mac));
    }
}
