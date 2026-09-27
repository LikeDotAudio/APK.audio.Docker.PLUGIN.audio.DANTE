// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The 0x0100 routing-ready record.

use super::super::ProtocolError;
use super::super::bytes::read_u16;
use super::super::wire::errors::malformed;
use super::consts::{HEADER_LEN, MSG_ROUTING_READY, VERSION_DEVICE};
use super::header::{encode_packet, expect};
use super::identity::device_id_from_mac;

/// Routing readiness (message `0x0100`, fixed 40-byte packet).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingReady {
    /// `None` for a state code this parser does not know.
    pub ready: Option<bool>,
    pub state_code: u16,
    pub tx_channels: u16,
    pub rx_channels: u16,
}

pub fn parse_routing_ready(data: &[u8]) -> Result<RoutingReady, ProtocolError> {
    expect(data, MSG_ROUTING_READY)?;
    if data.len() != 0x28 {
        return Err(malformed("routing-ready record is not 40 bytes"));
    }
    let state_code = read_u16(data, 0x20).unwrap_or(0);
    Ok(RoutingReady {
        ready: match state_code {
            0x0101 => Some(true),
            0x0001 => Some(false),
            _ => None,
        },
        state_code,
        tx_channels: read_u16(data, 0x24).unwrap_or(0),
        rx_channels: read_u16(data, 0x26).unwrap_or(0),
    })
}

pub fn encode_routing_ready(mac: [u8; 6], message_id: u16, ready: bool, tx_channels: u16, rx_channels: u16) -> Vec<u8> {
    let mut tail = vec![0u8; 0x28 - HEADER_LEN];
    let state: u16 = if ready { 0x0101 } else { 0x0001 };
    tail[0x20 - HEADER_LEN..0x22 - HEADER_LEN].copy_from_slice(&state.to_be_bytes());
    tail[0x24 - HEADER_LEN..0x26 - HEADER_LEN].copy_from_slice(&tx_channels.to_be_bytes());
    tail[0x26 - HEADER_LEN..0x28 - HEADER_LEN].copy_from_slice(&rx_channels.to_be_bytes());
    encode_packet(message_id, device_id_from_mac(mac), VERSION_DEVICE, MSG_ROUTING_READY, &tail)
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::*;
    use super::super::*;
    use super::*;
    use crate::protocol::wire::test_support::hex;

    #[test]
    fn routing_ready_captures() {
        let s = parse_routing_ready(&hex(ROUTING_SETTLED)).unwrap();
        assert_eq!((s.ready, s.tx_channels, s.rx_channels), (Some(true), 128, 128));
        let t = parse_routing_ready(&hex(ROUTING_TRANSITIONAL)).unwrap();
        assert_eq!(t.ready, Some(false));
        let inv = parse_notification(&hex(ROUTING_SETTLED)).unwrap().invalidates();
        assert!(inv.rx && inv.tx && inv.flows && !inv.clock);
    }

    #[test]
    fn routing_ready_encoder_round_trips() {
        let mac = [0x00, 0x1D, 0xC1, 0xAA, 0xBB, 0xCC];
        let rr = parse_routing_ready(&encode_routing_ready(mac, 1, true, 64, 32)).unwrap();
        assert_eq!((rr.ready, rr.tx_channels, rr.rx_channels), (Some(true), 64, 32));
    }
}
