// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! `ArcRequest`: a request this module builds, decoded back into intent —
//! the simulator's side of every builder.

use super::super::bytes::{read_cstr_strict, read_u16, read_u32, read_u8};
use super::super::wire::envelope::{Envelope, HEADER_SIZE, envelope, is_arc_protocol};
use super::super::wire::errors::{malformed, truncated};
use super::super::ProtocolError;
use super::consts::{
    LATENCY_SET_PREAMBLE, OPCODE_CHANNEL_COUNT, OPCODE_DEVICE_INFO, OPCODE_DEVICE_NAME, OPCODE_DEVICE_NAME_SET,
    OPCODE_DEVICE_SETTINGS, OPCODE_DEVICE_SETTINGS_SET, OPCODE_RX_CHANNEL_NAME_SET, OPCODE_RX_CHANNEL_NAME_SET_MODERN,
    OPCODE_TX_CHANNEL_NAME_SET, OPCODE_TX_CHANNEL_NAMES, OPCODE_TX_CHANNELS,
};
use crate::model::Direction;

/// A request this module knows how to build, decoded back — so a simulated
/// device answers from exactly the same byte layouts the controller sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArcRequest {
    ChannelCount,
    DeviceName,
    SetDeviceName(String),
    ResetDeviceName,
    DeviceInfo,
    DeviceSettings,
    /// First channel of the requested page.
    TxChannels { first: u16 },
    TxChannelNames { first: u16, last: u16 },
    SetChannelName { direction: Direction, channel: u16, name: Option<String> },
    SetLatencyNs(u32),
    /// Any other opcode — for the other protocol modules to decode.
    Other { opcode: u16 },
}

fn name_at(data: &[u8], off: usize) -> Result<String, ProtocolError> {
    read_cstr_strict(data, off).ok_or_else(|| malformed("request name is unterminated"))
}

pub fn decode_request(data: &[u8]) -> Result<(Envelope<'_>, ArcRequest), ProtocolError> {
    let env = envelope(data)?;
    if !is_arc_protocol(env.protocol_id) {
        return Err(ProtocolError::Unexpected { protocol_id: env.protocol_id, opcode: env.opcode });
    }
    let b = env.body;
    let short = || truncated(HEADER_SIZE + 6, data.len());
    let req = match env.opcode {
        OPCODE_CHANNEL_COUNT => ArcRequest::ChannelCount,
        OPCODE_DEVICE_NAME => ArcRequest::DeviceName,
        OPCODE_DEVICE_INFO => ArcRequest::DeviceInfo,
        OPCODE_DEVICE_SETTINGS => ArcRequest::DeviceSettings,
        OPCODE_DEVICE_NAME_SET if b.is_empty() => ArcRequest::ResetDeviceName,
        OPCODE_DEVICE_NAME_SET => ArcRequest::SetDeviceName(name_at(data, HEADER_SIZE)?),
        OPCODE_TX_CHANNELS => ArcRequest::TxChannels { first: read_u16(b, 2).ok_or_else(short)? },
        OPCODE_TX_CHANNEL_NAMES => ArcRequest::TxChannelNames {
            first: read_u16(b, 2).ok_or_else(short)?,
            last: read_u16(b, 4).ok_or_else(short)?,
        },
        OPCODE_RX_CHANNEL_NAME_SET | OPCODE_TX_CHANNEL_NAME_SET => {
            let (direction, ch_off, ptr_off, fixed) = if env.opcode == OPCODE_RX_CHANNEL_NAME_SET {
                (Direction::Rx, 3, 4, 10)
            } else {
                (Direction::Tx, 5, 6, 14)
            };
            if b.len() < fixed {
                return Err(truncated(HEADER_SIZE + fixed, data.len()));
            }
            let channel = u16::from(read_u8(b, ch_off).ok_or_else(short)?);
            let name = if b.len() > fixed {
                let ptr = usize::from(read_u16(b, ptr_off).ok_or_else(short)?);
                Some(name_at(data, ptr.max(HEADER_SIZE + fixed))?)
            } else {
                None
            };
            ArcRequest::SetChannelName { direction, channel, name }
        }
        OPCODE_RX_CHANNEL_NAME_SET_MODERN => {
            let channel = read_u16(b, 10).ok_or(truncated(HEADER_SIZE + 16, data.len()))?;
            if b.len() < 16 {
                return Err(truncated(HEADER_SIZE + 16, data.len()));
            }
            ArcRequest::SetChannelName { direction: Direction::Rx, channel, name: Some(name_at(data, HEADER_SIZE + 16)?) }
        }
        OPCODE_DEVICE_SETTINGS_SET if b.len() == LATENCY_SET_PREAMBLE.len() + 8 && b.starts_with(&LATENCY_SET_PREAMBLE) => {
            ArcRequest::SetLatencyNs(read_u32(b, LATENCY_SET_PREAMBLE.len()).ok_or_else(short)?)
        }
        opcode => ArcRequest::Other { opcode },
    };
    Ok((env, req))
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;
    use crate::protocol::wire::test_support::*;
    use crate::protocol::*;

    #[test]
    fn simple_queries_match_golden_bytes() {
        assert_eq!(request_device_info(0).bytes, hex("27ff000a000010030000"));
        assert_eq!(request_device_name(7).bytes, hex("27ff000a000710020000"));
        assert_eq!(request_channel_count(1).bytes, hex("27ff000a000110000000"));
        assert_eq!(request_device_settings(0).bytes, hex("27ff000a000011000000"));
        assert_eq!(request_reset_device_name(0).bytes, hex("27ff000a000010010000"));
        assert_eq!(request_channel_count_for(PROTOCOL_ARC_2809, 0x72).unwrap().bytes, hex("2809000a007210000000"));
        assert_eq!(request_device_info_for(PROTOCOL_ARC_2809, 0x74).unwrap().bytes, hex("2809000a007410030000"));
        for bad in [0, PROTOCOL_ARC_2729, PROTOCOL_ARC_2801, PROTOCOL_ARC_280F, u16::MAX] {
            assert!(request_channel_count_for(bad, 0).is_err());
            assert!(request_device_info_for(bad, 0).is_err());
        }
    }

    #[test]
    fn decode_request_inverts_every_builder() {
        let d = |r: Request| decode_request(&r.bytes).map(|(_, a)| a);
        assert_eq!(d(request_channel_count(1)), Ok(ArcRequest::ChannelCount));
        assert_eq!(d(request_device_name(1)), Ok(ArcRequest::DeviceName));
        assert_eq!(d(request_device_info(1)), Ok(ArcRequest::DeviceInfo));
        assert_eq!(d(request_device_settings(1)), Ok(ArcRequest::DeviceSettings));
        assert_eq!(d(request_reset_device_name(1)), Ok(ArcRequest::ResetDeviceName));
        assert_eq!(d(request_set_device_name(1, "Desk").unwrap()), Ok(ArcRequest::SetDeviceName("Desk".into())));
        assert_eq!(d(request_tx_channels(1, 2)), Ok(ArcRequest::TxChannels { first: 65 }));
        assert_eq!(d(request_tx_channel_names(1, 0)), Ok(ArcRequest::TxChannelNames { first: 1, last: 32 }));
        assert_eq!(d(request_set_latency(1, 250)), Ok(ArcRequest::SetLatencyNs(250_000)));
        for dir in [Direction::Rx, Direction::Tx] {
            assert_eq!(
                d(request_set_channel_name(1, dir, 9, Some("vox")).unwrap()),
                Ok(ArcRequest::SetChannelName { direction: dir, channel: 9, name: Some("vox".into()) })
            );
            assert_eq!(
                d(request_set_channel_name(1, dir, 9, None).unwrap()),
                Ok(ArcRequest::SetChannelName { direction: dir, channel: 9, name: None })
            );
        }
        assert_eq!(
            d(request_set_channel_name_for(PROTOCOL_ARC_2809, 1, Direction::Rx, 300, "vox").unwrap()),
            Ok(ArcRequest::SetChannelName { direction: Direction::Rx, channel: 300, name: Some("vox".into()) })
        );
        assert_eq!(d(build(PROTOCOL_ARC, 1, 0x3000, &[0, 1, 0, 1, 0, 0])), Ok(ArcRequest::Other { opcode: 0x3000 }));
        assert!(decode_request(&[0x12, 0x00, 0x00, 0x0A, 0, 0, 0, 0, 0, 0]).is_err());
    }
}
