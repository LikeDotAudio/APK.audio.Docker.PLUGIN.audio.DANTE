// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The 28-byte settings-protocol header, both ways: `encode_packet` writes
//! it, `origin_of` / `settings_record` / `expect` read and check it. Not the
//! ARC envelope — a different wire (`protocol::wire::envelope` is ARC's).

use super::super::bytes::read_u16;
use super::super::wire::errors::{malformed, truncated};
use super::super::{DEVICE_SETTINGS_PORT, PROTOCOL_SETTINGS, ProtocolError, Request};
use super::consts::{HEADER_LEN, MAGIC, MAGIC_AT, MESSAGE_TYPE_AT, VERSION_AT};
use super::identity::{device_id_from_mac, device_mac_from_id};

/// One settings-protocol packet: header + `tail` (everything after the
/// message type). Used for requests AND for the simulator's publications —
/// the wire shape is the same in both directions.
pub fn encode_packet(message_id: u16, sender: [u8; 8], version: u16, message_type: u16, tail: &[u8]) -> Vec<u8> {
    let length = HEADER_LEN + tail.len();
    let mut p = Vec::with_capacity(length);
    p.extend_from_slice(&PROTOCOL_SETTINGS.to_be_bytes());
    // Every tail built in this crate is far below 64 KiB; clamp rather than
    // wrap if a caller ever hands the encoder something absurd.
    p.extend_from_slice(&u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes());
    p.extend_from_slice(&message_id.to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&sender);
    p.extend_from_slice(MAGIC);
    p.extend_from_slice(&version.to_be_bytes());
    p.extend_from_slice(&message_type.to_be_bytes());
    p.extend_from_slice(tail);
    p
}

pub(super) fn settings_request(txn: u16, mac: [u8; 6], version: u16, message_type: u16, tail: &[u8]) -> Request {
    Request {
        port: DEVICE_SETTINGS_PORT,
        protocol_id: PROTOCOL_SETTINGS,
        opcode: message_type,
        transaction_id: txn,
        bytes: encode_packet(txn, device_id_from_mac(mac), version, message_type, tail),
    }
}

pub(super) fn nonzero_txn(txn: u16) -> Result<(), ProtocolError> {
    if txn == 0 { Err(malformed("settings message id must be nonzero")) } else { Ok(()) }
}

/// The parsed header of a settings-protocol packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    pub protocol_id: u16,
    pub message_id: u16,
    /// Raw sender field (bytes 8..16).
    pub device_id: [u8; 8],
    pub version: u16,
    pub message_type: u16,
}

impl Origin {
    /// The sending device's MAC, when the sender field carries one.
    pub fn device_mac(&self) -> Option<[u8; 6]> {
        device_mac_from_id(self.device_id)
    }
}

pub(super) fn origin_of(data: &[u8]) -> Result<Origin, ProtocolError> {
    if data.len() < HEADER_LEN {
        return Err(truncated(HEADER_LEN, data.len()));
    }
    let r = |at| read_u16(data, at).ok_or_else(|| truncated(HEADER_LEN, data.len()));
    let mut device_id = [0u8; 8];
    device_id.copy_from_slice(&data[8..16]);
    Ok(Origin {
        protocol_id: r(0)?,
        message_id: r(4)?,
        device_id,
        version: r(VERSION_AT)?,
        message_type: r(MESSAGE_TYPE_AT)?,
    })
}

/// Strict check for a settings record: protocol `0xFFFF`, length field equal
/// to the datagram, magic present. Every typed parser goes through here, so a
/// truncated or padded datagram never parses as a shorter valid one.
pub(super) fn settings_record(data: &[u8]) -> Result<Origin, ProtocolError> {
    let origin = origin_of(data)?;
    if origin.protocol_id != PROTOCOL_SETTINGS {
        return Err(ProtocolError::Unexpected { protocol_id: origin.protocol_id, opcode: origin.message_type });
    }
    if usize::from(read_u16(data, 2).unwrap_or(0)) != data.len() {
        return Err(ProtocolError::BadLength);
    }
    if &data[MAGIC_AT..MAGIC_AT + 8] != MAGIC {
        return Err(malformed("settings packet without the Audinate magic"));
    }
    Ok(origin)
}

pub(super) fn expect(data: &[u8], message_type: u16) -> Result<Origin, ProtocolError> {
    let origin = settings_record(data)?;
    if origin.message_type != message_type {
        return Err(ProtocolError::Unexpected { protocol_id: origin.protocol_id, opcode: origin.message_type });
    }
    Ok(origin)
}
