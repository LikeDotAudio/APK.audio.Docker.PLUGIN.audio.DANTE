// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The numbers every ARC file shares: opcodes, record sizes, the protocol-id
//! families each reply kind may arrive under, and the latency-write preamble.

use super::super::wire::errors::malformed;
use super::super::{PROTOCOL_ARC, PROTOCOL_ARC_2729, PROTOCOL_ARC_2801, PROTOCOL_ARC_2809, PROTOCOL_ARC_280F, ProtocolError};

pub use super::super::wire::envelope::is_modern as is_modern_arc_protocol;

// ── Opcodes ────────────────────────────────────────────────────────────────
pub const OPCODE_CHANNEL_COUNT: u16 = 0x1000;
pub const OPCODE_DEVICE_NAME_SET: u16 = 0x1001;
pub const OPCODE_DEVICE_NAME: u16 = 0x1002;
pub const OPCODE_DEVICE_INFO: u16 = 0x1003;
pub const OPCODE_DEVICE_SETTINGS: u16 = 0x1100;
pub const OPCODE_DEVICE_SETTINGS_SET: u16 = 0x1101;
pub const OPCODE_TX_CHANNELS: u16 = 0x2000;
pub const OPCODE_TX_CHANNEL_NAMES: u16 = 0x2010;
pub const OPCODE_TX_CHANNEL_NAME_SET: u16 = 0x2013;
pub const OPCODE_RX_CHANNEL_NAME_SET: u16 = 0x3001;
/// Modern (0x2809/0x280F) receiver-channel rename.
pub const OPCODE_RX_CHANNEL_NAME_SET_MODERN: u16 = 0x3401;

// ── Sizes and limits ───────────────────────────────────────────────────────
pub const TX_CHANNELS_PER_PAGE: u16 = 32;
pub(super) const BODY_HEADER_SIZE: usize = 2;
pub(super) const TX_RECORD_SIZE: usize = 8;
pub(super) const TX_NAME_RECORD_SIZE: usize = 6;

// ── Protocol id families (exactly the reference's lists) ───────────────────
pub const COMMON_ARC_PROTOCOL_IDS: [u16; 3] = [PROTOCOL_ARC, PROTOCOL_ARC_2729, PROTOCOL_ARC_2809];
pub const DEVICE_SETTINGS_ARC_PROTOCOL_IDS: [u16; 4] =
    [PROTOCOL_ARC, PROTOCOL_ARC_2729, PROTOCOL_ARC_2801, PROTOCOL_ARC_2809];
pub const MODERN_ARC_PROTOCOL_IDS: [u16; 2] = [PROTOCOL_ARC_2809, PROTOCOL_ARC_280F];

/// The fixed prefix of a latency write (reference `LATENCY_SET_PREAMBLE`,
/// matched byte-for-byte against controller captures in the tests).
pub(super) const LATENCY_SET_PREAMBLE: [u8; 22] = [
    0x05, 0x04, 0x82, 0x05, 0x00, 0x20, 0x02, 0x11, 0x00, 0x04, 0x83, 0x01, 0x00, 0x24, 0x03, 0x10, 0x00, 0x04,
    0x83, 0x02, 0x83, 0x06,
];

pub(super) fn legacy_or_2809(protocol_id: u16) -> Result<(), ProtocolError> {
    if matches!(protocol_id, PROTOCOL_ARC | PROTOCOL_ARC_2809) {
        Ok(())
    } else {
        Err(malformed(format!("protocol 0x{protocol_id:04X} does not support this query")))
    }
}
