// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The numbers the flow codec shares: opcodes, flow types, page and packet
//! limits, and the captured allocation words.

// ── Opcodes ────────────────────────────────────────────────────────────────
pub const OPCODE_TX_FLOWS: u16 = 0x2200;
pub const OPCODE_CREATE_TX_FLOW: u16 = 0x2201;
pub const OPCODE_DELETE_TX_FLOW: u16 = 0x2202;
pub const OPCODE_RX_FLOWS: u16 = 0x3200;
pub const OPCODE_TX_FLOWS_2809: u16 = 0x2600;
pub const OPCODE_CREATE_TX_FLOW_2809: u16 = 0x2601;
pub const OPCODE_DELETE_TX_FLOW_2809: u16 = 0x2602;
pub const OPCODE_RX_FLOW_STATUS_2809: u16 = 0x3600;

pub const FLOW_TYPE_MULTICAST: u16 = 0x0002;
pub const FLOW_TYPE_UNICAST: u16 = 0x0011;
/// Legacy flow pages hold 16 slots (the captured capacity).
pub const FLOWS_PER_PAGE: u16 = 16;
/// Options word of the captured, device-accepted 2.8.9 allocation request.
pub const CREATE_OPTIONS_2809: u16 = 0x0001;
/// Media-local flow id of every captured 2.8.9 allocation.
pub const CREATE_MEDIA_LOCAL_ID_2809: u16 = 2;

/// Fixed part of a legacy TX flow record, before its pointers and channels.
pub(super) const LEGACY_FLOW_FIXED: usize = 16;
/// Largest modern flow request the reference builds.
pub(super) const MAX_MODERN_FLOW_PACKET: usize = 1400;
