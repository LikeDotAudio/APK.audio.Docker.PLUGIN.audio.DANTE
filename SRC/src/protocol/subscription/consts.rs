// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The numbers the subscription codec shares: opcodes, the legacy page size,
//! the legacy record size and the receiver-health word.

/// Modern media type for audio (3); video is 4.
pub use super::super::wire::records::MEDIA_TYPE_AUDIO;

// ── Opcodes ────────────────────────────────────────────────────────────────
pub const OPCODE_RX_CHANNELS: u16 = 0x3000;
pub const OPCODE_SUBSCRIPTION_ADD: u16 = 0x3010;
pub const OPCODE_SUBSCRIPTION_REMOVE: u16 = 0x3014;
pub const OPCODE_RX_CHANNEL_STATUS_2809: u16 = 0x3400;
pub const OPCODE_SUBSCRIPTION_2809: u16 = 0x3410;

/// Legacy RX pages carry at most 16 channels.
pub const RX_CHANNELS_PER_PAGE: u16 = 16;

pub(super) const LEGACY_RX_RECORD_SIZE: usize = 20;
/// Receiver health word that accompanies a working subscription.
pub(super) const RECEIVER_HEALTHY: u16 = 0x0101;
