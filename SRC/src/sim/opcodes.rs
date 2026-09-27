// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The numbers the sim answers to: ARC opcodes, conmon message types, and
//! the page and flow limits its replies keep to.

// ── Opcodes the sim answers (ARC, bytes 6..8) ─────────────────────────────
pub(super) const OP_CHANNEL_COUNT: u16 = 0x1000;
pub(super) const OP_DEVICE_NAME_SET: u16 = 0x1001;
pub(super) const OP_DEVICE_NAME: u16 = 0x1002;
pub(super) const OP_DEVICE_INFO: u16 = 0x1003;
pub(super) const OP_DEVICE_SETTINGS: u16 = 0x1100;
pub(super) const OP_DEVICE_SETTINGS_SET: u16 = 0x1101;
pub(super) const OP_PROPERTY_DIRECTORY: u16 = 0x1102;
pub(super) const OP_TX_CHANNELS: u16 = 0x2000;
pub(super) const OP_TX_CHANNEL_NAMES: u16 = 0x2010;
pub(super) const OP_TX_CHANNEL_NAME_SET: u16 = 0x2013;
pub(super) const OP_TX_FLOWS: u16 = 0x2200;
pub(super) const OP_TX_FLOW_LABELS: u16 = 0x2204;
pub(super) const OP_RX_CHANNELS: u16 = 0x3000;
pub(super) const OP_RX_CHANNEL_NAME_SET: u16 = 0x3001;
pub(super) const OP_SUBSCRIPTION_ADD: u16 = 0x3010;
pub(super) const OP_SUBSCRIPTION_REMOVE: u16 = 0x3014;
pub(super) const OP_RX_FLOWS: u16 = 0x3200;
pub(super) const OP_RX_PORT_RANGES: u16 = 0x3300;
/// Modern (0x2809/0x280F) flow status — TX, and RX from a start flow.
pub(super) const OP_TX_FLOWS_MODERN: u16 = 0x2600;
pub(super) const OP_RX_FLOWS_MODERN: u16 = 0x3600;

// ── Conmon message types (bytes 26..28 of a settings/conmon packet) ───────
/// PTP clock status (reply / notification).
pub const CONMON_CLOCK_STATUS: u16 = 0x0020;
pub(super) const CONMON_CLOCK_CONFIG: u16 = 0x0021;
pub(super) const CONMON_BOARD_INFO: u16 = 0x0060;
pub(super) const CONMON_BOARD_QUERY: u16 = 0x0061;
pub(super) const CONMON_IDENTIFY_ACK: u16 = 0x0062;
pub(super) const CONMON_IDENTIFY: u16 = 0x0063;
/// Sample-rate status (reply / notification).
pub const CONMON_SAMPLE_RATE_STATUS: u16 = 0x0080;
pub(super) const CONMON_SAMPLE_RATE_CONTROL: u16 = 0x0081;
/// Encoding status (reply / notification).
pub const CONMON_ENCODING_STATUS: u16 = 0x0082;
pub(super) const CONMON_ENCODING_CONTROL: u16 = 0x0083;
pub(super) const CONMON_PRODUCT_INFO: u16 = 0x00C0;
pub(super) const CONMON_PRODUCT_QUERY: u16 = 0x00C1;
pub(super) const CONMON_AES67_SET: u16 = 0x1006;
/// AES67 current/new status (reply / notification).
pub const CONMON_AES67_STATUS: u16 = 0x1007;
pub(super) const CONMON_LOCK_QUERY: u16 = 0x1008;
pub(super) const CONMON_LOCK_STATUS: u16 = 0x1009;
/// "Something about my RX channels changed" (subscriptions, RX labels).
pub const CONMON_RX_CHANNEL_CHANGE: u16 = 0x0102;
/// "My TX labels changed".
pub const CONMON_TX_LABEL_CHANGE: u16 = 0x0103;
/// "My TX flows changed" (a receiver set one up or tore one down).
pub const CONMON_TX_FLOW_CHANGE: u16 = 0x0104;
/// "My RX flows changed".
pub const CONMON_RX_FLOW_CHANGE: u16 = 0x0105;
/// Generic property change — device name and latency travel here.
pub const CONMON_PROPERTY_CHANGE: u16 = 0x0106;
/// Record version the sim's bare publications carry (as `conmon` encodes).
pub(super) const VERSION_DEVICE: u16 = 0x0724;

/// Records per page — the parser rejects a "more pages" answer that is not
/// exactly this full (`parser.rs` RX_CHANNELS_PER_PAGE / TX_CHANNELS_PER_PAGE).
pub(super) const RX_PER_PAGE: usize = 16;
pub(super) const TX_PER_PAGE: usize = 32;
pub(super) const NAME_MAX: usize = 31;

/// Flow ids run 1..=32 (every capture's capacity, upstream's checks).
pub(super) const MAX_FLOWS: u16 = 32;
/// Legacy flow pages are 16-slot windows (the captured capacity 0x10).
pub(super) const LEGACY_FLOW_WINDOW: u16 = 16;
/// Modern RX status records per page — 16 × 92 B stays under upstream's
/// 1400-byte modern flow datagram.
pub(super) const MODERN_RX_FLOWS_PER_PAGE: usize = 16;
/// Receive flows land on ports 0x3800 + id — inside the range 0x3300
/// (`OP_RX_PORT_RANGES`) reports, and the shape of every captured one.
pub(super) const RX_FLOW_PORT_BASE: u16 = 0x3800;
/// Channel-count capability bit: "I author/list flows with the modern
/// commands" (`arc::ChannelCount::modern_flow_authoring`).
pub(super) const CAPABILITY_MODERN_FLOWS: u16 = 0x1000;
