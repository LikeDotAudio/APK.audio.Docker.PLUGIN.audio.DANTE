// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! The numbers every conmon file shares: header layout, the versions the
//! shipping controller writes, the message types, and the validation tables.

// ── Layout ─────────────────────────────────────────────────────────────────
pub const MAGIC: &[u8; 8] = b"Audinate";
/// Header through the message type.
pub const HEADER_LEN: usize = 28;
pub(super) const MAGIC_AT: usize = 16;
pub(super) const VERSION_AT: usize = 24;
pub(super) const MESSAGE_TYPE_AT: usize = 26;

// ── Versions the shipping controller writes (captured) ─────────────────────
pub const VERSION_IDENTITY: u16 = 0x0731;
pub const VERSION_SYSTEM: u16 = 0x073A;
pub const VERSION_AUDIO_CONFIG: u16 = 0x0727;
pub const VERSION_AES67_WRITE: u16 = 0x0734;
/// Clock record revision the shipping controller sends (frame 7536). A device
/// answers with its own revision; use [`request_clock_status_with_revision`]
/// once it is known.
pub const DEFAULT_CLOCK_REVISION: u16 = 0x073A;
/// Version this crate stamps on publications it ENCODES (for the simulator).
pub const VERSION_DEVICE: u16 = 0x0724;
/// Sample-rate / encoding writes carry this in place of a MAC — captured from
/// the shipping controller, and the device ignores the sender for them.
pub const AUDIO_CONFIG_PSEUDO_MAC: [u8; 6] = [b'R', b'T', 0, 0, 0, 0];

// ── Message types (conmon "opcodes") ───────────────────────────────────────
pub const MSG_TOPOLOGY_CHANGE: u16 = 0x0010;
pub const MSG_INTERFACE_STATUS: u16 = 0x0011;
pub const MSG_SWITCH_CONFIGURATION: u16 = 0x0014;
pub const MSG_CLOCK_STATUS: u16 = 0x0020;
pub const MSG_CLOCK_CONTROL: u16 = 0x0021;
pub const MSG_CLOCK_MASTER_STATUS: u16 = 0x0022;
pub const MSG_CLOCK_UNICAST_STATUS: u16 = 0x0024;
pub const MSG_CLOCK_IDENTIFIER_STATUS: u16 = 0x0026;
pub const MSG_INTERFACE_STATISTICS: u16 = 0x0040;
pub const MSG_VERSIONS_STATUS: u16 = 0x0060;
pub const MSG_IDENTIFY_ACK: u16 = 0x0062;
pub const MSG_IDENTIFY: u16 = 0x0063;
pub const MSG_CLEAR_CONFIG_STATUS: u16 = 0x0078;
pub const MSG_SAMPLE_RATE_STATUS: u16 = 0x0080;
pub const MSG_SAMPLE_RATE_CONTROL: u16 = 0x0081;
pub const MSG_ENCODING_STATUS: u16 = 0x0082;
pub const MSG_ENCODING_CONTROL: u16 = 0x0083;
pub const MSG_SAMPLE_RATE_PULLUP_STATUS: u16 = 0x0084;
pub const MSG_DEVICE_REBOOT: u16 = 0x0092;
pub const MSG_MANUFACTURER_VERSIONS: u16 = 0x00C0;
pub const MSG_ROUTING_READY: u16 = 0x0100;
pub const MSG_TX_CHANNEL_CHANGE: u16 = 0x0101;
pub const MSG_RX_CHANNEL_CHANGE: u16 = 0x0102;
pub const MSG_TX_LABEL_CHANGE: u16 = 0x0103;
pub const MSG_TX_FLOW_CHANGE: u16 = 0x0104;
pub const MSG_RX_FLOW_CHANGE: u16 = 0x0105;
pub const MSG_PROPERTY_CHANGE: u16 = 0x0106;
pub const MSG_ROUTING_DEVICE_CHANGE: u16 = 0x0120;
pub const MSG_AES67_CONTROL: u16 = 0x1006;
pub const MSG_AES67_STATUS: u16 = 0x1007;
pub const MSG_LOCK_QUERY: u16 = 0x1008;
pub const MSG_LOCK_STATUS: u16 = 0x1009;
pub const MSG_CODEC_STATUS: u16 = 0x100B;
pub const MSG_SETTINGS_CHANGE: u16 = 0x100E;
/// CMC "register this controller" (protocol `0x1200`, port 8800).
pub const MSG_CMC_REGISTER: u16 = 0x1001;

// ── Validation tables ──────────────────────────────────────────────────────
/// Every rate a Dante device offers (the device's own list, in its
/// sample-rate status, is the final word — this only stops typos reaching it).
pub const SUPPORTED_SAMPLE_RATES: [u32; 8] =
    [44_100, 48_000, 88_200, 96_000, 176_400, 192_000, 352_800, 384_000];
/// PCM bit depths Dante carries.
pub const SUPPORTED_ENCODINGS: [u8; 3] = [16, 24, 32];
