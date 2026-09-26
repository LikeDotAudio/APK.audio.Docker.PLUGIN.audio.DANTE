// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Conmon — Dante's "control & monitoring" channel. SANS-IO.
//!
//! Everything a controller does to a device that is NOT routing goes here:
//! identify (flash the LED), sample rate, encoding (bit depth), AES67 mode,
//! preferred PTP leader, clock status, the read-only lock status — and the
//! other half of the conversation, the **publications** a device multicasts
//! on `224.0.0.231:8702` whenever something about it changes.
//!
//! # Packet layout (settings protocol `0xFFFF`, UDP 8700 / 8702)
//!
//! ```text
//!  0      2      4       6      8                16         24      26      28
//! +------+------+-------+------+----------------+----------+-------+-------+------ …
//! |FFFF  |length|msg id |0000  | device id (8)  |"Audinate"|version|msgtype| tail
//! +------+------+-------+------+----------------+----------+-------+-------+------ …
//! ```
//!
//! * `device id` is the sender: a controller writes its own MAC + `0000`; a
//!   device writes its MAC + `0000` or its EUI-64 (`MAC[0..3] FF FE MAC[3..6]`).
//!   [`device_mac_from_id`] undoes both.
//! * `version` is the record/protocol version (`0x0724`, `0x073A`, …). For the
//!   clock record it is the clock record revision, and the device checks it.
//! * `msgtype` is what upstream calls the conmon opcode — `0x0020` clock status,
//!   `0x0080` sample-rate status, `0x0102` "RX channels changed", …
//!
//! # Replies are publications, not answers
//!
//! A device does NOT answer a settings request the way ARC does. It publishes
//! the resulting status record — on the 8702 multicast group, and sometimes also
//! unicast from its port 8700 — and the message id is NOT guaranteed to echo the
//! request's. So a controller should `Transport::send` these requests and pick
//! the result out of [`parse_notification`] for that device, instead of blocking
//! on a transaction-id match. The CMC register ([`request_cmc_register`]) is the
//! one packet on port 8800.
//!
//! # What is not here
//!
//! * DDP lock / unlock on UDP 8002 needs a vendor key and a secretbox exchange —
//!   it is a WRITE, and this crate is read-only there. The lock STATE is read
//!   through conmon ([`request_lock_status`] → message `0x1009`) instead.
//! * upstream `dapi.rs` is the DDM (Dante Domain Manager) TCP framing that
//!   wraps these same settings packets for managed devices. Not a wire this
//!   controller speaks yet; when it does, it wraps the builders below.
//!
//! Reference implementation, public domain (Unlicense): chris-ritsen/
//! network-audio-controller — `netaudio-core/src/commands/{settings,clock}.rs`,
//! `responses/{conmon,conmon_detail,clock}.rs`, and python
//! `netaudio/dante/services/notification*.py`, `const.py`. Captured bytes in the
//! tests below come from that project's fixtures.

use super::{
    DEVICE_CONTROL_PORT, DEVICE_SETTINGS_PORT, PROTOCOL_CMC, PROTOCOL_SETTINGS, ProtocolError,
    Request,
};
use crate::model::ClockStatus;

// ── Layout ─────────────────────────────────────────────────────────────────
pub const MAGIC: &[u8; 8] = b"Audinate";
/// Header through the message type.
pub const HEADER_LEN: usize = 28;
const MAGIC_AT: usize = 16;
const VERSION_AT: usize = 24;
const MESSAGE_TYPE_AT: usize = 26;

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

// ── Small readers (private so this file does not wait on protocol::bytes) ──
fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    let b = d.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}
fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    let b = d.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}
fn mac_at(d: &[u8], at: usize) -> Option<[u8; 6]> {
    d.get(at..at.checked_add(6)?)?.try_into().ok()
}
fn truncated(needed: usize, got: usize) -> ProtocolError {
    ProtocolError::Truncated { needed, got }
}
fn malformed(why: &str) -> ProtocolError {
    ProtocolError::Malformed(why.to_owned())
}

/// `aa:bb:cc:dd:ee:ff`.
pub fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// The 8-byte sender field a controller (or the simulator) writes: MAC + `0000`.
pub fn device_id_from_mac(mac: [u8; 6]) -> [u8; 8] {
    [mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0, 0]
}

/// The MAC inside an 8-byte sender field: EUI-64 (`xx xx xx FF FE xx xx xx`)
/// or MAC + `0000`. All-zero means "no sender" and is `None`.
pub fn device_mac_from_id(id: [u8; 8]) -> Option<[u8; 6]> {
    let mac = if id[3] == 0xFF && id[4] == 0xFE {
        [id[0], id[1], id[2], id[5], id[6], id[7]]
    } else if id[6] == 0 && id[7] == 0 {
        [id[0], id[1], id[2], id[3], id[4], id[5]]
    } else {
        return None;
    };
    (mac != [0; 6]).then_some(mac)
}

// ════════════════════════════════════════════════════════════════════════════
// Framing
// ════════════════════════════════════════════════════════════════════════════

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

fn settings_request(txn: u16, mac: [u8; 6], version: u16, message_type: u16, tail: &[u8]) -> Request {
    Request {
        port: DEVICE_SETTINGS_PORT,
        protocol_id: PROTOCOL_SETTINGS,
        opcode: message_type,
        transaction_id: txn,
        bytes: encode_packet(txn, device_id_from_mac(mac), version, message_type, tail),
    }
}

fn nonzero_txn(txn: u16) -> Result<(), ProtocolError> {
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

fn origin_of(data: &[u8]) -> Result<Origin, ProtocolError> {
    if data.len() < HEADER_LEN {
        return Err(truncated(HEADER_LEN, data.len()));
    }
    let r = |at| u16_at(data, at).ok_or_else(|| truncated(HEADER_LEN, data.len()));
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
fn settings_record(data: &[u8]) -> Result<Origin, ProtocolError> {
    let origin = origin_of(data)?;
    if origin.protocol_id != PROTOCOL_SETTINGS {
        return Err(ProtocolError::Unexpected { protocol_id: origin.protocol_id, opcode: origin.message_type });
    }
    if usize::from(u16_at(data, 2).unwrap_or(0)) != data.len() {
        return Err(ProtocolError::BadLength);
    }
    if &data[MAGIC_AT..MAGIC_AT + 8] != MAGIC {
        return Err(malformed("settings packet without the Audinate magic"));
    }
    Ok(origin)
}

fn expect(data: &[u8], message_type: u16) -> Result<Origin, ProtocolError> {
    let origin = settings_record(data)?;
    if origin.message_type != message_type {
        return Err(ProtocolError::Unexpected { protocol_id: origin.protocol_id, opcode: origin.message_type });
    }
    Ok(origin)
}

// ════════════════════════════════════════════════════════════════════════════
// Requests
// ════════════════════════════════════════════════════════════════════════════

/// Flash the identify LED. Captured: the shipping controller sends it with an
/// all-zero sender, so `host_mac` is accepted for API symmetry but not written.
pub fn request_identify(txn: u16, _host_mac: [u8; 6]) -> Request {
    settings_request(txn, [0; 6], VERSION_IDENTITY, MSG_IDENTIFY, &100u32.to_be_bytes())
}

fn audio_config_write(txn: u16, message_type: u16, value: u32) -> Request {
    let mut tail = Vec::with_capacity(12);
    tail.extend_from_slice(&100u32.to_be_bytes());
    tail.extend_from_slice(&1u32.to_be_bytes()); // operation: set
    tail.extend_from_slice(&value.to_be_bytes());
    settings_request(txn, AUDIO_CONFIG_PSEUDO_MAC, VERSION_AUDIO_CONFIG, message_type, &tail)
}

/// Change the sample rate. Only rates in [`SUPPORTED_SAMPLE_RATES`]. The write
/// carries the `RT` pseudo-MAC (captured), not `host_mac`. Result: a
/// [`Notification::SampleRate`] publication.
pub fn request_set_sample_rate(txn: u16, _host_mac: [u8; 6], rate: u32) -> Result<Request, ProtocolError> {
    nonzero_txn(txn)?;
    if !SUPPORTED_SAMPLE_RATES.contains(&rate) {
        return Err(ProtocolError::Malformed(format!("unsupported sample rate {rate} Hz")));
    }
    Ok(audio_config_write(txn, MSG_SAMPLE_RATE_CONTROL, rate))
}

/// Change the PCM bit depth (16 / 24 / 32). Result: a [`Notification::Encoding`].
pub fn request_set_encoding(txn: u16, _host_mac: [u8; 6], bits: u8) -> Result<Request, ProtocolError> {
    nonzero_txn(txn)?;
    if !SUPPORTED_ENCODINGS.contains(&bits) {
        return Err(ProtocolError::Malformed(format!("unsupported encoding {bits} bits")));
    }
    Ok(audio_config_write(txn, MSG_ENCODING_CONTROL, u32::from(bits)))
}

fn probe(txn: u16, host_mac: [u8; 6], message_type: u16) -> Request {
    let mut tail = Vec::with_capacity(12);
    tail.extend_from_slice(&100u32.to_be_bytes());
    tail.extend_from_slice(&[0; 8]);
    settings_request(txn, host_mac, VERSION_SYSTEM, message_type, &tail)
}

/// Ask for the sample-rate status (current, requested, supported list).
pub fn request_probe_sample_rate(txn: u16, host_mac: [u8; 6]) -> Request {
    probe(txn, host_mac, MSG_SAMPLE_RATE_CONTROL)
}

/// Ask for the encoding status.
pub fn request_probe_encoding(txn: u16, host_mac: [u8; 6]) -> Request {
    probe(txn, host_mac, MSG_ENCODING_CONTROL)
}

/// Turn AES67 mode on or off. Takes effect after a reboot on most devices; the
/// [`Notification::Aes67`] publication says `configured` vs `current`.
pub fn request_set_aes67(txn: u16, host_mac: [u8; 6], enabled: bool) -> Request {
    let mut tail = Vec::with_capacity(8);
    tail.extend_from_slice(&100u32.to_be_bytes());
    tail.extend_from_slice(&1u16.to_be_bytes());
    tail.extend_from_slice(&u16::from(enabled).to_be_bytes());
    settings_request(txn, host_mac, VERSION_AES67_WRITE, MSG_AES67_CONTROL, &tail)
}

/// Ask for the AES67 status.
pub fn request_probe_aes67(txn: u16, host_mac: [u8; 6]) -> Request {
    let mut tail = Vec::with_capacity(8);
    tail.extend_from_slice(&100u32.to_be_bytes());
    tail.extend_from_slice(&[0; 4]);
    settings_request(txn, host_mac, VERSION_SYSTEM, MSG_AES67_CONTROL, &tail)
}

/// Read-only lock state (answer: [`Notification::Lock`] / [`parse_lock_status`]).
/// Deviation from the team contract: takes `host_mac` like every other
/// settings request — the device wants a sender.
pub fn request_lock_status(txn: u16, host_mac: [u8; 6]) -> Request {
    settings_request(txn, host_mac, VERSION_SYSTEM, MSG_LOCK_QUERY, &100u32.to_be_bytes())
}

/// CMC register — tells the device a controller at `host_mac` is listening.
/// Protocol `0x1200`, port 8800.
pub fn request_cmc_register(txn: u16, host_mac: [u8; 6]) -> Request {
    let mut p = Vec::with_capacity(20);
    p.extend_from_slice(&PROTOCOL_CMC.to_be_bytes());
    p.extend_from_slice(&20u16.to_be_bytes());
    p.extend_from_slice(&txn.to_be_bytes());
    p.extend_from_slice(&MSG_CMC_REGISTER.to_be_bytes());
    p.extend_from_slice(&[0; 4]);
    p.extend_from_slice(&host_mac);
    p.extend_from_slice(&[0; 2]);
    Request { port: DEVICE_CONTROL_PORT, protocol_id: PROTOCOL_CMC, opcode: MSG_CMC_REGISTER, transaction_id: txn, bytes: p }
}

// ── Clock control ──────────────────────────────────────────────────────────

/// What to change in a clock-control write. `None` = leave alone; all `None`
/// is a status refresh.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClockChange {
    pub preferred_leader: Option<bool>,
    /// 0 internal, 1 external/BNC, 2 AES.
    pub clock_source: Option<u16>,
}

fn clock_revision_supported(rev: u16) -> bool {
    rev == 0x0100 || rev >= 0x0200
}

/// The clock-control record (message `0x0021`). Record length depends on the
/// revision exactly as the shipping controller sends it (68 bytes for
/// `0x0730..0x0740`, else 40). Port of upstream `build_clock_control`.
pub fn request_clock_control(txn: u16, host_mac: [u8; 6], revision: u16, change: ClockChange) -> Result<Request, ProtocolError> {
    if !clock_revision_supported(revision) {
        return Err(ProtocolError::Malformed(format!("unsupported clock record revision 0x{revision:04X}")));
    }
    if let Some(source) = change.clock_source
        && source > 2
    {
        return Err(ProtocolError::Malformed(format!("unknown clock source {source}")));
    }
    let record_len = if (0x0730..0x0740).contains(&revision) { 68 } else { 40 };
    // `tail` = the record after its first 4 bytes (revision + message type,
    // which the packet header carries).
    let mut tail = vec![0u8; record_len - 4];
    tail[0..4].copy_from_slice(&100u32.to_be_bytes());
    let mut primary = 0u16;
    if let Some(source) = change.clock_source {
        primary |= 1;
        tail[6..8].copy_from_slice(&source.to_be_bytes());
    }
    if let Some(preferred) = change.preferred_leader {
        primary |= 2;
        tail[8] = u8::from(preferred);
    }
    tail[4..6].copy_from_slice(&primary.to_be_bytes());
    Ok(settings_request(txn, host_mac, revision, MSG_CLOCK_CONTROL, &tail))
}

/// Refresh the clock status at the controller's default revision. The answer
/// is a [`Notification::Clock`] publication (parse with [`parse_clock_status`]).
pub fn request_clock_status(txn: u16, host_mac: [u8; 6]) -> Request {
    request_clock_status_with_revision(txn, host_mac, DEFAULT_CLOCK_REVISION)
        .unwrap_or_else(|_| settings_request(txn, host_mac, DEFAULT_CLOCK_REVISION, MSG_CLOCK_CONTROL, &[]))
}

/// Refresh the clock status at the device's own record revision.
pub fn request_clock_status_with_revision(txn: u16, host_mac: [u8; 6], revision: u16) -> Result<Request, ProtocolError> {
    request_clock_control(txn, host_mac, revision, ClockChange::default())
}

/// Set / clear "preferred leader" at the default revision, unchecked. Prefer
/// [`request_set_preferred_leader_checked`] once a clock status is in hand —
/// the device ignores the write when its capabilities forbid it.
pub fn request_set_preferred_leader(txn: u16, host_mac: [u8; 6], enabled: bool) -> Request {
    let change = ClockChange { preferred_leader: Some(enabled), ..ClockChange::default() };
    request_clock_control(txn, host_mac, DEFAULT_CLOCK_REVISION, change)
        .unwrap_or_else(|_| settings_request(txn, host_mac, DEFAULT_CLOCK_REVISION, MSG_CLOCK_CONTROL, &[]))
}

/// Set / clear "preferred leader" at the device's revision, refusing when the
/// device's own clock status says it cannot be changed (capability bits
/// `0x0120`, or the extension's "preferred leader locked" flag `0x1000`).
pub fn request_set_preferred_leader_checked(txn: u16, host_mac: [u8; 6], enabled: bool, status: &ClockDetail) -> Result<Request, ProtocolError> {
    if !status.supported {
        return Err(malformed("clock status record is unsupported; cannot change preferred leader"));
    }
    let rev = status.record_revision;
    let caps = status.clock_capabilities;
    let forbidden = match caps {
        None => true,
        Some(c) => c & 0x0120 != 0 || (rev >= 0x072E && status.extension_flags.is_none_or(|f| f & 0x1000 != 0)),
    };
    if forbidden {
        return Err(malformed("device does not permit changing preferred leader"));
    }
    request_clock_control(txn, host_mac, rev, ClockChange { preferred_leader: Some(enabled), ..ClockChange::default() })
}

// ════════════════════════════════════════════════════════════════════════════
// Clock status (message 0x0020)
// ════════════════════════════════════════════════════════════════════════════

/// The clock record, as far as a controller needs it. Port of upstream
/// `parse_ptp_clock_status` minus the per-port vector tables.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClockDetail {
    pub record_revision: u16,
    /// False for record revisions this parser does not understand.
    pub supported: bool,
    /// 0 none, 1 passive, 2 undisciplined, 3 disciplined.
    pub clock_state_code: u16,
    /// 0 faulty, 1 reset, 2 synchronizing, 3 synchronized, 4 unknown, 5 delay reset, 6 none.
    pub servo_state_code: u16,
    /// 0 internal, 1 external/BNC, 2 AES.
    pub clock_source_code: u16,
    pub preferred_leader: Option<bool>,
    pub stratum: u8,
    pub frequency_offset_ppb: i32,
    pub device_uuid: Option<[u8; 6]>,
    pub master_uuid: Option<[u8; 6]>,
    pub grandmaster_uuid: Option<[u8; 6]>,
    /// PTP port states (6 = leader, 9 = follower, 7 passive, 4 listening …).
    pub port_states: Vec<u16>,
    pub clock_capabilities: Option<u16>,
    pub extension_flags: Option<u16>,
    pub ptpv2_domain: Option<u8>,
    pub preferred_leader_locked: Option<bool>,
    pub subdomain: Option<String>,
    pub mute_flags: Option<u16>,
    /// `synchronized` | `synchronizing` | `lost` | `unknown`.
    pub synchronization: &'static str,
}

fn clock_source_label(code: u16) -> Option<&'static str> {
    ["internal", "external/BNC", "AES"].get(usize::from(code)).copied()
}

impl ClockDetail {
    /// Collapse into the controller's model.
    pub fn to_model(&self) -> ClockStatus {
        let role = match self.port_states.first() {
            Some(6) => "leader",
            Some(9) => "follower",
            Some(7) | Some(10) => "passive",
            _ if self.clock_state_code == 1 => "passive",
            _ => "unknown",
        };
        let locked = match self.synchronization {
            "synchronized" => Some(true),
            "lost" | "synchronizing" => Some(false),
            _ => None,
        };
        let leader_id = self.grandmaster_uuid.filter(|m| *m != [0; 6]).map(|m| format_mac(&m));
        ClockStatus {
            role: role.to_owned(),
            preferred_leader: self.preferred_leader,
            locked: if self.supported { locked } else { None },
            leader_id,
            domain: self.ptpv2_domain,
            source: clock_source_label(self.clock_source_code).map(str::to_owned),
        }
    }
}

fn clock_extension_size(rev: u16, r: &[u8], e: usize) -> Result<usize, ProtocolError> {
    Ok(if rev >= 0x0726 {
        let marker = u16_at(r, e + 38).ok_or_else(|| truncated(VERSION_AT + e + 40, VERSION_AT + r.len()))?;
        if marker > 11 { 44 } else { 40 }
    } else if rev >= 0x071C {
        36
    } else if rev >= 0x0705 {
        32
    } else if rev >= 0x0704 {
        30
    } else {
        28
    })
}

/// Full clock record.
pub fn parse_clock_detail(data: &[u8]) -> Result<ClockDetail, ProtocolError> {
    expect(data, MSG_CLOCK_STATUS)?;
    let r = &data[VERSION_AT..];
    let short = |need: usize| truncated(VERSION_AT + need, data.len());
    if r.len() < 20 {
        return Err(short(20));
    }
    let rev = u16_at(r, 0).ok_or_else(|| short(2))?;
    let clock_state_code = u16_at(r, 8).ok_or_else(|| short(10))?;
    let servo_state_code = u16_at(r, 10).ok_or_else(|| short(12))?;
    let mut d = ClockDetail {
        record_revision: rev,
        supported: clock_revision_supported(rev),
        clock_state_code,
        servo_state_code,
        clock_source_code: u16_at(r, 12).ok_or_else(|| short(14))?,
        preferred_leader: match r[14] {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        },
        stratum: r[15],
        frequency_offset_ppb: u32_at(r, 16).ok_or_else(|| short(20))? as i32,
        synchronization: "unknown",
        ..ClockDetail::default()
    };
    if !d.supported {
        return Ok(d);
    }
    let mut extension = 0usize;
    let (count_at, ports_at) = if rev == 0x0100 {
        (0x14, 0x18)
    } else {
        if r.len() < 0x30 {
            return Err(short(0x30));
        }
        d.device_uuid = mac_at(r, 0x14);
        d.master_uuid = mac_at(r, 0x1C);
        d.grandmaster_uuid = mac_at(r, 0x24);
        extension = usize::from(u16_at(r, 0x2E).ok_or_else(|| short(0x30))?);
        (0x2C, 0x30)
    };
    let count = usize::from(u16_at(r, count_at).ok_or_else(|| short(count_at + 2))?);
    let ports_end = ports_at + count * 4;
    if ports_end > r.len() {
        return Err(short(ports_end));
    }
    d.port_states = (0..count).filter_map(|i| u16_at(r, ports_at + i * 4)).collect();
    d.synchronization = if servo_state_code == 3 {
        "synchronized"
    } else if clock_state_code == 3 || (d.stratum == 255 && d.port_states.contains(&4)) {
        "lost"
    } else if servo_state_code == 2 {
        "synchronizing"
    } else {
        "unknown"
    };
    let e = extension;
    if rev < 0x0400 || e == 0 || e >= r.len() {
        return Ok(d);
    }
    if e < ports_end {
        return Err(malformed("clock extension overlaps the port table"));
    }
    let size = clock_extension_size(rev, r, e)?;
    if e + size > r.len() {
        return Err(short(e + size));
    }
    d.clock_capabilities = u16_at(r, e);
    let flags = u16_at(r, e + 10).unwrap_or(0);
    d.extension_flags = Some(flags);
    d.preferred_leader_locked = (rev >= 0x072E).then_some(flags & 0x1000 != 0);
    d.ptpv2_domain = (rev >= 0x0728 && flags & 0x0800 != 0).then_some(r[e + 9]);
    let name = &r[e + 12..e + 28];
    let Some(nul) = name.iter().position(|b| *b == 0) else {
        return Err(malformed("clock subdomain is not NUL-terminated"));
    };
    d.subdomain = Some(String::from_utf8_lossy(&name[..nul]).into_owned());
    if rev >= 0x0704 {
        d.mute_flags = u16_at(r, e + 28);
    }
    Ok(d)
}

/// Clock status → the model's [`ClockStatus`].
pub fn parse_clock_status(data: &[u8]) -> Result<ClockStatus, ProtocolError> {
    parse_clock_detail(data).map(|d| d.to_model())
}

/// Encode a clock status publication (simulator). Modern layout, no port
/// vectors; the extension is written when `clock_capabilities` is set.
pub fn encode_clock_status(mac: [u8; 6], message_id: u16, d: &ClockDetail) -> Vec<u8> {
    let rev = if clock_revision_supported(d.record_revision) && d.record_revision != 0x0100 { d.record_revision } else { VERSION_DEVICE };
    let ports_at = 0x30;
    let ext = ports_at + d.port_states.len() * 4;
    let size = if d.clock_capabilities.is_some() && rev >= 0x0400 {
        if rev >= 0x0726 { 40 } else { clock_extension_size(rev, &[], 0).unwrap_or(28) }
    } else {
        0
    };
    let mut r = vec![0u8; ext + size];
    r[0..2].copy_from_slice(&rev.to_be_bytes());
    r[2..4].copy_from_slice(&MSG_CLOCK_STATUS.to_be_bytes());
    r[8..10].copy_from_slice(&d.clock_state_code.to_be_bytes());
    r[10..12].copy_from_slice(&d.servo_state_code.to_be_bytes());
    r[12..14].copy_from_slice(&d.clock_source_code.to_be_bytes());
    r[14] = match d.preferred_leader {
        Some(true) => 1,
        Some(false) => 0,
        None => 0xFF,
    };
    r[15] = d.stratum;
    r[16..20].copy_from_slice(&d.frequency_offset_ppb.to_be_bytes());
    r[0x14..0x1A].copy_from_slice(&d.device_uuid.unwrap_or([0; 6]));
    r[0x1C..0x22].copy_from_slice(&d.master_uuid.unwrap_or([0; 6]));
    r[0x24..0x2A].copy_from_slice(&d.grandmaster_uuid.unwrap_or([0; 6]));
    r[0x2C..0x2E].copy_from_slice(&(d.port_states.len() as u16).to_be_bytes());
    for (i, s) in d.port_states.iter().enumerate() {
        r[ports_at + i * 4..ports_at + i * 4 + 2].copy_from_slice(&s.to_be_bytes());
    }
    if size > 0 {
        r[0x2E..0x30].copy_from_slice(&(ext as u16).to_be_bytes());
        r[ext..ext + 2].copy_from_slice(&d.clock_capabilities.unwrap_or(0).to_be_bytes());
        let mut flags = d.extension_flags.unwrap_or(0);
        if let Some(domain) = d.ptpv2_domain {
            r[ext + 9] = domain;
            flags |= 0x0800;
        }
        if d.preferred_leader_locked == Some(true) {
            flags |= 0x1000;
        }
        r[ext + 10..ext + 12].copy_from_slice(&flags.to_be_bytes());
        if let Some(name) = &d.subdomain {
            let b = name.as_bytes();
            let n = b.len().min(15);
            r[ext + 12..ext + 12 + n].copy_from_slice(&b[..n]);
        }
        if rev >= 0x0704 {
            r[ext + 28..ext + 30].copy_from_slice(&d.mute_flags.unwrap_or(0).to_be_bytes());
        }
    }
    encode_packet(message_id, device_id_from_mac(mac), rev, MSG_CLOCK_STATUS, &r[4..])
}

// ════════════════════════════════════════════════════════════════════════════
// Sample rate / encoding / pull-up status (0x0080 / 0x0082 / 0x0084)
// ════════════════════════════════════════════════════════════════════════════

/// The shared "configurable u32" record. Port of upstream
/// `parse_configurable_u32_status`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigurableStatus {
    pub record_version: u16,
    pub current: u32,
    /// Pending value (0 = none) — applies after `update_mode` says how.
    pub requested: u32,
    /// 1 = needs a reboot, 2 = immediate (as devices report it).
    pub update_mode: u16,
    /// What the device itself offers.
    pub available: Vec<u32>,
}

const CONFIG_VECTOR_PTR: usize = 0x08;
const CONFIG_VECTOR_COUNT: usize = 0x0A;
const CONFIG_CURRENT: usize = 0x0C;
const CONFIG_REQUESTED: usize = 0x10;
const CONFIG_UPDATE_MODE: usize = 0x14;
const CONFIG_MIN_VECTOR: usize = 0x18;
const CONFIG_PULLUP_FLAGS_VERSION: u16 = 0x070F;

fn parse_configurable(data: &[u8], message_type: u16) -> Result<ConfigurableStatus, ProtocolError> {
    expect(data, message_type)?;
    let r = &data[VERSION_AT..];
    let short = |need: usize| truncated(VERSION_AT + need, data.len());
    let version = u16_at(r, 0).ok_or_else(|| short(2))?;
    let ptr = usize::from(u16_at(r, CONFIG_VECTOR_PTR).ok_or_else(|| short(CONFIG_VECTOR_PTR + 2))?);
    let count = usize::from(u16_at(r, CONFIG_VECTOR_COUNT).ok_or_else(|| short(CONFIG_VECTOR_COUNT + 2))?);
    let pullup = message_type == MSG_SAMPLE_RATE_PULLUP_STATUS;
    let min_vector = if pullup && version >= CONFIG_PULLUP_FLAGS_VERSION { 0x20 } else { CONFIG_MIN_VECTOR };
    if ptr % 4 != 0 || (count != 0 && ptr < min_vector) {
        return Err(malformed("value vector misaligned or overlapping the record header"));
    }
    let end = ptr + count * 4;
    if end > r.len() {
        return Err(short(end));
    }
    let update_mode = if !pullup && version < 0x0501 {
        1
    } else {
        u16_at(r, CONFIG_UPDATE_MODE).ok_or_else(|| short(CONFIG_UPDATE_MODE + 2))?
    };
    Ok(ConfigurableStatus {
        record_version: version,
        current: u32_at(r, CONFIG_CURRENT).ok_or_else(|| short(CONFIG_CURRENT + 4))?,
        requested: u32_at(r, CONFIG_REQUESTED).ok_or_else(|| short(CONFIG_REQUESTED + 4))?,
        update_mode,
        available: (0..count).filter_map(|i| u32_at(r, ptr + i * 4)).collect(),
    })
}

pub fn parse_sample_rate_status(data: &[u8]) -> Result<ConfigurableStatus, ProtocolError> {
    parse_configurable(data, MSG_SAMPLE_RATE_STATUS)
}
pub fn parse_encoding_status(data: &[u8]) -> Result<ConfigurableStatus, ProtocolError> {
    parse_configurable(data, MSG_ENCODING_STATUS)
}
pub fn parse_sample_rate_pullup_status(data: &[u8]) -> Result<ConfigurableStatus, ProtocolError> {
    parse_configurable(data, MSG_SAMPLE_RATE_PULLUP_STATUS)
}

/// Encode a sample-rate (`MSG_SAMPLE_RATE_STATUS`) or encoding
/// (`MSG_ENCODING_STATUS`) publication for the simulator — the captured layout.
pub fn encode_configurable_status(mac: [u8; 6], message_id: u16, message_type: u16, s: &ConfigurableStatus) -> Vec<u8> {
    let mut r = vec![0u8; CONFIG_MIN_VECTOR];
    r[CONFIG_VECTOR_PTR..CONFIG_VECTOR_PTR + 2].copy_from_slice(&(CONFIG_MIN_VECTOR as u16).to_be_bytes());
    r[CONFIG_VECTOR_COUNT..CONFIG_VECTOR_COUNT + 2].copy_from_slice(&(s.available.len().min(1024) as u16).to_be_bytes());
    r[CONFIG_CURRENT..CONFIG_CURRENT + 4].copy_from_slice(&s.current.to_be_bytes());
    r[CONFIG_REQUESTED..CONFIG_REQUESTED + 4].copy_from_slice(&s.requested.to_be_bytes());
    r[CONFIG_UPDATE_MODE..CONFIG_UPDATE_MODE + 2].copy_from_slice(&s.update_mode.to_be_bytes());
    for v in s.available.iter().take(1024) {
        r.extend_from_slice(&v.to_be_bytes());
    }
    let version = if s.record_version >= 0x0501 { s.record_version } else { VERSION_DEVICE };
    encode_packet(message_id, device_id_from_mac(mac), version, message_type, &r[4..])
}

// ════════════════════════════════════════════════════════════════════════════
// AES67, lock, routing-ready, identify ack
// ════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aes67Status {
    /// Running now.
    pub current: bool,
    /// Will be running after the next reboot.
    pub configured: bool,
}

const AES67_STATE_AT: usize = 0x21;

pub fn parse_aes67_status(data: &[u8]) -> Result<Aes67Status, ProtocolError> {
    expect(data, MSG_AES67_STATUS)?;
    let state = *data.get(AES67_STATE_AT).ok_or_else(|| truncated(AES67_STATE_AT + 1, data.len()))?;
    if state > 3 {
        return Err(ProtocolError::Malformed(format!("unknown AES67 state byte 0x{state:02X}")));
    }
    Ok(Aes67Status { current: state & 1 != 0, configured: state & 2 != 0 })
}

pub fn encode_aes67_status(mac: [u8; 6], message_id: u16, s: Aes67Status) -> Vec<u8> {
    let mut tail = vec![0u8; AES67_STATE_AT + 1 - HEADER_LEN + 2];
    tail[AES67_STATE_AT - HEADER_LEN] = u8::from(s.current) | (u8::from(s.configured) << 1);
    encode_packet(message_id, device_id_from_mac(mac), VERSION_DEVICE, MSG_AES67_STATUS, &tail)
}

/// Device-lock state (message `0x1009`). Port of upstream `parse_lock_reset_status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockStatus {
    /// `None` when the device reports a state code this parser does not know.
    pub locked: Option<bool>,
    pub state_code: u16,
    pub status_code: u16,
    /// Identities (EUI-64) of the controllers holding the lock, as hex.
    pub lock_holders: Vec<String>,
}

const LOCK_FIXED: usize = 24;
const LOCK_ID_WIDTH: usize = 8;

pub fn parse_lock_status_detail(data: &[u8]) -> Result<LockStatus, ProtocolError> {
    expect(data, MSG_LOCK_STATUS)?;
    let r = &data[VERSION_AT..];
    if r.len() < LOCK_FIXED {
        return Err(truncated(VERSION_AT + LOCK_FIXED, data.len()));
    }
    let short = || truncated(VERSION_AT + LOCK_FIXED, data.len());
    let count = usize::from(u16_at(r, 12).ok_or_else(short)?);
    let width = usize::from(u16_at(r, 14).ok_or_else(short)?);
    let offset = usize::from(u16_at(r, 16).ok_or_else(short)?);
    if width != LOCK_ID_WIDTH {
        return Err(malformed("lock identifier width is not 8"));
    }
    if r.len() != LOCK_FIXED + count * LOCK_ID_WIDTH {
        return Err(malformed("lock record length disagrees with its identifier count"));
    }
    if (count == 0 && offset != 0) || (count != 0 && offset != LOCK_FIXED) {
        return Err(malformed("lock identifier table pointer is wrong"));
    }
    let state_code = u16_at(r, 8).ok_or_else(short)?;
    let lock_holders = (0..count)
        .filter_map(|i| r.get(LOCK_FIXED + i * LOCK_ID_WIDTH..LOCK_FIXED + (i + 1) * LOCK_ID_WIDTH))
        .map(|b| b.iter().map(|x| format!("{x:02x}")).collect())
        .collect();
    Ok(LockStatus {
        locked: match state_code {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        },
        state_code,
        status_code: u16_at(r, 10).ok_or_else(short)?,
        lock_holders,
    })
}

/// True = locked. An unknown state code is an error, never a guess.
pub fn parse_lock_status(data: &[u8]) -> Result<bool, ProtocolError> {
    let s = parse_lock_status_detail(data)?;
    s.locked.ok_or_else(|| ProtocolError::Malformed(format!("unknown lock state 0x{:04X}", s.state_code)))
}

pub fn encode_lock_status(mac: [u8; 6], message_id: u16, locked: bool) -> Vec<u8> {
    let mut tail = vec![0u8; LOCK_FIXED - 4];
    tail[4..6].copy_from_slice(&u16::from(locked).to_be_bytes());
    tail[10..12].copy_from_slice(&(LOCK_ID_WIDTH as u16).to_be_bytes());
    encode_packet(message_id, device_id_from_mac(mac), VERSION_DEVICE, MSG_LOCK_STATUS, &tail)
}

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
    let state_code = u16_at(data, 0x20).unwrap_or(0);
    Ok(RoutingReady {
        ready: match state_code {
            0x0101 => Some(true),
            0x0001 => Some(false),
            _ => None,
        },
        state_code,
        tx_channels: u16_at(data, 0x24).unwrap_or(0),
        rx_channels: u16_at(data, 0x26).unwrap_or(0),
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

/// A device confirming identify (message `0x0062`, captured from an AVIO).
pub fn encode_identify_ack(mac: [u8; 6], message_id: u16) -> Vec<u8> {
    encode_packet(message_id, device_id_from_mac(mac), 0x0738, MSG_IDENTIFY_ACK, &[0; 4])
}

/// A bare "something changed" publication (`message_type` e.g.
/// [`MSG_RX_CHANNEL_CHANGE`]) for the simulator.
pub fn encode_notification(mac: [u8; 6], message_id: u16, message_type: u16) -> Vec<u8> {
    encode_packet(message_id, device_id_from_mac(mac), VERSION_DEVICE, message_type, &[0; 4])
}

// ════════════════════════════════════════════════════════════════════════════
// Notifications (224.0.0.231:8702, and unicast replies from 8700)
// ════════════════════════════════════════════════════════════════════════════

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
    if is_settings && usize::from(u16_at(data, 2).unwrap_or(0)) != data.len() {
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

// ════════════════════════════════════════════════════════════════════════════
// Tests
// ════════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("test hex")).collect()
    }

    const HOST: [u8; 6] = [0x84, 0x2F, 0x57, 0x74, 0xE8, 0x6D];

    // ── Captured fixtures (network-audio-controller) ───────────────────────
    /// python tests/test_clock_port_records.py — a follower on an Audinate box.
    const CLOCK_FOLLOWER: &str = "ffff00cc06c60000001dc10812580000417564696e6174650724002000000000000300030000007bfffff9bf001dc1081258\
        0000001dc119245c0000001dc119245c000000020038000900000003000002b4000000030d40000000020000000000000000\
        000000000000000000000000005c00040005000000640010000000010102010000000002000900070000000202020100000000\
        0200060007000200030102010000000003000300070001000401020200000000020003000300010005020202000000000200\
        030003";
    /// netaudio-core responses/tests/conmon.rs — refresh answer.
    const CLOCK_REFRESH_REPLY: &str = "ffff00a8001b00000200000000010000417564696e6174650724002000000000000100060000007bfff9f9fb020000000001000002000000000100000200000000010000000100340004000002b40000000186a0000000020000000000000000000000000000000000080002005800040003000000600010000000010102010000000002000400070001000201020200000000020003000300010003020202000000000200030003";
    const SAMPLE_RATE_28101: &str = "ffff004816310000001dc10812580000417564696e6174650724008000000000001800060000ac4400000000000200000000ac440000bb8000015888000177000002b1100002ee00";
    const ENCODING_204720: &str = "ffff003c21020000001dc11073320000417564696e617465072400820000000000180003000000180000000000020000000000180000001000000020";
    const LOCK_UNLOCKED_ZERO: &str = "ffff0030003800000200000000010000417564696e617465072410090000000000000000000000080000000000000000";
    const LOCK_ONE: &str = "ffff003008390000001dc1fffe5279b6417564696e617465073810090000000000000001000000080000000000000000";
    const A32_LOCKED: &str = "ffff00501c7e00000200000000040000417564696e617465072410090000000000010004000400080018000000000000\
        001dc1fffe081258000eddfffefd4e13001dc1fffe507b8d001dc1fffe61bac5";
    const AVIO_LOCKED: &str = "ffff0050d15a0000001dc1fffe53ef37417564696e617465073810090000000000010000000400080018000000000000\
        001dc1fffe61bac5001dc1fffe081258001dc1fffe50368b001dc1fffe510295";
    const AVIO_UNLOCKED: &str = "ffff0050d1580000001dc1fffe53ef37417564696e617465073810090000000000000004000400080018000000000000\
        001dc1fffe61bac5001dc1fffe081258001dc1fffe50368b001dc1fffe510295";
    const ROUTING_SETTLED: &str = "ffff002812870000001dc10812580000417564696e61746507240100000000000101000000800080";
    const ROUTING_TRANSITIONAL: &str = "ffff002812870000001dc10812580000417564696e61746507240100000000000001000000000000";
    const CLEAR_CONFIG: &str = "ffff0028000f00000200000000010000417564696e61746507240078000000000000000300000001";
    /// Inner settings packet of a DDM identify confirmation (upstream dapi.rs).
    const IDENTIFY_ACK: &str = "ffff002034130000001dc1fffe507b8d417564696e6174650738006200000000";
    const CLOCK_UNICAST_DIAG: &str = "ffff0030001a00000200000000010000417564696e617465072400240000000000010008001000000000000000030000";

    fn all_captures() -> Vec<Vec<u8>> {
        [
            CLOCK_FOLLOWER, CLOCK_REFRESH_REPLY, SAMPLE_RATE_28101, ENCODING_204720, LOCK_UNLOCKED_ZERO, LOCK_ONE,
            A32_LOCKED, AVIO_LOCKED, AVIO_UNLOCKED, ROUTING_SETTLED, ROUTING_TRANSITIONAL, CLEAR_CONFIG, IDENTIFY_ACK,
            CLOCK_UNICAST_DIAG,
        ]
        .iter()
        .map(|s| hex(s))
        .collect()
    }

    // ── Requests vs captured controller frames ─────────────────────────────
    #[test]
    fn identify_matches_capture() {
        let r = request_identify(0x0BC9, HOST);
        assert_eq!(r.bytes, hex("ffff00200bc900000000000000000000417564696e6174650731006300000064"));
        assert_eq!((r.port, r.protocol_id, r.opcode, r.transaction_id), (8700, 0xFFFF, 0x0063, 0x0BC9));
    }

    #[test]
    fn clock_refresh_matches_shipping_controller_frame_7536() {
        let r = request_clock_status_with_revision(0x0021, HOST, 0x073A).unwrap();
        assert_eq!(
            r.bytes,
            hex("ffff005c00210000842f5774e86d0000417564696e617465073a002100000064000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
        );
        assert_eq!(request_clock_status(0x0021, HOST), r);
        assert_eq!(request_clock_status_with_revision(9, HOST, 0x0724).unwrap().bytes.len(), 64);
        assert_eq!(request_clock_status_with_revision(9, HOST, 0x0738).unwrap().bytes.len(), 92);
        assert!(request_clock_status_with_revision(9, HOST, 0).is_err());
        assert!(request_clock_status_with_revision(9, HOST, 0x0101).is_err());
    }

    #[test]
    fn preferred_leader_sets_mask_and_value() {
        // python tests/test_clock_control.py: packet[32:40] == 0002000001000000
        let r = request_set_preferred_leader(7, [2, 0, 0, 0, 0, 1], true);
        assert_eq!(&r.bytes[32..40], &hex("0002000001000000")[..]);
        let off = request_set_preferred_leader(7, HOST, false);
        assert_eq!(&off.bytes[32..40], &hex("0002000000000000")[..]);
        assert!(
            request_clock_control(1, HOST, 0x073A, ClockChange { clock_source: Some(3), ..Default::default() }).is_err()
        );
    }

    #[test]
    fn preferred_leader_checked_honours_capabilities() {
        let ok = ClockDetail { record_revision: 0x073A, supported: true, clock_capabilities: Some(0x0204), extension_flags: Some(0), ..Default::default() };
        assert_eq!(request_set_preferred_leader_checked(3, HOST, true, &ok).unwrap().bytes[24..26], [0x07, 0x3A]);
        for bad in [
            ClockDetail { clock_capabilities: None, ..ok.clone() },
            ClockDetail { clock_capabilities: Some(0x0100), ..ok.clone() },
            ClockDetail { extension_flags: Some(0x1000), ..ok.clone() },
            ClockDetail { extension_flags: None, ..ok.clone() },
            ClockDetail { supported: false, ..ok.clone() },
        ] {
            assert!(request_set_preferred_leader_checked(3, HOST, true, &bad).is_err(), "{bad:?}");
        }
        // Before revision 0x072E the lock flag does not exist.
        let old = ClockDetail { record_revision: 0x0724, extension_flags: None, ..ok };
        assert!(request_set_preferred_leader_checked(3, HOST, true, &old).is_ok());
    }

    #[test]
    fn sample_rate_and_encoding_writes_are_validated() {
        let r = request_set_sample_rate(0x18B1, HOST, 48_000).unwrap();
        assert_eq!(&r.bytes[4..6], &0x18B1u16.to_be_bytes());
        assert_eq!(&r.bytes[8..14], b"RT\0\0\0\0");
        assert_eq!(&r.bytes[24..28], &[0x07, 0x27, 0x00, 0x81]);
        assert_eq!(&r.bytes[28..40], &hex("000000640000000100 00bb80".replace(' ', "").as_str())[..]);
        for rate in SUPPORTED_SAMPLE_RATES {
            assert_eq!(&request_set_sample_rate(1, HOST, rate).unwrap().bytes[36..40], &rate.to_be_bytes());
        }
        for bad in [0, 1, 12_345, 47_999, u32::MAX] {
            assert!(request_set_sample_rate(1, HOST, bad).is_err(), "{bad}");
        }
        assert!(request_set_sample_rate(0, HOST, 48_000).is_err());
        let e = request_set_encoding(2, HOST, 24).unwrap();
        assert_eq!(&e.bytes[26..28], &[0x00, 0x83]);
        assert_eq!(&e.bytes[36..40], &24u32.to_be_bytes());
        for bad in [0, 8, 20, 64, 255] {
            assert!(request_set_encoding(2, HOST, bad).is_err(), "{bad}");
        }
        assert!(request_set_encoding(0, HOST, 24).is_err());
    }

    #[test]
    fn probes_match_captures() {
        let mac = [0x3E, 0x42, 0x27, 0x4C, 0xFF, 0x24];
        assert_eq!(
            request_probe_sample_rate(0x0042, mac).bytes,
            hex("ffff002800420000 3e42274cff240000 417564696e617465 073a0081 00000064 0000000000000000".replace(' ', "").as_str())
        );
        assert_eq!(
            request_probe_encoding(0x985A, mac).bytes,
            hex("ffff0028985a0000 3e42274cff240000 417564696e617465 073a0083 00000064 0000000000000000".replace(' ', "").as_str())
        );
        assert_eq!(
            request_lock_status(0x18C1, mac).bytes,
            hex("ffff002018c100003e42274cff240000417564696e617465073a100800000064")
        );
    }

    #[test]
    fn aes67_write_and_probe_layout() {
        let on = request_set_aes67(5, HOST, true);
        assert_eq!(&on.bytes[8..14], &HOST);
        assert_eq!(&on.bytes[24..], &hex("07341006000000640001 0001".replace(' ', "").as_str())[..]);
        let off = request_set_aes67(5, HOST, false);
        assert_eq!(&off.bytes[34..36], &[0, 0]);
        assert_eq!(&request_probe_aes67(5, HOST).bytes[24..], &hex("073a10060000006400000000")[..]);
    }

    #[test]
    fn cmc_register_layout() {
        let r = request_cmc_register(0x1234, [0x00, 0x1D, 0xC1, 0x50, 0x23, 0x68]);
        assert_eq!(r.bytes, hex("1200001412341001000000000 01dc15023680000".replace(' ', "").as_str()));
        assert_eq!((r.port, r.protocol_id), (8800, 0x1200));
    }

    // ── Parsers vs captured device publications ────────────────────────────
    #[test]
    fn clock_follower_capture() {
        let d = parse_clock_detail(&hex(CLOCK_FOLLOWER)).unwrap();
        assert_eq!(d.record_revision, 0x0724);
        assert!(d.supported);
        assert_eq!(d.port_states, vec![9, 3]);
        assert_eq!(d.synchronization, "synchronized");
        assert_eq!(d.preferred_leader, Some(false));
        assert_eq!(d.grandmaster_uuid, Some([0x00, 0x1D, 0xC1, 0x19, 0x24, 0x5C]));
        assert_eq!(d.device_uuid, Some([0x00, 0x1D, 0xC1, 0x08, 0x12, 0x58]));
        assert!(d.clock_capabilities.is_some());
        let m = parse_clock_status(&hex(CLOCK_FOLLOWER)).unwrap();
        assert_eq!(m.role, "follower");
        assert_eq!(m.locked, Some(true));
        assert_eq!(m.leader_id.as_deref(), Some("00:1d:c1:19:24:5c"));
        assert_eq!(m.source.as_deref(), Some("internal"));
        assert_eq!(m.preferred_leader, Some(false));
    }

    #[test]
    fn clock_refresh_reply_capture() {
        let d = parse_clock_detail(&hex(CLOCK_REFRESH_REPLY)).unwrap();
        assert_eq!(d.record_revision, 0x0724);
        assert_eq!(d.clock_state_code, 1);
        let n = parse_notification(&hex(CLOCK_REFRESH_REPLY)).unwrap();
        assert!(matches!(n, Notification::Clock { .. }));
        assert!(n.invalidates().clock);
        assert_eq!(n.device_mac(), Some([2, 0, 0, 0, 0, 1]));
        assert!(n.clock().is_some());
    }

    #[test]
    fn clock_fails_closed_on_every_truncation_and_bad_regions() {
        let good = hex(CLOCK_FOLLOWER);
        for n in 0..good.len() {
            assert!(parse_clock_detail(&good[..n]).is_err(), "len {n}");
        }
        // port count past the end
        let mut bad = good.clone();
        bad[24 + 0x2C..24 + 0x2E].copy_from_slice(&0xFFFFu16.to_be_bytes());
        assert!(parse_clock_detail(&bad).is_err());
        // extension overlapping the port table
        let mut bad = good.clone();
        bad[24 + 0x2E..24 + 0x30].copy_from_slice(&0x0030u16.to_be_bytes());
        assert!(parse_clock_detail(&bad).is_err());
        // unsupported revision is Ok, just unsupported
        let mut old = good;
        old[24..26].copy_from_slice(&0x0101u16.to_be_bytes());
        let d = parse_clock_detail(&old).unwrap();
        assert!(!d.supported);
        assert_eq!(d.to_model().locked, None);
    }

    #[test]
    fn sample_rate_and_encoding_status_captures() {
        let s = parse_sample_rate_status(&hex(SAMPLE_RATE_28101)).unwrap();
        assert_eq!(s.record_version, 0x0724);
        assert_eq!(s.current, 44_100);
        assert_eq!(s.requested, 0);
        assert_eq!(s.update_mode, 2);
        assert_eq!(s.available, vec![44_100, 48_000, 88_200, 96_000, 176_400, 192_000]);
        let e = parse_encoding_status(&hex(ENCODING_204720)).unwrap();
        assert_eq!((e.current, e.update_mode), (24, 2));
        assert_eq!(e.available, vec![24, 16, 32]);
        assert!(parse_encoding_status(&hex(SAMPLE_RATE_28101)).is_err());
        let n = parse_notification(&hex(SAMPLE_RATE_28101)).unwrap();
        assert!(matches!(&n, Notification::SampleRate { status, .. } if status.current == 44_100));
        assert!(n.invalidates().settings && !n.invalidates().rx);
        assert_eq!(n.device_mac(), Some([0x00, 0x1D, 0xC1, 0x08, 0x12, 0x58]));
    }

    #[test]
    fn configurable_rejects_bad_vectors() {
        let good = hex(SAMPLE_RATE_28101);
        for ptr in [0x0014u16, 0x0019] {
            let mut bad = good.clone();
            bad[32..34].copy_from_slice(&ptr.to_be_bytes());
            assert!(parse_sample_rate_status(&bad).is_err());
        }
        let mut bad = good;
        bad[34..36].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(parse_sample_rate_status(&bad).is_err());
    }

    #[test]
    fn lock_status_captures() {
        assert!(!parse_lock_status(&hex(LOCK_UNLOCKED_ZERO)).unwrap());
        let one = parse_lock_status_detail(&hex(LOCK_ONE)).unwrap();
        assert_eq!((one.locked, one.status_code), (Some(false), 1));
        let a32 = parse_lock_status_detail(&hex(A32_LOCKED)).unwrap();
        assert_eq!(a32.locked, Some(true));
        assert_eq!(a32.lock_holders.len(), 4);
        assert_eq!(a32.lock_holders[0], "001dc1fffe081258");
        assert!(parse_lock_status(&hex(AVIO_LOCKED)).unwrap());
        assert!(!parse_lock_status(&hex(AVIO_UNLOCKED)).unwrap());
        // count disagreeing with the length
        let mut bad = hex(A32_LOCKED);
        bad[24 + 13] = 3;
        assert!(parse_lock_status_detail(&bad).is_err());
        let n = parse_notification(&hex(AVIO_LOCKED)).unwrap();
        assert!(matches!(&n, Notification::Lock { status, .. } if status.locked == Some(true)));
        assert_eq!(n.device_mac(), Some([0x00, 0x1D, 0xC1, 0x53, 0xEF, 0x37]));
    }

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
    fn device_mac_extraction() {
        assert_eq!(device_mac_from_id(hex("001dc1fffe5279b6").try_into().unwrap()), Some([0, 0x1D, 0xC1, 0x52, 0x79, 0xB6]));
        assert_eq!(device_mac_from_id(hex("001dc10812580000").try_into().unwrap()), Some([0, 0x1D, 0xC1, 0x08, 0x12, 0x58]));
        assert_eq!(device_mac_from_id([0; 8]), None);
        assert_eq!(device_mac_from_id([1, 2, 3, 4, 5, 6, 7, 8]), None);
    }

    // ── Encoders round-trip through the parsers ────────────────────────────
    #[test]
    fn encoders_round_trip() {
        let mac = [0x00, 0x1D, 0xC1, 0xAA, 0xBB, 0xCC];
        for rev in [0x0724u16, 0x0703, 0x0738] {
            let d = ClockDetail {
                record_revision: rev,
                supported: true,
                clock_state_code: 3,
                servo_state_code: 3,
                clock_source_code: 0,
                preferred_leader: Some(true),
                stratum: 1,
                frequency_offset_ppb: -1234,
                device_uuid: Some(mac),
                master_uuid: Some(mac),
                grandmaster_uuid: Some(mac),
                port_states: vec![6, 6],
                clock_capabilities: Some(0x0204),
                extension_flags: Some(0),
                ptpv2_domain: None,
                preferred_leader_locked: (rev >= 0x072E).then_some(false),
                subdomain: Some(String::new()),
                mute_flags: (rev >= 0x0704).then_some(0),
                synchronization: "synchronized",
            };
            let got = parse_clock_detail(&encode_clock_status(mac, 4, &d)).unwrap();
            assert_eq!(got, d, "rev {rev:#x}");
            let m = got.to_model();
            assert_eq!((m.role.as_str(), m.locked, m.preferred_leader), ("leader", Some(true), Some(true)));
        }
        let with_domain = ClockDetail {
            record_revision: 0x0738,
            supported: true,
            servo_state_code: 3,
            port_states: vec![9],
            clock_capabilities: Some(0),
            ptpv2_domain: Some(5),
            preferred_leader_locked: Some(true),
            subdomain: Some("lab".into()),
            ..Default::default()
        };
        let got = parse_clock_detail(&encode_clock_status(mac, 4, &with_domain)).unwrap();
        assert_eq!((got.ptpv2_domain, got.preferred_leader_locked, got.subdomain.as_deref()), (Some(5), Some(true), Some("lab")));

        let sr = ConfigurableStatus { record_version: 0x0724, current: 48_000, requested: 96_000, update_mode: 2, available: vec![48_000, 96_000] };
        assert_eq!(parse_sample_rate_status(&encode_configurable_status(mac, 1, MSG_SAMPLE_RATE_STATUS, &sr)).unwrap(), sr);
        let enc = ConfigurableStatus { available: vec![16, 24, 32], current: 24, requested: 0, ..sr.clone() };
        assert_eq!(parse_encoding_status(&encode_configurable_status(mac, 1, MSG_ENCODING_STATUS, &enc)).unwrap(), enc);
        for (c, f) in [(false, false), (true, false), (false, true), (true, true)] {
            let s = Aes67Status { current: c, configured: f };
            assert_eq!(parse_aes67_status(&encode_aes67_status(mac, 1, s)).unwrap(), s);
        }
        assert!(parse_lock_status(&encode_lock_status(mac, 1, true)).unwrap());
        assert!(!parse_lock_status(&encode_lock_status(mac, 1, false)).unwrap());
        let rr = parse_routing_ready(&encode_routing_ready(mac, 1, true, 64, 32)).unwrap();
        assert_eq!((rr.ready, rr.tx_channels, rr.rx_channels), (Some(true), 64, 32));
        let ack = parse_notification(&encode_identify_ack(mac, 3)).unwrap();
        assert!(matches!(ack, Notification::IdentifyAck { .. }));
        assert_eq!(ack.device_mac(), Some(mac));
    }

    // ── Robustness ─────────────────────────────────────────────────────────
    #[test]
    fn hostile_input_never_panics() {
        let parsers: [fn(&[u8]) -> bool; 9] = [
            |d| parse_notification(d).is_ok(),
            |d| parse_clock_detail(d).is_ok(),
            |d| parse_clock_status(d).is_ok(),
            |d| parse_sample_rate_status(d).is_ok(),
            |d| parse_sample_rate_pullup_status(d).is_ok(),
            |d| parse_aes67_status(d).is_ok(),
            |d| parse_lock_status(d).is_ok(),
            |d| parse_routing_ready(d).is_ok(),
            |d| parse_encoding_status(d).is_ok(),
        ];
        let mut inputs: Vec<Vec<u8>> = vec![vec![], vec![0xFF; 3], vec![0xFF; 28], vec![0; 4096]];
        for cap in all_captures() {
            for n in 0..=cap.len() {
                inputs.push(cap[..n].to_vec());
            }
            // every single-byte corruption, with the length field kept honest
            for i in 0..cap.len() {
                for v in [0x00, 0x01, 0x7F, 0xFF] {
                    let mut m = cap.clone();
                    m[i] = v;
                    inputs.push(m);
                }
            }
        }
        // xorshift noise, some of it wearing a valid header
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for round in 0..4000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x % 300) as usize;
            let mut v: Vec<u8> = (0..len).map(|i| (x >> (i % 56)) as u8 ^ i as u8).collect();
            if round % 2 == 0 && len >= HEADER_LEN {
                v[0..2].copy_from_slice(&[0xFF, 0xFF]);
                v[2..4].copy_from_slice(&(len as u16).to_be_bytes());
                v[16..24].copy_from_slice(MAGIC);
                let t = [MSG_CLOCK_STATUS, MSG_SAMPLE_RATE_STATUS, MSG_LOCK_STATUS, MSG_AES67_STATUS, MSG_ROUTING_READY][round % 5];
                v[26..28].copy_from_slice(&t.to_be_bytes());
            }
            inputs.push(v);
        }
        for input in &inputs {
            for p in parsers {
                let _ = p(input);
            }
        }
    }

    #[test]
    fn every_capture_parses_as_some_notification() {
        for cap in all_captures() {
            let n = parse_notification(&cap).unwrap();
            assert!(!matches!(n, Notification::Malformed { .. }), "{n:?}");
        }
    }
}
