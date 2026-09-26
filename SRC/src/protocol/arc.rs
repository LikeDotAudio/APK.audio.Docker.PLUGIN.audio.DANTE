// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! ARC — Audinate Routing Control, UDP 4440 — the envelope and the
//! device-level reads and writes: channel count, device name, device info,
//! device settings, TX channels, TX channel names, channel renames, latency.
//!
//! # The envelope
//!
//! ```text
//!  0      2        4          6        8              10
//! +------+--------+----------+--------+--------------+------------------
//! | prot | length | txn id   | opcode | result code  | body …
//! +------+--------+----------+--------+--------------+------------------
//! ```
//!
//! All big-endian. `length` is the WHOLE datagram, header included; a reply
//! whose length field disagrees with what arrived is rejected (a truncated
//! datagram and a spliced one both fail here, before any pointer is chased).
//! A request carries result code `0x0000`; a reply carries the device's
//! verdict — `0x0001` success, `0x8112` success-with-more-pages, anything else
//! a refusal. That symmetry is why [`build`] and [`encode_reply`] take the
//! same arguments and [`Envelope::body`] means the same thing for both.
//!
//! # Legacy and modern protocol ids
//!
//! The first word selects a protocol family. Legacy devices speak `0x27FF`
//! (plus `0x2729` for the "flow" commands and `0x2801` on some settings
//! replies); newer firmware also speaks the modern `0x2809` / `0x280F`
//! families. The reference implementation accepts, per reply kind, exactly
//! the ids it has seen on the wire — this module keeps those same lists
//! ([`COMMON_ARC_PROTOCOL_IDS`], [`DEVICE_SETTINGS_ARC_PROTOCOL_IDS`]) rather
//! than accepting "anything that looks like ARC", because a reply under the
//! wrong family is a different structure, not the same one with a new label.
//! Requests default to what the reference sends by default (`0x27FF`, except
//! device rename on `0x2809` and legacy channel rename on `0x2729`, both
//! verified against controller captures); `*_for` variants select a family.
//!
//! # Pointers
//!
//! Replies are a record table followed by a string heap. Each record points
//! at its strings with a 16-bit offset from the START OF THE DATAGRAM (not
//! the body). Every parser here checks that each pointer lands after the
//! records it belongs to and that each string is NUL-terminated inside the
//! datagram; anything else is `ProtocolError`, never a panic and never a
//! half-parsed page.
//!
//! # Paging
//!
//! TX channels come 32 to a page (`request_tx_channels(txn, page)` asks for
//! channels `page*32+1 ..`). A device says `RESULT_MORE_PAGES` (0x8112) when
//! another page follows — but captured firmware also answers a full page with
//! plain success when more channels exist, so [`parse_tx_channels`] sets
//! `Page::more` when EITHER the device says so OR the page came back full.
//! The controller bounds the walk with the channel count from
//! [`parse_channel_count`]; an extra read past the end costs one empty page.
//!
//! Reference implementation (public domain / Unlicense), ported and credited:
//! chris-ritsen/network-audio-controller — `packages/netaudio-core/src/`
//! `protocol.rs`, `parser.rs`, `commands/{mod,device,settings,flows}.rs`,
//! `responses/{mod,device}.rs`; the captured-byte fixtures in the tests below
//! come from that project's `tests/fixtures/` and `responses/tests/`.

use super::bytes::{put_u16, put_u32, read_cstr_strict, read_u16, read_u32, read_u8};
use super::{
    DEVICE_ARC_PORT, PROTOCOL_ARC, PROTOCOL_ARC_2729, PROTOCOL_ARC_2801, PROTOCOL_ARC_2809, PROTOCOL_ARC_280F,
    Page, ProtocolError, RESULT_MORE_PAGES, RESULT_REQUEST, RESULT_SUCCESS, Request,
};
use crate::model::{Channel, DeviceSettings, Direction};
use std::collections::HashSet;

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
pub const HEADER_SIZE: usize = 10;
/// Dante device and channel names: at most 31 characters on the wire.
pub const NAME_MAX_LENGTH: usize = 31;
pub const TX_CHANNELS_PER_PAGE: u16 = 32;
const BODY_HEADER_SIZE: usize = 2;
const TX_RECORD_SIZE: usize = 8;
const TX_NAME_RECORD_SIZE: usize = 6;
const CHANNEL_METADATA_SIZE: usize = 16;

// ── Protocol id families (exactly the reference's lists) ───────────────────
pub const COMMON_ARC_PROTOCOL_IDS: [u16; 3] = [PROTOCOL_ARC, PROTOCOL_ARC_2729, PROTOCOL_ARC_2809];
pub const DEVICE_SETTINGS_ARC_PROTOCOL_IDS: [u16; 4] =
    [PROTOCOL_ARC, PROTOCOL_ARC_2729, PROTOCOL_ARC_2801, PROTOCOL_ARC_2809];
pub const MODERN_ARC_PROTOCOL_IDS: [u16; 2] = [PROTOCOL_ARC_2809, PROTOCOL_ARC_280F];

/// Any protocol id this crate treats as ARC.
pub fn is_arc_protocol(protocol_id: u16) -> bool {
    matches!(
        protocol_id,
        PROTOCOL_ARC | PROTOCOL_ARC_2729 | PROTOCOL_ARC_2801 | PROTOCOL_ARC_2809 | PROTOCOL_ARC_280F
    )
}

pub fn is_modern_arc_protocol(protocol_id: u16) -> bool {
    MODERN_ARC_PROTOCOL_IDS.contains(&protocol_id)
}

// ── Settings property ids (0x8000 bit = value is behind a pointer) ─────────
pub const SETTING_SAMPLE_RATE: u16 = 0x8020;
pub const SETTING_AES67_CONFIGURED: u16 = 0x0063;
pub const SETTING_AES67_MULTICAST_PREFIX: u16 = 0x8060;
pub const SETTING_DEFAULT_LATENCY_NS: u16 = 0x8204;
pub const SETTING_CONFIGURED_LATENCY_NS: u16 = 0x8205;
pub const SETTING_ACTIVE_LATENCY_NS: u16 = 0x8301;
pub const SETTING_MAX_LATENCY_NS: u16 = 0x8302;
pub const SETTING_MIN_LATENCY_NS: u16 = 0x8306;

/// The fixed prefix of a latency write (reference `LATENCY_SET_PREAMBLE`,
/// matched byte-for-byte against controller captures in the tests).
const LATENCY_SET_PREAMBLE: [u8; 22] = [
    0x05, 0x04, 0x82, 0x05, 0x00, 0x20, 0x02, 0x11, 0x00, 0x04, 0x83, 0x01, 0x00, 0x24, 0x03, 0x10, 0x00, 0x04,
    0x83, 0x02, 0x83, 0x06,
];

fn malformed(why: impl Into<String>) -> ProtocolError {
    ProtocolError::Malformed(why.into())
}

fn truncated(needed: usize, got: usize) -> ProtocolError {
    ProtocolError::Truncated { needed, got }
}

// ═══════════════════════════════════════════════════════════════════════════
// Envelope
// ═══════════════════════════════════════════════════════════════════════════

/// The ten-byte header of any ARC datagram, and what follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    pub protocol_id: u16,
    pub length: u16,
    pub transaction_id: u16,
    pub opcode: u16,
    /// `RESULT_REQUEST` (0) on a request; the device's verdict on a reply.
    pub result_code: u16,
    /// Everything after the header.
    pub body: &'a [u8],
}

/// Split a datagram into header + body. Checks size and the length field
/// only — no opinion yet on protocol, opcode or result.
pub fn envelope(data: &[u8]) -> Result<Envelope<'_>, ProtocolError> {
    if data.len() < HEADER_SIZE {
        return Err(truncated(HEADER_SIZE, data.len()));
    }
    let word = |off| read_u16(data, off).ok_or(truncated(HEADER_SIZE, data.len()));
    let length = word(2)?;
    if usize::from(length) != data.len() {
        return Err(ProtocolError::BadLength);
    }
    Ok(Envelope {
        protocol_id: word(0)?,
        length,
        transaction_id: word(4)?,
        opcode: word(6)?,
        result_code: word(8)?,
        body: &data[HEADER_SIZE..],
    })
}

/// A reply to `opcode`, and the device said yes. `RESULT_MORE_PAGES` is a yes.
/// Wrong family/opcode → `Unexpected`; any other result → `Rejected`.
pub fn check(data: &[u8], opcode: u16) -> Result<Envelope<'_>, ProtocolError> {
    let env = envelope(data)?;
    if !is_arc_protocol(env.protocol_id) || env.opcode != opcode {
        return Err(ProtocolError::Unexpected { protocol_id: env.protocol_id, opcode: env.opcode });
    }
    match env.result_code {
        RESULT_SUCCESS | RESULT_MORE_PAGES => Ok(env),
        code => Err(ProtocolError::Rejected { code }),
    }
}

/// [`check`], plus the reply must be in one of the families the reference has
/// seen carry this structure.
fn expect<'a>(data: &'a [u8], opcode: u16, families: &[u16]) -> Result<Envelope<'a>, ProtocolError> {
    let env = check(data, opcode)?;
    if !families.contains(&env.protocol_id) {
        return Err(ProtocolError::Unexpected { protocol_id: env.protocol_id, opcode: env.opcode });
    }
    Ok(env)
}

fn frame(protocol_id: u16, txn: u16, opcode: u16, result_code: u16, body: &[u8]) -> Vec<u8> {
    // The length field is 16 bits. Every body this module builds is a few
    // dozen bytes; a caller handing `build`/`encode_reply` more than 64 KiB
    // gets the body clipped so the datagram stays self-consistent rather
    // than a length field that lies.
    let body = &body[..body.len().min(usize::from(u16::MAX) - HEADER_SIZE)];
    let length = (HEADER_SIZE + body.len()) as u16;
    let mut out = Vec::with_capacity(usize::from(length));
    put_u16(&mut out, protocol_id);
    put_u16(&mut out, length);
    put_u16(&mut out, txn);
    put_u16(&mut out, opcode);
    put_u16(&mut out, result_code);
    out.extend_from_slice(body);
    out
}

/// A request datagram for the device's ARC port. `body` is what follows the
/// ten-byte header (the result word is written as `RESULT_REQUEST`).
pub fn build(protocol_id: u16, txn: u16, opcode: u16, body: &[u8]) -> Request {
    Request {
        port: DEVICE_ARC_PORT,
        protocol_id,
        opcode,
        transaction_id: txn,
        bytes: frame(protocol_id, txn, opcode, RESULT_REQUEST, body),
    }
}

/// A reply datagram — what a device (the simulator) sends back.
pub fn encode_reply(protocol_id: u16, txn: u16, opcode: u16, result_code: u16, body: &[u8]) -> Vec<u8> {
    frame(protocol_id, txn, opcode, result_code, body)
}

fn legacy_or_2809(protocol_id: u16) -> Result<(), ProtocolError> {
    if matches!(protocol_id, PROTOCOL_ARC | PROTOCOL_ARC_2809) {
        Ok(())
    } else {
        Err(malformed(format!("protocol 0x{protocol_id:04X} does not support this query")))
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Name rules
// ═══════════════════════════════════════════════════════════════════════════

fn validate_name(name: &str, what: &str, extra: &[char]) -> Result<(), ProtocolError> {
    if name.chars().count() > NAME_MAX_LENGTH {
        return Err(malformed(format!("{what} exceeds {NAME_MAX_LENGTH} characters")));
    }
    if name.is_empty() {
        return Err(malformed(format!("{what} is empty")));
    }
    if name.starts_with('-') || name.ends_with('-') || (extra.contains(&':') && (name.starts_with(':') || name.ends_with(':'))) {
        return Err(malformed(format!("{what} cannot begin or end with a hyphen or colon")));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || extra.contains(&c)) {
        return Err(malformed(format!("{what} contains unsupported characters")));
    }
    Ok(())
}

/// Device names: 1–31 of `A-Z a-z 0-9 -`, no leading/trailing hyphen (the
/// mDNS-safe set Dante enforces).
pub fn validate_device_name(name: &str) -> Result<(), ProtocolError> {
    validate_name(name, "device name", &[])
}

/// Channel labels: as device names, plus `:` and `_` (never at the edges for
/// `:`), which controllers use for `mix:left`-style labels.
pub fn validate_channel_name(name: &str) -> Result<(), ProtocolError> {
    validate_name(name, "channel name", &[':', '_'])
}

// ═══════════════════════════════════════════════════════════════════════════
// Channel count (0x1000)
// ═══════════════════════════════════════════════════════════════════════════

pub fn request_channel_count(txn: u16) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_CHANNEL_COUNT, &[])
}

/// Channel count on a chosen family (`0x27FF` or `0x2809` only).
pub fn request_channel_count_for(protocol_id: u16, txn: u16) -> Result<Request, ProtocolError> {
    legacy_or_2809(protocol_id)?;
    Ok(build(protocol_id, txn, OPCODE_CHANNEL_COUNT, &[]))
}

/// The channel-count reply in full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelCount {
    pub tx: u16,
    pub rx: u16,
    /// First body word. Bit 0x1000 means the device authors TX flows with
    /// the modern (0x2809) commands — the flows module wants to know.
    pub capability_word: u16,
    pub modern_flow_authoring: bool,
}

pub fn parse_channel_count_detail(data: &[u8]) -> Result<ChannelCount, ProtocolError> {
    let env = expect(data, OPCODE_CHANNEL_COUNT, &COMMON_ARC_PROTOCOL_IDS)?;
    if env.body.len() < 6 {
        return Err(truncated(HEADER_SIZE + 6, data.len()));
    }
    let word = |off| read_u16(env.body, off).ok_or(truncated(HEADER_SIZE + 6, data.len()));
    let capability_word = word(0)?;
    Ok(ChannelCount {
        tx: word(2)?,
        rx: word(4)?,
        capability_word,
        modern_flow_authoring: capability_word & 0x1000 != 0,
    })
}

/// `(tx, rx)` channel counts.
pub fn parse_channel_count(data: &[u8]) -> Result<(u16, u16), ProtocolError> {
    parse_channel_count_detail(data).map(|c| (c.tx, c.rx))
}

/// Simulator: a channel-count reply body shaped like the captured AVIO ones
/// (38 bytes: capability word, tx, rx, then reserved words).
pub fn encode_channel_count_body(tx: u16, rx: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(38);
    put_u16(&mut body, 0);
    put_u16(&mut body, tx);
    put_u16(&mut body, rx);
    body.resize(38, 0);
    body
}

// ═══════════════════════════════════════════════════════════════════════════
// Device name (0x1002) and rename (0x1001)
// ═══════════════════════════════════════════════════════════════════════════

pub fn request_device_name(txn: u16) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_DEVICE_NAME, &[])
}

/// The body is exactly the name and one terminating NUL.
pub fn parse_device_name(data: &[u8]) -> Result<String, ProtocolError> {
    let env = expect(data, OPCODE_DEVICE_NAME, &COMMON_ARC_PROTOCOL_IDS)?;
    let (&terminator, name) = env.body.split_last().ok_or(truncated(HEADER_SIZE + 1, data.len()))?;
    if terminator != 0 || name.contains(&0) {
        return Err(malformed("device name is not a single NUL-terminated string"));
    }
    std::str::from_utf8(name).map(str::to_owned).map_err(|_| malformed("device name is not UTF-8"))
}

pub fn encode_device_name_body(name: &str) -> Vec<u8> {
    let mut body = name.as_bytes().to_vec();
    body.retain(|&b| b != 0);
    body.push(0);
    body
}

/// Rename the device. Sent on `0x2809` exactly as the shipping controller
/// does (captured bytes in the tests); validated first.
pub fn request_set_device_name(txn: u16, name: &str) -> Result<Request, ProtocolError> {
    validate_device_name(name)?;
    Ok(build(PROTOCOL_ARC_2809, txn, OPCODE_DEVICE_NAME_SET, &encode_device_name_body(name)))
}

/// Return the device to its factory name (empty rename, legacy family).
pub fn request_reset_device_name(txn: u16) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_DEVICE_NAME_SET, &[])
}

// ═══════════════════════════════════════════════════════════════════════════
// Device info (0x1003)
// ═══════════════════════════════════════════════════════════════════════════

/// What ARC says about the hardware. ARC itself carries the model code and
/// the factory name; manufacturer and versions come from conmon's make/model
/// records and stay `None` here — the controller merges both.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceInfo {
    /// Model code, e.g. `DIOAES3`, `Audinate DCM`.
    pub model_id: Option<String>,
    /// Best model label ARC has — the model code again (conmon's product
    /// name, when read, is better and should win).
    pub model: Option<String>,
    pub manufacturer: Option<String>,
    pub software_version: Option<String>,
    pub firmware_version: Option<String>,
    /// Factory ("display") name, e.g. `LX-DANTE-081258`.
    pub default_name: Option<String>,
}

const INFO_BODY_MIN: usize = 18;
const INFO_CODE_PTR: usize = 6;
const INFO_PORT_PTR: usize = 8;
const INFO_NAME_PTR: usize = 12;
const INFO_DISPLAY_PTR: usize = 14;
/// Alternate layout seen on AVIO firmware (body word 10 = 0x3100): the
/// current name is at body+20 and the factory name at body+22. The reference
/// reports empty names for it; this is read best-effort, never required.
const INFO_ALT_DISPLAY_PTR: usize = 22;

pub fn request_device_info(txn: u16) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_DEVICE_INFO, &[])
}

pub fn request_device_info_for(protocol_id: u16, txn: u16) -> Result<Request, ProtocolError> {
    legacy_or_2809(protocol_id)?;
    Ok(build(protocol_id, txn, OPCODE_DEVICE_INFO, &[]))
}

fn non_empty(s: String) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

pub fn parse_device_info(data: &[u8]) -> Result<DeviceInfo, ProtocolError> {
    let env = expect(data, OPCODE_DEVICE_INFO, &COMMON_ARC_PROTOCOL_IDS)?;
    let body = env.body;
    if body.len() < INFO_BODY_MIN {
        return Err(truncated(HEADER_SIZE + INFO_BODY_MIN, data.len()));
    }
    let min_ptr = HEADER_SIZE + INFO_BODY_MIN;
    let ptr = |off| read_u16(body, off).map(usize::from).unwrap_or(0);
    let required = |p: usize, what: &str| -> Result<String, ProtocolError> {
        if p < min_ptr {
            return Err(malformed(format!("device info {what} pointer 0x{p:04X} is inside the header")));
        }
        read_cstr_strict(data, p).ok_or_else(|| malformed(format!("device info {what} string is unterminated")))
    };

    let code = required(ptr(INFO_CODE_PTR), "model code")?;
    let _port = required(ptr(INFO_PORT_PTR), "port")?;
    let (name_ptr, display_ptr) = (ptr(INFO_NAME_PTR), ptr(INFO_DISPLAY_PTR));
    let display = if (name_ptr == 0 && display_ptr == 0) || name_ptr < min_ptr {
        // Reference: no names in this layout. Best effort: the AVIO layout.
        let alt = ptr(INFO_ALT_DISPLAY_PTR);
        (alt >= min_ptr).then(|| read_cstr_strict(data, alt)).flatten().unwrap_or_default()
    } else {
        required(name_ptr, "name")?;
        required(display_ptr, "display name")?
    };

    let code = non_empty(code);
    Ok(DeviceInfo {
        model_id: code.clone(),
        model: code,
        manufacturer: None,
        software_version: None,
        firmware_version: None,
        default_name: non_empty(display),
    })
}

/// Simulator: a device-info reply body in the reference's pointer layout.
/// `current_name` fills the name slot (the device's live name).
pub fn encode_device_info_body(info: &DeviceInfo, current_name: &str) -> Vec<u8> {
    let mut body = vec![0u8; INFO_BODY_MIN];
    let code = info.model_id.as_deref().or(info.model.as_deref()).unwrap_or("");
    let display = info.default_name.as_deref().unwrap_or("");
    for (slot, text) in [
        (INFO_CODE_PTR, code),
        (INFO_PORT_PTR, ""),
        (INFO_NAME_PTR, current_name),
        (INFO_DISPLAY_PTR, display),
    ] {
        let at = (HEADER_SIZE + body.len()) as u16;
        super::bytes::patch_u16(&mut body, slot, at);
        body.extend(text.bytes().filter(|&b| b != 0));
        body.push(0);
    }
    body
}

// ═══════════════════════════════════════════════════════════════════════════
// Device settings (0x1100) and latency (0x1101)
// ═══════════════════════════════════════════════════════════════════════════

pub fn request_device_settings(txn: u16) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_DEVICE_SETTINGS, &[])
}

/// Every settings value ARC reports that this crate understands, in the
/// device's own units. [`parse_device_settings`] folds this into the model.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SettingsDetail {
    pub sample_rate: Option<u32>,
    pub configured_latency_ns: Option<u32>,
    pub active_latency_ns: Option<u32>,
    pub default_latency_ns: Option<u32>,
    pub min_latency_ns: Option<u32>,
    pub max_latency_ns: Option<u32>,
    pub aes67_configured: Option<bool>,
    pub aes67_multicast_prefix: Option<std::net::Ipv4Addr>,
    /// Property ids the device listed as unavailable (info code 0 records).
    pub unavailable: Vec<u16>,
}

/// The settings body: `[0, count]`, then `count` records of
/// `(info_code u16, value_or_pointer u16)`. A set 0x8000 bit means the second
/// word points at a 32-bit value; otherwise it IS the value. Info code 0 is a
/// placeholder for an unavailable property (and may repeat); any other
/// repeated info code makes the reply ambiguous and it is rejected.
pub fn parse_device_settings_detail(data: &[u8]) -> Result<SettingsDetail, ProtocolError> {
    let env = expect(data, OPCODE_DEVICE_SETTINGS, &DEVICE_SETTINGS_ARC_PROTOCOL_IDS)?;
    let body = env.body;
    let count = usize::from(read_u8(body, 1).ok_or(truncated(HEADER_SIZE + 2, data.len()))?);
    let values_offset = 2 + count * 4;
    if body.len() < values_offset {
        return Err(truncated(HEADER_SIZE + values_offset, data.len()));
    }
    let min_value_ptr = HEADER_SIZE + values_offset;
    let mut seen = HashSet::with_capacity(count);
    let mut out = SettingsDetail::default();
    for index in 0..count {
        let at = 2 + index * 4;
        let code = read_u16(body, at).ok_or(truncated(HEADER_SIZE + at + 2, data.len()))?;
        let value = read_u16(body, at + 2).ok_or(truncated(HEADER_SIZE + at + 4, data.len()))?;
        if code == 0 {
            out.unavailable.push(value);
            continue;
        }
        if !seen.insert(code) {
            return Err(malformed(format!("settings property 0x{code:04X} repeated")));
        }
        if code & 0x8000 == 0 {
            if code == SETTING_AES67_CONFIGURED {
                out.aes67_configured = match value {
                    0x0003 => Some(true),
                    0x0001 => Some(false),
                    _ => None,
                };
            }
            continue;
        }
        let p = usize::from(value);
        if p < min_value_ptr {
            return Err(malformed(format!("settings value pointer 0x{p:04X} is inside the record table")));
        }
        let v = read_u32(data, p).ok_or_else(|| malformed(format!("settings value pointer 0x{p:04X} runs off the datagram")))?;
        match code {
            SETTING_SAMPLE_RATE => out.sample_rate = Some(v),
            SETTING_DEFAULT_LATENCY_NS => out.default_latency_ns = Some(v),
            SETTING_CONFIGURED_LATENCY_NS => out.configured_latency_ns = Some(v),
            SETTING_ACTIVE_LATENCY_NS => out.active_latency_ns = Some(v),
            SETTING_MIN_LATENCY_NS => out.min_latency_ns = Some(v),
            SETTING_MAX_LATENCY_NS => out.max_latency_ns = Some(v),
            SETTING_AES67_MULTICAST_PREFIX => out.aes67_multicast_prefix = Some(std::net::Ipv4Addr::from(v)),
            _ => {}
        }
    }
    Ok(out)
}

/// Settings as the model holds them. Latency: the ACTIVE value when the
/// device reports a non-zero one, else the CONFIGURED one (a device that has
/// just rebooted reports active 0 with the retained configuration — captured
/// in the tests), converted ns → µs rounding to nearest.
pub fn parse_device_settings(data: &[u8]) -> Result<DeviceSettings, ProtocolError> {
    let d = parse_device_settings_detail(data)?;
    let latency_ns = d.active_latency_ns.filter(|&ns| ns != 0).or(d.configured_latency_ns);
    Ok(DeviceSettings {
        sample_rate: d.sample_rate,
        pull_up: None,
        encoding: None,
        latency_us: latency_ns.map(|ns| ((u64::from(ns) + 500) / 1000) as u32),
        aes67_enabled: d.aes67_configured,
        locked: None,
    })
}

/// Simulator: a settings reply body carrying what the model holds.
pub fn encode_device_settings_body(settings: &DeviceSettings) -> Vec<u8> {
    let latency_ns = settings.latency_us.map(|us| us.saturating_mul(1000));
    let mut pointed: Vec<(u16, u32)> = Vec::new();
    if let Some(rate) = settings.sample_rate {
        pointed.push((SETTING_SAMPLE_RATE, rate));
    }
    if let Some(ns) = latency_ns {
        pointed.push((SETTING_CONFIGURED_LATENCY_NS, ns));
        pointed.push((SETTING_ACTIVE_LATENCY_NS, ns));
    }
    let inline: Vec<(u16, u16)> = settings
        .aes67_enabled
        .map(|on| vec![(SETTING_AES67_CONFIGURED, if on { 0x0003 } else { 0x0001 })])
        .unwrap_or_default();
    let count = pointed.len() + inline.len();
    let mut body = vec![0u8, count as u8];
    let first_value = HEADER_SIZE + 2 + count * 4;
    for (i, (code, _)) in pointed.iter().enumerate() {
        put_u16(&mut body, *code);
        put_u16(&mut body, (first_value + i * 4) as u16);
    }
    for (code, value) in &inline {
        put_u16(&mut body, *code);
        put_u16(&mut body, *value);
    }
    for (_, value) in &pointed {
        put_u32(&mut body, *value);
    }
    body
}

/// Set the device latency, µs. Written in nanoseconds (saturating at
/// `u32::MAX` ns ≈ 4.29 s — far beyond anything Dante accepts).
pub fn request_set_latency(txn: u16, latency_us: u32) -> Request {
    request_set_latency_ns(txn, latency_us.saturating_mul(1000))
}

pub fn request_set_latency_ns(txn: u16, latency_ns: u32) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_DEVICE_SETTINGS_SET, &latency_body(latency_ns))
}

/// Latency on a chosen family (`0x27FF` or `0x2809` only).
pub fn request_set_latency_for(protocol_id: u16, txn: u16, latency_ns: u32) -> Result<Request, ProtocolError> {
    legacy_or_2809(protocol_id)?;
    Ok(build(protocol_id, txn, OPCODE_DEVICE_SETTINGS_SET, &latency_body(latency_ns)))
}

fn latency_body(ns: u32) -> Vec<u8> {
    let mut body = LATENCY_SET_PREAMBLE.to_vec();
    put_u32(&mut body, ns);
    put_u32(&mut body, ns);
    body
}

// ═══════════════════════════════════════════════════════════════════════════
// TX channels (0x2000) and TX channel names (0x2010)
// ═══════════════════════════════════════════════════════════════════════════

fn page_start(page: u16) -> u16 {
    page.saturating_mul(TX_CHANNELS_PER_PAGE).saturating_add(1)
}

/// Channel query body: `[0x0001, first, last]` (last 0 = "to the page end").
fn channel_query_body(first: u16, last: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(6);
    put_u16(&mut body, 1);
    put_u16(&mut body, first);
    put_u16(&mut body, last);
    body
}

/// TX channels `page*32+1 ..= page*32+32`.
pub fn request_tx_channels(txn: u16, page: u16) -> Request {
    build(PROTOCOL_ARC, txn, OPCODE_TX_CHANNELS, &channel_query_body(page_start(page), 0))
}

/// Friendly (user-assigned) TX names for one page of 32 channels.
pub fn request_tx_channel_names(txn: u16, page: u16) -> Request {
    let first = page_start(page);
    build(
        PROTOCOL_ARC,
        txn,
        OPCODE_TX_CHANNEL_NAMES,
        &channel_query_body(first, first.saturating_add(TX_CHANNELS_PER_PAGE - 1)),
    )
}

/// Friendly TX names for channels `first..=last` on a chosen family
/// (`0x27FF`/`0x2809`) — the reference asks `1..=tx_count` in one go.
pub fn request_tx_channel_names_range(
    protocol_id: u16,
    txn: u16,
    first: u16,
    last: u16,
) -> Result<Request, ProtocolError> {
    legacy_or_2809(protocol_id)?;
    if first == 0 || last < first {
        return Err(malformed("channel range must be 1-based and ascending"));
    }
    Ok(build(protocol_id, txn, OPCODE_TX_CHANNEL_NAMES, &channel_query_body(first, last)))
}

/// One TX record as the page parser found it.
struct TxRecord {
    number: u16,
    metadata_ptr: usize,
    name: String,
}

fn string_after(data: &[u8], ptr: usize, min: usize) -> Result<String, ProtocolError> {
    if ptr < min {
        return Err(malformed(format!("string pointer 0x{ptr:04X} points into the record table")));
    }
    read_cstr_strict(data, ptr).ok_or_else(|| malformed(format!("string at 0x{ptr:04X} is unterminated or not UTF-8")))
}

fn expected_number(start: u16, index: usize) -> Result<u16, ProtocolError> {
    u16::try_from(index)
        .ok()
        .and_then(|i| start.checked_add(i))
        .ok_or_else(|| malformed("channel numbers wrap past 65535"))
}

/// Port of the reference `parse_tx_info_page`. Two layouts exist:
///
/// * body header `[0, 0]` — up to 32 records terminated by a zero channel
///   number, names directly after the terminator;
/// * body header `[max, count]` — `count` records, one 16-byte metadata
///   block, then names. Records whose metadata pointer differs from the
///   first block's belong to a secondary group and are skipped (reference
///   behaviour); a primary record AFTER a secondary one is rejected.
fn tx_records(data: &[u8], env: &Envelope<'_>) -> Result<Vec<TxRecord>, ProtocolError> {
    let body = env.body;
    let got = data.len();
    let header = body.get(..BODY_HEADER_SIZE).ok_or(truncated(HEADER_SIZE + BODY_HEADER_SIZE, got))?;
    let more = env.result_code == RESULT_MORE_PAGES;
    let per_page = usize::from(TX_CHANNELS_PER_PAGE);
    let record = |i: usize| -> Result<&[u8], ProtocolError> {
        let at = BODY_HEADER_SIZE + i * TX_RECORD_SIZE;
        body.get(at..at + TX_RECORD_SIZE).ok_or(truncated(HEADER_SIZE + at + TX_RECORD_SIZE, got))
    };
    let word = |r: &[u8], off: usize| read_u16(r, off).unwrap_or(0);
    // The page origin is the first record's channel number.
    let start = read_u16(body, BODY_HEADER_SIZE).unwrap_or(0);

    if header == [0, 0] {
        if body.len() == BODY_HEADER_SIZE || (body.len() == BODY_HEADER_SIZE + 4 && body[2..4] == [0, 0]) {
            return if more { Err(malformed("empty page cannot have more pages")) } else { Ok(Vec::new()) };
        }
        let mut first_meta: Option<u16> = None;
        let mut out = Vec::new();
        let mut name_ptrs = Vec::new();
        let mut min_name = usize::MAX;
        let mut terminator = None;
        for i in 0..per_page {
            let r = record(i)?;
            let number = word(r, 0);
            if number == 0 {
                terminator = Some(BODY_HEADER_SIZE + i * TX_RECORD_SIZE);
                break;
            }
            if number != expected_number(start, i)? {
                return Err(malformed("TX channel numbers are not contiguous"));
            }
            let meta = word(r, 4);
            if *first_meta.get_or_insert(meta) != meta {
                return Err(malformed("TX page changes metadata group mid-page"));
            }
            let name_ptr = usize::from(word(r, 6));
            if name_ptr == 0 || name_ptr >= data.len() {
                return Err(malformed("TX name pointer out of range"));
            }
            min_name = min_name.min(name_ptr);
            name_ptrs.push(name_ptr);
            out.push(number);
        }
        if out.is_empty() {
            return Err(malformed("zero channel number hides later records"));
        }
        if more && out.len() != per_page {
            return Err(malformed("partial page claims more pages"));
        }
        let records_end = HEADER_SIZE + BODY_HEADER_SIZE + out.len() * TX_RECORD_SIZE;
        if min_name < records_end {
            return Err(malformed("TX name points into the record table"));
        }
        if let Some(t) = terminator
            && min_name.checked_sub(HEADER_SIZE + t) != Some(4)
        {
            return Err(malformed("TX page terminator is not followed by the names"));
        }
        let meta = usize::from(first_meta.unwrap_or(0));
        return out
            .into_iter()
            .zip(name_ptrs)
            .map(|(number, p)| Ok(TxRecord { number, metadata_ptr: meta, name: string_after(data, p, min_name)? }))
            .collect();
    }

    let max = usize::from(header[0]);
    let count = usize::from(header[1]);
    if max > per_page || count > max {
        return Err(malformed("TX page header counts out of range"));
    }
    if more && (max == 0 || count != max) {
        return Err(malformed("partial page claims more pages"));
    }
    if count == 0 {
        return if !more && body.len() == BODY_HEADER_SIZE {
            Ok(Vec::new())
        } else {
            Err(malformed("empty TX page carries trailing bytes"))
        };
    }
    let records_end = BODY_HEADER_SIZE + count * TX_RECORD_SIZE;
    let primary_meta = HEADER_SIZE + records_end;
    let meta_end = primary_meta + CHANNEL_METADATA_SIZE;
    if data.len() < meta_end {
        return Err(truncated(meta_end, got));
    }
    let mut out = Vec::with_capacity(count);
    let mut primary_ended = false;
    for i in 0..count {
        let r = record(i)?;
        let number = word(r, 0);
        if number != expected_number(start, i)? {
            return Err(malformed("TX channel numbers are not contiguous"));
        }
        let meta = usize::from(word(r, 4));
        if data.len() < meta + CHANNEL_METADATA_SIZE {
            return Err(malformed("TX metadata pointer runs off the datagram"));
        }
        let name = string_after(data, usize::from(word(r, 6)), meta + CHANNEL_METADATA_SIZE)?;
        if meta != primary_meta {
            primary_ended = true;
            continue;
        }
        if primary_ended {
            return Err(malformed("primary TX record after a secondary group"));
        }
        out.push(TxRecord { number, metadata_ptr: meta, name });
    }
    if out.is_empty() {
        return Err(malformed("TX page has no primary-group channels"));
    }
    Ok(out)
}

/// `(sample_rate, encoding)` from a 16-byte channel metadata block: rate u32
/// at 0, current PCM bit depth u16 at 6. Zero / non-PCM values are `None`.
fn channel_metadata(data: &[u8], ptr: usize) -> (Option<u32>, Option<u8>) {
    if ptr < HEADER_SIZE || data.len() < ptr.saturating_add(CHANNEL_METADATA_SIZE) {
        return (None, None);
    }
    let rate = read_u32(data, ptr).filter(|&r| r != 0);
    let encoding = read_u16(data, ptr + 6).filter(|e| matches!(e, 16 | 24 | 32)).map(|e| e as u8);
    (rate, encoding)
}

/// One page of TX channels, with sample rate / encoding filled from the
/// page's metadata block. `more` is set when the device says
/// `RESULT_MORE_PAGES` OR the page is full (see the module docs).
pub fn parse_tx_channels(data: &[u8]) -> Result<Page<Channel>, ProtocolError> {
    let env = expect(data, OPCODE_TX_CHANNELS, &COMMON_ARC_PROTOCOL_IDS)?;
    let records = tx_records(data, &env)?;
    let items: Vec<Channel> = records
        .into_iter()
        .map(|r| {
            let (sample_rate, encoding) = channel_metadata(data, r.metadata_ptr);
            Channel { number: r.number, name: r.name, sample_rate, encoding, ..Channel::default() }
        })
        .collect();
    let more = env.result_code == RESULT_MORE_PAGES || items.len() == usize::from(TX_CHANNELS_PER_PAGE);
    Ok(Page { items, more })
}

/// Simulator: a TX page body in the `[count, count]` layout (the one the
/// captured 64-channel device sends). Channel numbers must be contiguous;
/// rate/encoding come from the first channel (48 kHz / 24-bit if absent).
pub fn encode_tx_channels_body(channels: &[Channel]) -> Vec<u8> {
    let channels = &channels[..channels.len().min(usize::from(TX_CHANNELS_PER_PAGE))];
    if channels.is_empty() {
        return vec![0, 0];
    }
    let n = channels.len();
    let meta_ptr = HEADER_SIZE + BODY_HEADER_SIZE + n * TX_RECORD_SIZE;
    let mut body = vec![n as u8, n as u8];
    let mut heap = Vec::new();
    let names_base = meta_ptr + CHANNEL_METADATA_SIZE;
    for c in channels {
        put_u16(&mut body, c.number);
        put_u16(&mut body, 0x0107);
        put_u16(&mut body, meta_ptr as u16);
        put_u16(&mut body, (names_base + heap.len()) as u16);
        heap.extend(c.name.bytes().filter(|&b| b != 0));
        heap.push(0);
    }
    let rate = channels[0].sample_rate.unwrap_or(48_000);
    let enc = u16::from(channels[0].encoding.unwrap_or(24));
    let bitmap = match enc {
        16 => 0x0002,
        32 => 0x0008,
        _ => 0x0004,
    };
    put_u32(&mut body, rate);
    for w in [0x0101, enc, 0x0400, enc, enc, bitmap] {
        put_u16(&mut body, w);
    }
    body.extend_from_slice(&heap);
    body
}

/// Port of the reference `parse_tx_friendly_page`. Two layouts, as for TX
/// channels; records are 6 bytes `(u16 reserved, u16 channel, u16 name_ptr)`.
/// In the `[max, named]` layout only channels WITH a friendly name appear.
pub fn parse_tx_channel_names(data: &[u8]) -> Result<Page<(u16, String)>, ProtocolError> {
    let env = expect(data, OPCODE_TX_CHANNEL_NAMES, &COMMON_ARC_PROTOCOL_IDS)?;
    let body = env.body;
    let got = data.len();
    let more = env.result_code == RESULT_MORE_PAGES;
    let per_page = usize::from(TX_CHANNELS_PER_PAGE);
    let header = body.get(..BODY_HEADER_SIZE).ok_or(truncated(HEADER_SIZE + BODY_HEADER_SIZE, got))?;
    let record = |i: usize| -> Result<(u16, usize), ProtocolError> {
        let at = BODY_HEADER_SIZE + i * TX_NAME_RECORD_SIZE;
        let r = body.get(at..at + TX_NAME_RECORD_SIZE).ok_or(truncated(HEADER_SIZE + at + TX_NAME_RECORD_SIZE, got))?;
        Ok((read_u16(r, 2).unwrap_or(0), usize::from(read_u16(r, 4).unwrap_or(0))))
    };
    let mut items = Vec::new();

    if header == [0, 0] {
        if body.len() == BODY_HEADER_SIZE {
            return if more { Err(malformed("empty page cannot have more pages")) } else { Ok(Page { items, more }) };
        }
        let (first_number, first_ptr) = record(0)?;
        if first_number == 0 {
            return if !more && body[BODY_HEADER_SIZE..].iter().all(|&b| b == 0) {
                Ok(Page { items, more })
            } else {
                Err(malformed("zero channel number with non-zero trailing records"))
            };
        }
        let records_start = HEADER_SIZE + BODY_HEADER_SIZE;
        let record_bytes = first_ptr.checked_sub(records_start).ok_or_else(|| malformed("TX name pointer before records"))?;
        if record_bytes == 0 || record_bytes % TX_NAME_RECORD_SIZE != 0 {
            return Err(malformed("TX name table size is not a whole number of records"));
        }
        let count = record_bytes / TX_NAME_RECORD_SIZE;
        if count > per_page || (more && count != per_page) {
            return Err(malformed("TX name page record count out of range"));
        }
        for i in 0..count {
            let (number, ptr) = record(i)?;
            if number != expected_number(first_number, i)? {
                return Err(malformed("TX name channel numbers are not contiguous"));
            }
            items.push((number, string_after(data, ptr, first_ptr)?));
        }
        return Ok(Page { items, more });
    }

    let max = usize::from(header[0]);
    let named = usize::from(header[1]);
    if max > per_page || named > max {
        return Err(malformed("TX name page header counts out of range"));
    }
    if named == 0 {
        // Reference: an unnamed page is padded with `max` 8-byte slots.
        return if body.len() == BODY_HEADER_SIZE + max * TX_RECORD_SIZE {
            Ok(Page { items, more })
        } else {
            Err(malformed("unnamed TX name page has the wrong padding"))
        };
    }
    let live_end = BODY_HEADER_SIZE + named * TX_NAME_RECORD_SIZE;
    if body.len() < live_end {
        return Err(truncated(HEADER_SIZE + live_end, got));
    }
    let min_name = HEADER_SIZE + live_end;
    let mut seen = HashSet::with_capacity(named);
    for i in 0..named {
        let (number, ptr) = record(i)?;
        if number == 0 || !seen.insert(number) {
            return Err(malformed("TX name record has a zero or repeated channel number"));
        }
        items.push((number, string_after(data, ptr, min_name)?));
    }
    Ok(Page { items, more })
}

/// Simulator: a TX-names body in the `[n, n]` layout of the captured
/// issue-59 reply.
pub fn encode_tx_channel_names_body(names: &[(u16, String)]) -> Vec<u8> {
    let names = &names[..names.len().min(usize::from(TX_CHANNELS_PER_PAGE))];
    let n = names.len();
    let mut body = vec![n as u8, n as u8];
    if n == 0 {
        return body;
    }
    let base = HEADER_SIZE + BODY_HEADER_SIZE + n * TX_NAME_RECORD_SIZE;
    let mut heap = Vec::new();
    for (number, name) in names {
        put_u16(&mut body, *number);
        put_u16(&mut body, *number);
        put_u16(&mut body, (base + heap.len()) as u16);
        heap.extend(name.bytes().filter(|&b| b != 0));
        heap.push(0);
    }
    body.extend_from_slice(&heap);
    body
}

// ═══════════════════════════════════════════════════════════════════════════
// Channel rename (0x2013 TX / 0x3001 RX; 0x3401 modern RX)
// ═══════════════════════════════════════════════════════════════════════════

/// Legacy rename body. The word after the channel number is a pointer (from
/// the start of the datagram) to where the name starts: 0x14 for RX, 0x18
/// for TX — i.e. straight after this fixed part.
fn legacy_channel_name_body(direction: Direction, channel: u8, name: Option<&str>) -> Vec<u8> {
    let mut body = Vec::with_capacity(48);
    match direction {
        Direction::Rx => {
            body.extend_from_slice(&[0x02, 0x01, 0x00, channel]);
            put_u16(&mut body, 0x14);
            body.extend_from_slice(&[0; 4]);
        }
        Direction::Tx => {
            body.extend_from_slice(&[0x02, 0x01, 0x00, 0x00, 0x00, channel]);
            put_u16(&mut body, 0x18);
            body.extend_from_slice(&[0; 6]);
        }
    }
    if let Some(name) = name {
        body.extend_from_slice(name.as_bytes());
        body.push(0);
    }
    body
}

fn rename_opcode(direction: Direction) -> u16 {
    match direction {
        Direction::Rx => OPCODE_RX_CHANNEL_NAME_SET,
        Direction::Tx => OPCODE_TX_CHANNEL_NAME_SET,
    }
}

fn byte_channel(channel: u16) -> Result<u8, ProtocolError> {
    match u8::try_from(channel) {
        Ok(c) if c != 0 => Ok(c),
        _ => Err(malformed(format!("channel {channel} is outside 1..=255 for this command"))),
    }
}

/// Rename a channel (`Some`) or reset it to its factory name (`None`).
/// Renames go on `0x2729`, resets on `0x27FF` — both as captured from the
/// shipping controller. Legacy commands carry the channel in one byte.
pub fn request_set_channel_name(
    txn: u16,
    direction: Direction,
    channel: u16,
    name: Option<&str>,
) -> Result<Request, ProtocolError> {
    let ch = byte_channel(channel)?;
    match name {
        None => Ok(build(PROTOCOL_ARC, txn, rename_opcode(direction), &legacy_channel_name_body(direction, ch, None))),
        Some(name) => request_set_channel_name_for(PROTOCOL_ARC_2729, txn, direction, channel, name),
    }
}

/// Rename on a chosen family: `0x2729` (legacy) or `0x2809`/`0x280F`
/// (modern — RX uses the 16-bit-channel `0x3401` command, TX keeps the
/// legacy body under the modern id, as the reference's captures show).
pub fn request_set_channel_name_for(
    protocol_id: u16,
    txn: u16,
    direction: Direction,
    channel: u16,
    name: &str,
) -> Result<Request, ProtocolError> {
    if channel == 0 {
        return Err(malformed("channel numbers start at 1"));
    }
    validate_channel_name(name)?;
    match (protocol_id, direction) {
        (PROTOCOL_ARC_2729, _) | (PROTOCOL_ARC_2809 | PROTOCOL_ARC_280F, Direction::Tx) => {
            let ch = byte_channel(channel)?;
            Ok(build(protocol_id, txn, rename_opcode(direction), &legacy_channel_name_body(direction, ch, Some(name))))
        }
        (PROTOCOL_ARC_2809 | PROTOCOL_ARC_280F, Direction::Rx) => {
            let mut body = vec![0u8; 6];
            for w in [0x0600, 0x0101, channel, 0x0003, 0x001A] {
                put_u16(&mut body, w);
            }
            body.extend_from_slice(name.as_bytes());
            body.push(0);
            Ok(build(protocol_id, txn, OPCODE_RX_CHANNEL_NAME_SET_MODERN, &body))
        }
        _ => Err(malformed(format!("protocol 0x{protocol_id:04X} cannot rename channels"))),
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Request decoding — the simulator's side of every builder above
// ═══════════════════════════════════════════════════════════════════════════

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
    //! Fixtures are REAL captured bytes from the reference project's
    //! `tests/fixtures/` (device info/name/settings, channel count, the
    //! issue-59 TX pages) and byte-exact controller requests from its
    //! `core_commands_golden.json` / `commands/tests.rs`. Parsers here and the
    //! simulator's encoders must both agree with them.
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn fix_length(mut d: Vec<u8>) -> Vec<u8> {
        if d.len() >= 4 {
            let n = d.len() as u16;
            d[2..4].copy_from_slice(&n.to_be_bytes());
        }
        d
    }

    /// Every prefix of `full`, both as-cut (length field lies) and with the
    /// length field repaired (a well-formed but short datagram), must be an
    /// `Err` — and nothing may panic.
    fn assert_truncations_fail<T: std::fmt::Debug>(full: &[u8], parse: impl Fn(&[u8]) -> Result<T, ProtocolError>) {
        for len in 0..full.len() {
            assert!(parse(&full[..len]).is_err(), "as-cut prefix of {len} bytes parsed");
            let repaired = fix_length(full[..len].to_vec());
            let _ = parse(&repaired); // must not panic; may legitimately parse an empty shape
        }
    }

    /// Deterministic hostile bytes (the reference's generator) plus random
    /// mutations of a valid packet: never a panic.
    fn assert_garbage_never_panics<T>(valid: &[u8], parse: impl Fn(&[u8]) -> Result<T, ProtocolError>) {
        for length in 0..512usize {
            let data: Vec<u8> = (0..length).map(|i| ((i * 31 + length * 47) & 0xFF) as u8).collect();
            assert!(parse(&data).is_err(), "hostile length {length} parsed");
        }
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        for _ in 0..4000 {
            let mut d = valid.to_vec();
            for _ in 0..3 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                if d.is_empty() {
                    break;
                }
                let at = (seed as usize) % d.len();
                d[at] = (seed >> 32) as u8;
            }
            let _ = parse(&d);
            let _ = parse(&fix_length(d));
        }
    }

    /// Captured bytes — netaudio tests/fixtures (public domain).
    const DEVICE_INFO_AVIO_AES3: &str = concat!(
        "27ff0089000010030001001c001c0028007c008431000000000000000500003c005c003c000000000a0a000004030000",
        "2809020412001004000000006176696f2d616573332d310000000000000000000000000000000000000000004156494f",
        "414553332d353365663337000000000000000000000000000000000044494f41455333003a38303000"
    );

    /// Captured bytes — netaudio tests/fixtures (public domain).
    const DEVICE_INFO_LX_DANTE: &str = concat!(
        "27ff00820000100300010000001400200070007d05000030005000300000000004000000040001002729020411021004",
        "6c782d64616e74650000000000000000000000000000000000000000000000004c582d44414e54452d30383132353800",
        "00000000000000000000000000000000417564696e6174652044434d003a37303200"
    );

    /// Captured bytes — netaudio tests/fixtures (public domain).
    const DEVICE_NAME_AVIO_AES3: &str = "27ff00160000100200016176696f2d616573332d3100";

    /// Captured bytes — netaudio tests/fixtures (public domain).
    const SETTINGS_AVIO_AES3: &str = concat!(
        "27ff00d4000011000001241f8020009c802100a0002200010023001800240001806000b0006200010063000102010001",
        "820400b4820500b8020a0000020b000002100010021100100212003002130010021400100222138c830100bc830600c0",
        "830200c4832100c80310001003110010031200300303000283f000cc0601000003090003020900010000000000000000",
        "0000000000000000000000000000bb8000000000000000000000000000000000ef450000000f4240000f4240000f4240",
        "000f42400135f1b4001e84800000000500000000"
    );

    /// Captured bytes — netaudio tests/fixtures (public domain).
    const SETTINGS_LX_DANTE: &str = concat!(
        "27ff00a80000110000011b17802000788021007c002200010024000100f00000020100018204008c82050090020a0000",
        "020b0000021000100211001002120030021300020214003483010094830600988302009c031000100311000203030004",
        "83f000a006010000000000000000000000000000000000000000bb8000000000000000000000000000000000000f4240",
        "000f4240000f4240000249f0014585560000000500000000"
    );

    /// Captured bytes — netaudio tests/fixtures (public domain).
    const CHANNEL_COUNT_AVIO_AES3: &str = "27ff00305e02100000010df9000200020002000200080002000200020001000100000000000000000000000000000000";

    /// Captured bytes — netaudio tests/fixtures (public domain).
    const TX_NAMES_ISSUE_59: &str = concat!(
        "27ff00c7000520100001101000010001007000020002007500030003007a00040004007f000500050084000600060089",
        "00070007008e000800080093000900090098000a000a009d000b000b00a3000c000c00a9000d000d00af000e000e00b5",
        "000f000f00bb0010001000c1000000005458203100545820320054582033005458203400545820350054582036005458",
        "203700545820380054582039005458203130005458203131005458203132005458203133005458203134005458203135",
        "00545820313600"
    );

    /// Captured bytes — netaudio tests/fixtures (public domain).
    const TX_INFO_ISSUE_59_PAGE_2: &str = concat!(
        "27ff017c000920000001202000210107010c011c00220107010c011f00230107010c012200240107010c012500250107",
        "010c012800260107010c012b00270107010c012e00280107010c013100290107010c0134002a0107010c0137002b0107",
        "010c013a002c0107010c013d002d0107010c0140002e0107010c0143002f0107010c014600300107010c014900310107",
        "010c014c00320107010c014f00330107010c015200340107010c015500350107010c015800360107010c015b00370107",
        "010c015e00380107010c016100390107010c0164003a0107010c0167003b0107010c016a003c0107010c016d003d0107",
        "010c0170003e0107010c0173003f0107010c017600400107010c01790000bb8001010018040000180018000c58580058",
        "580058580058580058580058580058580058580058580058580058580058580058580058580058580058580058580058",
        "5800585800585800585800585800585800585800585800585800585800585800585800585800585800585800"
    );

    /// Captured bytes — netaudio tests/fixtures (public domain).
    const SETTINGS_2729_RETAINED: &str = concat!(
        "2729008c134011000001171702010001820400688205006c021000100211000400008218000082198301007083020074",
        "830600780310000403110002030300048021007c00f00000000080600022000100000063000000640000006500000222",
        "0212003000008321000f42400003d09000000000000000000003d09000000000000000000000000000000000"
    );

    /// Captured bytes — netaudio tests/fixtures (public domain).
    const SETTINGS_2809_AES67_PREFIX: &str = concat!(
        "28090094180011000001171702010001820400688205006c021000100211001000008218000082198301007083020074",
        "830600780310001003110010030300028021007c000000f08060008c002200010063000100000064000000650222138c",
        "0212003083210090000f4240000f4240000f42400135f1b4000f424000000000000000000000000000000000ef450000",
        "001e8480"
    );

    // ── envelope / check ───────────────────────────────────────────────────

    #[test]
    fn envelope_splits_header_and_checks_length() {
        let d = hex(DEVICE_NAME_AVIO_AES3);
        let env = envelope(&d).unwrap();
        assert_eq!((env.protocol_id, env.length, env.transaction_id), (0x27FF, 0x16, 0));
        assert_eq!((env.opcode, env.result_code), (OPCODE_DEVICE_NAME, RESULT_SUCCESS));
        assert_eq!(env.body, b"avio-aes3-1\0");
        assert_eq!(envelope(&d[..9]), Err(ProtocolError::Truncated { needed: 10, got: 9 }));
        let mut lying = d.clone();
        lying[3] = 0x15;
        assert_eq!(envelope(&lying), Err(ProtocolError::BadLength));
    }

    #[test]
    fn check_maps_results() {
        let ok = encode_reply(PROTOCOL_ARC, 7, OPCODE_DEVICE_NAME_SET, RESULT_SUCCESS, &[]);
        assert_eq!(check(&ok, OPCODE_DEVICE_NAME_SET).unwrap().transaction_id, 7);
        let more = encode_reply(PROTOCOL_ARC_2809, 7, OPCODE_TX_CHANNELS, RESULT_MORE_PAGES, &[0, 0]);
        assert!(check(&more, OPCODE_TX_CHANNELS).is_ok());
        for code in [super::super::RESULT_ERROR, super::super::RESULT_LOCK_REJECTION, 0x0030, RESULT_REQUEST] {
            let no = encode_reply(PROTOCOL_ARC, 7, OPCODE_DEVICE_NAME_SET, code, &[]);
            assert_eq!(check(&no, OPCODE_DEVICE_NAME_SET), Err(ProtocolError::Rejected { code }));
        }
        assert!(matches!(check(&ok, OPCODE_DEVICE_NAME), Err(ProtocolError::Unexpected { .. })));
        let cmc = encode_reply(0x1200, 7, OPCODE_DEVICE_NAME_SET, RESULT_SUCCESS, &[]);
        assert!(matches!(check(&cmc, OPCODE_DEVICE_NAME_SET), Err(ProtocolError::Unexpected { .. })));
        // Reference result-code captures (modern family "front end unavailable").
        let fe = hex("2809000a284a34000030");
        assert_eq!(check(&fe, 0x3400), Err(ProtocolError::Rejected { code: 0x0030 }));
        assert!(check(&hex("2801000a000111010001"), OPCODE_DEVICE_SETTINGS_SET).is_ok());
    }

    #[test]
    fn build_and_encode_reply_are_symmetric() {
        let req = build(PROTOCOL_ARC_2809, 0xBEEF, 0x1234, &[1, 2, 3]);
        assert_eq!(req.port, DEVICE_ARC_PORT);
        assert_eq!((req.protocol_id, req.opcode, req.transaction_id), (PROTOCOL_ARC_2809, 0x1234, 0xBEEF));
        let env = envelope(&req.bytes).unwrap();
        assert_eq!((env.result_code, env.body), (RESULT_REQUEST, &[1u8, 2, 3][..]));
        let rep = encode_reply(PROTOCOL_ARC_2809, 0xBEEF, 0x1234, RESULT_SUCCESS, &[1, 2, 3]);
        assert_eq!(&rep[..8], &req.bytes[..8]);
        assert_eq!(envelope(&rep).unwrap().body, &[1, 2, 3]);
        // Oversized bodies are clipped so the length field never lies.
        let big = encode_reply(PROTOCOL_ARC, 0, 0, 1, &vec![0; 70_000]);
        assert_eq!(big.len(), usize::from(u16::MAX));
        assert!(envelope(&big).is_ok());
    }

    // ── requests, byte-exact against the reference goldens ─────────────────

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
    fn tx_page_requests_match_golden_bytes() {
        assert_eq!(request_tx_channels(0, 0).bytes, hex("27ff0010000020000000000100010000"));
        assert_eq!(request_tx_channels(9, 1).bytes, hex("27ff0010000920000000000100210000"), "issue-59 page 2 request");
        assert_eq!(
            request_tx_channel_names_range(PROTOCOL_ARC, 0, 1, 128).unwrap().bytes,
            hex("27ff0010000020100000000100010080")
        );
        assert_eq!(
            request_tx_channel_names_range(PROTOCOL_ARC_2809, 0x76, 1, 2).unwrap().bytes,
            hex("28090010007620100000000100010002")
        );
        assert_eq!(request_tx_channel_names(0, 1).bytes, hex("27ff0010000020100000000100210040"));
        assert!(request_tx_channel_names_range(PROTOCOL_ARC, 0, 0, 1).is_err());
        assert!(request_tx_channel_names_range(PROTOCOL_ARC, 0, 5, 4).is_err());
        // A page number past the u16 channel space saturates instead of wrapping.
        let far = request_tx_channels(0, u16::MAX);
        assert_eq!(read_u16(&far.bytes, 12), Some(u16::MAX));
    }

    #[test]
    fn device_rename_matches_golden_bytes_and_validates() {
        assert_eq!(
            request_set_device_name(0, "AVIO").unwrap().bytes,
            [0x28, 0x09, 0x00, 0x0F, 0x00, 0x00, 0x10, 0x01, 0x00, 0x00, 0x41, 0x56, 0x49, 0x4F, 0x00]
        );
        assert_eq!(
            request_set_device_name(0x261B, "avio-bt-11").unwrap().bytes,
            hex("280900152 61b10010000617669 6f2d62742d313100".replace(' ', "").as_str())
        );
        assert_eq!(
            request_set_device_name(0, "Studio-AVIO").unwrap().bytes,
            hex("2809001600001001000053747564696f2d4156494f00")
        );
        assert!(request_set_device_name(0, &"a".repeat(31)).is_ok());
        for bad in ["", "-foo", "foo-", "foo_bar", "foo bar", "über", "foo.bar", "a:b", &"a".repeat(32)] {
            assert!(request_set_device_name(0, bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn channel_rename_matches_golden_bytes() {
        let r = |d, c, n| request_set_channel_name(0, d, c, n).unwrap().bytes;
        assert_eq!(r(Direction::Rx, 5, None), hex("27ff001400003001000002010005001400000000"));
        assert_eq!(r(Direction::Tx, 12, None), hex("27ff001800002013000002010000000c0018000000000000"));
        assert_eq!(r(Direction::Rx, 3, Some("mic-mix-1")), hex("2729001e000030010000020100030014000000006d69632d6d69782d3100"));
        assert_eq!(
            r(Direction::Tx, 8, Some("out-left")),
            hex("2729002100002013000002010000000800180000000000006f75742d6c65667400")
        );
        let f = |p, d, c, n, t| request_set_channel_name_for(p, t, d, c, n).unwrap().bytes;
        assert_eq!(
            f(PROTOCOL_ARC_2809, Direction::Rx, 1, "01", 0x2849),
            hex("2809001d2849340100000000000000000600010100010003001a303100")
        );
        assert_eq!(
            f(PROTOCOL_ARC_2809, Direction::Rx, 1, "mic-mix", 0x284C),
            hex("28090022284c340100000000000000000600010100010003001a6d69632d6d697800")
        );
        assert_eq!(
            f(PROTOCOL_ARC_2809, Direction::Tx, 2, "tv-probe2", 0x0411),
            hex("28090022041120130000020100000002001800000000000074762d70726f62653200")
        );
    }

    #[test]
    fn channel_rename_rejects_bad_input() {
        assert!(request_set_channel_name(0, Direction::Rx, 0, None).is_err());
        assert!(request_set_channel_name(0, Direction::Rx, 256, Some("a")).is_err());
        assert!(request_set_channel_name(0, Direction::Tx, 1, Some(&"a".repeat(32))).is_err());
        assert!(request_set_channel_name(0, Direction::Tx, 1, Some("-a")).is_err());
        assert!(request_set_channel_name(0, Direction::Tx, 1, Some(":a")).is_err());
        assert!(request_set_channel_name(0, Direction::Tx, 1, Some("a b")).is_err());
        assert!(request_set_channel_name_for(PROTOCOL_ARC_2809, 0, Direction::Rx, 0, "rx-a").is_err());
        assert!(request_set_channel_name_for(PROTOCOL_ARC, 0, Direction::Rx, 1, "rx-a").is_err());
        // Modern RX carries a 16-bit channel; legacy cannot.
        assert!(request_set_channel_name_for(PROTOCOL_ARC_2809, 0, Direction::Rx, 300, "rx-a").is_ok());
        assert!(request_set_channel_name_for(PROTOCOL_ARC_2729, 0, Direction::Rx, 300, "rx-a").is_err());
        for ok in ["windows-gaming:left", "main-mix:right", "system:capture_13"] {
            assert!(validate_channel_name(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn latency_matches_golden_bytes() {
        assert_eq!(
            request_set_latency(0, 250).bytes,
            hex("27ff0028000011010000050482050020021100048301002403100004830283060003d0900003d090")
        );
        assert_eq!(
            request_set_latency(0, 5_000).bytes,
            hex("27ff002800001101000005048205002002110004830100240310000483028306004c4b40004c4b40")
        );
        let modern = request_set_latency_for(PROTOCOL_ARC_2809, 0x4C11, 2_000_000).unwrap().bytes;
        assert_eq!(&modern[..10], &[0x28, 0x09, 0x00, 0x28, 0x4C, 0x11, 0x11, 0x01, 0x00, 0x00]);
        assert_eq!(&modern[32..40], &[0x00, 0x1E, 0x84, 0x80, 0x00, 0x1E, 0x84, 0x80]);
        assert!(request_set_latency_for(PROTOCOL_ARC_2729, 0, 1).is_err());
        assert_eq!(read_u32(&request_set_latency(0, u32::MAX).bytes, 32), Some(u32::MAX));
    }

    // ── parsers against captured replies ───────────────────────────────────

    #[test]
    fn channel_count_captured() {
        let d = hex(CHANNEL_COUNT_AVIO_AES3);
        assert_eq!(parse_channel_count(&d), Ok((2, 2)));
        let detail = parse_channel_count_detail(&d).unwrap();
        assert_eq!(detail.capability_word, 0x0df9);
        assert!(!detail.modern_flow_authoring);
        // Reference synthetic: capability 0x1030 → modern flow authoring.
        let mut body = encode_channel_count_body(260, 520);
        body[0..2].copy_from_slice(&0x1030u16.to_be_bytes());
        let d = encode_reply(PROTOCOL_ARC, 1, OPCODE_CHANNEL_COUNT, RESULT_SUCCESS, &body);
        let c = parse_channel_count_detail(&d).unwrap();
        assert_eq!((c.tx, c.rx, c.modern_flow_authoring), (260, 520, true));
    }

    #[test]
    fn channel_count_rejects_wrong_envelope() {
        let valid = encode_reply(PROTOCOL_ARC, 0, OPCODE_CHANNEL_COUNT, RESULT_SUCCESS, &[0; 6]);
        assert!(parse_channel_count(&valid).is_ok());
        let mut wrong = valid.clone();
        wrong[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        assert!(parse_channel_count(&wrong).is_err());
        let mut wrong = valid.clone();
        wrong[0..2].copy_from_slice(&PROTOCOL_ARC_2801.to_be_bytes());
        assert!(parse_channel_count(&wrong).is_err(), "0x2801 does not carry channel counts");
        let mut wrong = valid.clone();
        wrong[6..8].copy_from_slice(&0x1002u16.to_be_bytes());
        assert!(parse_channel_count(&wrong).is_err());
        let mut failed = valid;
        failed[8..10].copy_from_slice(&0x8001u16.to_be_bytes());
        assert_eq!(parse_channel_count(&failed), Err(ProtocolError::Rejected { code: 0x8001 }));
    }

    #[test]
    fn device_name_captured() {
        assert_eq!(parse_device_name(&hex(DEVICE_NAME_AVIO_AES3)).as_deref(), Ok("avio-aes3-1"));
        let mut r = vec![0x27, 0xFF, 0x00, 0x16, 0x9e, 0x7f, 0x10, 0x02, 0x00, 0x01];
        r.extend_from_slice(b"avio-aes3-1\x00");
        assert_eq!(parse_device_name(&r).as_deref(), Ok("avio-aes3-1"));
        let unterminated = encode_reply(PROTOCOL_ARC, 0, OPCODE_DEVICE_NAME, RESULT_SUCCESS, b"abc");
        assert!(parse_device_name(&unterminated).is_err());
        let embedded = encode_reply(PROTOCOL_ARC, 0, OPCODE_DEVICE_NAME, RESULT_SUCCESS, b"a\0b\0");
        assert!(parse_device_name(&embedded).is_err());
    }

    #[test]
    fn device_info_captured() {
        // Reference golden: model_code "Audinate DCM", display "LX-DANTE-081258".
        let lx = parse_device_info(&hex(DEVICE_INFO_LX_DANTE)).unwrap();
        assert_eq!(lx.model_id.as_deref(), Some("Audinate DCM"));
        assert_eq!(lx.model.as_deref(), Some("Audinate DCM"));
        assert_eq!(lx.default_name.as_deref(), Some("LX-DANTE-081258"));
        assert_eq!((lx.manufacturer, lx.software_version, lx.firmware_version), (None, None, None));
        // Reference golden: model_code "DIOAES3", names empty in that layout;
        // the alternate-layout fallback recovers the factory name.
        let avio = parse_device_info(&hex(DEVICE_INFO_AVIO_AES3)).unwrap();
        assert_eq!(avio.model_id.as_deref(), Some("DIOAES3"));
        assert_eq!(avio.default_name.as_deref(), Some("AVIOAES3-53ef37"));
    }

    #[test]
    fn device_settings_captured() {
        let avio = parse_device_settings_detail(&hex(SETTINGS_AVIO_AES3)).unwrap();
        assert_eq!(avio.sample_rate, Some(48_000));
        assert_eq!((avio.configured_latency_ns, avio.active_latency_ns), (Some(1_000_000), Some(1_000_000)));
        assert_eq!((avio.default_latency_ns, avio.min_latency_ns), (Some(1_000_000), Some(1_000_000)));
        assert_eq!(avio.max_latency_ns, Some(20_312_500));
        assert_eq!(avio.aes67_multicast_prefix, Some("239.69.0.0".parse().unwrap()));
        assert_eq!(avio.aes67_configured, Some(false));
        let m = parse_device_settings(&hex(SETTINGS_AVIO_AES3)).unwrap();
        assert_eq!((m.sample_rate, m.latency_us, m.aes67_enabled), (Some(48_000), Some(1_000), Some(false)));

        let lx = parse_device_settings_detail(&hex(SETTINGS_LX_DANTE)).unwrap();
        assert_eq!(lx.sample_rate, Some(48_000));
        assert_eq!((lx.min_latency_ns, lx.max_latency_ns), (Some(150_000), Some(21_333_334)));
        assert_eq!(lx.aes67_multicast_prefix, None);
        assert!(lx.unavailable.is_empty());
    }

    #[test]
    fn device_settings_retained_latency_after_reboot_uses_configured() {
        let d = parse_device_settings_detail(&hex(SETTINGS_2729_RETAINED)).unwrap();
        assert_eq!((d.configured_latency_ns, d.active_latency_ns), (Some(250_000), Some(0)));
        assert_eq!((d.min_latency_ns, d.default_latency_ns), (Some(250_000), Some(1_000_000)));
        assert_eq!(parse_device_settings(&hex(SETTINGS_2729_RETAINED)).unwrap().latency_us, Some(250));
    }

    #[test]
    fn device_settings_modern_and_2801_captures() {
        let d = parse_device_settings_detail(&hex(SETTINGS_2809_AES67_PREFIX)).unwrap();
        assert_eq!(d.aes67_multicast_prefix, Some("239.69.0.0".parse().unwrap()));
        assert_eq!(d.aes67_configured, Some(false));
        // Reference capture 87509 (0x2801 family).
        let p87509 = [
            0x28, 0x01, 0x00, 0x94, 0x14, 0x21, 0x11, 0x00, 0x00, 0x01, 0x17, 0x17, 0x02, 0x01, 0x00, 0x01, 0x82, 0x04,
            0x00, 0x68, 0x82, 0x05, 0x00, 0x6C, 0x02, 0x10, 0x00, 0x10, 0x02, 0x11, 0x00, 0x10, 0x00, 0x00, 0x82, 0x18,
            0x00, 0x00, 0x82, 0x19, 0x83, 0x01, 0x00, 0x70, 0x83, 0x02, 0x00, 0x74, 0x83, 0x06, 0x00, 0x78, 0x03, 0x10,
            0x00, 0x10, 0x03, 0x11, 0x00, 0x02, 0x03, 0x03, 0x00, 0x04, 0x80, 0x21, 0x00, 0x7C, 0x00, 0xF0, 0x00, 0x00,
            0x80, 0x60, 0x00, 0x8C, 0x00, 0x22, 0x00, 0x01, 0x00, 0x63, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00,
            0x00, 0x65, 0x02, 0x22, 0x13, 0x8C, 0x02, 0x12, 0x00, 0x30, 0x83, 0x21, 0x00, 0x90, 0x00, 0x0F, 0x42, 0x40,
            0x00, 0x0F, 0x42, 0x40, 0x00, 0x0F, 0x42, 0x40, 0x14, 0x58, 0x55, 0x56, 0x00, 0x03, 0xD0, 0x90, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xEF, 0x45, 0x00, 0x00,
            0x00, 0x1E, 0x84, 0x80,
        ];
        let d = parse_device_settings_detail(&p87509).unwrap();
        assert_eq!((d.default_latency_ns, d.configured_latency_ns), (Some(1_000_000), Some(1_000_000)));
        assert_eq!((d.min_latency_ns, d.max_latency_ns), (Some(250_000), Some(341_333_334)));
        assert_eq!(d.aes67_configured, Some(false));
        // Duplicate non-placeholder info code → ambiguous → rejected.
        let mut dup = p87509.to_vec();
        dup[32..34].copy_from_slice(&SETTING_CONFIGURED_LATENCY_NS.to_be_bytes());
        assert!(parse_device_settings(&dup).is_err());
        // The same structure under 0x280F is not one the reference accepts.
        let mut modern = p87509.to_vec();
        modern[0..2].copy_from_slice(&PROTOCOL_ARC_280F.to_be_bytes());
        assert!(parse_device_settings(&modern).is_err());
    }

    #[test]
    fn device_settings_aes67_inline_values() {
        let body = |v: u16| {
            let mut b = vec![0, 2];
            for (c, x) in [(0x0211u16, 4u16), (SETTING_AES67_CONFIGURED, v)] {
                put_u16(&mut b, c);
                put_u16(&mut b, x);
            }
            encode_reply(PROTOCOL_ARC_2809, 0, OPCODE_DEVICE_SETTINGS, RESULT_SUCCESS, &b)
        };
        assert_eq!(parse_device_settings(&body(3)).unwrap().aes67_enabled, Some(true));
        assert_eq!(parse_device_settings(&body(1)).unwrap().aes67_enabled, Some(false));
        assert_eq!(parse_device_settings(&body(9)).unwrap().aes67_enabled, None);
    }

    #[test]
    fn tx_channels_captured_issue_59_page_two() {
        let d = hex(TX_INFO_ISSUE_59_PAGE_2);
        let page = parse_tx_channels(&d).unwrap();
        assert_eq!(page.items.len(), 32);
        assert!(page.more, "a full page means ask for the next one");
        for (i, c) in page.items.iter().enumerate() {
            assert_eq!(c.number, 33 + i as u16);
            assert_eq!(c.name, "XX", "names were redacted to XX in the fixture");
            assert_eq!((c.sample_rate, c.encoding), (Some(48_000), Some(24)));
        }
    }

    #[test]
    fn tx_channels_reject_group_change_zero_hiding_and_bad_pages() {
        // Reference: metadata group changing mid-page in the [0,0] layout.
        let mut r = vec![0u8; HEADER_SIZE + 2 + TX_RECORD_SIZE * 2];
        let strings = r.len() as u16;
        r.extend_from_slice(b"ch-1\0ch-2\0");
        let first = HEADER_SIZE + 2;
        r[first..first + 2].copy_from_slice(&1u16.to_be_bytes());
        r[first + 4..first + 6].copy_from_slice(&0x0100u16.to_be_bytes());
        r[first + 6..first + 8].copy_from_slice(&strings.to_be_bytes());
        let second = first + TX_RECORD_SIZE;
        r[second..second + 2].copy_from_slice(&2u16.to_be_bytes());
        r[second + 4..second + 6].copy_from_slice(&0x0200u16.to_be_bytes());
        r[second + 6..second + 8].copy_from_slice(&(strings + 5).to_be_bytes());
        let r = encode_reply(PROTOCOL_ARC, 0, OPCODE_TX_CHANNELS, RESULT_SUCCESS, &r[HEADER_SIZE..]);
        assert!(parse_tx_channels(&r).is_err());
        // Reference: a zero channel cannot hide a later record.
        let mut body = vec![0u8; 2 + TX_RECORD_SIZE * 2];
        body[2 + TX_RECORD_SIZE + 1] = 1;
        assert!(parse_tx_channels(&encode_reply(PROTOCOL_ARC, 0, OPCODE_TX_CHANNELS, RESULT_SUCCESS, &body)).is_err());
        // Reference: short empty shapes are fine on SUCCESS only.
        let empty = encode_reply(PROTOCOL_ARC, 0, OPCODE_TX_CHANNELS, RESULT_SUCCESS, &[0, 0]);
        assert_eq!(parse_tx_channels(&empty), Ok(Page { items: vec![], more: false }));
        let padded = encode_reply(PROTOCOL_ARC, 0, OPCODE_TX_CHANNELS, RESULT_SUCCESS, &[0, 0, 0, 0, 0xBB, 0x80]);
        assert_eq!(parse_tx_channels(&padded).map(|p| p.items.len()), Ok(0));
        let bad = encode_reply(PROTOCOL_ARC, 0, OPCODE_TX_CHANNELS, RESULT_SUCCESS, &[1, 0, 0, 0, 0xBB, 0x80]);
        assert!(parse_tx_channels(&bad).is_err());
        let lying = encode_reply(PROTOCOL_ARC, 0, OPCODE_TX_CHANNELS, RESULT_MORE_PAGES, &[0, 0]);
        assert!(parse_tx_channels(&lying).is_err());
        // A partial page cannot claim more pages.
        let mut partial = hex(TX_INFO_ISSUE_59_PAGE_2);
        partial[8..10].copy_from_slice(&RESULT_MORE_PAGES.to_be_bytes());
        assert!(parse_tx_channels(&partial).unwrap().more);
        partial[10] = 0x20;
        partial[11] = 0x1F;
        assert!(parse_tx_channels(&partial).is_err());
    }

    #[test]
    fn tx_names_captured_issue_59() {
        let d = hex(TX_NAMES_ISSUE_59);
        assert_eq!(d.len(), 199);
        let page = parse_tx_channel_names(&d).unwrap();
        assert_eq!(page.items, (1..=16).map(|n| (n, format!("TX {n}"))).collect::<Vec<_>>());
        assert!(!page.more);
    }

    #[test]
    fn tx_names_reject_invalid_counts_channels_and_pointers() {
        let original = hex(TX_NAMES_ISSUE_59);
        for (offset, value) in [(10, 0), (10, 33), (11, 17), (14, 0), (20, 0), (20, 1), (16, 107), (16, 199), (16, u16::MAX)] {
            let mut r = original.clone();
            if offset < 12 {
                r[offset] = value as u8;
            } else {
                r[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
            }
            assert!(parse_tx_channel_names(&r).is_err(), "offset {offset} value {value}");
        }
        for len in 0..original.len() {
            assert!(parse_tx_channel_names(&fix_length(original[..len].to_vec())).is_err(), "len {len}");
        }
        let mut unterminated = original.clone();
        *unterminated.last_mut().unwrap() = b'X';
        assert!(parse_tx_channel_names(&unterminated).is_err());
    }

    #[test]
    fn tx_names_accept_bounded_padding() {
        let original = hex(TX_NAMES_ISSUE_59);
        for padding in [0usize, 1, 4, 28, 64] {
            let mut r = original[..108].to_vec();
            r.resize(108 + padding, 0);
            r.extend_from_slice(&original[112..]);
            for i in 0..16 {
                let off = 16 + i * TX_NAME_RECORD_SIZE;
                let p = read_u16(&original, off).unwrap() as usize - 4 + padding;
                r[off..off + 2].copy_from_slice(&(p as u16).to_be_bytes());
            }
            assert_eq!(parse_tx_channel_names(&fix_length(r)).unwrap().items.len(), 16);
        }
    }

    // ── encoders round-trip through the parsers ────────────────────────────

    #[test]
    fn encoders_round_trip() {
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_CHANNEL_COUNT, RESULT_SUCCESS, &encode_channel_count_body(64, 16));
        assert_eq!(r.len(), 48, "same size as the captured AVIO reply");
        assert_eq!(parse_channel_count(&r), Ok((64, 16)));

        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_DEVICE_NAME, RESULT_SUCCESS, &encode_device_name_body("Stagebox"));
        assert_eq!(parse_device_name(&r).as_deref(), Ok("Stagebox"));

        let info = DeviceInfo {
            model_id: Some("DIOAES3".into()),
            model: Some("DIOAES3".into()),
            default_name: Some("AVIOAES3-53ef37".into()),
            ..DeviceInfo::default()
        };
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_DEVICE_INFO, RESULT_SUCCESS, &encode_device_info_body(&info, "avio"));
        assert_eq!(parse_device_info(&r), Ok(info));

        let s = DeviceSettings { sample_rate: Some(96_000), latency_us: Some(2_000), aes67_enabled: Some(true), ..Default::default() };
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_DEVICE_SETTINGS, RESULT_SUCCESS, &encode_device_settings_body(&s));
        assert_eq!(parse_device_settings(&r), Ok(s));
        let none = DeviceSettings::default();
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_DEVICE_SETTINGS, RESULT_SUCCESS, &encode_device_settings_body(&none));
        assert_eq!(parse_device_settings(&r), Ok(none));

        for n in [1u16, 7, 32] {
            let chans: Vec<Channel> = (0..n)
                .map(|i| Channel { number: 33 + i, name: format!("Ch{}", 33 + i), sample_rate: Some(96_000), encoding: Some(32), ..Channel::default() })
                .collect();
            let code = if n == 32 { RESULT_MORE_PAGES } else { RESULT_SUCCESS };
            let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_TX_CHANNELS, code, &encode_tx_channels_body(&chans));
            let page = parse_tx_channels(&r).unwrap();
            assert_eq!(page.items, chans);
            assert_eq!(page.more, n == 32);
        }
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_TX_CHANNELS, RESULT_SUCCESS, &encode_tx_channels_body(&[]));
        assert_eq!(parse_tx_channels(&r), Ok(Page { items: vec![], more: false }));

        let names: Vec<(u16, String)> = vec![(1, "Kick".into()), (4, "Snare".into())];
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_TX_CHANNEL_NAMES, RESULT_SUCCESS, &encode_tx_channel_names_body(&names));
        assert_eq!(parse_tx_channel_names(&r).unwrap().items, names);
        let r = encode_reply(PROTOCOL_ARC, 1, OPCODE_TX_CHANNEL_NAMES, RESULT_SUCCESS, &encode_tx_channel_names_body(&[]));
        assert_eq!(parse_tx_channel_names(&r).unwrap().items, vec![]);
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

    // ── robustness: truncation and garbage, per parser ─────────────────────

    #[test]
    fn every_parser_rejects_truncation() {
        assert_truncations_fail(&hex(CHANNEL_COUNT_AVIO_AES3), parse_channel_count);
        assert_truncations_fail(&hex(DEVICE_NAME_AVIO_AES3), parse_device_name);
        assert_truncations_fail(&hex(DEVICE_INFO_LX_DANTE), parse_device_info);
        assert_truncations_fail(&hex(DEVICE_INFO_AVIO_AES3), parse_device_info);
        assert_truncations_fail(&hex(SETTINGS_AVIO_AES3), parse_device_settings);
        assert_truncations_fail(&hex(SETTINGS_LX_DANTE), parse_device_settings);
        assert_truncations_fail(&hex(TX_INFO_ISSUE_59_PAGE_2), parse_tx_channels);
        assert_truncations_fail(&hex(TX_NAMES_ISSUE_59), parse_tx_channel_names);
        assert_truncations_fail(&request_set_channel_name(1, Direction::Tx, 3, Some("vox")).unwrap().bytes, |d| decode_request(d).map(|(_, r)| r));
        // With a repaired length, a cut TX page must not parse as the full one.
        let full = hex(TX_INFO_ISSUE_59_PAGE_2);
        for len in HEADER_SIZE + 3..full.len() {
            assert_ne!(parse_tx_channels(&fix_length(full[..len].to_vec())).map(|p| p.items.len()), Ok(32), "len {len}");
        }
    }

    #[test]
    fn every_parser_survives_garbage() {
        assert_garbage_never_panics(&hex(CHANNEL_COUNT_AVIO_AES3), parse_channel_count);
        assert_garbage_never_panics(&hex(DEVICE_NAME_AVIO_AES3), parse_device_name);
        assert_garbage_never_panics(&hex(DEVICE_INFO_LX_DANTE), parse_device_info);
        assert_garbage_never_panics(&hex(SETTINGS_AVIO_AES3), parse_device_settings);
        assert_garbage_never_panics(&hex(TX_INFO_ISSUE_59_PAGE_2), parse_tx_channels);
        assert_garbage_never_panics(&hex(TX_NAMES_ISSUE_59), parse_tx_channel_names);
        assert_garbage_never_panics(&request_set_latency(1, 250).bytes, |d| decode_request(d).map(|(_, r)| r));
    }
}
