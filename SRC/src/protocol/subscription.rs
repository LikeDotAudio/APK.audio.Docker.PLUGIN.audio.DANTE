// Part of the APK.audio project — http://APK.audio — made by Anthony Kuzub
// MIT Licence. Free, for everyone, for ever. Full text in LICENSE at the root.
//! Receive channels, their subscriptions, and changing them — SANS-IO.
//!
//! Owns: reading what every RX channel of a device listens to (and how that
//! is going), and building the packets that route or un-route one. Two
//! generations of the wire are spoken, because Dante devices in the field
//! speak both:
//!
//! | Operation            | Legacy ARC (0x27FF)        | Modern ARC (0x2809 / 0x280F)        |
//! |----------------------|----------------------------|-------------------------------------|
//! | read RX channels     | `0x3000`, 16 per page      | `0x3400` receiver channel status    |
//! | subscribe            | `0x3010`                   | `0x3410` subscription page (set)    |
//! | unsubscribe          | `0x3014`                   | `0x3410` subscription page (clear)  |
//!
//! The contract API (`request_rx_channels`, `request_subscribe`,
//! `request_unsubscribe`) is the LEGACY form — every ARC device answers it.
//! The `*_2809` builders/parsers are the modern form, for devices whose mDNS
//! `arcp_vers` says 2.8.9 / 2.8.15; the controller picks.
//!
//! WHY TWO STATUS CODES. A receiver reports a subscription status code AND a
//! receiver-health code for every channel. Code 1 means DYNAMIC when health is
//! 0x0101 and UNRESOLVED when health is 0 — observed on real devices, so the
//! translator (`SubscriptionStatus::from_codes`) takes both, and the one-code
//! `from_code` refuses to guess about 1.
//!
//! Every parser here is total: hostile bytes give `Err`, never a panic, never
//! an out-of-bounds read (see the truncation/mutation tests at the bottom).
//!
//! Reference (public domain, ported with thanks): chris-ritsen/
//! network-audio-controller — `netaudio-core/src/{parser.rs (parse_rx_page),
//! commands/subscriptions.rs, responses/channel_status.rs,
//! subscription_status.rs}` and `netaudio/dante/subscription_status.py`.
//! Test vectors are that project's captured device bytes.

use super::{Page, ProtocolError, Request};
use crate::model::{Channel, Subscription, SubscriptionStatus};
use wire::{cstr_at, expect, frame, optional_cstr_at, r16, r32};

// ── Opcodes ────────────────────────────────────────────────────────────────
pub const OPCODE_RX_CHANNELS: u16 = 0x3000;
pub const OPCODE_SUBSCRIPTION_ADD: u16 = 0x3010;
pub const OPCODE_SUBSCRIPTION_REMOVE: u16 = 0x3014;
pub const OPCODE_RX_CHANNEL_STATUS_2809: u16 = 0x3400;
pub const OPCODE_SUBSCRIPTION_2809: u16 = 0x3410;

/// Legacy RX pages carry at most 16 channels.
pub const RX_CHANNELS_PER_PAGE: u16 = 16;
/// Modern media type for audio (3); video is 4.
pub const MEDIA_TYPE_AUDIO: u16 = 3;

const LEGACY_RX_RECORD_SIZE: usize = 20;
const HEADER: usize = 10; // protocol, length, transaction, opcode, result
const CHANNEL_FORMAT_SIZE: usize = 16;
/// The 6 trailing bytes Dante Controller puts on every 2.8.9 status query.
const QUERY_TRAILER_2809: [u8; 6] = [0x83, 0x02, 0x83, 0x06, 0x03, 0x10];
/// Receiver health word that accompanies a working subscription.
const RECEIVER_HEALTHY: u16 = 0x0101;

// ── Subscription status ────────────────────────────────────────────────────

/// Audinate's subscription status table: (code, identifier, words, detail).
/// Identifiers + details are upstream's observed table (0x0000–0x00FF swept
/// on an A32 with receiver health 0x0101); the short words are Dante
/// Controller's presentation labels. Codes absent here are `Unknown`.
const STATUS_TABLE: &[(u16, &str, &str, &str)] = &[
    (0x0000, "NONE", "Not subscribed", "No subscription for this channel"),
    (0x0002, "RESOLVED", "Resolved", "Channel name has been found, but not yet processed"),
    (0x0003, "RESOLVE_FAIL", "Resolve failed", "An error occurred while trying to resolve the channel name"),
    (0x0004, "SUBSCRIBE_SELF", "Subscribed (self)", "Subscribed to own TX channels (local loopback)"),
    (0x0005, "RESOLVED_NONE", "Source not present", "Channel name explicitly does not exist on this network"),
    (0x0007, "IDLE", "Idle", "A flow is configured but lacks information to establish audio"),
    (0x0008, "IN_PROGRESS", "Establishing flow", "Channel name found and processed; setting up flow now"),
    (0x0009, "DYNAMIC", "Subscribed (unicast)", "Active subscription to an automatically configured flow"),
    (0x000a, "STATIC", "Subscribed (multicast)", "Active subscription to a manually configured flow"),
    (0x000e, "MANUAL", "Manually configured", "Manual flow configuration bypassing the subscription process"),
    (0x000f, "NO_CONNECTION", "No connection", "Name found but the receiver could not communicate with the transmitter"),
    (0x0010, "CHANNEL_FORMAT", "Channel format mismatch", "Channel formats do not match"),
    (0x0011, "BUNDLE_FORMAT", "Multicast flow format mismatch", "Flow formats do not match"),
    (0x0012, "NO_RX", "No more flows (Rx)", "Receiver is out of resources (e.g. flows)"),
    (0x0013, "RX_FAIL", "Receiver setup failed", "Receiver couldn't set up the flow"),
    (0x0014, "NO_TX", "No more flows (Tx)", "Transmitter is out of resources (e.g. flows)"),
    (0x0015, "TX_FAIL", "Transmitter setup failed", "Transmitter couldn't set up the flow"),
    (0x0016, "QOS_FAIL_RX", "Rx bandwidth exceeded", "Receiver got a QoS failure setting up the flow"),
    (0x0017, "QOS_FAIL_TX", "Tx bandwidth exceeded", "Transmitter got a QoS failure setting up the flow"),
    (0x0018, "TX_REJECTED_ADDR", "Address rejected by transmitter", "Tx rejected the address given by rx (usually ARP failure)"),
    (0x0019, "INVALID_MSG", "Request rejected by transmitter", "Transmitter rejected the bundle request as invalid"),
    (0x001a, "CHANNEL_LATENCY", "Incorrect channel latencies", "Tx channel latency higher than maximum supported Rx latency"),
    (0x001b, "CLOCK_DOMAIN", "Clock domain mismatch", "Tx and Rx are in different clock subdomains"),
    (0x001c, "UNSUPPORTED", "Unsupported feature", "Attempt to use an unsupported feature"),
    (0x001d, "RX_LINK_DOWN", "Receiver link down", "All Rx links are down"),
    (0x001e, "TX_LINK_DOWN", "Transmitter link down", "All Tx links are down"),
    (0x001f, "DYNAMIC_PROTOCOL", "Dynamic protocol", "Can't find suitable protocol for dynamic connection"),
    (0x0020, "INVALID_CHANNEL", "Invalid channel", "Channel does not exist (e.g. no such local channel)"),
    (0x0021, "TX_SCHEDULER_FAILURE", "Tx scheduler failure", "Tx scheduler failure"),
    (0x0022, "SUBSCRIBE_SELF_POLICY", "Self-subscription not allowed", "The subscription to self was disallowed by the device"),
    (0x0023, "TX_NOT_READY", "External transmitter not ready", "There is an external issue with the Tx channel"),
    (0x0024, "RX_NOT_READY", "External receiver not ready", "There is an external issue with the Rx channel"),
    (0x0025, "TX_FANOUT_LIMIT_REACHED", "No more unicast flows (Tx)", "Tx device cannot support additional unicast flows"),
    (0x0026, "TX_CHANNEL_ENCRYPTED", "Encryption unsupported (Rx)", "Rx device does not support the signal encryption"),
    (0x0027, "TX_RESPONSE_UNEXPECTED", "Unexpected transmitter response", "Unexpected response from Tx device"),
    (0x0040, "TEMPLATE_MISMATCH_DEVICE", "Template device mismatch", "Template and subscription device names don't match"),
    (0x0041, "TEMPLATE_MISMATCH_FORMAT", "Template format mismatch", "Template flow and channel formats don't match"),
    (0x0042, "TEMPLATE_MISSING_CHANNEL", "Template missing channel", "The channel is not part of the given multicast flow"),
    (0x0043, "TEMPLATE_MISMATCH_CONFIG", "Template configuration mismatch", "Template configuration made the subscription impossible"),
    (0x0044, "TEMPLATE_FULL", "Template full", "The unicast template is full"),
    (0x0045, "RX_UNSUPPORTED_SUB_MODE", "Unsupported subscription mode (Rx)", "Rx has no supported subscription mode (unicast/multicast)"),
    (0x0046, "TX_UNSUPPORTED_SUB_MODE", "Unsupported subscription mode (Tx)", "Tx has no supported subscription mode (unicast/multicast)"),
    (0x0060, "TX_ACCESS_CONTROL_DENIED", "Access denied by transmitter", "Tx access control denied the request"),
    (0x0061, "TX_ACCESS_CONTROL_PENDING", "Access pending at transmitter", "Tx access control request is in progress"),
    (0x0070, "HDCP_NEGOTIATION_FAILED", "HDCP negotiation failed", "HDCP key negotiation failed"),
    (0x0071, "RX_ENCRYPTION_UNSUPPORTED", "Encryption unsupported (Rx)", "Tx requires encryption the Rx does not support"),
    (0x0072, "RX_TRANSPORT_UNSUPPORTED", "Transport unsupported (Rx)", "Tx requires a transport protocol the Rx does not support"),
    (0x00ff, "SYSTEM_FAIL", "System failure", "Unexpected system failure"),
];

fn status_entry(code: u16) -> Option<&'static (u16, &'static str, &'static str, &'static str)> {
    STATUS_TABLE.iter().find(|e| e.0 == code)
}

/// Audinate's identifier for a status code (`"NO_CONNECTION"`), if known.
/// Code 1 has none on its own — it needs the receiver-health word.
pub fn status_identifier(code: u16) -> Option<&'static str> {
    status_entry(code).map(|e| e.1)
}

/// Audinate's one-sentence explanation of a status code, if known.
pub fn status_detail(code: u16) -> Option<&'static str> {
    status_entry(code).map(|e| e.3)
}

impl SubscriptionStatus {
    /// Translate a subscription status code with no receiver-health context.
    /// Code 1 is ambiguous without it (DYNAMIC vs UNRESOLVED) and becomes
    /// `Unknown(1)`; prefer [`SubscriptionStatus::from_codes`] when the
    /// health word is on the wire (it always is, in both RX formats).
    pub fn from_code(code: u16) -> Self {
        Self::from_codes(code, None)
    }

    /// Translate (subscription status, receiver health). The grouping follows
    /// upstream's observed `summary` column: NONE → `None`, CONNECTED →
    /// connected variants, IN_PROGRESS → `InProgress`, ERROR/WARNING →
    /// `Failed(code)` (code kept, `label()` names it).
    ///
    /// Lossy by design where the model has fewer words than Audinate:
    /// IDLE (7) reads as `None`, RESOLVED (2) as `InProgress`, MANUAL (0x0E)
    /// as `ConnectedUnicast` — `code()` then gives the canonical code.
    pub fn from_codes(code: u16, receiver_status: Option<u16>) -> Self {
        match code {
            0x0000 | 0x0007 => SubscriptionStatus::None,
            0x0001 => match receiver_status {
                Some(RECEIVER_HEALTHY) => SubscriptionStatus::ConnectedUnicast,
                Some(0) => SubscriptionStatus::Unresolved,
                _ => SubscriptionStatus::Unknown(1),
            },
            0x0002 | 0x0008 => SubscriptionStatus::InProgress,
            0x0004 => SubscriptionStatus::SelfLoop,
            0x0009 | 0x000e => SubscriptionStatus::ConnectedUnicast,
            0x000a => SubscriptionStatus::ConnectedMulticast,
            c if status_entry(c).is_some() => SubscriptionStatus::Failed(c),
            c => SubscriptionStatus::Unknown(c),
        }
    }

    /// The canonical wire code for this status (what a simulator writes).
    pub fn code(&self) -> u16 {
        match self {
            SubscriptionStatus::None => 0x0000,
            SubscriptionStatus::Unresolved => 0x0001,
            SubscriptionStatus::SelfLoop => 0x0004,
            SubscriptionStatus::InProgress => 0x0008,
            SubscriptionStatus::ConnectedUnicast => 0x0009,
            SubscriptionStatus::ConnectedMulticast => 0x000a,
            SubscriptionStatus::Failed(c) | SubscriptionStatus::Unknown(c) => *c,
        }
    }

    /// The receiver-health word that goes beside `code()` on the wire, chosen
    /// so `from_codes(s.code(), Some(s.receiver_status_code())) == s`.
    pub fn receiver_status_code(&self) -> u16 {
        match self {
            SubscriptionStatus::None | SubscriptionStatus::Unresolved => 0,
            // Neither 0 nor 0x0101: keeps an ambiguous code 1 ambiguous.
            SubscriptionStatus::Unknown(1) => 1,
            _ => RECEIVER_HEALTHY,
        }
    }

    /// Short human words, Dante Controller's own where it has them.
    pub fn label(&self) -> &'static str {
        match self {
            SubscriptionStatus::None => "Not subscribed",
            SubscriptionStatus::ConnectedUnicast => "Subscribed (unicast)",
            SubscriptionStatus::ConnectedMulticast => "Subscribed (multicast)",
            SubscriptionStatus::SelfLoop => "Subscribed (self)",
            SubscriptionStatus::Unresolved => "Unresolved",
            SubscriptionStatus::InProgress => "Establishing flow",
            SubscriptionStatus::Failed(c) | SubscriptionStatus::Unknown(c) => {
                status_entry(*c).map_or("Unknown subscription status", |e| e.2)
            }
        }
    }

    /// True when audio is (believed to be) flowing into the channel.
    pub fn is_connected(&self) -> bool {
        matches!(
            self,
            SubscriptionStatus::ConnectedUnicast | SubscriptionStatus::ConnectedMulticast | SubscriptionStatus::SelfLoop
        )
    }
}

// ── RX channels ────────────────────────────────────────────────────────────

/// One receive channel as the device reports it: the channel (with
/// `status` filled) and what it is subscribed to, if anything.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RxEntry {
    pub channel: Channel,
    /// The TX channel name on the far device (`Ch1` of `Ch1@Stagebox`).
    pub tx_channel: Option<String>,
    /// The TX device name. The wire's same-device shorthand `.` is resolved
    /// to the receiving device's own name by the parsers.
    pub tx_device: Option<String>,
}

/// Legacy RX channel page `page` (0-based; 16 channels a page, channel
/// `page*16+1` first). Protocol 0x27FF, opcode 0x3000.
pub fn request_rx_channels(txn: u16, page: u16) -> Request {
    let start = page.saturating_mul(RX_CHANNELS_PER_PAGE).saturating_add(1);
    frame(super::PROTOCOL_ARC, txn, OPCODE_RX_CHANNELS, &channel_query_body(start))
}

/// `00 00 00 01 <start> 00 00` — upstream `channel_query_payload`.
fn channel_query_body(start: u16) -> [u8; 8] {
    let mut body = [0u8; 8];
    body[3] = 0x01;
    body[4..6].copy_from_slice(&start.to_be_bytes());
    body
}

/// Parse a legacy RX channel page (opcode 0x3000 on 0x27FF/0x2729/0x2809).
///
/// Layout (offsets into the datagram; pointers are absolute): header 10,
/// `max`, `count`, then `count` × 20-byte records — channel u16, flags u16,
/// format ptr, tx-channel ptr, tx-device ptr, rx-name ptr, receiver health
/// u16, subscription status u16, 4 reserved — then the string heap.
pub fn parse_rx_channels(bytes: &[u8], rx_device: &str) -> Result<Page<RxEntry>, ProtocolError> {
    let env = expect(
        bytes,
        &[
            (super::PROTOCOL_ARC, OPCODE_RX_CHANNELS),
            (super::PROTOCOL_ARC_2729, OPCODE_RX_CHANNELS),
            (super::PROTOCOL_ARC_2809, OPCODE_RX_CHANNELS),
        ],
    )?;
    let more = env.result_code == super::RESULT_MORE_PAGES;
    let body = env.body;
    let (max, count) = match body {
        [m, c, ..] => (usize::from(*m), usize::from(*c)),
        _ => return Err(ProtocolError::Truncated { needed: HEADER + 2, got: bytes.len() }),
    };
    if max > usize::from(RX_CHANNELS_PER_PAGE) || count > max {
        return Err(malformed("rx page count exceeds its capacity"));
    }
    if count == 0 {
        if more {
            return Err(malformed("empty rx page claims more pages"));
        }
        return Ok(Page { items: Vec::new(), more: false });
    }
    if count != max {
        return Err(malformed("rx page count differs from its capacity"));
    }
    if more && count != usize::from(RX_CHANNELS_PER_PAGE) {
        return Err(malformed("short rx page claims more pages"));
    }
    let records_end = HEADER + 2 + count * LEGACY_RX_RECORD_SIZE;
    if bytes.len() < records_end {
        return Err(ProtocolError::Truncated { needed: records_end, got: bytes.len() });
    }

    let mut items = Vec::with_capacity(count);
    let mut expected: Option<u16> = None;
    for index in 0..count {
        let at = HEADER + 2 + index * LEGACY_RX_RECORD_SIZE;
        let field = |off: usize| r16(bytes, at + off).ok_or(ProtocolError::Truncated { needed: at + off + 2, got: bytes.len() });
        let number = field(0)?;
        if number == 0 || expected.is_some_and(|e| e != number) {
            return Err(malformed("rx channel numbers are not consecutive"));
        }
        expected = number.checked_add(1);
        let format = channel_format(bytes, field(4)?, records_end);
        let tx_channel_ptr = field(6)?;
        let tx_device_ptr = field(8)?;
        let name = cstr_at(bytes, field(10)?, records_end)?;
        let health = field(12)?;
        let status = SubscriptionStatus::from_codes(field(14)?, Some(health));
        let tx_device = optional_cstr_at(bytes, tx_device_ptr, records_end)?.map(|d| resolve_self(d, rx_device));
        // Upstream: a zero tx-channel pointer means "same name as this rx
        // channel" — meaningful only when there IS a subscription.
        let tx_channel = match optional_cstr_at(bytes, tx_channel_ptr, records_end)? {
            Some(c) => Some(c),
            None if tx_device.is_some() => Some(name.clone()),
            None => None,
        };
        items.push(RxEntry {
            channel: Channel {
                number,
                name,
                sample_rate: format.map(|f| f.0),
                encoding: format.and_then(|f| f.1),
                status: Some(status),
                ..Channel::default()
            },
            tx_channel,
            tx_device,
        });
    }
    Ok(Page { items, more })
}

/// The 16-byte channel format descriptor: sample rate u32 @0, current
/// encoding u16 @6. Advisory — a bad pointer yields `None`, never an error.
fn channel_format(bytes: &[u8], ptr: u16, min: usize) -> Option<(u32, Option<u8>)> {
    let at = usize::from(ptr);
    if at < min || at + CHANNEL_FORMAT_SIZE > bytes.len() {
        return None;
    }
    let rate = r32(bytes, at)?;
    let encoding = r16(bytes, at + 6).and_then(|e| u8::try_from(e).ok()).filter(|e| *e != 0);
    (rate != 0).then_some((rate, encoding))
}

fn resolve_self(device: String, rx_device: &str) -> String {
    if device == "." { rx_device.to_owned() } else { device }
}

// ── Modern receiver channel status (0x3400) ────────────────────────────────

/// Modern receiver channel status query from media-local channel `start`.
/// The first page (`start == 1`) uses media selector 1, byte-identical to
/// Dante Controller's captured 2.8.9 request; a continuation (after a
/// `more` page) asks for audio (selector 3) from the next unseen id — the
/// highest channel number seen + 1 on audio-only devices. Port of
/// upstream's `ChannelStatusPageAccumulator` continuation rule.
pub fn request_rx_channel_status_2809(protocol_id: u16, txn: u16, start: u16) -> Result<Request, ProtocolError> {
    let selector = if start == 1 { 1 } else { MEDIA_TYPE_AUDIO };
    status_query(protocol_id, txn, OPCODE_RX_CHANNEL_STATUS_2809, selector, start)
}

/// Shared by rx channel status (0x3400) and tx flow/channel status queries.
pub(super) fn status_query(protocol_id: u16, txn: u16, opcode: u16, selector: u16, start: u16) -> Result<Request, ProtocolError> {
    if !is_modern(protocol_id) {
        return Err(malformed("status queries need ARC 0x2809 or 0x280F"));
    }
    if start == 0 {
        return Err(malformed("status queries start at 1"));
    }
    let mut body = [0u8; 26];
    // body[0..2] reserved word, then upstream's 24-byte query block.
    body[8..10].copy_from_slice(&1u16.to_be_bytes());
    body[10..12].copy_from_slice(&selector.to_be_bytes());
    body[12..14].copy_from_slice(&start.to_be_bytes());
    if protocol_id == super::PROTOCOL_ARC_2809 {
        body[20..26].copy_from_slice(&QUERY_TRAILER_2809);
    }
    Ok(frame(protocol_id, txn, opcode, &body))
}

pub(super) fn is_modern(protocol_id: u16) -> bool {
    protocol_id == super::PROTOCOL_ARC_2809 || protocol_id == super::PROTOCOL_ARC_280F
}

/// Parse a modern receiver channel status page (0x3400 on 0x2809/0x280F).
/// Body: 6 reserved, capacity u8, count u8, then a pointer table at datagram
/// offset 18 → records of type 0x141C/0x161C (56 B) or 0x161E (60 B).
/// `channel.name` is the local (renameable) name; `default_name` is the
/// device's fixed friendly label.
pub fn parse_rx_channel_status_2809(bytes: &[u8], rx_device: &str) -> Result<Page<RxEntry>, ProtocolError> {
    let env = expect(
        bytes,
        &[(super::PROTOCOL_ARC_2809, OPCODE_RX_CHANNEL_STATUS_2809), (super::PROTOCOL_ARC_280F, OPCODE_RX_CHANNEL_STATUS_2809)],
    )?;
    let more = env.result_code == super::RESULT_MORE_PAGES;
    let (capacity, count) = modern_counts(bytes)?;
    if capacity == 0 || count > capacity {
        return Err(malformed("status page count exceeds its capacity"));
    }
    let pointers = wire::pointer_table(bytes, 18, count)?;
    let table_end = 18 + 2 * usize::from(count);
    let mut ranges = Vec::with_capacity(pointers.len());
    let mut items: Vec<RxEntry> = Vec::with_capacity(pointers.len());
    for ptr in pointers {
        let at = usize::from(ptr);
        let kind = r16(bytes, at).ok_or(ProtocolError::Truncated { needed: at + 2, got: bytes.len() })?;
        // (size, source channel, source device, sub status, rx health)
        let (size, src_ch, src_dev, sub, health) = match kind {
            0x141C => (56, 44, 46, 48, 50),
            0x161C => (56, 48, 50, 52, 54),
            0x161E => (60, 48, 50, 52, 54),
            _ => return Err(malformed("unknown receiver channel record type")),
        };
        let end = at + size;
        if end > bytes.len() {
            return Err(ProtocolError::Truncated { needed: end, got: bytes.len() });
        }
        let field = |off: usize| r16(bytes, at + off).unwrap_or(0); // in bounds: end checked
        let number = field(2);
        let media = field(6);
        if number == 0 || field(8) == 0 || !matches!(media, 3..=5) {
            return Err(malformed("receiver channel record has no identity"));
        }
        let name = cstr_at(bytes, field(20), table_end)?;
        let format_ptr = usize::from(field(22));
        if format_ptr < table_end || format_ptr + CHANNEL_FORMAT_SIZE > bytes.len() {
            return Err(malformed("receiver channel format pointer out of range"));
        }
        let (sample_rate, encoding) = if media == MEDIA_TYPE_AUDIO {
            let rate = r32(bytes, format_ptr).unwrap_or(0);
            let enc = r16(bytes, format_ptr + 6).unwrap_or(0);
            if rate == 0 || enc == 0 {
                return Err(malformed("audio channel without a format"));
            }
            (Some(rate), u8::try_from(enc).ok())
        } else {
            (None, None)
        };
        let friendly = cstr_at(bytes, field(30), table_end)?;
        let tx_channel = optional_cstr_at(bytes, field(src_ch), table_end)?;
        let tx_device = optional_cstr_at(bytes, field(src_dev), table_end)?.map(|d| resolve_self(d, rx_device));
        if items.iter().any(|i| i.channel.number == number) {
            return Err(malformed("duplicate receiver channel"));
        }
        ranges.push((at, end));
        items.push(RxEntry {
            channel: Channel {
                number,
                name,
                default_name: Some(friendly),
                sample_rate,
                encoding,
                status: Some(SubscriptionStatus::from_codes(field(sub), Some(field(health)))),
                ..Channel::default()
            },
            tx_channel,
            tx_device,
        });
    }
    wire::no_overlap(ranges)?;
    Ok(Page { items, more })
}

pub(super) fn modern_counts(bytes: &[u8]) -> Result<(u8, u8), ProtocolError> {
    match (bytes.get(HEADER + 6), bytes.get(HEADER + 7)) {
        (Some(c), Some(n)) => Ok((*c, *n)),
        _ => Err(ProtocolError::Truncated { needed: HEADER + 8, got: bytes.len() }),
    }
}

// ── Routing ────────────────────────────────────────────────────────────────

/// Dante device names: 1–31 of `[A-Za-z0-9-]`, not starting/ending with `-`.
fn validate_device_name(name: &str) -> Result<(), ProtocolError> {
    let ok = !name.is_empty()
        && name.len() <= 31
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if ok { Ok(()) } else { Err(malformed(&format!("invalid Dante device name {name:?}"))) }
}

/// A TX channel as referenced in a subscription: 1–31 printable ASCII
/// (firmware labels like `Output 01` carry spaces).
fn validate_channel_reference(name: &str) -> Result<(), ProtocolError> {
    let ok = !name.is_empty() && name.len() <= 31 && name.bytes().all(|b| b.is_ascii_graphic() || b == b' ');
    if ok { Ok(()) } else { Err(malformed(&format!("invalid Dante channel name {name:?}"))) }
}

/// Legacy subscribe (0x27FF / 0x3010): route `tx_channel@tx_device` into
/// `rx_channel`. The legacy record holds the rx channel in ONE byte, so
/// channels above 255 need the modern form. `tx_device` may be `.` (this
/// device). Layout = upstream `build_add_subscriptions` with one record:
/// `00 00 02 01 | 00 rx txch-ptr txdev-ptr | pad to 52 | strings`.
pub fn request_subscribe(txn: u16, rx_channel: u16, tx_channel: &str, tx_device: &str) -> Result<Request, ProtocolError> {
    let rx = u8::try_from(rx_channel).ok().filter(|c| *c != 0).ok_or_else(|| malformed("legacy subscriptions address rx channels 1-255"))?;
    validate_channel_reference(tx_channel)?;
    if tx_device != "." {
        validate_device_name(tx_device)?;
    }
    const STRINGS_AT: u16 = 52; // 8-byte request header + 44-byte aligned record block
    let device_at = STRINGS_AT + tx_channel.len() as u16 + 1; // ≤ 31 bytes: no overflow
    let mut body = vec![0x00, 0x00, 0x02, 0x01, 0x00, rx];
    body.extend_from_slice(&STRINGS_AT.to_be_bytes());
    body.extend_from_slice(&device_at.to_be_bytes());
    body.resize(usize::from(STRINGS_AT) - 8, 0);
    push_cstr(&mut body, tx_channel);
    push_cstr(&mut body, tx_device);
    Ok(frame(super::PROTOCOL_ARC, txn, OPCODE_SUBSCRIPTION_ADD, &body))
}

/// Legacy unsubscribe (0x27FF / 0x3014): `count u32, channel u32…`.
pub fn request_unsubscribe(txn: u16, rx_channel: u16) -> Request {
    let mut body = Vec::with_capacity(8);
    body.extend_from_slice(&1u32.to_be_bytes());
    body.extend_from_slice(&u32::from(rx_channel).to_be_bytes());
    frame(super::PROTOCOL_ARC, txn, OPCODE_SUBSCRIPTION_REMOVE, &body)
}

/// One record of a modern subscription page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionRecord {
    Set { rx_channel: u16, tx_channel: String, tx_device: String },
    Clear { rx_channel: u16 },
}

/// Modern subscription page (0x3410) — sets and clears in one packet.
/// `page_capacity` is the device's page size (its RX count on AVIOs; 1–32).
/// 0x2809 carries audio only and no `.` shorthand; 0x280F interns repeated
/// strings. Port of upstream `build_modern_arc_subscription_page`, verified
/// against captured Dante Controller requests.
pub fn request_subscription_page_2809(
    protocol_id: u16,
    txn: u16,
    page_capacity: u8,
    records: &[SubscriptionRecord],
) -> Result<Request, ProtocolError> {
    if !is_modern(protocol_id) || page_capacity == 0 || page_capacity > 32 || records.is_empty() || records.len() > usize::from(page_capacity) {
        return Err(malformed("subscription page needs 1..=capacity records, capacity 1-32, ARC 0x2809/0x280F"));
    }
    let strings_at = 20 + usize::from(page_capacity) * 8;
    let mut heap: Vec<u8> = Vec::new();
    let mut interned: Vec<(String, u16)> = Vec::new();
    let mut seen = Vec::with_capacity(records.len());
    let mut encoded = Vec::with_capacity(records.len());
    for record in records {
        let (rx, ch_ptr, dev_ptr) = match record {
            SubscriptionRecord::Set { rx_channel, tx_channel, tx_device } => {
                validate_channel_reference(tx_channel)?;
                if tx_device == "." {
                    if protocol_id == super::PROTOCOL_ARC_2809 {
                        return Err(malformed("ARC 0x2809 has no verified same-device shorthand"));
                    }
                } else {
                    validate_device_name(tx_device)?;
                }
                let mut intern = |s: &str| -> Result<u16, ProtocolError> {
                    if protocol_id == super::PROTOCOL_ARC_280F
                        && let Some((_, p)) = interned.iter().find(|(v, _)| v == s)
                    {
                        return Ok(*p);
                    }
                    let p = u16::try_from(strings_at + heap.len()).map_err(|_| malformed("subscription page too large"))?;
                    push_cstr(&mut heap, s);
                    interned.push((s.to_owned(), p));
                    Ok(p)
                };
                let c = intern(tx_channel)?;
                let d = intern(tx_device)?;
                (*rx_channel, c, d)
            }
            SubscriptionRecord::Clear { rx_channel } => (*rx_channel, 0, 0),
        };
        if rx == 0 || seen.contains(&rx) {
            return Err(malformed("subscription page rx channels must be unique and nonzero"));
        }
        seen.push(rx);
        encoded.push((rx, ch_ptr, dev_ptr));
    }
    let mut body = vec![0u8; 8];
    body.extend_from_slice(&0x0800u16.to_be_bytes());
    body.push(page_capacity);
    body.push(records.len() as u8); // ≤ 32, checked above
    for (rx, c, d) in encoded {
        body.extend_from_slice(&rx.to_be_bytes());
        body.extend_from_slice(&MEDIA_TYPE_AUDIO.to_be_bytes());
        body.extend_from_slice(&c.to_be_bytes());
        body.extend_from_slice(&d.to_be_bytes());
    }
    body.resize(strings_at - 8, 0);
    body.extend_from_slice(&heap);
    if body.len() + 8 > usize::from(u16::MAX) {
        return Err(malformed("subscription page too large"));
    }
    Ok(frame(protocol_id, txn, OPCODE_SUBSCRIPTION_2809, &body))
}

/// Modern single subscribe — one `Set` record on a page of `page_capacity`.
pub fn request_subscribe_2809(
    protocol_id: u16,
    txn: u16,
    page_capacity: u8,
    rx_channel: u16,
    tx_channel: &str,
    tx_device: &str,
) -> Result<Request, ProtocolError> {
    let record = SubscriptionRecord::Set { rx_channel, tx_channel: tx_channel.to_owned(), tx_device: tx_device.to_owned() };
    request_subscription_page_2809(protocol_id, txn, page_capacity, &[record])
}

/// Modern single unsubscribe — one `Clear` record.
pub fn request_unsubscribe_2809(protocol_id: u16, txn: u16, page_capacity: u8, rx_channel: u16) -> Result<Request, ProtocolError> {
    request_subscription_page_2809(protocol_id, txn, page_capacity, &[SubscriptionRecord::Clear { rx_channel }])
}

/// Did the device accept a mutation (subscribe, unsubscribe, flow create or
/// delete)? Any ARC protocol id; success or more-pages is `Ok`, any other
/// result code is `Rejected { code }`.
pub fn parse_ack(bytes: &[u8]) -> Result<(), ProtocolError> {
    let env = wire::envelope(bytes)?;
    if !wire::is_arc(env.protocol_id) {
        return Err(ProtocolError::Unexpected { protocol_id: env.protocol_id, opcode: env.opcode });
    }
    match env.result_code {
        super::RESULT_SUCCESS | super::RESULT_MORE_PAGES => Ok(()),
        code => Err(ProtocolError::Rejected { code }),
    }
}

/// The routing matrix rows for one receiver: every entry that names a TX
/// device becomes a `Subscription` (a `.` still left in is this device).
pub fn subscriptions_of(rx_device: &str, entries: &[RxEntry]) -> Vec<Subscription> {
    entries
        .iter()
        .filter_map(|e| {
            let tx_device = e.tx_device.as_deref()?;
            let tx_device = if tx_device == "." { rx_device } else { tx_device };
            Some(Subscription {
                rx_device: rx_device.to_owned(),
                rx_channel: e.channel.number,
                rx_channel_name: e.channel.name.clone(),
                tx_device: tx_device.to_owned(),
                tx_channel_name: e.tx_channel.clone().unwrap_or_else(|| e.channel.name.clone()),
                status: e.channel.status.unwrap_or(SubscriptionStatus::Unknown(0xFFFF)),
            })
        })
        .collect()
}

// ── Simulator side: decode requests, encode replies ────────────────────────

/// Decode a legacy subscribe request (0x3010) into `(rx, tx_channel,
/// tx_device)` records — what a virtual device needs to act on it.
pub fn parse_subscribe_request(bytes: &[u8]) -> Result<Vec<(u16, String, String)>, ProtocolError> {
    let (protocol_id, opcode) = request_ids(bytes)?;
    if opcode != OPCODE_SUBSCRIPTION_ADD {
        return Err(ProtocolError::Unexpected { protocol_id, opcode });
    }
    let count = usize::from(*bytes.get(11).ok_or(ProtocolError::Truncated { needed: 12, got: bytes.len() })?);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let at = 12 + i * 6;
        let rx = r16(bytes, at).ok_or(ProtocolError::Truncated { needed: at + 6, got: bytes.len() })?;
        let c = r16(bytes, at + 2).unwrap_or(0);
        let d = r16(bytes, at + 4).ok_or(ProtocolError::Truncated { needed: at + 6, got: bytes.len() })?;
        let min = 12 + count * 6;
        out.push((rx, cstr_at(bytes, c, min)?, cstr_at(bytes, d, min)?));
    }
    Ok(out)
}

/// Decode a legacy unsubscribe request (0x3014) into its rx channels.
pub fn parse_unsubscribe_request(bytes: &[u8]) -> Result<Vec<u16>, ProtocolError> {
    let (protocol_id, opcode) = request_ids(bytes)?;
    if opcode != OPCODE_SUBSCRIPTION_REMOVE {
        return Err(ProtocolError::Unexpected { protocol_id, opcode });
    }
    let count = r32(bytes, 8).ok_or(ProtocolError::Truncated { needed: 12, got: bytes.len() })? as usize;
    if 12 + count.saturating_mul(4) != bytes.len() {
        return Err(ProtocolError::BadLength);
    }
    (0..count)
        .map(|i| {
            let c = r32(bytes, 12 + i * 4).unwrap_or(0);
            u16::try_from(c).ok().filter(|c| *c != 0).ok_or_else(|| malformed("rx channel out of range"))
        })
        .collect()
}

/// Validate an 8-byte request header (no result code) → (protocol, opcode).
fn request_ids(bytes: &[u8]) -> Result<(u16, u16), ProtocolError> {
    let (Some(protocol_id), Some(len), Some(opcode)) = (r16(bytes, 0), r16(bytes, 2), r16(bytes, 6)) else {
        return Err(ProtocolError::Truncated { needed: 8, got: bytes.len() });
    };
    if usize::from(len) != bytes.len() {
        return Err(ProtocolError::BadLength);
    }
    Ok((protocol_id, opcode))
}

/// A bodiless reply to `request` with `result_code` — the virtual device's
/// answer to subscribe / unsubscribe / flow mutations. `None` if `request`
/// has no readable header.
pub fn encode_ack(request: &[u8], result_code: u16) -> Option<Vec<u8>> {
    let (protocol_id, opcode) = request_ids(request).ok()?;
    let txn = r16(request, 4)?;
    Some(wire::reply(protocol_id, txn, opcode, result_code, &[]))
}

/// The BODY (everything after the 10-byte reply header) of a legacy RX
/// channel page (0x3000) for `entries` — at most 16, consecutive channel
/// numbers, as the parser demands. Pointers are absolute, so the body is
/// only valid behind a 10-byte header (`encode_rx_channels_reply` does it).
/// Every channel shares one format descriptor built from
/// `sample_rate`/`encoding` (Audinate's own layout, captured).
pub fn encode_rx_channels_body(entries: &[RxEntry], sample_rate: u32, encoding: u8) -> Vec<u8> {
    let entries = &entries[..entries.len().min(usize::from(RX_CHANNELS_PER_PAGE))];
    let n = entries.len();
    let mut records: Vec<u8> = Vec::with_capacity(n * LEGACY_RX_RECORD_SIZE);
    let mut heap: Vec<u8> = Vec::new();
    let heap_at = HEADER + 2 + n * LEGACY_RX_RECORD_SIZE;
    let format_at = heap_at as u16;
    let bitmap: u16 = match encoding {
        16 => 0x0002,
        32 => 0x0008,
        _ => 0x0004,
    };
    heap.extend_from_slice(&sample_rate.to_be_bytes());
    heap.extend_from_slice(&[0x01, 0x01, 0x00, encoding, 0x04, 0x00, 0x00, encoding, 0x00, encoding]);
    heap.extend_from_slice(&bitmap.to_be_bytes());
    let put = |heap: &mut Vec<u8>, s: &str| -> u16 {
        let p = (heap_at + heap.len()).min(usize::from(u16::MAX)) as u16;
        push_cstr(heap, s);
        p
    };
    for e in entries {
        let status = e.channel.status.unwrap_or(SubscriptionStatus::None);
        let name_ptr = put(&mut heap, &e.channel.name);
        let (ch_ptr, dev_ptr) = match &e.tx_device {
            Some(dev) => {
                let c = match &e.tx_channel {
                    Some(c) if *c != e.channel.name => put(&mut heap, c),
                    _ => 0,
                };
                (c, put(&mut heap, dev))
            }
            None => (0, 0),
        };
        for word in [e.channel.number, 0x000f, format_at, ch_ptr, dev_ptr, name_ptr, status.receiver_status_code(), status.code(), 0, 0] {
            records.extend_from_slice(&word.to_be_bytes());
        }
    }
    let mut body = vec![n as u8, n as u8];
    body.extend_from_slice(&records);
    body.extend_from_slice(&heap);
    body
}

/// A whole legacy RX channel page reply (protocol 0x27FF, opcode 0x3000).
pub fn encode_rx_channels_reply(txn: u16, entries: &[RxEntry], more: bool, sample_rate: u32, encoding: u8) -> Vec<u8> {
    let result = if more { super::RESULT_MORE_PAGES } else { super::RESULT_SUCCESS };
    wire::reply(super::PROTOCOL_ARC, txn, OPCODE_RX_CHANNELS, result, &encode_rx_channels_body(entries, sample_rate, encoding))
}

fn push_cstr(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

pub(super) fn malformed(why: &str) -> ProtocolError {
    ProtocolError::Malformed(why.to_owned())
}

/// Private wire helpers, shared with `flows`. INTEGRATION NOTE: these
/// overlap `protocol::bytes` / `protocol::arc` (Agent 1), which did not exist
/// when this was written; they can be swapped for those without changing
/// any public signature here.
pub(super) mod wire {
    use super::super::{ProtocolError, Request, DEVICE_ARC_PORT};
    use super::malformed;

    pub fn r16(b: &[u8], off: usize) -> Option<u16> {
        let s = b.get(off..off.checked_add(2)?)?;
        Some(u16::from_be_bytes([s[0], s[1]]))
    }

    pub fn r32(b: &[u8], off: usize) -> Option<u32> {
        let s = b.get(off..off.checked_add(4)?)?;
        Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    /// An ARC request: protocol, total length, transaction, opcode, body.
    pub fn frame(protocol_id: u16, txn: u16, opcode: u16, body: &[u8]) -> Request {
        let mut bytes = Vec::with_capacity(8 + body.len());
        bytes.extend_from_slice(&protocol_id.to_be_bytes());
        bytes.extend_from_slice(&((8 + body.len()).min(usize::from(u16::MAX)) as u16).to_be_bytes());
        bytes.extend_from_slice(&txn.to_be_bytes());
        bytes.extend_from_slice(&opcode.to_be_bytes());
        bytes.extend_from_slice(body);
        Request { port: DEVICE_ARC_PORT, protocol_id, opcode, transaction_id: txn, bytes }
    }

    /// An ARC reply: request header + result code + body.
    pub fn reply(protocol_id: u16, txn: u16, opcode: u16, result_code: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(10 + body.len());
        bytes.extend_from_slice(&protocol_id.to_be_bytes());
        bytes.extend_from_slice(&((10 + body.len()).min(usize::from(u16::MAX)) as u16).to_be_bytes());
        bytes.extend_from_slice(&txn.to_be_bytes());
        bytes.extend_from_slice(&opcode.to_be_bytes());
        bytes.extend_from_slice(&result_code.to_be_bytes());
        bytes.extend_from_slice(body);
        bytes
    }

    pub struct Env<'a> {
        pub protocol_id: u16,
        pub opcode: u16,
        pub result_code: u16,
        pub body: &'a [u8],
    }

    pub fn envelope(b: &[u8]) -> Result<Env<'_>, ProtocolError> {
        if b.len() < 10 {
            return Err(ProtocolError::Truncated { needed: 10, got: b.len() });
        }
        if r16(b, 2).map(usize::from) != Some(b.len()) {
            return Err(ProtocolError::BadLength);
        }
        Ok(Env {
            protocol_id: r16(b, 0).unwrap_or(0),
            opcode: r16(b, 6).unwrap_or(0),
            result_code: r16(b, 8).unwrap_or(0),
            body: &b[10..],
        })
    }

    pub fn is_arc(protocol_id: u16) -> bool {
        use super::super::*;
        [PROTOCOL_ARC, PROTOCOL_ARC_2729, PROTOCOL_ARC_2801, PROTOCOL_ARC_2809, PROTOCOL_ARC_280F].contains(&protocol_id)
    }

    /// Envelope + (protocol, opcode) in `accepted` + a success/more result.
    pub fn expect<'a>(b: &'a [u8], accepted: &[(u16, u16)]) -> Result<Env<'a>, ProtocolError> {
        let env = envelope(b)?;
        if !accepted.contains(&(env.protocol_id, env.opcode)) {
            return Err(ProtocolError::Unexpected { protocol_id: env.protocol_id, opcode: env.opcode });
        }
        match env.result_code {
            super::super::RESULT_SUCCESS | super::super::RESULT_MORE_PAGES => Ok(env),
            code => Err(ProtocolError::Rejected { code }),
        }
    }

    /// A NUL-terminated string at absolute pointer `ptr`, which must lie at
    /// or beyond `min` (past the fixed records) — bounded, lossy UTF-8.
    pub fn cstr_at(b: &[u8], ptr: u16, min: usize) -> Result<String, ProtocolError> {
        let at = usize::from(ptr);
        if ptr == 0 || at < min || at >= b.len() {
            return Err(malformed("string pointer out of range"));
        }
        let len = b[at..].iter().position(|c| *c == 0).ok_or_else(|| malformed("unterminated string"))?;
        Ok(String::from_utf8_lossy(&b[at..at + len]).into_owned())
    }

    /// `cstr_at`, except a zero pointer means "absent".
    pub fn optional_cstr_at(b: &[u8], ptr: u16, min: usize) -> Result<Option<String>, ProtocolError> {
        if ptr == 0 { Ok(None) } else { cstr_at(b, ptr, min).map(Some) }
    }

    /// `count` u16 record pointers at `table`; each past the table, distinct.
    pub fn pointer_table(b: &[u8], table: usize, count: u8) -> Result<Vec<u16>, ProtocolError> {
        let end = table + 2 * usize::from(count);
        if b.len() < end {
            return Err(ProtocolError::Truncated { needed: end, got: b.len() });
        }
        let mut out: Vec<u16> = Vec::with_capacity(usize::from(count));
        for i in 0..usize::from(count) {
            let p = r16(b, table + 2 * i).unwrap_or(0);
            if usize::from(p) < end || out.contains(&p) {
                return Err(malformed("record pointer out of range or repeated"));
            }
            out.push(p);
        }
        Ok(out)
    }

    /// Records (start, end) must not overlap one another.
    pub fn no_overlap(mut ranges: Vec<(usize, usize)>) -> Result<(), ProtocolError> {
        ranges.sort_unstable();
        if ranges.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err(malformed("records overlap"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{PROTOCOL_ARC_2809, PROTOCOL_ARC_280F};

    pub(crate) fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    // Captured: avio-bt-1 legacy RX page (one channel, subscribed but the
    // transmitter is absent -> status 1 with receiver health 0 = UNRESOLVED).
    const AVIO_BT_RX: &str = "27ff0055ac4330000001010100010006003800200031004800000001000000007368656c666f72642d6368616e6e656c00613332003a6c650000bb800101001804000018001800046d69632d6d6978004c65667400";

    fn avio_bt_rx() -> Vec<u8> {
        hex(AVIO_BT_RX)
    }

    #[test]
    fn status_codes_follow_audinates_table() {
        use SubscriptionStatus as S;
        assert_eq!(S::from_code(0), S::None);
        assert_eq!(S::from_code(9), S::ConnectedUnicast);
        assert_eq!(S::from_code(0x0a), S::ConnectedMulticast);
        assert_eq!(S::from_code(4), S::SelfLoop);
        assert_eq!(S::from_code(8), S::InProgress);
        assert_eq!(S::from_code(0x0f), S::Failed(0x0f));
        assert_eq!(S::from_code(0x0f).label(), "No connection");
        assert_eq!(S::from_code(0x00ff), S::Failed(0xff));
        assert_eq!(S::from_code(0x0006), S::Unknown(6));
        assert_eq!(S::from_code(0x1234), S::Unknown(0x1234));
        assert_eq!(S::from_code(0x1234).label(), "Unknown subscription status");
        // Code 1 needs the receiver-health word (upstream: "receiver_context_required").
        assert_eq!(S::from_code(1), S::Unknown(1));
        assert_eq!(S::from_codes(1, Some(0x0101)), S::ConnectedUnicast);
        assert_eq!(S::from_codes(1, Some(0)), S::Unresolved);
        assert_eq!(S::from_codes(1, Some(0x0102)), S::Unknown(1));
        assert!(S::ConnectedMulticast.is_connected() && S::SelfLoop.is_connected());
        assert!(!S::Unresolved.is_connected() && !S::Failed(0x10).is_connected());
        assert_eq!(status_identifier(0x25), Some("TX_FANOUT_LIMIT_REACHED"));
    }

    #[test]
    fn every_status_round_trips_through_its_wire_pair() {
        // Upstream sweep: every code 0..=0xFF (and beyond) decodes to something.
        for code in 0..=u16::MAX {
            for health in [None, Some(0), Some(0x0101)] {
                let s = SubscriptionStatus::from_codes(code, health);
                assert_eq!(SubscriptionStatus::from_codes(s.code(), Some(s.receiver_status_code())), s, "{code:#x}");
                if code > 0xff {
                    assert_eq!(s, SubscriptionStatus::Unknown(code));
                }
            }
        }
    }

    #[test]
    fn legacy_rx_page_from_avio_bt() {
        let page = parse_rx_channels(&avio_bt_rx(), "avio-bt-1").unwrap();
        assert!(!page.more);
        assert_eq!(page.items.len(), 1);
        let e = &page.items[0];
        assert_eq!(e.channel.number, 1);
        assert_eq!(e.channel.name, "mic-mix");
        assert_eq!(e.channel.sample_rate, Some(48_000));
        assert_eq!(e.channel.encoding, Some(24));
        assert_eq!(e.tx_channel.as_deref(), Some("shelford-channel"));
        assert_eq!(e.tx_device.as_deref(), Some("a32"));
        assert_eq!(e.channel.status, Some(SubscriptionStatus::Unresolved));
        let subs = subscriptions_of("avio-bt-1", &page.items);
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].tx_device, "a32");
        assert_eq!(subs[0].rx_channel_name, "mic-mix");
    }

    /// Captured lx-dante legacy RX page 1 (16 channels, "more pages").
    const LX_DANTE_RX_PAGE_1: &str = "\
         27ff0384ad5d3000811210100001000f0154014c014f016400000001000000000002000f01540173014f017600000001\
         000000000003000f0154018501a001a400000001000000000004000f015401bf01a001d000000001000000000005000f\
         015401e501a001f300000001000000000006000f015401ff01a0020d00000001000000000007000f0154021a022e0239\
         01010009000000000008000f0154024d022e026201010009000000000009000f01540000000002770000000000000000\
         000a000f01540000000002820000000000000000000b000f0154028e02a402af0101000a00000000000c000f015402c5\
         02a402dc0101000a00000000000d000f01540000000002f30000000000000000000e000f015400000000030500000000\
         00000000000f000f015403170323032f01010009000000000010000f0154033b03230348010100090000000030310061\
         643464000000bb80010100180400001800180004776972656c6573732d6d69633a3100303200776972656c6573732d6d\
         69633a32007368656c666f72642d6368616e6e656c2d6d696e75732d36646200613332007368656c666f72642d636861\
         6e6e656c3a6d696e75732d366462007368656c666f72642d6368616e6e656c007368656c666f72642d6368616e6e656c\
         3a30644200616e616c6f672d6f75742d31390064692d626f783a6c65667400616e616c6f672d6f75742d32300064692d\
         626f783a72696768740077696e646f77732d67616d696e673a6c656674006176696f2d7573622d310077696e646f7773\
         2d67616d696e673a6c6566740077696e646f77732d67616d696e673a72696768740077696e646f77732d67616d696e67\
         3a72696768740064696e65743a6c6566740064696e65743a7269676874006d6163626f6f6b2d706572736f6e616c3a6c\
         656674006176696f2d7573622d32006d6163626f6f6b2d706572736f6e616c3a6c656674006d6163626f6f6b2d706572\
         736f6e616c3a7269676874006d6163626f6f6b2d706572736f6e616c3a72696768740073797374656d3a636170747572\
         655f31330073797374656d3a636170747572655f3134007672726f6f6d3a6c656674006176696f2d616573332d310076\
         72726f6f6d3a6c656674007672726f6f6d3a7269676874007672726f6f6d3a7269676874006d6163626f6f6b2d776f72\
         6b3a6c656674006176696f2d7573622d33006d6163626f6f6b2d776f726b3a6c65667400";

    #[test]
    fn legacy_rx_page_from_lx_dante_first_16() {
        let bytes = hex(LX_DANTE_RX_PAGE_1);
        assert_eq!(bytes.len(), 0x384);
        let page = parse_rx_channels(&bytes, "lx-dante").unwrap();
        assert!(page.more);
        assert_eq!(page.items.len(), 16);
        assert_eq!(page.items[0].channel.name, "wireless-mic:1");
        assert_eq!(page.items[0].tx_channel.as_deref(), Some("01"));
        assert_eq!(page.items[0].tx_device.as_deref(), Some("ad4d"));
        assert_eq!(page.items[0].channel.status, Some(SubscriptionStatus::Unresolved));
        assert_eq!(page.items[6].channel.status, Some(SubscriptionStatus::ConnectedUnicast));
        assert_eq!(page.items[6].tx_channel.as_deref(), Some("windows-gaming:left"));
        assert_eq!(page.items[6].tx_device.as_deref(), Some("avio-usb-1"));
        assert_eq!(page.items[8].tx_device, None);
        assert_eq!(page.items[8].tx_channel, None);
        assert_eq!(page.items[8].channel.status, Some(SubscriptionStatus::None));
        assert_eq!(subscriptions_of("lx-dante", &page.items).len(), 12);
    }

    #[test]
    fn captured_two_channel_avio_pages() {
        // avio-usb-3: both channels DYNAMIC from mic-mix-high@lx-dante.
        let usb3 = hex("27ff007b630930000001020200010006004c00340041005c010100090000000000020006004c00340041006b01010009000000006d69632d6d69782d68696768006c782d64616e7465003a720000bb800101001804000018001800046d69632d6d69782d31004c656674006d69632d6d69782d3200526967687400");
        let page = parse_rx_channels(&usb3, "avio-usb-3").unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(page.items.iter().all(|e| e.channel.status == Some(SubscriptionStatus::ConnectedUnicast)));
        assert!(page.items.iter().all(|e| e.tx_device.as_deref() == Some("lx-dante")));
        assert_eq!(page.items[1].channel.name, "mic-mix-2");
        // avio-aes3-1: subscribed to an absent transmitter (1 / health 0).
        let aes3 = hex("27ff007ab099300000010202000100060050003400470060000000010000000000020006005000340047006d00000001000000006c696e75782d6d69632d6d69783a68696768006c782d64616e7465000000bb8001010018040000180018000e756e757365642d310043483100756e757365642d320043483200");
        let page = parse_rx_channels(&aes3, "avio-aes3-1").unwrap();
        assert_eq!(page.items[0].channel.name, "unused-1");
        assert_eq!(page.items[0].tx_channel.as_deref(), Some("linux-mic-mix:high"));
        assert_eq!(page.items[0].channel.status, Some(SubscriptionStatus::Unresolved));
    }

    #[test]
    fn legacy_rx_request_bytes() {
        let r = request_rx_channels(0xac43, 0);
        assert_eq!(r.bytes, hex("27ff0010ac43300000000001000100 00"));
        assert_eq!(&request_rx_channels(1, 1).bytes[12..14], &17u16.to_be_bytes());
        assert_eq!(r.port, crate::protocol::DEVICE_ARC_PORT);
    }

    #[test]
    fn modern_rx_status_query_matches_dante_controller() {
        // Captured rx_channel_status_request.bin.
        let r = request_rx_channel_status_2809(PROTOCOL_ARC_2809, 0x3b8f, 1).unwrap();
        assert_eq!(r.bytes, hex("28090022 3b8f 3400 0000 0000 0000 0000 0001 0001 0001 0000 0000 0000 8302 8306 0310"));
        let next = request_rx_channel_status_2809(PROTOCOL_ARC_280F, 2, 17).unwrap();
        assert_eq!(&next.bytes[16..22], &[0, 1, 0, 3, 0, 17]);
        assert_eq!(next.bytes.len(), 0x22);
        assert!(request_rx_channel_status_2809(0x27ff, 1, 1).is_err());
        assert!(request_rx_channel_status_2809(PROTOCOL_ARC_2809, 1, 0).is_err());
    }

    /// Captured rx_channel_status_subscribed_response.bin.
    const SUBSCRIBED_2809: &str = "280900cc3b93340000010000000000000202004c00946d69632d6d69782d68696768006c782d64616e7465000000bb800101001804000018001800046d69632d6d69782d31004c6566740000141c000100000003000100000000000600000000003c002c00000000000000460000000000000000060800000016002300090101020200006d69632d6d69782d3200526967687400141c0002000000030002000000000006000000000084002c000000000000008e000000000000000006080000001600230009010102020000";
    /// Captured rx_channel_status_unsubscribed_response.bin (channel 1 free,
    /// channel 2 still routed).
    const UNSUBSCRIBED_2809: &str = "280900d03b8f3400000100000000000002020038009800000000bb800101001804000018001800046d69632d6d69782d31004c6566740000141c0001000000030001000000000006000000000028001800000000000000320000000000000000060800000000000000000000020200006d69632d6d69782d68696768006c782d64616e7465006d69632d6d69782d32005269676874000000141c0002000000030002000000000006000000000086001800000000000000900000000000000000060800000070007d0009010102020000";

    #[test]
    fn modern_rx_status_subscribed_capture() {
        let bytes = hex(SUBSCRIBED_2809);
        assert_eq!(bytes.len(), 0xcc);
        let page = parse_rx_channel_status_2809(&bytes, "avio").unwrap();
        assert!(!page.more);
        assert_eq!(page.items.len(), 2);
        let left = &page.items[0];
        assert_eq!(left.channel.number, 1);
        assert_eq!(left.channel.name, "mic-mix-1");
        assert_eq!(left.channel.default_name.as_deref(), Some("Left"));
        assert_eq!(left.channel.sample_rate, Some(48_000));
        assert_eq!(left.channel.encoding, Some(24));
        assert_eq!(left.tx_channel.as_deref(), Some("mic-mix-high"));
        assert_eq!(left.tx_device.as_deref(), Some("lx-dante"));
        assert_eq!(left.channel.status, Some(SubscriptionStatus::ConnectedUnicast));
        assert_eq!(page.items[1].channel.name, "mic-mix-2");
        assert_eq!(page.items[1].tx_device.as_deref(), Some("lx-dante"));
    }

    #[test]
    fn modern_rx_status_rename_readback_and_two_channel_pages() {
        let first = hex("2809007c284a34000001000000000000010100446d69632d6d69782d68696768006c782d64616e74650000000000bb800101001804000018001800043031004c65667400141c000100000003000100000000000600000000003c002c000000000000003f000000000000000006080000001400210010000002020000");
        let e = &parse_rx_channel_status_2809(&first, "a").unwrap().items[0];
        assert_eq!(e.channel.name, "01");
        assert_eq!(e.channel.default_name.as_deref(), Some("Left"));
        assert_eq!(e.channel.status, Some(SubscriptionStatus::Failed(0x10)));
        assert_eq!(e.channel.status.unwrap().label(), "Channel format mismatch");

        let two = hex("280900a801f13400000100000000000002020030007000030000bb8001010018040000200020000e303100434831006c141c00010000000300010000000000060000000000280018000000000000002b0000000000000000060800000000000000000000020200003032004348320032141c00020000000300020000000000060000000000680018000000000000006b000000000000000006080000000000000000000002020000");
        let page = parse_rx_channel_status_2809(&two, "a").unwrap();
        assert_eq!(page.items.iter().map(|e| e.channel.number).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(page.items[0].tx_device, None);
        assert_eq!(page.items[0].channel.encoding, Some(24));
        assert_eq!(page.items[1].channel.name, "02");
        for len in 0..two.len() {
            assert!(parse_rx_channel_status_2809(&two[..len], "a").is_err());
        }
        let mutate = |at: usize, v: u16| {
            let mut b = two.clone();
            b[at..at + 2].copy_from_slice(&v.to_be_bytes());
            parse_rx_channel_status_2809(&b, "a")
        };
        assert!(mutate(48, 0x9999).is_err(), "unknown record type");
        assert!(mutate(20, 48).is_err(), "duplicate record pointer");
        assert!(mutate(50, 0).is_err(), "channel zero");
        assert!(mutate(68, 0).is_err(), "no local name");
        assert!(mutate(70, u16::MAX).is_err(), "format out of range");
    }

    #[test]
    fn modern_rx_status_unsubscribed_capture() {
        let page = parse_rx_channel_status_2809(&hex(UNSUBSCRIBED_2809), "a").unwrap();
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].tx_device, None);
        assert_eq!(page.items[0].tx_channel, None);
        assert_eq!(page.items[0].channel.status, Some(SubscriptionStatus::None));
        assert_eq!(page.items[1].tx_channel.as_deref(), Some("mic-mix-high"));
        assert_eq!(page.items[1].channel.status, Some(SubscriptionStatus::ConnectedUnicast));
        assert_eq!(subscriptions_of("a", &page.items).len(), 1);
    }

    #[test]
    fn legacy_subscribe_matches_upstream_layout() {
        let r = request_subscribe(0x1234, 1, "Output 01", "A32-000005").unwrap();
        assert_eq!(&r.bytes[0..2], &[0x27, 0xff]);
        assert_eq!(&r.bytes[6..8], &OPCODE_SUBSCRIPTION_ADD.to_be_bytes());
        assert_eq!(&r.bytes[8..12], &[0, 0, 2, 1]);
        assert_eq!(&r.bytes[12..18], &[0, 1, 0, 52, 0, 62]);
        assert!(r.bytes[18..52].iter().all(|b| *b == 0));
        assert_eq!(&r.bytes[52..], b"Output 01\0A32-000005\0");
        assert_eq!(usize::from(u16::from_be_bytes([r.bytes[2], r.bytes[3]])), r.bytes.len());
        assert_eq!(parse_subscribe_request(&r.bytes).unwrap(), vec![(1, "Output 01".into(), "A32-000005".into())]);
        assert!(request_subscribe(1, 0, "a", "b").is_err());
        assert!(request_subscribe(1, 256, "a", "b").is_err());
        assert!(request_subscribe(1, 1, "tx\0a", "b").is_err());
        assert!(request_subscribe(1, 1, "a", "-bad").is_err());
        assert!(request_subscribe(1, 1, &"x".repeat(32), "b").is_err());
        assert!(request_subscribe(1, 1, "a", ".").is_ok());
    }

    #[test]
    fn legacy_unsubscribe_bytes() {
        let r = request_unsubscribe(7, 3);
        assert_eq!(r.bytes, hex("27ff0010 0007 3014 00000001 00000003"));
        assert_eq!(parse_unsubscribe_request(&r.bytes).unwrap(), vec![3]);
    }

    #[test]
    fn modern_subscription_pages_match_captures() {
        // subscription_add_request.bin / subscription_remove_request.bin
        let add = request_subscribe_2809(PROTOCOL_ARC_2809, 0x3b99, 2, 1, "mic-mix-high", "lx-dante").unwrap();
        assert_eq!(add.bytes, hex("2809003a3b99341000000000000000000800020100010003002400310000000000000000 6d69632d6d69782d68696768006c782d64616e746500"));
        let clear = request_unsubscribe_2809(PROTOCOL_ARC_2809, 0x3b87, 2, 1).unwrap();
        assert_eq!(clear.bytes, hex("280900243b87341000000000000000000800020100010003000000000000000000000000"));
        // subscription_2809.json: two clears on AVIO AES3.
        let two = request_subscription_page_2809(
            PROTOCOL_ARC_2809,
            18777,
            2,
            &[SubscriptionRecord::Clear { rx_channel: 1 }, SubscriptionRecord::Clear { rx_channel: 2 }],
        )
        .unwrap();
        assert_eq!(two.bytes, hex("280900244959341000000000000000000800020200010003000000000002000300000000"));
        // 280F audio with interning, and the 0x2809 same-device refusal.
        assert!(request_subscribe_2809(PROTOCOL_ARC_2809, 1, 1, 1, "a", ".").is_err());
        assert!(request_subscribe_2809(PROTOCOL_ARC_280F, 1, 1, 1, "a", ".").is_ok());
        let dup = request_subscription_page_2809(PROTOCOL_ARC_280F, 1, 2, &[
            SubscriptionRecord::Set { rx_channel: 1, tx_channel: "x".into(), tx_device: "d".into() },
            SubscriptionRecord::Set { rx_channel: 2, tx_channel: "x".into(), tx_device: "d".into() },
        ]).unwrap();
        assert_eq!(&dup.bytes[36..].len(), &4, "strings interned once on 0x280F");
        assert!(request_subscription_page_2809(PROTOCOL_ARC_2809, 1, 1, &[]).is_err());
        assert!(request_unsubscribe_2809(PROTOCOL_ARC_2809, 1, 0, 1).is_err());
        assert!(request_unsubscribe_2809(PROTOCOL_ARC_2809, 1, 33, 1).is_err());
    }

    #[test]
    fn acks() {
        assert_eq!(parse_ack(&hex("28090014 3b87 3410 0001 000000000000 01000000")), Ok(()));
        assert_eq!(parse_ack(&hex("28090016495934100001000000000000020000000000")), Ok(()));
        assert_eq!(parse_ack(&hex("2809000a285636000030")), Err(ProtocolError::Rejected { code: 0x30 }));
        assert_eq!(parse_ack(&hex("27ff000a000130100600")), Err(ProtocolError::Rejected { code: 0x0600 }));
        assert!(matches!(parse_ack(&hex("ffff000a000130100001")), Err(ProtocolError::Unexpected { .. })));
        assert_eq!(parse_ack(&hex("27ff000b000130100001")), Err(ProtocolError::BadLength));
        assert!(matches!(parse_ack(&[0x27]), Err(ProtocolError::Truncated { .. })));
        let req = request_unsubscribe(9, 2);
        assert_eq!(parse_ack(&encode_ack(&req.bytes, 1).unwrap()), Ok(()));
    }

    #[test]
    fn encoder_and_parser_agree() {
        let mut entries = Vec::new();
        for n in 1..=16u16 {
            let (tx_device, tx_channel, status) = match n % 4 {
                0 => (None, None, SubscriptionStatus::None),
                1 => (Some("Stagebox".to_owned()), Some(format!("Ch{n}")), SubscriptionStatus::ConnectedUnicast),
                2 => (Some("Gone".to_owned()), Some(format!("rx{n}")), SubscriptionStatus::Unresolved),
                _ => (Some("Stagebox".to_owned()), Some("Mix".to_owned()), SubscriptionStatus::Failed(0x1b)),
            };
            entries.push(RxEntry {
                channel: Channel {
                    number: n,
                    name: format!("rx{n}"),
                    sample_rate: Some(96_000),
                    encoding: Some(24),
                    status: Some(status),
                    ..Channel::default()
                },
                tx_channel,
                tx_device,
            });
        }
        let reply = encode_rx_channels_reply(0x42, &entries, true, 96_000, 24);
        let page = parse_rx_channels(&reply, "Desk").unwrap();
        assert!(page.more);
        assert_eq!(page.items, entries);
        let last = encode_rx_channels_reply(0x43, &entries[..3], false, 96_000, 24);
        assert_eq!(parse_rx_channels(&last, "Desk").unwrap().items, entries[..3].to_vec());
        let empty = encode_rx_channels_reply(0x44, &[], false, 48_000, 24);
        assert_eq!(parse_rx_channels(&empty, "Desk").unwrap(), Page { items: vec![], more: false });
    }

    #[test]
    fn legacy_rx_parser_survives_hostile_input() {
        let good = avio_bt_rx();
        for len in 0..good.len() {
            assert!(parse_rx_channels(&good[..len], "x").is_err(), "len {len}");
        }
        // Every single-byte corruption: Ok or Err, never a panic.
        for at in 0..good.len() {
            for v in [0x00, 0x01, 0x7f, 0xff] {
                let mut b = good.clone();
                b[at] = v;
                let _ = parse_rx_channels(&b, "x");
                let _ = parse_rx_channel_status_2809(&b, "x");
                let _ = parse_subscribe_request(&b);
                let _ = parse_unsubscribe_request(&b);
                let _ = parse_ack(&b);
            }
        }
        let mut wrong_op = good.clone();
        wrong_op[6] = 0x20;
        assert!(matches!(parse_rx_channels(&wrong_op, "x"), Err(ProtocolError::Unexpected { .. })));
        let mut locked = good.clone();
        locked[8..10].copy_from_slice(&0x0600u16.to_be_bytes());
        assert_eq!(parse_rx_channels(&locked, "x"), Err(ProtocolError::Rejected { code: 0x0600 }));
        // Pointers into the fixed record block are refused.
        let mut into_records = good;
        into_records[20..22].copy_from_slice(&12u16.to_be_bytes());
        assert!(parse_rx_channels(&into_records, "x").is_err());
    }

    #[test]
    fn self_shorthand_resolves_to_the_receiver() {
        let e = RxEntry {
            channel: Channel { number: 1, name: "in".into(), status: Some(SubscriptionStatus::SelfLoop), ..Channel::default() },
            tx_channel: Some("out".into()),
            tx_device: Some(".".into()),
        };
        let reply = encode_rx_channels_reply(1, std::slice::from_ref(&e), false, 48_000, 24);
        let parsed = parse_rx_channels(&reply, "Desk").unwrap();
        assert_eq!(parsed.items[0].tx_device.as_deref(), Some("Desk"));
        assert_eq!(subscriptions_of("Desk", &[e])[0].tx_device, "Desk");
    }
}
